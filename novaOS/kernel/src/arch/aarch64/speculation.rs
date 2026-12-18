//! Atténuations Spectre v2 et Speculative Store Bypass sur AArch64 (v0.25.1).
//!
//! - CSV2 : prédicteurs de branchement étiquetés par contexte ; aucun appel
//!   firmware n’est alors nécessaire.
//! - FEAT_SPECRES : à chaque changement d’espace, CFP/DVP/CPP RCTX restreignent
//!   les prédictions apprises par tous les contextes EL0 (tous ASID).
//! - FEAT_SSBS : SCTLR_EL1.DSSBS = 0, donc PSTATE.SSBS = 0 à chaque entrée à
//!   EL1 ; les retours vers EL0 du noyau posent aussi SSBS = 0.
//! Sur un cœur sans CSV2 ni SPECRES, la vulnérabilité éventuelle est
//! journalisée : le recours SMCCC_ARCH_WORKAROUND_1 est planifié en v0.25.2.
//! - Meltdown (CVE-2017-5754) : NovaOS n'implémente pas KPTI sur AArch64. Un
//!   cœur sans FEAT_CSV3 qui n'est pas connu insensible (MIDR) est refusé au
//!   démarrage, comme un cœur sans PAN : aucune exécution non isolée.
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const CSV2: u8 = 1;
const CSV3: u8 = 2;
const SSBS: u8 = 4;
const SPECRES: u8 = 8;
#[unsafe(link_section = ".data.ro_after_init")]
/// Décision prise par le premier appel ; les suivants (BSP repris, AP) la vérifient.
static DECIDE: AtomicBool = AtomicBool::new(false);
#[unsafe(link_section = ".data.ro_after_init")]
static CAPACITES: AtomicU8 = AtomicU8::new(0);

fn lire() -> u8 {
    let (pfr0, pfr1, isar1): (u64, u64, u64);
    // Sûreté : registres d’identification lisibles à EL1.
    unsafe {
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, id_aa64pfr1_el1", out(reg) pfr1, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, id_aa64isar1_el1", out(reg) isar1, options(nomem, nostack, preserves_flags));
    }
    let mut c = 0;
    if (pfr0 >> 56) & 15 != 0 {
        c |= CSV2;
    }
    if (pfr0 >> 60) & 15 != 0 {
        c |= CSV3;
    }
    if (pfr1 >> 4) & 15 != 0 {
        c |= SSBS;
    }
    if (isar1 >> 40) & 15 != 0 {
        c |= SPECRES;
    }
    c
}

/// Cœurs Arm sans FEAT_CSV3 mais non affectés par Meltdown (liste publiée par
/// Arm, reprise par la liste « kpti_safe » de Linux) : implémenteur, numéro.
const INSENSIBLES: [(u64, u64); 7] = [
    (0x41, 0xd04), // Cortex-A35
    (0x41, 0xd03), // Cortex-A53
    (0x41, 0xd05), // Cortex-A55
    (0x41, 0xd07), // Cortex-A57
    (0x41, 0xd08), // Cortex-A72
    (0x41, 0xd09), // Cortex-A73
    (0x42, 0x100), // Broadcom Brahma-B53
];

fn insensible_meltdown(c: u8) -> bool {
    if c & CSV3 != 0 {
        return true;
    }
    let midr: u64;
    // Sûreté : registre d'identification lisible à EL1.
    unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack, preserves_flags)) };
    INSENSIBLES.contains(&((midr >> 24) & 0xff, (midr >> 4) & 0xfff))
}

/// Sur chaque PE, avant le premier passage à EL0.
pub fn preparer() {
    let c = lire();
    assert!(
        insensible_meltdown(c),
        "Processeur exposé à Meltdown (FEAT_CSV3 absent, cœur non répertorié insensible) : \
         NovaOS refuse de démarrer sans isolation noyau/EL0"
    );
    if c & SSBS != 0 {
        // Sûreté : DSSBS (bit 44) nul : PSTATE.SSBS vaut 0 à toute entrée à EL1.
        unsafe {
            asm!("mrs x9, sctlr_el1", "bic x9, x9, #(1 << 44)", "msr sctlr_el1, x9", "isb",
                 ".arch_extension ssbs", "msr ssbs, #0", out("x9") _, options(nostack))
        };
    }
    // ro_after_init (v0.25.2) : seul le premier appel (BSP, avant le scellement) écrit ; un AP doit offrir au moins
    // les capacités retenues par le BSP.
    if !DECIDE.load(Ordering::Relaxed) {
        DECIDE.store(true, Ordering::Relaxed);
        CAPACITES.store(c, Ordering::Relaxed);
    } else {
        let retenues = CAPACITES.load(Ordering::Relaxed);
        assert!(c & retenues == retenues, "CPU secondaire moins protégé que le BSP : démarrage interrompu");
    }
}

/// Barrière entre deux espaces d’adressage EL0.
#[inline(always)]
pub fn changement_espace() {
    if CAPACITES.load(Ordering::Relaxed) & SPECRES != 0 {
        // Contexte : GVMID (bit 48), NS (bit 26, état non sécurisé de NovaOS),
        // EL0 (bits 25:24 nuls), GASID (bit 16) = tous les ASID.
        let ctx: u64 = (1 << 48) | (1 << 26) | (1 << 16);
        // Sûreté : FEAT_SPECRES vérifiée ; CFP/DVP/CPP RCTX n’ont pas d’effet architectural.
        unsafe {
            asm!("sys #3, c7, c3, #4, {c}", "sys #3, c7, c3, #5, {c}", "sys #3, c7, c3, #7, {c}",
                 "dsb sy", "isb", c = in(reg) ctx, options(nostack, preserves_flags))
        };
    }
}

pub fn resume() -> u8 {
    CAPACITES.load(Ordering::Relaxed)
}

pub(super) fn journal() {
    let c = resume();
    let v2 = if c & CSV2 != 0 {
        "CSV2"
    } else if c & SPECRES != 0 {
        "SPECRES"
    } else {
        "non-atténué(SMCCC v0.25.2)"
    };
    crate::hal::log(format_args!(
        "Speculation : BTI={v2} SPECRES={} SSBS={} CSV3={}",
        (c & SPECRES != 0) as u8, (c & SSBS != 0) as u8, (c & CSV3 != 0) as u8
    ));
}
