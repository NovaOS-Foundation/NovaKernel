//! Atténuations Spectre v2 (BTI), Retbleed et Speculative Store Bypass (v0.25.1).
//!
//! Politique : chaque atténuation offerte par le processeur est activée en
//! permanence, sur chaque CPU, pour le noyau comme pour Ring 3.
//! - IA32_SPEC_CTRL.IBRS : IBRS renforcé si ARCH_CAPABILITIES.IBRS_ALL, sinon
//!   IBRS historique laissé actif en permanence (coûteux mais sans fenêtre).
//! - STIBP : isole les prédicteurs entre fils SMT frères.
//! - SSBD : interdit le contournement spéculatif des écritures (SSB, Spectre v4).
//! - IBPB à chaque changement d’espace d’adressage, puis remplissage du RSB.
//! Un processeur qui se déclare non vulnérable (SSB_NO) garde SSBD désactivé.
//! Sans interface SPEC_CTRL (QEMU TCG notamment), le noyau le journalise.
use core::arch::{asm, x86_64::{__cpuid, __cpuid_count}};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const SPEC_CTRL: u32 = 0x48;
const PRED_CMD: u32 = 0x49;
const ARCH_CAPABILITIES: u32 = 0x10a;
const IBRS: u64 = 1;
const STIBP: u64 = 2;
const SSBD: u64 = 4;

#[unsafe(link_section = ".data.ro_after_init")]
/// Décision prise par le premier appel ; les suivants (BSP repris, AP) la vérifient.
static DECIDE: AtomicBool = AtomicBool::new(false);
#[unsafe(link_section = ".data.ro_after_init")]
static IBPB: AtomicBool = AtomicBool::new(false);
/// Bits SPEC_CTRL effectivement écrits sur le BSP (journal).
#[unsafe(link_section = ".data.ro_after_init")]
static ACTIF: AtomicU8 = AtomicU8::new(0);
#[unsafe(link_section = ".data.ro_after_init")]
static EIBRS: AtomicBool = AtomicBool::new(false);
/// Meltdown (CVE-2017-5754) : KPTI sauf si le processeur déclare RDCL_NO.
/// Aucune exemption par fabricant : seule la déclaration matérielle compte.
#[unsafe(link_section = ".data.ro_after_init")]
static KPTI: AtomicBool = AtomicBool::new(true);

fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // Sûreté : MSR architectural dont la présence a été vérifiée par CPUID, CPL0.
    unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nostack, nomem)) };
    u64::from(lo) | u64::from(hi) << 32
}

fn wrmsr(msr: u32, value: u64) {
    // Sûreté : MSR architectural dont la présence a été vérifiée par CPUID, CPL0.
    unsafe { asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, nomem)) };
}

struct Capacites {
    spec_ctrl: bool,
    stibp: bool,
    ssbd: bool,
    ibpb: bool,
    arch_cap: u64,
}

fn capacites() -> Capacites {
    let max = __cpuid(0).eax;
    let edx7 = if max >= 7 { __cpuid_count(7, 0).edx } else { 0 };
    let ext = __cpuid(0x8000_0000).eax;
    let amd = if ext >= 0x8000_0008 { __cpuid(0x8000_0008).ebx } else { 0 };
    let arch_cap = if edx7 & (1 << 29) != 0 { rdmsr(ARCH_CAPABILITIES) } else { 0 };
    Capacites {
        spec_ctrl: edx7 & (1 << 26) != 0 || amd & (1 << 14) != 0,
        stibp: edx7 & (1 << 27) != 0 || amd & (1 << 15) != 0,
        ssbd: edx7 & (1 << 31) != 0 || amd & (1 << 24) != 0,
        ibpb: edx7 & (1 << 26) != 0 || amd & (1 << 12) != 0,
        arch_cap,
    }
}

/// Sur chaque CPU, avant le premier passage en Ring 3.
pub fn preparer() {
    let c = capacites();
    let mut bits = 0;
    if c.spec_ctrl {
        bits |= IBRS;
        if c.stibp {
            bits |= STIBP;
        }
        // SSB_NO (bit 4) : processeur déclaré insensible au contournement d’écriture.
        if c.ssbd && c.arch_cap & (1 << 4) == 0 {
            bits |= SSBD;
        }
        wrmsr(SPEC_CTRL, rdmsr(SPEC_CTRL) | bits);
        let lu = rdmsr(SPEC_CTRL);
        assert!(lu & bits == bits, "SPEC_CTRL refusé par le processeur : démarrage interrompu");
    }
    // ro_after_init (v0.25.2) : seul le premier appel (BSP, avant le scellement) écrit, avant le scellement. Un AP
    // doit offrir au moins les mêmes garanties, sinon refus de démarrer.
    if !DECIDE.load(Ordering::Relaxed) {
        DECIDE.store(true, Ordering::Relaxed);
        IBPB.store(c.ibpb, Ordering::Relaxed);
        EIBRS.store(c.arch_cap & 2 != 0, Ordering::Relaxed);
        KPTI.store(c.arch_cap & 1 == 0, Ordering::Relaxed);
        ACTIF.store(bits as u8, Ordering::Relaxed);
    } else {
        assert!(
            c.arch_cap & 1 != 0 || KPTI.load(Ordering::Relaxed),
            "CPU secondaire exposé à Meltdown alors que le BSP ne l'est pas : démarrage interrompu"
        );
        assert!(
            u64::from(ACTIF.load(Ordering::Relaxed)) & !bits == 0 && (c.ibpb || !IBPB.load(Ordering::Relaxed)),
            "CPU secondaire moins protégé que le BSP contre Spectre : démarrage interrompu"
        );
    }
}

/// Isolation des tables de pages noyau/utilisateur requise (pas de RDCL_NO).
pub fn kpti() -> bool {
    KPTI.load(Ordering::Relaxed)
}

/// Barrière entre deux espaces d’adressage : IBPB puis remplissage du RSB.
#[inline(always)]
pub fn changement_espace() {
    if IBPB.load(Ordering::Relaxed) {
        wrmsr(PRED_CMD, 1);
    }
    remplir_rsb();
}

/// Écrase les 32 entrées du Return Stack Buffer par des cibles bénignes
/// (atténuation RSB underflow et retours empoisonnés par un autre contexte).
#[inline(always)]
pub fn remplir_rsb() {
    // Sûreté : chaque CALL empile une adresse puis la boucle PAUSE/LFENCE capture
    // une éventuelle spéculation ; RSP est restauré à l’identique en fin de séquence.
    unsafe {
        asm!(
            "mov {n}, 16",
            "2:",
            "call 4f",
            "3: pause", "lfence", "jmp 3b",
            "4: call 6f",
            "5: pause", "lfence", "jmp 5b",
            "6: dec {n}",
            "jnz 2b",
            "add rsp, 32*8",
            n = out(reg) _,
        )
    };
}

pub fn resume() -> (&'static str, bool, bool, bool) {
    let bits = u64::from(ACTIF.load(Ordering::Relaxed));
    let ibrs = if bits & IBRS == 0 {
        "indisponible"
    } else if EIBRS.load(Ordering::Relaxed) {
        "renforce"
    } else {
        "permanent"
    };
    (ibrs, bits & STIBP != 0, bits & SSBD != 0, IBPB.load(Ordering::Relaxed))
}
