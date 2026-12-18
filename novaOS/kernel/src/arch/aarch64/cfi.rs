//! v0.25.2 — CFI matériel EL1 : PAC (signature des adresses de retour,
//! -Z branch-protection=pac-ret) et BTI (pastilles d'arrivée des branchements
//! indirects, pages noyau exécutables marquées GP).
//!
//! Les deux protections dépendent du cœur (ARMv8.3 PAuth, ARMv8.5 BTI). Les
//! instructions émises sont des HINT, sans effet sur un cœur qui ne les
//! connaît pas : la même image démarre partout et s'arme quand le matériel le
//! permet. Le journal « CFI : » donne l'état effectif.
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// Clé APIA du noyau, tirée de l'aléa sur le BSP puis scellée.
#[unsafe(link_section = ".data.ro_after_init")]
static CLE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

const ENIA: u64 = 1 << 31;
const BT1: u64 = 1 << 36;
const GP: u64 = 1 << 50;

pub fn bti() -> bool {
    let r: u64;
    // Sûreté : registre d'identification lisible à EL1.
    unsafe { asm!("mrs {}, id_aa64pfr1_el1", out(reg) r, options(nomem, nostack, preserves_flags)) };
    r & 0xf != 0
}

pub fn pac() -> bool {
    let (isar1, isar2): (u64, u64);
    // Sûreté : registres d'identification lisibles à EL1 (ISAR2 : ARMv8.0 RES0 lisible).
    unsafe {
        asm!("mrs {}, id_aa64isar1_el1", out(reg) isar1, options(nomem, nostack, preserves_flags));
        asm!("mrs {}, s3_0_c0_c6_2", out(reg) isar2, options(nomem, nostack, preserves_flags));
    }
    (isar1 >> 4) & 0xf != 0 || (isar1 >> 8) & 0xf != 0 || (isar2 >> 12) & 0xf != 0
}

/// Bit GP des feuilles noyau exécutables si le cœur connaît BTI.
pub fn garde() -> u64 {
    if bti() { GP } else { 0 }
}

/// BSP, avant le scellement : clé de signature des retours.
pub(crate) fn preparer() {
    CLE[0].store(crate::alea::u64(), Ordering::Relaxed);
    CLE[1].store(crate::alea::u64(), Ordering::Relaxed);
}

/// Arme PAC et BTI sur le CPU courant. Toujours inliné dans une fonction qui ne
/// retourne pas (`nova_start`, `smp::secondary`) : aucune trame vivante n'a
/// d'adresse de retour non signée qui serait authentifiée après l'armement.
#[inline(always)]
pub(crate) fn activer() {
    let mut bits = 0;
    if pac() {
        let (lo, hi) = (CLE[0].load(Ordering::Relaxed), CLE[1].load(Ordering::Relaxed));
        assert!(lo | hi != 0, "clé PAC absente : démarrage interrompu");
        // Sûreté : APIAKeyLo/Hi_EL1, puis EnIA ; ISB avant toute signature.
        unsafe {
            asm!("msr s3_0_c2_c1_0, {}", "msr s3_0_c2_c1_1, {}", in(reg) lo, in(reg) hi,
                 options(nomem, nostack, preserves_flags))
        };
        bits |= ENIA;
    }
    if bti() {
        bits |= BT1;
    }
    // Sûreté : seuls EnIA et BT1 changent ; ISB les rend effectifs.
    unsafe {
        asm!("mrs {t}, sctlr_el1", "orr {t}, {t}, {b}", "msr sctlr_el1, {t}", "isb",
             t = out(reg) _, b = in(reg) bits, options(nomem, nostack, preserves_flags))
    };
}

pub fn etat() -> (&'static str, &'static str) {
    let sctlr: u64;
    // Sûreté : lecture du registre de contrôle à EL1.
    unsafe { asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack, preserves_flags)) };
    (
        if sctlr & ENIA != 0 { "actif" } else if pac() { "PRET" } else { "indisponible" },
        if sctlr & BT1 != 0 { "actif" } else if bti() { "PRET" } else { "indisponible" },
    )
}
