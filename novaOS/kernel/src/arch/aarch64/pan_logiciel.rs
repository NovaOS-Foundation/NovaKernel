//! Émulation logicielle de PAN pour les cœurs ARMv8.0 (fonctionnalité `pan-logiciel`).
//!
//! Le noyau n’accède jamais à la mémoire EL0 par son adresse utilisateur : les
//! copies passent par le mappage direct. À EL1, TTBR0 désigne donc en permanence
//! la racine vide avec l’ASID réservé 0. Les feuilles EL0 sont nG et marquées de
//! l’ASID propre au PE : aucune traduction utilisateur en TLB ne correspond, et
//! aucun parcours ne peut en créer. Tout accès du noyau à une adresse basse fait
//! une faute de traduction, comme avec PSTATE.PAN.
//!
//! La racine utilisateur étiquetée du thread courant est rangée dans l’emplacement
//! par PE situé 16 octets sous le sommet de la pile d’urgence (TPIDR_EL1). Elle
//! n’est installée qu’au retour vers EL0, juste avant ERET. La pile d’urgence ne
//! sert qu’aux fautes fatales, qui ne reviennent pas.

#[cfg(feature = "pan-logiciel")]
mod actif {
    use core::arch::asm;
    use core::sync::atomic::{AtomicBool, Ordering};

    static ACTIF: AtomicBool = AtomicBool::new(false);

    fn emplacement() -> *mut u64 {
        let sommet: usize;
        // Sûreté : TPIDR_EL1 désigne le sommet de la pile d’urgence de ce PE (vectors()).
        unsafe { asm!("mrs {},tpidr_el1", out(reg) sommet, options(nomem, nostack, preserves_flags)) };
        (sommet - 16) as *mut u64
    }

    pub fn activer() {
        let vide = super::super::paging::racine_vide();
        assert_ne!(vide, 0, "PAN logiciel : racine vide absente");
        // Sûreté : emplacement privé de ce PE, aligné sur 16 octets, IRQ masquées.
        unsafe { emplacement().write_volatile(vide) };
        ACTIF.store(true, Ordering::Release);
    }

    pub fn actif() -> bool {
        ACTIF.load(Ordering::Acquire)
    }

    /// Mémorise la racine EL0 étiquetée ; TTBR0 reste sur la racine vide à EL1.
    pub fn definir(tagged: u64) {
        // Sûreté : IRQ masquées par l’ordonnanceur, emplacement propre au PE courant.
        unsafe { emplacement().write_volatile(tagged) };
    }
}

#[cfg(feature = "pan-logiciel")]
pub use actif::{activer, actif, definir};

#[cfg(not(feature = "pan-logiciel"))]
pub fn activer() {
    unreachable!("PAN logiciel non construit")
}

#[cfg(not(feature = "pan-logiciel"))]
pub fn actif() -> bool {
    false
}

/// Instructions insérées après la sauvegarde d’une entrée d’exception :
/// TTBR0 reçoit la racine vide (ASID 0). x0 est libre à cet endroit.
#[cfg(feature = "pan-logiciel")]
macro_rules! pan_entree {
    () => {
        "
    adrp x0, {vide}
    ldr x0, [x0, :lo12:{vide}]
    msr ttbr0_el1, x0
    isb
"
    };
}
#[cfg(not(feature = "pan-logiciel"))]
macro_rules! pan_entree {
    () => {
        "    // PAN matériel : {vide} inutilisé\n"
    };
}

/// Avant ERET : si le SPSR (x1) désigne EL0t, installer la racine EL0 du thread.
/// x0 est libre et rechargé ensuite.
#[cfg(feature = "pan-logiciel")]
macro_rules! pan_sortie {
    () => {
        "
    tst x1, #0xf
    b.ne 9f
    mrs x0, tpidr_el1
    ldr x0, [x0, #-16]
    msr ttbr0_el1, x0
    isb
9:
"
    };
}
#[cfg(not(feature = "pan-logiciel"))]
macro_rules! pan_sortie {
    () => {
        ""
    };
}

/// Avant le premier ERET d’un thread vers EL0 : x9 est libre et remis à zéro ensuite.
#[cfg(feature = "pan-logiciel")]
macro_rules! pan_sortie_el0 {
    () => {
        "mrs x9, tpidr_el1\nldr x9, [x9, #-16]\nmsr ttbr0_el1, x9\nisb"
    };
}
#[cfg(not(feature = "pan-logiciel"))]
macro_rules! pan_sortie_el0 {
    () => {
        "nop"
    };
}

pub(crate) use {pan_entree, pan_sortie, pan_sortie_el0};
