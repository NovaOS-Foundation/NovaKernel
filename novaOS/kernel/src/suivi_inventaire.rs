// SPDX-License-Identifier: MIT
//! Le BSP est seul écrivain. Sous garde IRQ, un retrait distinct et vérifié
//! marque l'avancement du parcours fini. Ni sondage, ni attente, ni nouvel
//! essai d'une lecture refusée ne renouvelle la fenêtre d'inactivité.
use super::{AVANT_CALIBRAGE, DERNIER_TSC, NOVA6B_PROGRES, Stage, hal, timeout};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

static DEBUT: AtomicU64 = AtomicU64::new(0);
static RETRAIT: AtomicU64 = AtomicU64::new(0);
static PREMIERE_IRQ_TARDIVE: AtomicU64 = AtomicU64::new(0);
static RETRAIT_IRQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn debut(tsc: u64) {
    DEBUT.store(tsc, Relaxed);
    RETRAIT.store(0, Relaxed);
    PREMIERE_IRQ_TARDIVE.store(0, Relaxed);
    RETRAIT_IRQ.store(0, Relaxed);
}

pub(crate) fn en_cours() -> bool {
    NOVA6B_PROGRES[0].load(Relaxed) == Stage::Bsp as u64
}

pub(crate) fn retrait(numero: usize) {
    let _irq = hal::interrupts::Guard::new();
    if !en_cours() {
        return;
    }
    let maintenant = hal::timer::counter();
    // Même seuil et même comparaison inclusive que le chien de garde.
    // Contrôler avant de renouveler, même si IRQ0 n'est jamais arrivée.
    if maintenant.wrapping_sub(DERNIER_TSC.load(Relaxed)) >= AVANT_CALIBRAGE {
        timeout();
    }
    if numero as u64 > RETRAIT.load(Relaxed) {
        RETRAIT.store(numero as u64, Relaxed);
        DERNIER_TSC.store(maintenant, Relaxed);
    }
}

// Témoin contrefactuel. Seule une vraie interruption du temporisateur sur le
// BSP peut le produire. Il n'intervient dans aucune décision d'admission.
pub(super) fn observer_irq() {
    if en_cours() && PREMIERE_IRQ_TARDIVE.load(Relaxed) == 0 {
        let ecoule = hal::timer::counter().wrapping_sub(DEBUT.load(Relaxed));
        if ecoule >= AVANT_CALIBRAGE {
            RETRAIT_IRQ.store(RETRAIT.load(Relaxed), Relaxed);
            PREMIERE_IRQ_TARDIVE.store(ecoule, Relaxed);
        }
    }
}

pub(crate) fn ancien_seuil() -> Option<(u64, u64)> {
    let cycles = PREMIERE_IRQ_TARDIVE.load(Relaxed);
    (cycles != 0).then(|| (cycles, RETRAIT_IRQ.load(Relaxed)))
}

pub(crate) fn panne() -> (u64, u64) {
    (
        RETRAIT.load(Relaxed),
        hal::timer::counter().wrapping_sub(DEBUT.load(Relaxed)),
    )
}
