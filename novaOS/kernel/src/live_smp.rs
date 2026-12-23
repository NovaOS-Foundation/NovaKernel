//! Progression du diagnostic x86 Live. Le BSP dessine, les AP publient leurs masques.
use crate::{hal, live_video, smp};
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Copy, Clone, PartialEq)]
#[repr(u8)]
pub(crate) enum Stage {
    Topology = 1, Bsp, Apic, Launch, Online, Handoff, Clock, Users, Compute, Ipc,
    Tlb, Meeting, Migration, Park, Complete,
    #[cfg(feature = "collecte-pci")]
    Optical,
}
const LABELS: &[&str] = &["", "Topologie Limine", "Tache principale", "Calibrage APIC",
    "Lancement AP", "Attente ordonnanceurs", "Reprise memoire", "Calibrage horloge",
    "Preemption utilisateur", "Calcul distribue", "Aller-retour IPC", "Traductions CPU",
    "Rendez-vous", "Migration", "Arret des secondaires", "Termine",
    #[cfg(feature = "collecte-pci")]
    "Export optique"];

// 0 étape, 1 entrées CPU, 2 entrées ordonnanceur, 3 arrivées RDV, 4 RDV terminés.
// Chaque bit représente l'indice logique, la liste APIC donne l'identité matérielle.
#[unsafe(no_mangle)]
static NOVA6B_PROGRES: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static AFFICHES: AtomicU64 = AtomicU64::new(u64::MAX);
static DERNIER_TSC: AtomicU64 = AtomicU64::new(0);
// Budget conservateur en cycles, également utilisable si le PIT ne donne aucun tick.
const AVANT_CALIBRAGE: u64 = 1 << 35;
static BUDGET: AtomicU64 = AtomicU64::new(AVANT_CALIBRAGE);

#[cfg(feature = "live-admission-a8")]
#[path = "suivi_inventaire.rs"]
pub(crate) mod inventaire;

pub(crate) fn stage(s: Stage) {
    let irq = hal::interrupts::Guard::new();
    let maintenant = hal::timer::counter();
    DERNIER_TSC.store(maintenant, Ordering::Release);
    #[cfg(feature = "live-admission-a8")]
    if s == Stage::Bsp {
        inventaire::debut(maintenant);
    }
    NOVA6B_PROGRES[0].store(s as u64, Ordering::Release);
    if s == Stage::Topology {
        started(0);
        live_video::ids_apic();
    }
    #[cfg(feature = "live-logs-6c")]
    crate::live_logs::event(crate::live_logs::ETAPE_SMP, [s as u64, crate::smp::count() as u64,
        NOVA6B_PROGRES[1].load(Ordering::Acquire), NOVA6B_PROGRES[2].load(Ordering::Acquire)]);
    drop(irq);
    draw();
}

// Sélecteur présent exclusivement dans l'ELF de qualification des pannes.
#[cfg(feature = "live-smp-6b-pannes")]
#[unsafe(no_mangle)]
static NOVA6B_PANNE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
#[cfg(feature = "live-smp-6b-pannes")]
pub(crate) fn injection(cas: u8) -> bool { NOVA6B_PANNE.load(Ordering::Acquire) == cas }

pub(crate) fn started(cpu: usize) {
    NOVA6B_PROGRES[1].fetch_or(1 << cpu, Ordering::Release);
}
pub(crate) fn scheduled(cpu: usize) {
    NOVA6B_PROGRES[2].fetch_or(1 << cpu, Ordering::Release);
}
pub(crate) fn meeting(arrived: u64, done: u64) {
    let prev = NOVA6B_PROGRES[3].swap(arrived, Ordering::AcqRel);
    let finished = NOVA6B_PROGRES[4].swap(done, Ordering::AcqRel);
    if arrived != prev || done != finished { draw(); }
}
fn draw() {
    let [phase, started, scheduled, arrived, done] =
        core::array::from_fn(|i| NOVA6B_PROGRES[i].load(Ordering::Acquire));
    live_video::details(LABELS[phase as usize], started, scheduled, arrived, done);
}
pub(crate) fn refresh() {
    let mask = NOVA6B_PROGRES[1].load(Ordering::Acquire)
        | NOVA6B_PROGRES[2].load(Ordering::Acquire) << 16;
    if AFFICHES.swap(mask, Ordering::Relaxed) != mask { draw(); }
}
pub(crate) fn arm(hz: u64) {
    assert!(hz != 0);
    BUDGET.store(hz.saturating_mul(45), Ordering::Release);
}
/// Le BSP a rendu une page complète après le stationnement des AP.
#[cfg(feature = "collecte-pci")]
pub(crate) fn page_optique_rendue() {
    debug_assert_eq!(NOVA6B_PROGRES[0].load(Ordering::Acquire), Stage::Optical as u64);
    DERNIER_TSC.store(hal::timer::counter(), Ordering::Release);
}
/// Une commande de la clé USB vient d'aboutir. Le délai global surveille ainsi un
/// blocage, pas la durée d'une clé lente : chaque attente du pilote est bornée.
#[cfg(feature = "novalogs-usb-ecriture")]
pub(crate) fn avance_usb() {
    DERNIER_TSC.store(hal::timer::counter(), Ordering::Release);
}
pub(crate) fn timeout() -> ! {
    draw();
    live_video::refus(5);
    smp::shutdown("delai SMP", format_args!("Etape SMP {}", NOVA6B_PROGRES[0].load(Ordering::Acquire)))
}
// Le compteur TSC est lu sur le BSP exclusivement, même si le PIT devient muet.
// Les appels depuis les boucles de calibrage restent actifs dans ce cas.
pub(crate) fn check_time() {
    let phase = NOVA6B_PROGRES[0].load(Ordering::Acquire);
    if phase >= Stage::Bsp as u64 && phase != Stage::Complete as u64
        && hal::timer::counter().wrapping_sub(DERNIER_TSC.load(Ordering::Acquire))
            >= BUDGET.load(Ordering::Acquire) {
        timeout();
    }
}
pub(crate) fn watchdog(_user: bool) {
    if smp::index() == 0 {
        #[cfg(feature = "live-admission-a8")]
        inventaire::observer_irq();
        check_time();
    }
    #[cfg(feature = "live-smp-6b-pannes")]
    if _user && smp::index() == smp::count() - 1 && injection(4) {
        // Panne locale après interruption de Ring 3, avant sélection du prochain TCB.
        // Aucun verrou acquis. Le BSP peut constater la panne et demander l’arrêt.
        NOVA6B_ORDO_FIGE.store(1 << smp::index(), Ordering::Release);
        loop {
            smp::check_stop();
            // Isoler la décision d’ordonnancement. Les invalidations CPU restent acquittées.
            crate::arch::poll_translation();
            core::hint::spin_loop();
        }
    }
}

#[cfg(feature = "live-smp-6b-pannes")]
#[unsafe(no_mangle)]
static NOVA6B_ORDO_FIGE: AtomicU64 = AtomicU64::new(0);
