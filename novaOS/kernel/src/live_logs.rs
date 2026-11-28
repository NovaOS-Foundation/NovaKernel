//! Journal volatil du profil Live. Aucun descripteur de stockage ou droit DMA.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub(crate) const JALON: u64 = 1;
pub(crate) const ETAPE_SMP: u64 = 2;
pub(crate) const PAGES_LIBRES: u64 = 3;

// Budget du diagnostic précoce : 15 étapes SMP, 5 jalons, mémoire, refus et écran.
// Une saturation est visible et ne remplace jamais un événement antérieur.
const CAPACITE: usize = 32;
#[repr(C)]
struct Entree {
    valide: AtomicU64,
    champs: [AtomicU64; 4],
}
impl Entree {
    const VIDE: Self = Self {
        valide: AtomicU64::new(0),
        champs: [const { AtomicU64::new(0) }; 4],
    };
}

static SUIVANT: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
static NOVA6C_SATURE: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
static NOVA6C_EVENEMENTS_V1: [Entree; CAPACITE] = [const { Entree::VIDE }; CAPACITE];

#[cfg(feature = "live-logs-6c-qemu")]
pub(crate) fn visiter(mut voir: impl FnMut([u64; 5])) -> bool {
    for ligne in &NOVA6C_EVENEMENTS_V1 {
        let ty = ligne.valide.load(Ordering::Acquire);
        if ty == 0 { break; }
        let v = &ligne.champs;
        voir([ty, v[0].load(Ordering::Relaxed), v[1].load(Ordering::Relaxed),
              v[2].load(Ordering::Relaxed), v[3].load(Ordering::Relaxed)]);
    }
    NOVA6C_SATURE.load(Ordering::Acquire) == 0
}

pub(crate) fn event(type_evenement: u64, champs: [u64; 4]) {
    // Un refus sur un autre CPU peut interrompre la publication. Chaque producteur
    // réserve sa propre entrée. Le lecteur consomme le préfixe publié en Acquire.
    let Ok(i) = SUIVANT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        (n < CAPACITE).then(|| n + 1)
    }) else {
        NOVA6C_SATURE.store(1, Ordering::Release);
        return;
    };
    let entree = &NOVA6C_EVENEMENTS_V1[i];
    for (dst, valeur) in entree.champs.iter().zip(champs) {
        dst.store(valeur, Ordering::Relaxed);
    }
    entree.valide.store(type_evenement, Ordering::Release);
}
