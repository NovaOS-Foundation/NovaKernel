// SPDX-License-Identifier: MIT
//! Journal de démarrage gardé en mémoire, pour être déposé sur la clé de
//! démarrage par le pilote USB, après accord de l'utilisateur.
//!
//! Il contient les lignes que le noyau envoie déjà au port série, rien de plus.
//! Le pilote ne le lit que pendant un dépôt accordé.
use super::fil;
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Taille du fichier JOURNAL.TXT. Au-delà, les lignes suivantes sont perdues :
/// le début du démarrage est ce qui manque le plus après une panne.
const TAILLE: usize = 64 * 1024;
const FIN: &str = "[journal plein, suite non gardee]\n";

struct Tampon(UnsafeCell<[u8; TAILLE]>);
// Sûreté : un seul écrivain, sous le verrou de `hal::log`, au-delà de `LONGUEUR` ;
// les lecteurs restent en deçà, dans des octets qui ne changent plus.
unsafe impl Sync for Tampon {}
static TAMPON: Tampon = Tampon(UnsafeCell::new([0; TAILLE]));
static LONGUEUR: AtomicUsize = AtomicUsize::new(0);
static DISQUE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

struct Ligne {
    n: usize,
    plein: bool,
}
impl Write for Ligne {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.plein || s.len() > TAILLE - FIN.len() - self.n {
            self.plein = true;
            return Err(fmt::Error);
        }
        self.poser(s.as_bytes());
        Ok(())
    }
}
impl Ligne {
    fn poser(&mut self, b: &[u8]) {
        assert!(b.len() <= TAILLE - self.n);
        // Sûreté : zone libre au-delà de `LONGUEUR`, écrite par ce seul appel.
        unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), TAMPON.0.get().cast::<u8>().add(self.n), b.len()) }
        self.n += b.len();
    }
}

/// Ajoute une ligne entière ou rien. Appelé par `hal::log`, sous son verrou.
pub(crate) fn ajouter(args: fmt::Arguments<'_>) {
    let n = LONGUEUR.load(Ordering::Relaxed);
    // Déjà clos par la ligne de fin.
    if n > TAILLE - FIN.len() {
        return;
    }
    let mut l = Ligne { n, plein: false };
    if writeln!(l, "{args}").is_err() {
        // La ligne de fin occupe la place gardée pour elle, puis le compte est
        // porté au bout : plus rien ne s'ajoute.
        l.n = n;
        l.poser(FIN.as_bytes());
        while l.n <= TAILLE - FIN.len() {
            l.poser(b"\n");
        }
    }
    LONGUEUR.store(l.n, Ordering::Release);
}

/// Retient le disque de démarrage, avant que la mémoire du chargeur soit rendue.
pub(crate) fn noter_disque(d: Option<[u8; 16]>) {
    let d = d.unwrap_or([0; 16]);
    for (m, b) in DISQUE.iter().zip(d.chunks_exact(8)) {
        m.store(u64::from_le_bytes(b.try_into().unwrap()), Ordering::Relaxed);
    }
}

/// Identité GPT retenue, zéro si elle est inconnue.
pub(crate) fn disque() -> [u8; 16] {
    let mut d = [0; 16];
    for (b, m) in d.chunks_exact_mut(8).zip(&DISQUE) {
        b.copy_from_slice(&m.load(Ordering::Relaxed).to_le_bytes());
    }
    d
}

/// Mot de rang `k` de l'en-tête puis du texte (`fil::J_*`).
pub(super) fn lire(k: usize) -> Option<u64> {
    let mot = |b: &[u8]| {
        let mut m = [0; 8];
        m[..b.len()].copy_from_slice(b);
        u64::from_le_bytes(m)
    };
    Some(match k {
        fil::J_LONGUEUR => LONGUEUR.load(Ordering::Acquire) as u64,
        fil::J_SESSION | fil::J_SESSION_2 => crate::alea::u64() | 1,
        fil::J_DISQUE | fil::J_DISQUE_2 => DISQUE[k - fil::J_DISQUE].load(Ordering::Relaxed),
        fil::J_VERSION => mot(env!("CARGO_PKG_VERSION").as_bytes().first_chunk::<8>().map_or(env!("CARGO_PKG_VERSION").as_bytes(), |b| b)),
        _ => {
            let o = k.checked_sub(fil::J_TEXTE)?.checked_mul(8)?;
            let n = LONGUEUR.load(Ordering::Acquire);
            if o >= n {
                return None;
            }
            // Sûreté : octets publiés par `Release`, jamais réécrits.
            mot(unsafe { core::slice::from_raw_parts(TAMPON.0.get().cast::<u8>().add(o), (n - o).min(8)) })
        }
    })
}

/// Phrase d'un motif d'abandon (`xhci::stockage::Motif`).
pub(super) fn motif(m: u8) -> &'static str {
    match m {
        0 => "pilote USB arrêté",
        1 => "clé retirée trop tôt",
        2 => "la clé ne répond plus",
        3 => "réponse incohérente de la clé",
        4 => "ce n'est pas un disque",
        5 => "la clé n'est jamais prête",
        6 => "secteurs de 512 octets exigés",
        7 => "taille annoncée refusée",
        8 => "table de partitions incohérente",
        9 => "ce n'est pas la clé de démarrage",
        10 => "partition NOVALOGS absente",
        11 => "partition NOVALOGS incohérente",
        12 => "les huit emplacements sont pris",
        13 => "clé protégée en écriture",
        14 => "lecture refusée par la clé",
        15 => "écriture refusée par la clé",
        16 => "la relecture ne correspond pas",
        18 => "journal du noyau vide",
        19 => "clé non prise en charge",
        _ => "erreur interne",
    }
}
