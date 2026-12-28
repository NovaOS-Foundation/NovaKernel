// SPDX-License-Identifier: MIT
//! Partition des comptes de la clé de démarrage, entre le pilote USB et le
//! service des comptes.
//!
//! Le noyau n'en comprend pas le contenu : il garde la copie lue sur la clé et
//! porte chaque écriture au pilote. La clé n'est ouverte qu'après l'accord de
//! l'utilisateur ([`super::admission`]).
extern crate alloc;
use super::{ADMISSION, admettre, fil, noter};
use crate::sched::{self, sync::Mutex};
use alloc::vec::Vec;

/// Octets d'un emplacement (`novaos_comptes::EMPLACEMENT`). La partition en a deux.
pub(crate) const EMPLACEMENT: usize = 256 * 1024;
/// Une clé lente peut mettre plusieurs secondes à écrire, une clé muette est retirée.
const ECRITURE_S: u64 = 60;

#[derive(Clone, Copy, PartialEq)]
enum Ecriture {
    Aucune,
    Demandee(usize),
    Finie(bool),
}
struct Comptes {
    /// Contenu de la partition, vide avant la première ouverture.
    image: Vec<u8>,
    /// Remise en cours par le pilote de ce contrôleur.
    entree: Vec<u8>,
    de: usize,
    /// Emplacement à écrire.
    sortie: Vec<u8>,
    ecriture: Ecriture,
    /// Change à chaque ouverture de la clé.
    ouverture: u64,
    presente: bool,
}
static COMPTES: Mutex<Comptes> = Mutex::new(Comptes {
    image: Vec::new(), entree: Vec::new(), de: 0, sortie: Vec::new(), ecriture: Ecriture::Aucune, ouverture: 0, presente: false,
});

fn reserver(v: &mut Vec<u8>, n: usize) -> bool {
    v.clear();
    v.try_reserve_exact(n).is_ok()
}

// --- Côté pilote ----------------------------------------------------------------

/// Mot suivant de la partition. L'appelant a vérifié que ce pilote ouvre une clé.
pub(super) fn poser(i: usize, rang: usize, mot: u64) -> bool {
    let mut c = COMPTES.lock();
    if rang == 0 {
        if !reserver(&mut c.entree, 2 * EMPLACEMENT) {
            return false;
        }
        c.de = i;
    }
    if c.de != i || rang.checked_mul(8) != Some(c.entree.len()) || c.entree.len() + 8 > 2 * EMPLACEMENT || c.entree.capacity() == 0 {
        return false;
    }
    c.entree.extend_from_slice(&mot.to_le_bytes());
    true
}
/// Fin de la remise : la copie du noyau est remplacée d'un coup.
pub(super) fn remettre(i: usize, slot: u8) -> bool {
    let mut c = COMPTES.lock();
    if c.de != i || c.entree.len() != 2 * EMPLACEMENT || !admettre(|a, _| a.garder(i, slot)) {
        return false;
    }
    c.image = core::mem::take(&mut c.entree);
    c.ouverture += 1;
    c.presente = true;
    noter(format_args!("COMPTES lus sur la cle, ouverture={}", c.ouverture));
    true
}
/// Mot de l'emplacement à écrire, pour le seul pilote qui tient la clé.
pub(super) fn lire(i: usize, rang: usize) -> Option<u64> {
    if ADMISSION.lock().comptes().is_none_or(|(de, _)| de != i) {
        return None;
    }
    let c = COMPTES.lock();
    let Ecriture::Demandee(n) = c.ecriture else { return None };
    if rang == fil::COMPTES_PAGES as usize {
        return Some(pages(&c.image[n * EMPLACEMENT..][..EMPLACEMENT], &c.sortie));
    }
    let o = rang.checked_mul(8)?;
    Some(u64::from_le_bytes(c.sortie.get(o..o.checked_add(8)?)?.try_into().ok()?))
}
pub(super) fn ecrits(i: usize, slot: u8, reussi: bool) {
    if ADMISSION.lock().comptes() != Some((i, slot)) {
        return;
    }
    let mut c = COMPTES.lock();
    if let Ecriture::Demandee(n) = c.ecriture {
        if reussi {
            let Comptes { image, sortie, .. } = &mut *c;
            image[n * EMPLACEMENT..][..EMPLACEMENT].copy_from_slice(sortie);
        }
        c.ecriture = Ecriture::Finie(reussi);
    }
    drop(c);
    if !reussi {
        admettre(|a, t| a.perdre_comptes(i, slot, t));
    }
}

/// Un bit par page à écrire ou à relire : celles qui changent, et celles qui portent quelque chose.
fn pages(avant: &[u8], apres: &[u8]) -> u64 {
    const PAGE: usize = EMPLACEMENT / u64::BITS as usize;
    let paires = avant.chunks_exact(PAGE).zip(apres.chunks_exact(PAGE));
    paires.enumerate().filter(|(_, (a, b))| a != b || b.iter().any(|o| *o != 0)).fold(0, |m, (n, _)| m | 1 << n)
}

// --- Côté service ---------------------------------------------------------------

/// Numéro d'ouverture de la clé présente, ou zéro.
pub(crate) fn ouverture() -> u64 {
    let presente = ADMISSION.lock().comptes().is_some();
    let c = COMPTES.lock();
    if presente && c.presente { c.ouverture } else { 0 }
}
pub(crate) fn copier(position: usize, b: &mut [u8]) -> bool {
    let c = COMPTES.lock();
    let Some(s) = position.checked_add(b.len()).and_then(|f| c.image.get(position..f)) else { return false };
    b.copy_from_slice(s);
    true
}
/// Prépare l'emplacement à écrire, page par page et dans l'ordre.
pub(crate) fn preparer(position: usize, b: &[u8]) -> bool {
    let mut c = COMPTES.lock();
    if c.ecriture != Ecriture::Aucune || position == 0 && !reserver(&mut c.sortie, EMPLACEMENT)
        || position != c.sortie.len() || position + b.len() > EMPLACEMENT || c.sortie.capacity() == 0 {
        return false;
    }
    c.sortie.extend_from_slice(b);
    true
}
/// Écrit l'emplacement préparé sur la clé. Vrai seulement s'il a été relu à l'identique.
pub(crate) fn publier(emplacement: usize) -> bool {
    {
        let mut c = COMPTES.lock();
        if c.ecriture != Ecriture::Aucune || c.sortie.len() != EMPLACEMENT || !c.presente || emplacement > 1 {
            return false;
        }
        // Avant l'ordre : le pilote peut répondre aussitôt.
        c.ecriture = Ecriture::Demandee(emplacement);
    }
    let demande = ADMISSION.lock().ecrire_comptes(emplacement);
    let debut = sched::ticks();
    let fin = debut + ECRITURE_S * u64::from(sched::HZ);
    let mut reussi = false;
    while demande {
        if let Ecriture::Finie(r) = COMPTES.lock().ecriture {
            reussi = r;
            break;
        }
        if ADMISSION.lock().comptes().is_none() || sched::ticks() >= fin {
            break;
        }
        sched::sleep(1);
    }
    let mut c = COMPTES.lock();
    // Réponse arrivée entre la dernière lecture et ce verrou.
    reussi |= c.ecriture == Ecriture::Finie(true);
    c.ecriture = Ecriture::Aucune;
    c.sortie.clear();
    // Dans le doute, seule une nouvelle ouverture dira ce que la clé contient.
    c.presente &= reussi;
    noter(format_args!("COMPTES ecriture emplacement={emplacement} reussie={reussi} ms={}", (sched::ticks() - debut) * 1000 / u64::from(sched::HZ)));
    reussi
}
