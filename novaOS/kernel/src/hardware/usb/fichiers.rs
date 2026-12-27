// SPDX-License-Identifier: MIT
//! Partition des fichiers de la clé de démarrage, entre le pilote USB et le disque
//! de la session ([`crate::hardware::block`]).
//!
//! Une seule demande à la fois, d'un lot de pages. Le noyau n'en comprend pas le
//! contenu. La partition n'existe pour lui que tant que la clé des comptes, ouverte
//! après l'accord de l'utilisateur, reste branchée.
extern crate alloc;
use super::{ADMISSION, admettre, fil, noter};
use crate::sched::{self, sync::Mutex};
use alloc::vec::Vec;

pub(crate) const PAGE: usize = 4096;
pub(crate) const LOT: usize = fil::FICHIERS_LOT;
const PAGES_MAX: u64 = 65_536;
/// Un dépôt du journal peut occuper la clé avant la demande. Une clé muette est retirée
/// par le pilote plus tôt. Moins que l'attente du service, voir `user/storage/runtime.rs`.
const DELAI_S: u64 = 55;

#[derive(Clone, Copy, PartialEq)]
enum Etat {
    Repos,
    Demandee,
    Finie(bool),
}
struct Boite {
    /// Pages de la partition, zéro sans partition.
    pages: u64,
    de: (usize, u8),
    /// Change à chaque ouverture d'une clé.
    ouverture: u64,
    etat: Etat,
    ecrire: bool,
    liste: Vec<u32>,
    /// À écrire, ou déjà lu.
    octets: Vec<u8>,
}
static BOITE: Mutex<Boite> = Mutex::new(Boite {
    pages: 0, de: (0, 0), ouverture: 0, etat: Etat::Repos, ecrire: false, liste: Vec::new(), octets: Vec::new(),
});

// --- Côté pilote ----------------------------------------------------------------

/// Ce que la clé en cours d'ouverture offre. Faux si le pilote n'en ouvre aucune.
pub(super) fn annoncer(i: usize, slot: u8, pages: u64) -> bool {
    if !super::ouvre(i) || pages > PAGES_MAX {
        return false;
    }
    let mut b = BOITE.lock();
    b.ouverture += 1;
    (b.pages, b.de) = (pages, (i, slot));
    true
}
fn servie(i: usize, slot: Option<u8>) -> bool {
    ADMISSION.lock().comptes().is_some_and(|(de, s)| de == i && slot.is_none_or(|v| v == s))
}
pub(super) fn lire(i: usize, rang: usize) -> Option<u64> {
    if !servie(i, None) {
        return None;
    }
    let b = BOITE.lock();
    if b.etat != Etat::Demandee || b.de.0 != i {
        return None;
    }
    if rang == 0 {
        return Some(if b.ecrire { 2 } else { 1 } | (b.liste.len() as u64) << 32);
    }
    if let Some(page) = b.liste.get(rang - 1) {
        return Some((*page).into());
    }
    let o = (rang - 1 - b.liste.len()).checked_mul(8).filter(|_| b.ecrire)?;
    Some(u64::from_le_bytes(b.octets.get(o..o.checked_add(8)?)?.try_into().ok()?))
}
pub(super) fn poser(i: usize, rang: usize, mot: u64) -> bool {
    if !servie(i, None) {
        return false;
    }
    let mut b = BOITE.lock();
    if b.etat != Etat::Demandee || b.de.0 != i || b.ecrire || rang.checked_mul(8) != Some(b.octets.len()) || b.octets.len() >= b.liste.len() * PAGE {
        return false;
    }
    b.octets.extend_from_slice(&mot.to_le_bytes());
    true
}
pub(super) fn faits(i: usize, slot: u8, reussi: bool) {
    if !servie(i, Some(slot)) {
        return;
    }
    let mut b = BOITE.lock();
    if b.etat == Etat::Demandee {
        let entier = b.ecrire || b.octets.len() == b.liste.len() * PAGE;
        b.etat = Etat::Finie(reussi && entier);
    }
    drop(b);
    if !reussi {
        admettre(|a, t| a.perdre_comptes(i, slot, t));
    }
}

// --- Côté disque de session -----------------------------------------------------

/// Numéro d'ouverture et nombre de pages, si la clé présente a une partition de fichiers.
pub(crate) fn ouverte() -> Option<(u64, u64)> {
    let cle = ADMISSION.lock().comptes()?;
    let b = BOITE.lock();
    (b.de == cle && b.pages != 0).then_some((b.ouverture, b.pages))
}

/// Pose la demande que `remplir` prépare, puis attend sa fin. Faux : dans le doute, la
/// clé doit être ouverte à nouveau.
fn demander(ouverture: u64, ecrire: bool, remplir: impl FnOnce(&mut Vec<u32>, &mut Vec<u8>)) -> bool {
    if ouverte().is_none_or(|(o, _)| o != ouverture) {
        return false;
    }
    {
        let mut b = BOITE.lock();
        let Boite { liste, octets, .. } = &mut *b;
        liste.clear();
        octets.clear();
        if liste.try_reserve_exact(LOT).is_err() || octets.try_reserve_exact(LOT * PAGE).is_err() {
            return false;
        }
        remplir(liste, octets);
        if liste.is_empty() || liste.len() > LOT || b.liste.iter().any(|p| u64::from(*p) >= b.pages) {
            return false;
        }
        (b.ecrire, b.etat) = (ecrire, Etat::Demandee);
    }
    let demande = ADMISSION.lock().demander_fichiers();
    let fin = sched::ticks() + DELAI_S * u64::from(sched::HZ);
    while demande && BOITE.lock().etat == Etat::Demandee && ouverte().is_some_and(|(o, _)| o == ouverture) && sched::ticks() < fin {
        sched::sleep(1);
    }
    let mut b = BOITE.lock();
    let etat = core::mem::replace(&mut b.etat, Etat::Repos);
    if etat == Etat::Demandee && b.ouverture == ouverture {
        // Le pilote y travaille peut-être encore : plus rien d'autre sur cette ouverture.
        b.pages = 0;
    }
    etat == Etat::Finie(true)
}

/// Lit `n` pages et les présente dans l'ordre.
pub(crate) fn charger(ouverture: u64, premiere: u32, n: usize, mut f: impl FnMut(usize, &[u8; PAGE])) -> bool {
    if n > LOT || !demander(ouverture, false, |l, _| l.extend((0..n as u32).map(|k| premiere + k))) {
        return false;
    }
    let b = BOITE.lock();
    b.octets.chunks_exact(PAGE).enumerate().for_each(|(k, p)| f(k, p.try_into().unwrap()));
    true
}
/// Écrit un lot de pages. Vrai seulement si toutes ont été relues à l'identique.
pub(crate) fn garder<'a>(ouverture: u64, pages: impl Iterator<Item = (u32, &'a [u8; PAGE])>) -> bool {
    let reussi = demander(ouverture, true, |liste, octets| {
        for (n, page) in pages.take(LOT) {
            liste.push(n);
            octets.extend_from_slice(page);
        }
    });
    if !reussi {
        noter(format_args!("FICHIERS ecriture non confirmee"));
    }
    reussi
}
