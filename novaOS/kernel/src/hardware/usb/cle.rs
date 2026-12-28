// SPDX-License-Identifier: MIT
//! Clé de sécurité, entre le pilote USB et le service des comptes.
//!
//! Le noyau porte des octets qu'il ne lit pas. Il sait seulement si une clé est branchée, et
//! laquelle : chaque branchement a son numéro. Elle ne tape rien, son clavier n'est jamais
//! ouvert : aucun accord n'est donc demandé.
extern crate alloc;
use super::{ADMISSION, MAX, Message, admettre, fil, noter};
use crate::sched::{self, sync::Mutex};
use alloc::vec::Vec;

/// Un peu plus que le pilote, qui abandonne le premier.
const DUREE_S: u64 = 70;
/// Une clé rend la main sitôt l'échange annulé, mais le pilote peut finir une écriture avant.
const ANNULATION_S: u64 = 10;

#[derive(Clone, Copy, PartialEq)]
enum Tour {
    Libre,
    Demande,
    /// Longueur de la réponse, ou rien.
    Fini(Option<usize>),
}
struct Cle {
    /// Contrôleur, slot et numéro de branchement.
    presente: Option<(usize, u8, u64)>,
    branchements: u64,
    tour: Tour,
    demande: Vec<u8>,
    reponse: Vec<u8>,
}
static CLE: Mutex<Cle> = Mutex::new(Cle { presente: None, branchements: 0, tour: Tour::Libre, demande: Vec::new(), reponse: Vec::new() });

impl Cle {
    fn oublier(&mut self) {
        self.demande.fill(0);
        self.reponse.fill(0);
        self.demande.clear();
        self.reponse.clear();
    }
}

// --- Côté pilote ----------------------------------------------------------------

/// Faux si le pilote en annonce une seconde : il n'en ouvre qu'une.
pub(super) fn arriver(i: usize, slot: u8) -> bool {
    let mut c = CLE.lock();
    if c.presente.is_some_and(|p| p.0 == i) || slot == 0 {
        return false;
    }
    // Sur un autre contrôleur, la première branchée reste la seule qui serve.
    if c.presente.is_none() {
        c.branchements += 1;
        c.presente = Some((i, slot, c.branchements));
        drop(c);
        admettre(|a, _| a.dire(Message::Cle));
    }
    true
}
/// Appareil parti, ou tout ce que servait ce pilote (`slot` = 0).
pub(super) fn partir(i: usize, slot: u8) {
    let mut c = CLE.lock();
    if c.presente.is_some_and(|p| p.0 == i && (slot == 0 || p.1 == slot)) {
        c.presente = None;
        if c.tour == Tour::Demande {
            c.tour = Tour::Fini(None);
        }
        drop(c);
        admettre(|a, _| a.dire(Message::ClePartie));
    }
}
fn sert(c: &Cle, i: usize) -> bool {
    c.tour == Tour::Demande && c.presente.is_some_and(|p| p.0 == i)
}
/// Rang 0 : longueur de la demande. Puis ses mots, le dernier complété de zéros. Une demande
/// abandonnée se lit vide : le pilote ne l'avait pas encore prise.
pub(super) fn lire(i: usize, rang: usize) -> Option<u64> {
    let c = CLE.lock();
    let Some(rang) = rang.checked_sub(1) else { return Some(if sert(&c, i) { c.demande.len() as u64 } else { 0 }) };
    if !sert(&c, i) {
        return (rang < fil::CLE_DEMANDE_MAX / 8).then_some(0);
    }
    let mot = c.demande.chunks(8).nth(rang)?;
    let mut b = [0; 8];
    b[..mot.len()].copy_from_slice(mot);
    Some(u64::from_le_bytes(b))
}
pub(super) fn poser(i: usize, rang: usize, mot: u64) -> bool {
    let mut c = CLE.lock();
    if rang >= fil::CLE_REPONSE_MAX / 8 {
        return false;
    }
    if sert(&c, i) {
        if rang * 8 != c.reponse.len() {
            return false;
        }
        // Réservée par `echanger`.
        c.reponse.extend_from_slice(&mot.to_le_bytes());
    }
    true
}
/// Fin d'un échange. Faux si la longueur ne répond pas à ce qui a été posé.
pub(super) fn faite(i: usize, slot: u8, v: u64) -> bool {
    let mut c = CLE.lock();
    if !sert(&c, i) || c.presente.is_none_or(|p| p.1 != slot) {
        return true;
    }
    let n = v as u32 as usize;
    if v >> 32 != 0 {
        c.tour = Tour::Fini(None);
    } else if n != 0 && n.div_ceil(8) * 8 == c.reponse.len() {
        c.tour = Tour::Fini(Some(n));
    } else {
        return false;
    }
    true
}

// --- Côté service ---------------------------------------------------------------

/// Numéro de branchement de la clé présente, ou zéro.
pub(crate) fn presente() -> u64 {
    CLE.lock().presente.map_or(0, |p| p.2)
}
/// Session verrouillée : le pilote regarde les appareils nouveaux, et n'admet qu'une clé.
pub(crate) fn chercher(oui: bool) {
    let mut a = ADMISSION.lock();
    (0..MAX).for_each(|i| a.ordonner(i, fil::O_CLE_CHERCHER | u64::from(oui) << 8));
}
/// Porte `demande` à la clé de ce branchement et attend sa réponse, tant que `suivre` le
/// permet. `None` : clé partie, muette, ou échange abandonné.
pub(crate) fn echanger(branchement: u64, demande: &[u8], mut suivre: impl FnMut() -> bool) -> Option<Vec<u8>> {
    let i = {
        let mut c = CLE.lock();
        let (i, ..) = c.presente.filter(|p| p.2 == branchement)?;
        if c.tour != Tour::Libre || demande.is_empty() || demande.len() > fil::CLE_DEMANDE_MAX {
            return None;
        }
        c.oublier();
        c.demande.try_reserve_exact(demande.len()).ok()?;
        c.reponse.try_reserve_exact(fil::CLE_REPONSE_MAX).ok()?;
        c.demande.extend_from_slice(demande);
        c.tour = Tour::Demande;
        i
    };
    ADMISSION.lock().ordonner(i, fil::O_CLE);
    let mut fin = sched::ticks() + DUREE_S * u64::from(sched::HZ);
    let mut annule = false;
    let r = loop {
        if let Tour::Fini(r) = CLE.lock().tour {
            break r;
        }
        if !annule && !suivre() {
            annule = true;
            fin = sched::ticks() + ANNULATION_S * u64::from(sched::HZ);
            ADMISSION.lock().ordonner(i, fil::O_CLE_ANNULER);
        }
        if sched::ticks() >= fin {
            // Elle ne sert plus à rien avant d'être rebranchée.
            noter(format_args!("USB cle de securite muette"));
            partir(i, 0);
            admettre(|a, _| a.dire(Message::CleMuette));
            break None;
        }
        sched::sleep(1);
    };
    let mut c = CLE.lock();
    let r = r.filter(|_| !annule).map(|n| c.reponse[..n].to_vec());
    c.oublier();
    c.tour = Tour::Libre;
    r
}
