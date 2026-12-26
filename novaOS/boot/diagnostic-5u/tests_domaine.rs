// SPDX-License-Identifier: MIT
//! Une carte simulée parcourt les tables comme le ferait l'unité VT-d.
extern crate std;
use super::*;
use std::{collections::BTreeMap, vec::Vec};

const CAP: u64 = 0xd2008c40660462;
const BASE: u64 = 0x20_0000_0000;
const RACINE: u64 = 0x1000;

struct Tables {
    m: BTreeMap<u64, [u64; 512]>,
    reste: usize,
    /// Accès de la carte 0x00a0 possible à chaque écriture.
    ordre: Vec<bool>,
}
impl Tables {
    fn neuves(reste: usize) -> Self {
        Self { m: BTreeMap::from([(RACINE, [0; 512])]), reste, ordre: Vec::new() }
    }
    /// (page physique, droits, numéro de domaine) pour un accès de `rid`.
    fn traduire(&self, rid: u16, a: u64) -> Option<(u64, u64, u64)> {
        let r = self.m[&RACINE][usize::from(rid >> 8) * 2];
        if r & 1 == 0 {
            return None;
        }
        let c = self.m[&(r & !4095)];
        let i = usize::from(rid & 255) * 2;
        if c[i] & 1 == 0 || a >> 48 != 0 {
            return None;
        }
        assert_eq!((c[i] & 0xffe, c[i + 1] & 0xff), (0, 2));
        let (mut t, mut droits) = (c[i] & !4095, 3);
        for n in (0..4).rev() {
            let e = self.m[&t][(a >> (12 + 9 * n)) as usize & 511];
            droits &= e;
            if droits & 3 == 0 {
                return None;
            }
            t = e & !4095;
        }
        Some((t, droits & 3, c[i + 1] >> 8))
    }
}
impl Cadres for Tables {
    fn nouveau(&mut self) -> Option<u64> {
        self.reste = self.reste.checked_sub(1)?;
        let pa = 0x10_0000 + self.m.len() as u64 * 4096;
        self.m.insert(pa, [0; 512]);
        Some(pa)
    }
    fn lire(&self, cadre: u64, mot: usize) -> u64 {
        self.m[&cadre][mot]
    }
    fn ecrire(&mut self, cadre: u64, mot: usize, v: u64) {
        self.m.get_mut(&cadre).unwrap()[mot] = v;
        self.ordre.push(self.traduire(0xa0, adresse(BASE, 0)).is_some());
    }
}

#[test]
fn seules_les_pages_posees_avec_leurs_droits() {
    let mut t = Tables::neuves(64);
    let mut d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    for (n, droits) in [(0, 1), (1, 2), (2, 3), (255, 3), (256, 1), (PAGES_MAX - 1, 2)] {
        let a = d.poser(&mut t, n, 0x5000_0000 + n as u64 * 4096, droits).unwrap();
        assert_eq!(a, d.adresse(n));
        assert_eq!(t.traduire(0xa0, a), None, "rien avant l'ouverture");
    }
    d.ouvrir(&mut t, RACINE).unwrap();
    assert!(d.ouvert(&t, RACINE) && d.posees() == 6);
    for (n, droits) in [(0, 1), (1, 2), (2, 3), (255, 3), (256, 1), (PAGES_MAX - 1, 2)] {
        let a = d.adresse(n);
        assert_eq!(t.traduire(0xa0, a), Some((0x5000_0000 + n as u64 * 4096, droits, 3)));
        // Débordement dans les deux sens, autre carte, adresse physique brute.
        assert_eq!(t.traduire(0xa0, a + 4096), None);
        assert_eq!(t.traduire(0xa0, a - 4096), None);
        assert_eq!(t.traduire(0xa1, a), None);
        assert_eq!(t.traduire(0x1a0, a), None);
        assert_eq!(t.traduire(0xa0, 0x5000_0000 + n as u64 * 4096), None);
    }
    d.oter(&mut t, 2);
    d.oter(&mut t, 2);
    assert_eq!((t.traduire(0xa0, d.adresse(2)), d.posees()), (None, 5));
    d.fermer(&mut t, RACINE).unwrap();
    d.fermer(&mut t, RACINE).unwrap();
    assert!(!d.ouvert(&t, RACINE) && t.traduire(0xa0, d.adresse(0)).is_none());
    d.tout_oter(&mut t);
    d.ouvrir(&mut t, RACINE).unwrap();
    assert!(d.posees() == 0 && (0..PAGES_MAX).all(|n| t.traduire(0xa0, d.adresse(n)).is_none()));
}

#[test]
fn ouverture_et_fermeture_en_une_seule_ecriture() {
    let mut t = Tables::neuves(64);
    let mut d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    d.poser(&mut t, 0, 0x5000_0000, 3).unwrap();
    t.ordre.clear();
    d.ouvrir(&mut t, RACINE).unwrap();
    assert!(!t.ordre[..t.ordre.len() - 1].contains(&true) && t.ordre.last() == Some(&true));
    t.ordre.clear();
    d.fermer(&mut t, RACINE).unwrap();
    assert!(!t.ordre.contains(&true));
}

#[test]
fn reouvertures_sans_nouvelle_table() {
    let mut t = Tables::neuves(64);
    let mut d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    let mut apres_un = 0;
    for tour in 0..50 {
        for n in 0..40 {
            d.poser(&mut t, n, 0x5000_0000 + n as u64 * 4096, 3).unwrap();
        }
        d.ouvrir(&mut t, RACINE).unwrap();
        d.fermer(&mut t, RACINE).unwrap();
        d.tout_oter(&mut t);
        if tour == 0 { apres_un = t.m.len() }
        assert_eq!(t.m.len(), apres_un);
    }
}

#[test]
fn deux_cartes_separees() {
    let mut t = Tables::neuves(64);
    let mut a = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    let mut b = Domaine::nouveau(&mut t, CAP, 0x100, 4, BASE).unwrap();
    a.poser(&mut t, 0, 0x5000_0000, 3).unwrap();
    b.poser(&mut t, 0, 0x6000_0000, 1).unwrap();
    a.ouvrir(&mut t, RACINE).unwrap();
    b.ouvrir(&mut t, RACINE).unwrap();
    assert_eq!(t.traduire(0xa0, a.adresse(0)), Some((0x5000_0000, 3, 3)));
    assert_eq!(t.traduire(0x100, b.adresse(0)), Some((0x6000_0000, 1, 4)));
    a.fermer(&mut t, RACINE).unwrap();
    assert!(b.ouvert(&t, RACINE) && t.traduire(0xa0, a.adresse(0)).is_none());
}

#[test]
fn refus() {
    let mut t = Tables::neuves(64);
    for (cap, numero, base, r) in [
        (CAP & !(1 << 10), 3, BASE, Refus::Capacite),
        (CAP | 1 << 4, 3, BASE, Refus::Capacite),
        (CAP, 2, BASE, Refus::Capacite),
        (CAP & !7, 16, BASE, Refus::Capacite),
        (CAP, 3, 0, Refus::Reservation),
        (CAP, 3, BASE + 4096, Refus::Reservation),
        (CAP, 3, 1 << 39, Refus::Reservation),
        (CAP, 3, !(ETENDUE - 1), Refus::Reservation),
    ] {
        assert_eq!(Domaine::nouveau(&mut t, cap, 0xa0, numero, base), Err(r));
    }
    let mut d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    for (n, page, droits) in [(PAGES_MAX, 0x5000, 1), (0, 0, 1), (0, 0x5001, 1), (0, 1 << 52, 1), (0, 0x5000, 0), (0, 0x5000, 7)] {
        assert_eq!(d.poser(&mut t, n, page, droits), Err(Refus::Reservation));
    }
    d.poser(&mut t, 0, 0x5000, 1).unwrap();
    assert_eq!(d.poser(&mut t, 0, 0x5000, 1), Err(Refus::Reservation), "place occupée");
    // Le contexte d'un tiers n'est ni remplacé ni effacé.
    d.ouvrir(&mut t, RACINE).unwrap();
    let e = Domaine::nouveau(&mut t, CAP, 0xa0, 4, BASE).unwrap();
    assert_eq!(e.ouvrir(&mut t, RACINE), Err(Refus::Reservation));
    assert_eq!(e.fermer(&mut t, RACINE), Err(Refus::Relecture));
    assert!(d.ouvert(&t, RACINE) && !e.ouvert(&t, RACINE));
    // Mémoire épuisée à chaque étape : jamais d'accès, reprise possible.
    for reste in 0..5 {
        let mut t = Tables::neuves(reste);
        let Ok(mut d) = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE) else { assert_eq!(reste, 0); continue };
        let r = d.poser(&mut t, 0, 0x5000, 1);
        assert_eq!(r.is_ok(), reste >= 4);
        assert_eq!(d.ouvrir(&mut t, RACINE).is_ok(), reste != 4 && r.is_err() && t.reste > 0 || reste > 4);
        assert_eq!(t.traduire(0xa0, d.adresse(0)), None);
        t.reste = 8;
        if r.is_err() { d.poser(&mut t, 0, 0x5000, 1).unwrap(); }
        assert_eq!(d.posees(), 1);
    }
}

/// Préparé, le domaine ne donne aucun droit et sa session ne demande plus de
/// mémoire : le bilan du noyau ne bouge plus entre deux ouvertures du disque.
#[test]
fn domaine_prepare_sans_droit_ni_memoire_ensuite() {
    let mut t = Tables::neuves(5);
    let mut d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
    d.preparer(&mut t, RACINE).unwrap();
    assert_eq!(t.reste, 0);
    assert!(!d.ouvert(&t, RACINE) && d.posees() == 0);
    d.preparer(&mut t, RACINE).unwrap();
    for _ in 0..3 {
        (0..7).for_each(|n| drop(d.poser(&mut t, n, 0x5000_0000 + n as u64 * 4096, 3).unwrap()));
        assert!(!t.ordre.iter().any(|&o| o), "aucun accès avant l'ouverture");
        d.ouvrir(&mut t, RACINE).unwrap();
        assert!(t.traduire(0xa0, d.adresse(6)).is_some());
        d.fermer(&mut t, RACINE).unwrap();
        d.tout_oter(&mut t);
        t.ordre.clear();
    }
    for reste in 1..5 {
        let mut t = Tables::neuves(reste);
        let d = Domaine::nouveau(&mut t, CAP, 0xa0, 3, BASE).unwrap();
        assert_eq!(d.preparer(&mut t, RACINE), Err(Refus::Memoire));
        t.reste = 5;
        d.preparer(&mut t, RACINE).unwrap();
        assert_eq!(t.reste, reste, "les tables déjà faites sont reprises");
    }
}
