// SPDX-License-Identifier: MIT
extern crate std;
use super::*;
use std::{vec, vec::Vec};

struct Banc {
    index: u32,
    version: u32,
    table: Vec<(u32, u32)>,
    tetue: Option<usize>,
    ecrits: Vec<(u32, u32)>,
    morte: bool,
}
impl Banc {
    fn new(n: usize) -> Self {
        Self { index: 0, version: 0x20 | (n as u32 - 1) << 16, table: vec![(MASQUE, 0); n], tetue: None, ecrits: vec![], morte: false }
    }
}
impl Fenetre for Banc {
    fn choisir(&mut self, r: u32) {
        assert!(r < 256, "index tronqué par le matériel");
        self.index = r;
    }
    fn index(&mut self) -> u32 {
        if self.morte { u32::MAX } else { self.index }
    }
    fn donnee(&mut self) -> u32 {
        if self.morte { return u32::MAX; }
        match self.index {
            1 => self.version,
            i if i >= 0x10 => {
                let e = self.table[(i as usize - 0x10) / 2];
                if i & 1 == 0 { e.0 } else { e.1 }
            }
            _ => 0,
        }
    }
    fn poser(&mut self, v: u32) {
        self.ecrits.push((self.index, v));
        let i = (self.index as usize - 0x10) / 2;
        assert!(self.index & 1 == 0, "mot haut jamais écrit");
        if self.tetue != Some(i) { self.table[i].0 = v; }
    }
}

#[test]
fn masque_les_seules_entrees_ouvertes_sans_rien_changer_d_autre() {
    let mut b = Banc::new(120);
    b.table[0] = (0x700, 0);
    b.table[9] = (0xa0b1, 0x0100_0000);
    b.table[119] = (0x44, 1 << 16);
    let r = masquer(&mut b).unwrap();
    assert_eq!((r.version, r.entrees.len(), r.ouvertes_avant(), r.ouvertes_apres()), (0x20, 120, 3, 0));
    assert_eq!(b.ecrits, [(0x10, 0x1_0700), (0x22, 0x1_a0b1), (0xfe, 0x1_0044)]);
    assert_eq!(b.table[9], (0x1_a0b1, 0x0100_0000));
    let (a, c) = (r.entrees[0], r.entrees[9]);
    assert_eq!((a.mode(), a.vecteur(), a.niveau(), a.remappee()), ("ExtINT", 0, false, false));
    assert_eq!((c.mode(), c.vecteur(), c.niveau()), ("fixe", 0xb1, true));
    assert!(r.entrees[119].remappee());
    assert_eq!(ouvertes(&mut b), Some(0));
    b.ecrits.clear();
    assert_eq!(masquer(&mut b).unwrap().ouvertes_avant(), 0);
    assert!(b.ecrits.is_empty(), "deuxième passage sans écriture");
}

#[test]
fn entree_tetue_dite_et_non_cachee() {
    let mut b = Banc::new(24);
    b.table[2].0 = 0x30;
    b.table[3].0 = 0x31;
    b.tetue = Some(2);
    let r = masquer(&mut b).unwrap();
    assert_eq!((r.ouvertes_avant(), r.ouvertes_apres()), (2, 1));
    assert!(r.entrees[2].ouverte_apres() && !r.entrees[3].ouverte_apres());
    assert_eq!(ouvertes(&mut b), Some(1));
}

#[test]
fn fenetre_etrangere_jamais_ecrite() {
    for version in [0, u32::MAX, 0x20 | 120 << 16, 0x20 | 255 << 16] {
        let mut b = Banc::new(24);
        b.table[0].0 = 0;
        b.version = version;
        assert_eq!(masquer(&mut b), Err(Refus::Puce));
        assert!(b.ecrits.is_empty());
    }
    let mut b = Banc::new(24);
    b.morte = true;
    assert_eq!(masquer(&mut b), Err(Refus::Puce));
    assert_eq!(ouvertes(&mut b), None);
}

fn madt(entrees: &[&[u8]]) -> Vec<u8> {
    let mut v = vec![0; 44];
    entrees.iter().for_each(|e| v.extend_from_slice(e));
    v
}
const P0: [u8; 12] = [1, 12, 2, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0];
const P1: [u8; 12] = [1, 12, 3, 0, 0, 0x10, 0xc0, 0xfe, 120, 0, 0, 0];
const HORLOGE: [u8; 10] = [2, 10, 0, 0, 2, 0, 0, 0, 0, 0];

#[test]
fn madt_lue_et_lignes_nommees() {
    let m = lire_madt(&madt(&[&[0, 8, 0, 0, 1, 0, 0, 0], &P0, &P1, &HORLOGE])).unwrap();
    assert_eq!(m.puces, [Puce { id: 2, adresse: 0xfec0_0000, gsi: 0, admise: true }, Puce { id: 3, adresse: 0xfec0_1000, gsi: 120, admise: true }]);
    assert_eq!((m.ligne_isa(2), m.ligne_isa(0), m.ligne_isa(1), m.ligne_isa(16)), (Some(0), None, Some(1), None));
}

#[test]
fn madt_douteuse_refusee() {
    assert_eq!(lire_madt(&[0; 43]), Err(Refus::Table));
    let tables: [&[&[u8]]; 4] = [&[&[1, 0]], &[&[1, 12, 2]], &[&[1, 8, 2, 0, 0, 0, 0xc0, 0xfe]], &[&[2, 4, 0, 0]]];
    for t in tables {
        assert_eq!(lire_madt(&madt(t)), Err(Refus::Table));
    }
}

fn a(adresse: u32) -> [u8; 12] {
    let mut p = P0;
    p[4..8].copy_from_slice(&adresse.to_le_bytes());
    p
}

#[test]
fn adresse_fausse_ecartee_sans_perdre_les_autres() {
    // Nulle, LAPIC, unité VT-d, mémoire, mal alignée, à cheval, égale, mêlée.
    for fausse in [0, 0xfee0_0300, 0xfed9_0000, 0x10_0000, 0xfec0_1004, 0xfec0_1ff0, 0xfec0_0000, 0xfec0_0010] {
        let m = lire_madt(&madt(&[&P0, &a(fausse), &P1])).unwrap();
        assert_eq!(m.puces.iter().map(|p| p.admise).collect::<Vec<_>>(), [true, false, true], "{fausse:x}");
    }
    let m = lire_madt(&madt(&[&a(0xfec0_0000), &a(0xfec0_0020)])).unwrap();
    assert!(m.puces.iter().all(|p| p.admise), "deux puces distinctes dans une page");
}

#[test]
fn puces_en_trop_comptees() {
    let l: Vec<[u8; 12]> = (0..PUCES_MAX as u32 + 2).map(|i| a(0xfec0_0000 + i * 0x1000)).collect();
    let l: Vec<&[u8]> = l.iter().map(|p| &p[..]).collect();
    let m = lire_madt(&madt(&l)).unwrap();
    assert_eq!((m.puces.len(), m.surplus), (PUCES_MAX, 2));
    assert!(m.puces.iter().all(|p| p.admise));
}
