// SPDX-License-Identifier: MIT
//! `rustc --edition 2024 --test mediation.rs`
use super::*;
use std::collections::BTreeMap;

const OP: u32 = 0x40;
const RT: u32 = 0x1000;
const DB: u32 = 0x2000;
const IR: u32 = RT + 0x20;
const LEGACY: u32 = 0x8000;
const PROTO: u32 = 0x8010;
const VENDEUR: u32 = 0x8030;
const P: u64 = 0x40_0001_0000;

fn banc() -> BTreeMap<u32, u32> {
    BTreeMap::from([
        (0, 0x0100_0040), (4, 8 << 24 | 1 << 8 | 64), (8, 0xf), (0xc, 0), (0x10, (LEGACY / 4) << 16 | 1), (0x14, DB), (0x18, RT),
        (OP + 4, HCH),
        (LEGACY, 4 << 8 | 1),
        (PROTO, 0x0200_0002 | 8 << 8), (PROTO + 8, 1 << 28 | 0x0801),
        (VENDEUR, 192),
    ])
}
fn lire(b: &BTreeMap<u32, u32>) -> Result<Registres, Refus> {
    Registres::lire(|o| Some(b.get(&o).copied().unwrap_or(0)))
}
fn arrete(o: u32) -> u32 {
    if o == OP + 4 { HCH } else { 0 }
}
fn marche(_: u32) -> u32 {
    0
}
fn accordee(p: u64) -> bool {
    p == P
}
/// Programme tout ce qu'exige la mise en route.
fn programmer(r: &mut Registres) {
    r.ecrire32(OP + 0x38, 32, arrete).unwrap();
    r.ecrire64(OP + 0x30, P, &accordee, arrete).unwrap();
    r.ecrire64(OP + 0x18, P + 0x400 | 1, &accordee, arrete).unwrap();
    r.ecrire32(IR + 8, 1, arrete).unwrap();
    r.ecrire64(IR + 0x18, P + 0x800, &accordee, arrete).unwrap();
    r.ecrire64(IR + 0x10, P + 0xc00, &accordee, arrete).unwrap();
}

#[test]
fn capacites() {
    let r = lire(&banc()).unwrap();
    assert_eq!(r.legacy, Some(LEGACY));
    assert_eq!(r.etendue(), VENDEUR + 4);
    // Le pilote ne voit que le chaînage de Legacy et du constructeur.
    assert_eq!(r.lecture(LEGACY), Ok(Lecture::Chainage));
    assert_eq!(r.lecture(LEGACY + 4), Err(Refus::Registre));
    assert_eq!(r.lecture(VENDEUR), Ok(Lecture::Chainage));
    assert_eq!(r.lecture(VENDEUR + 4), Err(Refus::Registre));
    for o in (0..20).step_by(4) {
        assert_eq!(r.lecture(PROTO + o), Ok(Lecture::Directe));
    }
    assert_eq!(r.lecture(PROTO + 20), Err(Refus::Registre));
}

#[test]
fn controleurs_incoherents() {
    let casse = |o: u32, v: u32| {
        let mut b = banc();
        b.insert(o, v);
        lire(&b).err()
    };
    assert_eq!(casse(0, u32::MAX), Some(Refus::Controleur));
    assert_eq!(casse(0, 0x0100_0010), Some(Refus::Controleur));
    assert_eq!(casse(0, 0x0100_0041), Some(Refus::Controleur));
    // Zéro slot, zéro port, zéro interrupteur.
    assert_eq!(casse(4, 8 << 24 | 1 << 8), Some(Refus::Controleur));
    assert_eq!(casse(4, 1 << 8 | 64), Some(Refus::Controleur));
    assert_eq!(casse(4, 8 << 24 | 64), Some(Refus::Controleur));
    // Sonnettes ou runtime sur les registres opérationnels, hors fenêtre, débordants.
    for v in [0, OP, OP + 0x400, RT, FENETRE - 4, 0xffff_fffc] {
        assert_eq!(casse(0x14, v), Some(Refus::Controleur), "DBOFF {v:x}");
    }
    for v in [0, DB, FENETRE, 0xffff_ffe0] {
        assert_eq!(casse(0x18, v), Some(Refus::Controleur), "RTSOFF {v:x}");
    }
    // Capacité posée sur les sonnettes, deux Legacy, capacité hors fenêtre.
    assert_eq!(casse(0x10, (DB / 4) << 16), Some(Refus::Controleur));
    assert_eq!(casse(VENDEUR, 1), Some(Refus::Controleur));
    // Liste plus longue que prévu.
    let mut b = banc();
    for i in 0..40 {
        b.insert(VENDEUR + 4 * i, 192 | 1 << 8);
    }
    assert_eq!(lire(&b).err(), Some(Refus::Controleur));
}

#[test]
fn aucune_lecture_hors_fenetre() {
    let mut b = banc();
    b.insert(VENDEUR, 192 | 0xff << 8);
    let mut max = 0;
    let _ = Registres::lire(|o| {
        max = max.max(o);
        // Chaînage sans fin.
        Some(b.get(&o).copied().unwrap_or(192 | 0xff << 8))
    });
    assert!(max < FENETRE);
}

#[test]
fn balayage_des_lectures_et_ecritures() {
    let mut r = lire(&banc()).unwrap();
    let ecrivables: Vec<u32> = (0..FENETRE + 64)
        .filter(|&o| (0..32).map(|b| 1 << b).chain([0]).any(|v| r.ecrire32(o, v, arrete).is_ok()))
        .collect();
    let mut attendus = vec![OP, OP + 4, OP + 0x38];
    attendus.extend((0..8).map(|p| OP + 0x400 + 16 * p));
    attendus.extend([IR, IR + 8]);
    attendus.extend((0..=64).map(|s| DB + 4 * s));
    assert_eq!(ecrivables, attendus);
    let larges: Vec<u32> = (0..FENETRE + 64).filter(|&o| r.ecrire64(o, P, &accordee, arrete).is_ok()).collect();
    assert_eq!(larges, [OP + 0x18, OP + 0x30, IR + 0x10, IR + 0x18]);
    // Les adresses ne se relisent pas.
    for o in larges {
        assert_eq!(r.lecture(o), Err(Refus::Registre));
        assert_eq!(r.lecture(o + 4), Err(Refus::Registre));
    }
}

#[test]
fn adresses_accordees_seulement() {
    let mut r = lire(&banc()).unwrap();
    for o in [OP + 0x18, OP + 0x30, IR + 0x10, IR + 0x18] {
        for v in [0, 0x1000, P - 4096, P + 4096, !0xfff, P | 1 << 63] {
            assert_eq!(r.ecrire64(o, v, &accordee, arrete), Err(Refus::Adresse), "{o:x} {v:x}");
        }
    }
    // La table des slots doit tenir dans la page.
    assert_eq!(r.ecrire64(OP + 0x30, P + 4096 - 64, &accordee, arrete), Err(Refus::Adresse));
    // Bits de service : CS et CA de CRCR, segment d'ERDP, réservés.
    for (o, v) in [(OP + 0x18, 2), (OP + 0x18, 4), (OP + 0x30, 1), (IR + 0x10, 1), (IR + 0x18, 1), (IR + 0x18, 7)] {
        assert_eq!(r.ecrire64(o, P | v, &accordee, arrete), Err(Refus::Valeur));
    }
    // Une adresse en deux moitiés n'existe pas.
    for o in [OP + 0x18, OP + 0x1c, OP + 0x30, OP + 0x34, IR + 0x10, IR + 0x14, IR + 0x18, IR + 0x1c] {
        assert_eq!(r.ecrire32(o, P as u32, arrete), Err(Refus::Registre));
    }
}

#[test]
fn mise_en_route() {
    let mut r = lire(&banc()).unwrap();
    assert_eq!(r.ecrire32(OP, RS, arrete), Err(Refus::Etat));
    programmer(&mut r);
    assert_eq!(r.ecrire32(OP, RS | INTE, arrete), Ok(Ecriture::MiseEnRoute));
    assert_eq!(r.ecrire32(OP, RS | INTE, marche), Ok(Ecriture::Simple));
    // En marche : seul ERDP avance.
    assert_eq!(r.ecrire64(IR + 0x18, P + 0x810 | 8, &accordee, marche), Ok(()));
    for o in [OP + 0x18, OP + 0x30, IR + 0x10] {
        assert_eq!(r.ecrire64(o, P, &accordee, marche), Err(Refus::Etat));
    }
    assert_eq!(r.ecrire32(OP + 0x38, 1, marche), Err(Refus::Etat));
    assert_eq!(r.ecrire32(OP, HCRST, marche), Err(Refus::Etat));
    // Arrêt, reset : tout est à refaire.
    assert_eq!(r.ecrire32(OP, 0, marche), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(OP, HCRST, arrete), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(OP, RS, arrete), Err(Refus::Etat));
}

#[test]
fn valeurs_fermees() {
    let mut r = lire(&banc()).unwrap();
    programmer(&mut r);
    for v in (3..32).map(|b| 1 << b).chain([RS | HCRST, u32::MAX]) {
        assert_eq!(r.ecrire32(OP, v, arrete), Err(Refus::Valeur), "USBCMD {v:x}");
    }
    for v in [0, 65, 1 << 8 | 1, 1 << 9 | 1] {
        assert_eq!(r.ecrire32(OP + 0x38, v, arrete), Err(Refus::Valeur));
    }
    for v in [0, 2, 0xffff] {
        assert_eq!(r.ecrire32(IR + 8, v, arrete), Err(Refus::Valeur));
    }
    // Sonnettes : sans flux ou sur le premier (UAS), aucun endpoint nul, commande seule au slot 0.
    assert_eq!(r.ecrire32(DB, 0, marche), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(DB, 1, marche), Err(Refus::Valeur));
    assert_eq!(r.ecrire32(DB + 4, 31, marche), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(DB + 4, 1 << 16 | 1, marche), Ok(Ecriture::Simple));
    for v in [0, 32, 2 << 16 | 1] {
        assert_eq!(r.ecrire32(DB + 4, v, marche), Err(Refus::Valeur));
    }
    assert_eq!(r.ecrire32(DB + 4 * 65, 1, marche), Err(Refus::Registre));
}

#[test]
fn port() {
    let mut r = lire(&banc()).unwrap();
    let a = OP + 0x400;
    let lu = 0x0e02_0e03; // réveils armés, alimenté, High Speed, activé, changement
    let relire = |o: u32| if o == a { lu } else { 0 };
    let neutre = lu & !(2 | 0x00fe_0000);
    assert_eq!(r.ecrire32(a, neutre, relire), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(a, neutre | 1 << 4, relire), Ok(Ecriture::Simple));
    assert_eq!(r.ecrire32(a, neutre | 0x00fe_0000, relire), Ok(Ecriture::Simple));
    // PED, LWS, WPR, réservés, réveils modifiés.
    for v in [2, 1 << 16, 1 << 31, 1 << 2, 1 << 28, 1 << 29] {
        assert_eq!(r.ecrire32(a, neutre | v, relire), Err(Refus::Valeur), "PORTSC {v:x}");
    }
    assert_eq!(r.ecrire32(a, neutre & !(1 << 25), relire), Err(Refus::Valeur));
    // Registres voisins du port : gestion d'énergie, lien, mode test.
    for o in [4, 8, 12] {
        assert_eq!(r.ecrire32(a + o, 0, relire), Err(Refus::Registre));
    }
    assert_eq!(r.ecrire32(OP + 0x400 + 16 * 8, 0, relire), Err(Refus::Registre));
}

#[test]
fn capacites_avant_les_registres() {
    let mut b = banc();
    b.extend([(0x10, 8 << 16 | 1), (0x20, 0x0200_0002), (0x28, 0x0801)]);
    let mut r = lire(&b).unwrap();
    assert_eq!(r.lecture(0x2c), Ok(Lecture::Directe));
    assert_eq!(r.lecture(0x30), Err(Refus::Registre));
    assert_eq!(r.ecrire32(0x20, 0, arrete), Err(Refus::Registre));
    // Mais pas à cheval sur les registres opérationnels.
    b.insert(0x28, 5 << 28);
    assert_eq!(lire(&b).err(), Some(Refus::Controleur));
}
