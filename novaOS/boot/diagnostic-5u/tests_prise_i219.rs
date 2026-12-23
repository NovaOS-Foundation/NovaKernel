// SPDX-License-Identifier: MIT
extern crate std;
use super::*;
use std::{collections::BTreeMap, vec, vec::Vec};

struct Banc {
    r: BTreeMap<usize, u32>,
    ecrits: Vec<(usize, u32)>,
    acces: usize,
    /// Rang d'accès à partir duquel la fonction disparaît ou l'accès échoue.
    coupe: Option<(usize, bool)>,
    ouverte: bool,
    ouvertures: u32,
    recues: u32,
    multiplicateur: u32,
    collant: bool,
    /// Vidange jamais finie ; arrêt des accès maîtres impossible à lever.
    maitre: (bool, bool),
    phy: [u32; 2],
    mdic: u32,
    sans_irq: bool,
    veut_lien: bool,
    lien: Option<Lien>,
    lus: [u32; 2],
    envoi: Envois,
    ecoute: Ecoute,
}
/// Réception : une trame par descripteur offert, puis pannes.
#[derive(Default)]
struct Ecoute {
    voulue: bool,
    sans_trame: bool,
    mauvaise: bool,
    refus: bool,
    colle: Option<usize>,
    offerte: bool,
    recues: u32,
    lue: bool,
    comptes: Option<[u32; 4]>,
    /// Trame arrivée après le dernier sondage.
    tardive: bool,
    emet: bool,
}
#[derive(Default)]
struct Envois {
    voulu: bool,
    accorde: bool,
    bus: bool,
    retraits: u32,
    faite: bool,
    trames: u32,
    vues: Option<u32>,
    /// Trames émises par ordre, puis pannes.
    par_ordre: u32,
    muette: bool,
    refus: bool,
    colle: Option<usize>,
    /// Essai du refus : attendu, puis noté par l'unité.
    interdit: bool,
    note: bool,
    /// Trame partie seulement après l'arrêt demandé.
    tardive: bool,
    /// La lecture refusée reste en attente côté carte.
    pendante: bool,
}
fn banc() -> Banc {
    Banc {
        r: BTreeMap::from([
            (CTRL, 0x1810_0240), (STATUS, 0x8000_0600), (IMS, 0), (RCTL, 0), (TCTL, 0x3103_f0f8), (EXTCNF, 0x1234_0000),
            (TDBAL, 0x7b12_3000), (TDBAH, 0), (TDLEN, 0x1000), (TDH, 5), (TDT, 5), (TXDCTL, 0x8000_0000), (TIPG, 0x0060_2008), (TPT, 9),
            (RAL, 0x3322_1100), (RAH, 0x8000_5544),
            (RDBAL, 0), (RDBAH, 0), (RDLEN, 0), (RDH, 0), (RDT, 0), (RFCTL, 0x8000), (MRQC, 0),
            (0x4000, 0), (0x4010, 3), (0x40d0, 9),
            (MANC, 0), (FWSM, 0x40), (DEBUG, 0x1000), (MDIC, 0), (ICR, 0x80),
        ]),
        ecrits: vec![], acces: 0, coupe: None, ouverte: false, ouvertures: 0, recues: 0,
        multiplicateur: 1, collant: false, maitre: (false, false), phy: [0x154, 0xa4], mdic: 1 << 28, sans_irq: false,
        veut_lien: false, lien: None, lus: [0x7969, 0x796d],
        envoi: Envois { par_ordre: 1, ..Default::default() }, ecoute: Ecoute::default(),
    }
}
impl Banc {
    fn passe(&mut self) -> Result<bool, Faute> {
        self.acces += 1;
        match self.coupe {
            Some((n, dure)) if self.acces > n => if dure { Err(Faute::Acces) } else { Ok(false) },
            _ => Ok(true),
        }
    }
    fn irq(&mut self) {
        if self.ouverte && self.r[&CTRL] & ARRET_MAITRE == 0 && self.r[&IMS] & self.r[&ICR] != 0 {
            self.recues += self.multiplicateur;
        }
    }
}
impl Carte for Banc {
    fn interruption(&self) -> bool {
        !self.sans_irq
    }
    fn veut_lien(&self) -> bool {
        self.veut_lien
    }
    fn lien(&mut self, l: Lien) {
        self.lien = Some(l);
    }
    fn veut_envoi(&self) -> bool {
        self.envoi.voulu
    }
    fn veut_reception(&self) -> bool {
        self.ecoute.voulue
    }
    fn recue(&mut self, carte: [u8; 6]) -> bool {
        assert_eq!(carte, [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(!self.envoi.accorde && !self.envoi.bus, "tampon lu avant le retrait");
        self.ecoute.lue = true;
        self.ecoute.recues == 1 && !self.ecoute.mauvaise
    }
    fn comptes(&mut self, n: [u32; 4]) {
        self.ecoute.comptes = Some(n);
    }
    fn accorder(&mut self, source: [u8; 6]) -> Result<u64, Faute> {
        assert_eq!(source, [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(!self.envoi.bus && self.r[&TCTL] & 2 == 0 && self.r[&CTRL] & ARRET_MAITRE != 0);
        self.envoi.accorde = true;
        Ok(0x20_0000_5000)
    }
    fn ouvrir_bus(&mut self) -> Result<(), Faute> {
        let f = if self.ecoute.voulue { RECEPTION } else { EMISSION };
        assert!(self.envoi.accorde && (self.r[&f[4]], self.r[&f[5]]) == (0, 0));
        assert_eq!((self.r[&f[1]], self.r[&f[2]], self.r[&f[3]]), (0x5000, 0x20, 128));
        self.envoi.bus = true;
        Ok(())
    }
    fn veut_refus(&self) -> bool {
        self.envoi.interdit
    }
    fn refuse(&mut self) -> bool {
        self.envoi.note
    }
    fn traitee(&mut self) -> bool {
        self.envoi.faite
    }
    fn retirer(&mut self) -> Result<(), Faute> {
        let refus = self.envoi.refus && (self.envoi.accorde || self.envoi.retraits != 0);
        self.envoi.retraits += 1;
        if core::mem::take(&mut self.envoi.tardive) && self.envoi.accorde {
            self.r.insert(TPT, 1);
        }
        (self.envoi.accorde, self.envoi.bus) = (false, false);
        if refus { Err(Faute::Memoire) } else { Ok(()) }
    }
    fn envoyee(&mut self, n: u32) {
        self.envoi.vues = Some(n);
    }
    fn lire(&mut self, o: usize) -> Result<u32, Faute> {
        if !self.passe()? {
            return Ok(u32::MAX);
        }
        let mut v = self.r.get(&o).copied().unwrap_or(0);
        if o == STATUS && (self.r[&CTRL] & ARRET_MAITRE == 0 || self.maitre.0) {
            v |= MAITRE;
        }
        if o == ICR || o == TPT || COMPTEURS.contains(&o) {
            self.r.insert(o, 0);
        }
        Ok(v)
    }
    fn ecrire(&mut self, o: usize, v: u32) -> Result<(), Faute> {
        if !self.passe()? {
            return Ok(());
        }
        self.ecrits.push((o, v));
        match o {
            MDIC => {
                assert_ne!(self.r[&EXTCNF] & SWFLAG, 0, "MDIC sans verrou");
                assert_eq!(v >> 26, 2, "lecture seulement");
                let d = match v >> 16 & 31 {
                    n @ 2..=3 => self.phy[n as usize - 2],
                    0 => 0x1140,
                    1 => { let d = self.lus[0]; self.lus[0] = self.lus[1]; d }
                    4 => 0x0de1, 5 => 0xc1e1, 9 => 0x0200, 10 => 0x3800,
                    n => panic!("registre PHY {n}"),
                };
                self.r.insert(MDIC, v | self.mdic | d);
            }
            CTRL => {
                assert_eq!((self.r[&CTRL] ^ v) & !ARRET_MAITRE, 0, "seul l'arrêt maître peut changer");
                self.r.insert(CTRL, if self.maitre.1 { v | ARRET_MAITRE } else { v });
            }
            EXTCNF => {
                self.r.insert(o, if self.collant { v | SWFLAG } else { v });
            }
            IMS => { self.r.insert(IMS, self.r[&IMS] | v); self.irq(); }
            IMC => { self.r.insert(IMS, self.r[&IMS] & !v); }
            ICS => { self.r.insert(ICR, self.r[&ICR] | v); self.irq(); }
            _ if self.ecoute.voulue && (MTA..MTA + 128).contains(&o) => {
                assert!(self.r[&RCTL] & 2 == 0 && !self.envoi.bus, "filtre changé en écoute");
                self.r.insert(o, v);
            }
            _ if self.ecoute.voulue && RECEPTION.contains(&o) => {
                if o != RCTL {
                    assert!(self.r[&RCTL] & 2 == 0 || o == RDT && v == 1, "anneau modifié en écoute");
                    assert!(o == RDT && v == 1 || !self.envoi.bus, "bus ouvert");
                }
                if self.ecoute.colle != Some(o) || !self.ecoute.offerte {
                    self.r.insert(o, v);
                }
                if o == RDT && v == 1 && self.r[&RCTL] & 2 != 0 {
                    assert!(self.envoi.bus && self.r[&CTRL] & ARRET_MAITRE == 0 && self.r[&TCTL] & 2 == 0);
                    assert_eq!((self.r[&RCTL], self.r[&RFCTL], self.r[&MRQC]), (RECOIT, 0, 0));
                    assert!((0..32).all(|i| self.r.get(&(MTA + 4 * i)).copied().unwrap_or(0) == 0));
                    self.ecoute.offerte = true;
                    if self.envoi.interdit { self.envoi.note = !self.ecoute.sans_trame; }
                    if !self.ecoute.sans_trame {
                        self.ecoute.recues += 1;
                        self.envoi.faite = !self.ecoute.tardive;
                        self.r.insert(TPT, u32::from(self.ecoute.emet));
                        self.r.insert(RDH, 1);
                    }
                    self.maitre.0 |= self.envoi.pendante;
                }
            }
            _ if self.envoi.voulu && EMISSION.contains(&o) => {
                if o != TCTL {
                    assert!(self.r[&TCTL] & 2 == 0 || o == TDT && v == 1, "anneau modifié en marche");
                    assert!(o == TDT && v == 1 || !self.envoi.bus, "bus ouvert");
                }
                if self.envoi.colle != Some(o) || !self.envoi.faite {
                    self.r.insert(o, v);
                }
                if o == TDT && v == 1 && self.envoi.pendante {
                    self.maitre.0 = true;
                }
                if o == TDT && v == 1 && self.r[&TCTL] & 2 != 0 && !self.envoi.muette {
                    assert!(self.envoi.bus && self.r[&CTRL] & ARRET_MAITRE == 0 && self.r[&RCTL] & 2 == 0);
                    assert_ne!(self.r[&DEBUG] & 0x1000, 0);
                    self.envoi.faite = true;
                    self.envoi.trames += self.envoi.par_ordre;
                    self.r.insert(TPT, self.envoi.par_ordre);
                    self.r.insert(TDH, 1);
                }
            }
            _ => panic!("écriture interdite {o:x}"),
        }
        Ok(())
    }
    fn attendre(&mut self, mut p: impl FnMut(&mut Self) -> Result<bool, Faute>) -> Result<bool, Faute> {
        for _ in 0..3 {
            if p(self)? { return Ok(true); }
        }
        Ok(false)
    }
    fn ouvrir_irq(&mut self) -> Result<(), Faute> {
        assert_eq!(self.r[&IMS], 0);
        self.ouverte = true;
        self.ouvertures += 1;
        Ok(())
    }
    fn fermer_irq(&mut self) -> Result<(), Faute> {
        self.ouverte = false;
        Ok(())
    }
    fn recues(&mut self) -> u32 {
        self.recues
    }
}

#[test]
fn cycle_nominal_rend_exactement_l_etat() {
    let mut b = banc();
    let avant = b.r.clone();
    assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
    assert_eq!(b.ecrits, [
        (EXTCNF, 0x1234_0020), (CTRL, 0x1810_0244), (MDIC, 0x0842_0000), (MDIC, 0x0843_0000),
        (CTRL, 0x1810_0240), (IMS, 4), (ICS, 4), (IMC, u32::MAX), (CTRL, 0x1810_0244),
        (IMC, u32::MAX), (CTRL, 0x1810_0240), (EXTCNF, 0x1234_0000),
    ]);
    for (o, v) in avant {
        assert!(b.r[&o] == v || o == MDIC || o == ICR, "{o:x}");
    }
    assert_eq!((b.ouvertures, b.ouverte), (1, false));
}

/// Valeurs lues sur le Dynabook TECRA A50-J le 23/12/2026.
#[test]
fn etat_reel_du_dynabook_admis() {
    let reel = [
        (CTRL, 0x0010_0240), (STATUS, 0x4000_0000), (RCTL, 0), (TCTL, 0x3003_f0f8), (IMS, 0),
        (FWSM, 0x6000_0040), (MANC, 0), (EXTCNF, 0x0030_0089), (DEBUG, 0xf80c_0000),
    ];
    let mut b = banc();
    b.r.extend(reel);
    assert_eq!(Etat::lire(&mut b).map(|e| (e.juger(), e.maitre())), Ok((Ok(()), true)));
    assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
    for (o, v) in reel {
        assert_eq!(b.r[&o], v, "{o:x}");
    }
}

/// L6a : ni MSI, ni bus mastering, ni démasquage, même quand tout échoue.
#[test]
fn prise_sans_interruption() {
    let neuf = || {
        let mut b = banc();
        b.sans_irq = true;
        b
    };
    let mut b = neuf();
    let avant = b.r.clone();
    assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
    assert_eq!(b.ecrits, [
        (EXTCNF, 0x1234_0020), (CTRL, 0x1810_0244), (MDIC, 0x0842_0000), (MDIC, 0x0843_0000),
        (IMC, u32::MAX), (CTRL, 0x1810_0240), (EXTCNF, 0x1234_0000),
    ]);
    for (o, v) in avant {
        assert!(b.r[&o] == v || o == MDIC || o == ICR, "{o:x}");
    }
    let total = b.acces;
    for dure in [false, true] {
        for n in 0..total {
            let mut b = neuf();
            b.coupe = Some((n, dure));
            let i = cycle(&mut b);
            assert!(!matches!(i, Issue::Rendue { .. }), "faux succès, accès {n}");
            assert!(b.ouvertures == 0 && !b.ouverte && b.ecrits.iter().all(|e| e.0 != IMS && e.0 != ICS));
            if matches!(i, Issue::Refusee(_)) {
                assert_eq!((b.r[&EXTCNF], b.r[&CTRL]), (0x1234_0000, 0x1810_0240), "{n}");
            }
        }
    }
    for (f, attendu) in [
        ((|b| b.mdic = 0) as fn(&mut Banc), Issue::Refusee(Faute::Phy)),
        (|b| b.phy = [0x154, 0x1234], Issue::Refusee(Faute::Phy)),
        (|b| b.maitre.0 = true, Issue::Perdue(Faute::Vidange, Faute::Vidange)),
        (|b| b.collant = true, Issue::Perdue(Faute::Verrou, Faute::Verrou)),
    ] {
        let mut b = neuf();
        f(&mut b);
        assert_eq!((cycle(&mut b), b.ouvertures), (attendu, 0));
    }
}

/// L6c : neuf lectures PHY, aucune écriture de plus, ni MSI ni bus mastering.
#[test]
fn lecture_du_lien() {
    let neuf = |status| {
        let mut b = banc();
        (b.sans_irq, b.veut_lien) = (true, true);
        b.r.insert(STATUS, status);
        b
    };
    for (status, lus, debit) in [
        (0x4000_0083, [0x7969, 0x796d], Some((1000, true))), (0x4000_0043, [0x7969, 0x796d], Some((100, true))),
        (0x4000_0002, [0x7969, 0x796d], Some((10, false))), (0x4000_0000, [0x7949, 0x7949], None),
    ] {
        let mut b = neuf(status);
        b.lus = lus;
        assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
        let l = b.lien.unwrap();
        assert_eq!((l.debit(), l.coherent(), l.etat, l.pair), (debit, true, lus[1] as u16, 0xc1e1));
        let mdic = |n: u32| (MDIC, 0x0840_0000 | n << 16);
        assert_eq!(b.ecrits, [
            (EXTCNF, 0x1234_0020), (CTRL, 0x1810_0244), mdic(2), mdic(3), mdic(0), mdic(1), mdic(1), mdic(4),
            mdic(5), mdic(9), mdic(10), (IMC, u32::MAX), (CTRL, 0x1810_0240), (EXTCNF, 0x1234_0000),
        ]);
    }
    // MAC et PHY en désaccord : rapporté, carte rendue.
    let mut b = neuf(0x4000_0083);
    b.lus = [0x7949, 0x7949];
    assert!(matches!(cycle(&mut b), Issue::Rendue { .. }) && !b.lien.unwrap().coherent());
    for status in [0x4000_0083, 0x4000_0000] {
        let mut b = neuf(status);
        cycle(&mut b);
        for (n, dure) in (0..b.acces).flat_map(|n| [(n, false), (n, true)]) {
            let mut b = neuf(status);
            b.coupe = Some((n, dure));
            let i = cycle(&mut b);
            assert!(!matches!(i, Issue::Rendue { .. }) && b.ouvertures == 0, "accès {n}");
            if matches!(i, Issue::Refusee(_)) {
                assert_eq!((b.r[&EXTCNF], b.r[&CTRL]), (0x1234_0000, 0x1810_0240), "{n}");
            }
        }
    }
}

#[test]
fn carte_non_admissible_jamais_ecrite() {
    for (o, v, f) in [
        (FWSM, 0x8000, Faute::Gestion), (MANC, 2, Faute::Gestion), (RCTL, 2, Faute::Agitee),
        (TCTL, 2, Faute::Agitee), (IMS, 1, Faute::Agitee), (CTRL, 1 << 26, Faute::Agitee),
        (DEBUG, u32::MAX, Faute::Absente), (EXTCNF, 0x20, Faute::Verrou), (STATUS, u32::MAX, Faute::Absente),
    ] {
        let mut b = banc();
        b.r.insert(o, v);
        assert_eq!(cycle(&mut b), Issue::Refusee(f), "{o:x}");
        assert!(b.ecrits.is_empty() && b.ouvertures == 0);
    }
}

#[test]
fn defauts_pendant_l_usage_restituent() {
    let essai = |f: fn(&mut Banc)| {
        let mut b = banc();
        f(&mut b);
        let i = cycle(&mut b);
        assert!(!b.ouverte && b.r[&IMS] == 0);
        (i, b.r[&EXTCNF], b.ouvertures)
    };
    assert_eq!(essai(|b| b.phy = [0x154, 0x1234]), (Issue::Refusee(Faute::Phy), 0x1234_0000, 0));
    assert_eq!(essai(|b| b.mdic = 0), (Issue::Refusee(Faute::Phy), 0x1234_0000, 0));
    assert_eq!(essai(|b| b.mdic = 5 << 28), (Issue::Refusee(Faute::Phy), 0x1234_0000, 0));
    assert_eq!(essai(|b| b.multiplicateur = 0), (Issue::Refusee(Faute::Interruption), 0x1234_0000, 1));
    assert_eq!(essai(|b| b.multiplicateur = 2), (Issue::Refusee(Faute::Interruption), 0x1234_0000, 1));
    // Requêtes maîtres jamais finies, puis arrêt impossible à lever.
    assert_eq!(essai(|b| b.maitre.0 = true), (Issue::Perdue(Faute::Vidange, Faute::Vidange), 0x1234_0000, 0));
    assert!(matches!(essai(|b| b.maitre.1 = true), (Issue::Perdue(..), _, 1)));
    // Verrou impossible à rendre : la carte est perdue, pas déclarée libre.
    assert_eq!(essai(|b| b.collant = true).0, Issue::Perdue(Faute::Verrou, Faute::Verrou));
}

/// La fonction disparaît, ou le titre est refusé, à chaque accès possible.
#[test]
fn coupure_a_chaque_acces() {
    let mut b = banc();
    cycle(&mut b);
    let total = b.acces;
    assert!(total > 60);
    for dure in [false, true] {
        for n in 0..total {
            let mut b = banc();
            b.coupe = Some((n, dure));
            let i = cycle(&mut b);
            assert!(!b.ouverte, "bus mastering resté ouvert, accès {n}");
            match i {
                Issue::Rendue { .. } => panic!("faux succès, accès {n}"),
                Issue::Refusee(_) => assert_eq!((b.r[&EXTCNF], b.r[&CTRL]), (0x1234_0000, 0x1810_0240), "{n}"),
                Issue::Perdue(..) => {}
            }
        }
    }
}

/// Une carte rendue par le firmware avec ses accès maîtres déjà arrêtés est
/// restituée ainsi.
#[test]
fn acces_maitres_deja_arretes() {
    let mut b = banc();
    b.r.insert(CTRL, 0x1810_0244);
    assert!(matches!(cycle(&mut b), Issue::Rendue { .. }));
    assert_eq!(b.r[&CTRL], 0x1810_0244);
}

/// L7 : une trame, puis tous les registres reviennent à leur valeur.
#[test]
fn une_seule_trame() {
    let neuf = || {
        let mut b = banc();
        (b.sans_irq, b.veut_lien, b.envoi.voulu) = (true, true, true);
        b.r.insert(STATUS, 0x4000_0083);
        b.r.insert(DEBUG, 0xf80c_0000);
        b
    };
    let intacte = |b: &Banc, avant: &BTreeMap<usize, u32>| avant.iter().all(|(o, v)| b.r[o] == *v || [MDIC, ICR, TPT].contains(o));
    let mut b = neuf();
    let avant = b.r.clone();
    assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
    assert_eq!((b.envoi.trames, b.envoi.vues, b.envoi.accorde, b.envoi.bus, b.ouvertures), (1, Some(1), false, false, 0));
    assert!(intacte(&b, &avant));
    assert_eq!(b.ecrits.iter().filter(|e| **e == (TDT, 1)).count(), 1);
    assert!(b.ecrits.iter().all(|e| ![RCTL, IMS, ICS].contains(&e.0)));
    let total = b.acces;
    for (f, attendu, trames) in [
        ((|b| { b.r.insert(STATUS, 0x4000_0000); b.lus = [0x7949; 2] }) as fn(&mut Banc), Issue::Refusee(Faute::SansLien), 0),
        (|b| b.lus = [0x7949; 2], Issue::Refusee(Faute::SansLien), 0),
        (|b| { b.r.insert(RAH, 0x5544); }, Issue::Refusee(Faute::Envoi), 0),
        (|b| { b.r.insert(RAL, 0x3322_1101); }, Issue::Refusee(Faute::Envoi), 0),
        (|b| b.envoi.muette = true, Issue::Perdue(Faute::Envoi, Faute::Envoi), 0),
        (|b| { b.r.insert(TDT, 6); }, Issue::Refusee(Faute::Agitee), 0),
        (|b| b.envoi.par_ordre = 2, Issue::Refusee(Faute::Envoi), 2),
        (|b| b.envoi.refus = true, Issue::Perdue(Faute::Memoire, Faute::Memoire), 1),
        (|b| b.envoi.colle = Some(TCTL), Issue::Perdue(Faute::Agitee, Faute::Agitee), 1),
        (|b| b.envoi.colle = Some(TDBAL), Issue::Perdue(Faute::Envoi, Faute::Envoi), 1),
        (|b| b.maitre.0 = true, Issue::Perdue(Faute::Vidange, Faute::Vidange), 0),
    ] {
        let mut b = neuf();
        f(&mut b);
        let avant = b.r.clone();
        let i = cycle(&mut b);
        // Une carte rendue après envoi complet garde l'état `Rendue` seulement si tout concorde.
        if b.envoi.colle == Some(TDBAL) {
            assert!(matches!(i, Issue::Perdue(..)));
        } else {
            assert_eq!(i, attendu);
        }
        assert_eq!(b.envoi.trames, trames);
        assert!(!b.envoi.accorde && !b.envoi.bus, "mémoire ou bus resté ouvert");
        if matches!(i, Issue::Refusee(_)) { assert!(intacte(&b, &avant)); }
    }
    for (n, dure) in (0..total).flat_map(|n| [(n, false), (n, true)]) {
        let mut b = neuf();
        b.coupe = Some((n, dure));
        let i = cycle(&mut b);
        assert!(!matches!(i, Issue::Rendue { .. }), "accès {n}");
        assert!(!b.envoi.accorde && !b.envoi.bus && b.envoi.trames <= 1, "accès {n}");
        if matches!(i, Issue::Refusee(_)) { assert!(intacte(&b, &avant), "accès {n}"); }
    }
}

/// Adresse interdite : la carte finit toujours fermée, jamais « rendue ».
#[test]
fn acces_interdit() {
    let neuf = |refus: bool, muette: bool| {
        let mut b = banc();
        (b.sans_irq, b.veut_lien, b.envoi.voulu, b.envoi.interdit) = (true, true, true, true);
        (b.envoi.note, b.envoi.refus, b.envoi.muette) = (refus, refus, muette);
        b.r.insert(STATUS, 0x4000_0083);
        b
    };
    for (refus, muette, issue, trames) in [
        (true, true, Issue::Perdue(Faute::Memoire, Faute::Memoire), 0),
        // La carte émet malgré tout une trame de remplissage.
        (true, false, Issue::Perdue(Faute::Memoire, Faute::Memoire), 1),
        (false, true, Issue::Perdue(Faute::Envoi, Faute::Envoi), 0),
        (false, false, Issue::Perdue(Faute::Envoi, Faute::Envoi), 1),
    ] {
        let mut b = neuf(refus, muette);
        assert_eq!(cycle(&mut b), issue);
        assert_eq!((b.envoi.vues, b.envoi.accorde, b.envoi.bus, b.r[&TCTL] & 2), (Some(trames), false, false, 0));
        // L'anneau n'est pas réécrit : son adresse ne désigne plus rien.
        assert_eq!(b.r[&TDBAH], 0x20);
    }
    // Vraie carte : la requête refusée n'est jamais soldée. Bus et pages sont
    // fermés quand même, et la faute porte son propre nom.
    let mut b = neuf(true, true);
    b.envoi.pendante = true;
    assert_eq!(cycle(&mut b), Issue::Perdue(Faute::Vidange, Faute::Vidange));
    assert_eq!((b.envoi.vues, b.envoi.accorde, b.envoi.bus, b.r[&TCTL] & 2), (Some(0), false, false, 0));
    // Partie après la dernière lecture du compteur : elle est quand même vue,
    // même si l'arrêt de l'émission échoue.
    for (muette, colle, vues) in [(true, None, 1), (false, Some(TCTL), 2)] {
        let mut b = neuf(true, muette);
        (b.envoi.tardive, b.envoi.colle) = (true, colle);
        assert!(matches!(cycle(&mut b), Issue::Perdue(..)));
        assert_eq!(b.envoi.vues, Some(vues));
    }
    let total = { let mut b = neuf(true, true); cycle(&mut b); b.acces };
    for (n, dure) in (0..total).flat_map(|n| [(n, false), (n, true)]) {
        let mut b = neuf(true, true);
        b.coupe = Some((n, dure));
        assert!(!matches!(cycle(&mut b), Issue::Rendue { .. }), "accès {n}");
        assert!(!b.envoi.accorde && !b.envoi.bus, "accès {n}");
    }
}

fn ecoutant() -> Banc {
    let mut b = banc();
    (b.sans_irq, b.veut_lien, b.ecoute.voulue) = (true, true, true);
    b.r.insert(STATUS, 0x4000_0083);
    b.r.insert(DEBUG, 0xf80c_0000);
    b
}
fn rendue_telle_quelle(b: &Banc, avant: &BTreeMap<usize, u32>) -> bool {
    avant.iter().all(|(o, v)| b.r[o] == *v || [MDIC, ICR].contains(o) || COMPTEURS.contains(o))
}

/// Une seule trame reçue, aucun envoi, puis tous les registres reviennent.
#[test]
fn une_seule_trame_recue() {
    for filtre in [None, Some(0x8000_0001), Some(u32::MAX)] {
        let mut b = ecoutant();
        if let Some(v) = filtre {
            (0..32).for_each(|i| { b.r.insert(MTA + 4 * i, v); });
        }
        let avant = b.r.clone();
        assert_eq!(cycle(&mut b), Issue::Rendue { phy: 0x0154_00a4 });
        assert_eq!((b.ecoute.recues, b.ecoute.lue, b.envoi.accorde, b.envoi.bus, b.ouvertures), (1, true, false, false, 0));
        assert!(rendue_telle_quelle(&b, &avant));
        // Compteurs du firmware soldés avant l'écoute.
        assert_eq!(b.ecoute.comptes, Some([0; 4]));
        assert_eq!(b.ecrits.iter().filter(|e| **e == (RDT, 1)).count(), 1);
        assert!(b.ecrits.iter().all(|e| ![TCTL, TDT, IMS, ICS].contains(&e.0)));
        // Filtre déjà vide : il n'est pas touché.
        assert_eq!(b.ecrits.iter().any(|e| (MTA..MTA + 128).contains(&e.0)), filtre.is_some());
    }
    for (f, attendu) in [
        ((|b| { b.r.insert(STATUS, 0x4000_0000); b.lus = [0x7949; 2] }) as fn(&mut Banc), Issue::Refusee(Faute::SansLien)),
        (|b| { b.r.insert(RAH, 0x5544); }, Issue::Refusee(Faute::Reception)),
        // Descripteurs du firmware encore en suspens.
        (|b| { b.r.insert(RDT, 7); }, Issue::Refusee(Faute::Agitee)),
        (|b| { b.r.insert(RCTL, 2); }, Issue::Refusee(Faute::Agitee)),
        // Mauvaise trame : refusée, carte rendue intacte.
        (|b| b.ecoute.mauvaise = true, Issue::Refusee(Faute::Reception)),
        (|b| b.ecoute.tardive = true, Issue::Rendue { phy: 0x0154_00a4 }),
        (|b| b.ecoute.emet = true, Issue::Refusee(Faute::Envoi)),
        // Descripteur jamais consommé : la file n'est pas prouvée vide.
        (|b| b.ecoute.sans_trame = true, Issue::Perdue(Faute::Reception, Faute::Reception)),
        // Règle stricte : au moindre refus, carte fermée jusqu'à l'arrêt.
        (|b| b.envoi.refus = true, Issue::Perdue(Faute::Memoire, Faute::Memoire)),
        (|b| b.envoi.pendante = true, Issue::Perdue(Faute::Vidange, Faute::Vidange)),
        (|b| b.ecoute.colle = Some(RCTL), Issue::Perdue(Faute::Agitee, Faute::Agitee)),
        (|b| b.ecoute.colle = Some(RDBAL), Issue::Perdue(Faute::Reception, Faute::Reception)),
    ] {
        let mut b = ecoutant();
        f(&mut b);
        let avant = b.r.clone();
        let i = cycle(&mut b);
        if b.ecoute.colle == Some(RDBAL) { assert!(matches!(i, Issue::Perdue(_, Faute::Reception)), "{i:?}") } else { assert_eq!(i, attendu) }
        assert!(!b.envoi.accorde && !b.envoi.bus && b.ecoute.recues <= 1);
        if matches!(i, Issue::Refusee(_)) { assert!(rendue_telle_quelle(&b, &avant)); }
    }
    let (total, avant) = { let mut b = ecoutant(); let a = b.r.clone(); cycle(&mut b); (b.acces, a) };
    for (n, dure) in (0..total).flat_map(|n| [(n, false), (n, true)]) {
        let mut b = ecoutant();
        b.coupe = Some((n, dure));
        let i = cycle(&mut b);
        assert!(!matches!(i, Issue::Rendue { .. }), "accès {n}");
        assert!(!b.envoi.accorde && !b.envoi.bus && b.ecoute.recues <= 1, "accès {n}");
        if matches!(i, Issue::Refusee(_)) { assert!(rendue_telle_quelle(&b, &avant), "accès {n}"); }
    }
}

/// Écriture interdite : refusée ou non, la carte n'est jamais déclarée rendue.
#[test]
fn ecriture_interdite() {
    for (refus, trame, issue) in [
        (true, true, Issue::Perdue(Faute::Memoire, Faute::Memoire)),
        (false, true, Issue::Perdue(Faute::Reception, Faute::Reception)),
        (false, false, Issue::Perdue(Faute::Reception, Faute::Reception)),
    ] {
        let mut b = ecoutant();
        (b.envoi.interdit, b.envoi.refus, b.ecoute.sans_trame) = (true, refus, !trame);
        assert_eq!(cycle(&mut b), issue);
        assert!(!b.envoi.accorde && !b.envoi.bus && b.r[&RCTL] == 0);
        // L'anneau n'est pas réécrit : son adresse ne désigne plus rien.
        assert_eq!(b.r[&RDBAH], 0x20);
    }
}
