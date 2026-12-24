// SPDX-License-Identifier: MIT
//! Matériel simulé, vérifié après chaque écriture par un adversaire qui tente
//! un DMA sur chaque unité.
extern crate std;
use super::*;
use std::{collections::BTreeMap, vec, vec::Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panne {
    Aucune,
    /// Le bit d'état correspondant ne change jamais.
    Srtp,
    Te,
    Contexte,
    Iotlb,
    PmrRetenue,
    Qie,
    /// L'invalidation s'achève sans rien avoir invalidé.
    ContexteVide,
    IotlbVide,
    /// RTADDR relu différent.
    Racine,
    /// Un tiers coupe la traduction à la première invalidation IOTLB.
    TeRetiree,
}

#[derive(Clone)]
struct Unite {
    ver: u32,
    cap: u64,
    ecap: u64,
    gsts: u32,
    pmen: u32,
    plm: (u32, u32),
    phm: (u64, u64),
    rtaddr: u64,
    racine_active: u64,
    ctx_sale: bool,
    tlb_sale: bool,
    ccmd: u64,
    iotlb: u64,
    iq: (u64, u64),
    panne: Panne,
}

const CAPS: [(u32, u64, u64); 4] = [
    // Quatre unités relevées sur le Dynabook, dans l'ordre de sa table DMAR.
    (0x40, 0x1c0000c40660462, 0x29a00f0505e),
    (0x10, 0xd2008c40660462, 0xf050da),
    (0x10, 0x1c0000c40660462, 0x7e3ff0505e),
    (0x10, 0xd2008c40660462, 0xf050da),
];
const RAM: [Plage; 3] = [
    Plage { debut: 0x1000, fin: 0x9f000 },
    Plage { debut: 0x100000, fin: 0x5a5ff000 },
    Plage { debut: 1 << 32, fin: 0x4_9f80_0000 },
];
const RACINES: [u64; 4] = [0x1234_5000, 0x1234_6000, 0x1234_7000, 0x1234_8000];

fn unite((ver, cap, ecap): (u32, u64, u64)) -> Unite {
    Unite {
        ver, cap, ecap,
        gsts: 0,
        pmen: PMR_ACTIVES,
        plm: (0, 0x5a50_0000),
        phm: (1 << 32, 0x4_9f70_0000),
        rtaddr: 0,
        racine_active: 0,
        ctx_sale: true,
        tlb_sale: true,
        ccmd: 0,
        iotlb: 0,
        iq: (0x40, 0x40),
        panne: Panne::Aucune,
    }
}

struct Banc {
    u: Vec<Unite>,
    ecritures: Vec<(usize, usize, u64)>,
    trou: Option<usize>,
}

impl Banc {
    fn nouveau() -> Self {
        Self {
            u: CAPS.into_iter().map(unite).collect(),
            ecritures: vec![],
            trou: None,
        }
    }
    fn protegee(&self, i: usize) -> bool {
        let u = &self.u[i];
        u.pmen & 1 != 0
            || (u.gsts & TE != 0 && u.racine_active == RACINES[i] && !u.ctx_sale && !u.tlb_sale)
    }
    fn attaquer(&mut self) {
        for i in 0..self.u.len() {
            if !self.protegee(i) {
                self.trou.get_or_insert(self.ecritures.len());
            }
        }
    }
    fn attendus(&self) -> Vec<Attendu> {
        RACINES[..self.u.len()]
            .iter()
            .map(|&racine| Attendu { masque_bas: 0xfffff, masque_haut: 0xfffff, racine, plafond: u64::MAX, exempte: false, libre: false })
            .collect()
    }
    fn lancer(&mut self) -> Result<(), Etape> {
        let a = self.attendus();
        let r = relayer(self, &a, &RAM);
        self.attaquer();
        r
    }
}

impl Registres for Banc {
    fn lire32(&mut self, i: usize, o: usize) -> u32 {
        let u = &self.u[i];
        match o {
            VER => u.ver,
            GSTS => u.gsts,
            PMEN => u.pmen,
            PLMBASE => u.plm.0,
            PLMLIMIT => u.plm.1,
            _ => panic!("lecture 32 bits {o:x}"),
        }
    }
    fn lire64(&mut self, i: usize, o: usize) -> u64 {
        let u = &self.u[i];
        match o {
            CAP => u.cap,
            ECAP => u.ecap,
            RTADDR => u.rtaddr,
            CCMD => u.ccmd,
            PHMBASE => u.phm.0,
            PHMLIMIT => u.phm.1,
            IQH => u.iq.0,
            IQT => u.iq.1,
            _ if o == registre_iotlb(u.ecap) => u.iotlb,
            _ => panic!("lecture 64 bits {o:x}"),
        }
    }
    fn ecrire32(&mut self, i: usize, o: usize, v: u32) {
        self.ecritures.push((i, o, v.into()));
        let u = &mut self.u[i];
        match o {
            GCMD => {
                // Une seule fonction change par commande, comme l'exige la spécification.
                let change = (v ^ u.gsts) & (TE | QIE | IRE) | v & RTP;
                assert_eq!(change.count_ones(), 1, "commande {v:x} état {:x}", u.gsts);
                assert_eq!(v & 0x2900_0000, 0, "commande ponctuelle étrangère");
                if v & RTP != 0 {
                    u.gsts &= !RTP;
                    if u.panne != Panne::Srtp {
                        u.gsts |= RTP;
                        u.racine_active = u.rtaddr;
                        (u.ctx_sale, u.tlb_sale) = (true, true);
                    }
                }
                let mut fixe = TE | QIE | IRE;
                if u.panne == Panne::Te { fixe &= !TE }
                if u.panne == Panne::Qie { fixe &= !QIE }
                u.gsts = u.gsts & !fixe | v & fixe;
            }
            PMEN => {
                assert_eq!(v, 0);
                u.pmen = if u.panne == Panne::PmrRetenue { 1 } else { 0 };
            }
            _ => panic!("écriture 32 bits {o:x}"),
        }
        self.attaquer();
    }
    fn ecrire64(&mut self, i: usize, o: usize, v: u64) {
        self.ecritures.push((i, o, v));
        let u = &mut self.u[i];
        match o {
            RTADDR => u.rtaddr = if u.panne == Panne::Racine { v ^ 4096 } else { v },
            CCMD => {
                assert_eq!(u.gsts & QIE, 0);
                assert_eq!(v, 5 << 61);
                u.ccmd = match u.panne {
                    Panne::Contexte => v,
                    Panne::ContexteVide => 0,
                    _ => { u.ctx_sale = false; 1 << 61 | 1 << 59 }
                };
            }
            _ if o == registre_iotlb(u.ecap) => {
                assert_eq!(u.gsts & QIE, 0);
                assert_eq!(v >> 60, 9);
                assert_eq!(v >> 49 & 1, u.cap >> 54 & 1);
                assert_eq!(v >> 48 & 1, u.cap >> 55 & 1);
                u.iotlb = match u.panne {
                    Panne::Iotlb => v,
                    Panne::IotlbVide => 0,
                    _ => { u.tlb_sale = u.ctx_sale; 1 << 60 | 1 << 57 }
                };
                if u.panne == Panne::TeRetiree { u.gsts &= !TE; u.pmen = 0 }
            }
            _ => panic!("écriture 64 bits {o:x}"),
        }
        self.attaquer();
    }
    fn attendre(&mut self, mut pret: impl FnMut(&mut Self) -> bool) -> bool {
        (0..3).any(|_| pret(self))
    }
}

#[test]
fn relais_des_quatre_unites_sans_instant_ouvert() {
    let mut b = Banc::nouveau();
    b.lancer().unwrap();
    assert_eq!(b.trou, None);
    for (i, u) in b.u.iter().enumerate() {
        assert_eq!((u.pmen, u.gsts, u.racine_active), (0, TE | RTP, RACINES[i]));
    }
    // Aucune PMR n'est rendue avant que la dernière unité ne traduise.
    let retrait = b.ecritures.iter().position(|e| e.1 == PMEN).unwrap();
    assert!(b.ecritures[retrait..].iter().all(|e| e.1 == PMEN));
    assert_eq!(b.ecritures.len() - retrait, 4);
}

/// L'unité de l'écran s'arrête sous sa mémoire ; les autres, jamais.
#[test]
fn unite_de_l_ecran() {
    for u in 0..4 {
        for (limite, plafond, admis) in [
            (0x4ff0_0000, 0x5000_0000, true),
            (0x4ff0_0000, 0x5008_0000, true),
            (0x4fe0_0000, 0x5000_0000, false),
            (0x4ff0_0000, u64::MAX, false),
            (0x5a50_0000, 0x6400_0000, true),
            (0x5a40_0000, 0x6400_0000, false),
        ] {
            let mut b = Banc::nouveau();
            b.u[u].plm.1 = limite;
            let mut a = b.attendus();
            a[u].plafond = plafond;
            let r = relayer(&mut b, &a, &RAM);
            assert_eq!(r.is_ok(), admis, "{limite:x} {plafond:x}");
            assert!(admis || (b.ecritures.is_empty() && r == Err(Etape { unite: u, refus: Refus::Couverture })));
        }
        // Exemptée : traduite comme les autres, sans jamais toucher ses PMR.
        let mut b = Banc::nouveau();
        b.u[u].pmen = 0;
        let mut a = b.attendus();
        a[u].exempte = true;
        relayer(&mut b, &a, &RAM).unwrap();
        assert!(!b.ecritures.iter().any(|e| (e.0, e.1) == (u, PMEN)));
        assert!((0..4).all(|i| b.protegee(i) && b.u[i].pmen == 0));
        let mut b = Banc::nouveau();
        assert_eq!(relayer(&mut b, &a, &RAM), Err(Etape { unite: u, refus: Refus::Protection }));
        assert!(b.ecritures.is_empty());
    }
}

/// Garde permanente sans chargeur modifié : PMR absentes, nulles ou laissées
/// par le firmware. Elles ne tombent jamais avant la traduction NovaOS.
#[test]
fn sans_remise_du_chargeur() {
    for sans_registre in [false, true] {
        for pmen in [0, PMR_ACTIVES] {
            let mut b = Banc::nouveau();
            for u in &mut b.u {
                u.pmen = pmen;
                u.plm = (0xfff0_0000, 0);
                if sans_registre { u.cap &= !(3 << 5) }
            }
            let mut a = b.attendus();
            assert!(relayer(&mut b, &a, &RAM).is_err() && b.ecritures.is_empty());
            a.iter_mut().for_each(|a| a.libre = true);
            relayer(&mut b, &a, &RAM).unwrap();
            assert!(b.u.iter().zip(RACINES).all(|(u, r)| u.gsts == TE | RTP && u.racine_active == r));
            let ecrites = b.ecritures.iter().filter(|e| e.1 == PMEN).count();
            assert_eq!(ecrites, if pmen != 0 && !sans_registre { 4 } else { 0 });
            if pmen != 0 { assert_eq!(b.trou, None) }
        }
    }
    // Une seule unité inadaptée : aucune n'est écrite.
    for u in 0..4 {
        for f in [|x: &mut Unite| x.cap |= 1 << 4, |x: &mut Unite| x.ver = 0x60, |x: &mut Unite| x.cap = u64::MAX] {
            let mut b = Banc::nouveau();
            f(&mut b.u[u]);
            let mut a = b.attendus();
            a.iter_mut().for_each(|a| a.libre = true);
            assert_eq!(relayer(&mut b, &a, &RAM), Err(Etape { unite: u, refus: Refus::Capacite }));
            assert!(b.ecritures.is_empty());
        }
    }
}

#[test]
fn heritages_du_firmware() {
    // Traduction, file et interruptions encore actives : reprises une à une.
    for h in 0..8u32 {
        let mut b = Banc::nouveau();
        for u in &mut b.u {
            u.gsts = [TE, QIE, IRE].iter().enumerate()
                .filter(|(i, _)| h >> i & 1 != 0).fold(0, |g, (_, b)| g | b);
            if u.gsts & IRE != 0 { u.gsts |= QIE }
            if u.gsts & TE != 0 { u.gsts |= RTP; u.racine_active = 0x9000 }
        }
        b.lancer().unwrap();
        assert_eq!(b.trou, None);
        assert!(b.u.iter().all(|u| u.gsts == TE | RTP && u.pmen == 0));
    }
    // Une file qui ne se vide pas ne doit pas être arrachée.
    let mut b = Banc::nouveau();
    b.u[2].gsts = QIE;
    b.u[2].iq = (0, 16);
    assert_eq!(b.lancer(), Err(Etape { unite: 2, refus: Refus::Delai }));
    assert!(b.u.iter().all(|u| u.pmen == PMR_ACTIVES));
}

#[test]
fn chaque_panne_laisse_la_machine_protegee() {
    use Panne::*;
    for i in 0..4 {
        for (p, refus) in [
            (Srtp, Refus::Delai), (Te, Refus::Delai), (Contexte, Refus::Delai),
            (Iotlb, Refus::Delai), (ContexteVide, Refus::Relecture),
            (IotlbVide, Refus::Relecture), (Racine, Refus::Relecture),
            (PmrRetenue, Refus::Delai),
        ] {
            let mut b = Banc::nouveau();
            b.u[i].panne = p;
            assert_eq!(b.lancer(), Err(Etape { unite: i, refus }), "{p:?}");
            assert_eq!(b.trou, None, "{p:?} unité {i}");
            if p != PmrRetenue {
                assert!(b.u.iter().all(|u| u.pmen == PMR_ACTIVES), "{p:?}");
            }
        }
        let mut b = Banc::nouveau();
        b.u[i].gsts = QIE;
        b.u[i].panne = Qie;
        assert_eq!(b.lancer(), Err(Etape { unite: i, refus: Refus::Delai }));
        assert_eq!(b.trou, None);
        // Le contrôle voit aussi une protection retirée par un tiers.
        let mut b = Banc::nouveau();
        b.u[i].panne = TeRetiree;
        assert!(b.lancer().is_err());
        assert!(b.trou.is_some());
    }
}

#[test]
fn aucun_essai_si_une_seule_unite_est_hors_contrat() {
    let refuse = |f: &dyn Fn(&mut Unite), refus| {
        for i in 0..4 {
            let mut b = Banc::nouveau();
            f(&mut b.u[i]);
            let a = b.attendus();
            assert_eq!(relayer(&mut b, &a, &RAM), Err(Etape { unite: i, refus }));
            assert!(b.ecritures.is_empty());
        }
    };
    refuse(&|u| u.pmen = 0, Refus::Protection);
    refuse(&|u| u.pmen = 1 << 31, Refus::Protection);
    refuse(&|u| u.pmen = 1, Refus::Protection);
    refuse(&|u| u.cap |= 1 << 4, Refus::Capacite);
    refuse(&|u| u.cap &= !(1 << 5), Refus::Capacite);
    refuse(&|u| u.ver = 0x60, Refus::Capacite);
    refuse(&|u| u.ver = 0, Refus::Capacite);
    refuse(&|u| u.ecap = u64::MAX, Refus::Capacite);
    refuse(&|u| u.ecap |= 0x3ff << 8, Refus::Capacite);
    // Relevé du Dynabook : plages laissées par le firmware, vides.
    refuse(&|u| u.plm = (0xfff0_0000, 0x5a70_0000), Refus::Couverture);
    refuse(&|u| u.phm = (0x7f_fff0_0000, 0x4_9f70_0000), Refus::Couverture);
    refuse(&|u| u.plm.0 = 0x10_0000, Refus::Couverture);
    refuse(&|u| u.plm.1 = 0x5a40_0000, Refus::Couverture);
    refuse(&|u| u.phm.0 += 0x10_0000, Refus::Couverture);
    refuse(&|u| u.phm.1 -= 0x10_0000, Refus::Couverture);
    refuse(&|u| u.plm.1 |= 0x1000, Refus::Couverture);
    for (bas, haut) in [(0, 0xfffff), (0xffffe, 0xfffff), (0xfffff, 0x1f_ffff_ffff), (0xfffff, 0x2ffff)] {
        let mut b = Banc::nouveau();
        let mut a = b.attendus();
        a[3].masque_bas = bas;
        a[3].masque_haut = haut;
        assert_eq!(relayer(&mut b, &a, &RAM), Err(Etape { unite: 3, refus: Refus::Table }));
    }
    let mut b = Banc::nouveau();
    let a = b.attendus();
    assert!(relayer(&mut b, &a, &[]).is_err());
    assert!(relayer(&mut b, &[], &RAM).is_err());
    // Une entrée à cheval sur 4 Gio exige les deux régions.
    let cheval = [Plage { debut: 0x5a50_0000, fin: 0x1_0010_0000 }];
    assert!(relayer(&mut b, &a, &cheval).is_err());
    assert!(b.ecritures.is_empty());
    b.u.iter_mut().for_each(|u| u.plm.1 = 0xfff0_0000);
    relayer(&mut b, &a, &cheval).unwrap();
}

fn portee(genre: u8, chemin: &[(u8, u8)], bus: u8) -> Vec<u8> {
    let mut v = vec![genre, 6 + 2 * chemin.len() as u8, 0, 0, 0, bus];
    chemin.iter().for_each(|c| v.extend([c.0, c.1]));
    v
}
fn drhd(base: u64, tout: bool, seg: u16, p: &[Vec<u8>]) -> Vec<u8> {
    let corps = p.concat();
    let mut v = vec![0, 0];
    v.extend((16 + corps.len() as u16).to_le_bytes());
    v.extend([tout as u8, 0]);
    v.extend(seg.to_le_bytes());
    v.extend(base.to_le_bytes());
    v.extend(corps);
    v
}
fn rmrr(debut: u64, limite: u64, p: &[Vec<u8>]) -> Vec<u8> {
    let corps = p.concat();
    let mut v = vec![1, 0];
    v.extend((24 + corps.len() as u16).to_le_bytes());
    v.extend([0; 4]);
    v.extend(debut.to_le_bytes());
    v.extend(limite.to_le_bytes());
    v.extend(corps);
    v
}
fn dmar(r: &[Vec<u8>]) -> Vec<u8> {
    let mut t = b"DMAR\0\0\0\0\x01".to_vec();
    t.resize(48, 0);
    t.extend(r.concat());
    let n = t.len() as u32;
    t[4..8].copy_from_slice(&n.to_le_bytes());
    t
}

#[test]
fn table_dmar() {
    let gpu = portee(1, &[(2, 0)], 0);
    let t = dmar(&[
        drhd(0xfed9_0000, false, 0, &[gpu.clone()]),
        drhd(0xfed8_4000, false, 0, &[portee(2, &[(7, 0)], 0)]),
        drhd(0xfed9_1000, true, 0, &[portee(3, &[(30, 7)], 0)]),
        rmrr(0x6000_0000, 0x67ff_ffff, &[gpu.clone()]),
        rmrr(0x5b00_0000, 0x5b0f_ffff, &[portee(1, &[(20, 0)], 0)]),
        rmrr(0x5c00_0000, 0x5c0f_ffff, &[portee(1, &[(7, 0), (0, 0)], 0)]),
        vec![4, 0, 8, 0, 0, 0, 0, 1],
    ]);
    let d = lire_dmar(&t).unwrap();
    assert_eq!(d.unites, [(0xfed9_0000, false), (0xfed8_4000, false), (0xfed9_1000, true)]);
    assert_eq!(d.ecartees, 1);
    assert_eq!(d.ports, [(7 << 3, 1)]);
    assert_eq!(d.reservations, [
        Reservation { unite: 0, rid: 16, plage: Plage { debut: 0x6000_0000, fin: 0x6800_0000 } },
        Reservation { unite: 2, rid: 160, plage: Plage { debut: 0x5b00_0000, fin: 0x5b10_0000 } },
    ]);
    for n in 0..t.len() {
        assert!(lire_dmar(&t[..n]).is_err());
        // Troncature avec longueur recalculée : jamais de panique.
        if n >= 48 {
            let mut c = t[..n].to_vec();
            c[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            let _ = lire_dmar(&c);
        }
    }
    for mauvais in [
        dmar(&[]),
        dmar(&[drhd(0xfed9_0000, false, 0, &[])]),
        dmar(&[drhd(0xfed9_0000, true, 1, &[])]),
        dmar(&[drhd(0xfed9_0010, true, 0, &[])]),
        dmar(&[drhd(0xfed9_0000, false, 0, &[]), drhd(0xfed9_0000, true, 0, &[])]),
        dmar(&[drhd(0xfed9_0000, true, 0, &[]), drhd(0xfed9_1000, true, 0, &[])]),
        dmar(&(0..17).map(|i| drhd(0xfed0_0000 + i * 4096, i == 16, 0, &[])).collect::<Vec<_>>()),
        dmar(&[drhd(0xfed9_0000, true, 0, &[]), rmrr(0, u64::MAX, &[gpu])]),
    ] {
        assert_eq!(lire_dmar(&mauvais), Err(Refus::Table));
    }
}

#[test]
fn table_enumeree() {
    let gpu = portee(1, &[(2, 0)], 0);
    let sans_defaut = dmar(&[
        drhd(0xfed9_0000, false, 0, &[gpu.clone(), portee(1, &[(6, 0)], 0)]),
        rmrr(0x6000_0000, 0x67ff_ffff, &[gpu]),
        rmrr(0x5b00_0000, 0x5b0f_ffff, &[portee(1, &[(20, 0)], 0)]),
    ]);
    assert_eq!(lire_dmar(&sans_defaut), Err(Refus::Table));
    let d = lire_dmar_enumeree(&sans_defaut).unwrap();
    assert_eq!((d.unite(16), d.unite(48), d.unite(160)), (Some(0), Some(0), None));
    // La réservation d'une fonction sans unité n'est jamais ouverte.
    assert_eq!((d.reservations.len(), d.ecartees), (1, 1));
    assert_eq!(lire_dmar_enumeree(&dmar(&[])), Err(Refus::Table));
    let deux = dmar(&[drhd(0xfed9_0000, true, 0, &[]), drhd(0xfed9_1000, true, 0, &[])]);
    assert_eq!(lire_dmar_enumeree(&deux), Err(Refus::Table));
}

struct Pages {
    p: BTreeMap<u64, [u64; 512]>,
    reste: usize,
}
impl Cadres for Pages {
    fn nouveau(&mut self) -> Option<u64> {
        self.reste = self.reste.checked_sub(1)?;
        let pa = 0x10_0000 + self.p.len() as u64 * 4096;
        self.p.insert(pa, [0; 512]);
        Some(pa)
    }
    fn lire(&self, c: u64, i: usize) -> u64 { self.p[&c][i] }
    fn ecrire(&mut self, c: u64, i: usize, v: u64) { self.p.get_mut(&c).unwrap()[i] = v }
}
impl Pages {
    fn traduire(&self, racine: u64, rid: u16, iova: u64) -> Option<u64> {
        let e = self.lire(racine, usize::from(rid >> 8) * 2);
        if e & 1 == 0 { return None }
        let c = self.lire(e & !4095, usize::from(rid & 255) * 2);
        if c & 1 == 0 { return None }
        assert_eq!(self.lire(e & !4095, usize::from(rid & 255) * 2 + 1), 0x102);
        assert_eq!(c & 0xffe, 0);
        let mut t = c & !4095;
        if iova >> 48 != 0 { return None }
        for n in (0..4).rev() {
            let e = self.lire(t, (iova >> (12 + 9 * n)) as usize & 511);
            if e & 3 != 3 { return None }
            if n == 0 || e & 128 != 0 {
                let m = (1u64 << (12 + 9 * n)) - 1;
                return Some(e & !0xfff & !m | iova & m);
            }
            t = e & !4095;
        }
        None
    }
}

#[test]
fn reservation_affichage_seule_et_a_l_identite() {
    let plages = [
        Plage { debut: 0x5b7f_f000, fin: 0x5b80_3000 },
        Plage { debut: 0x6000_0000, fin: 0x6400_1000 },
    ];
    for cap in [CAPS[0].1, CAPS[0].1 & !(1 << 34)] {
        let mut p = Pages { p: BTreeMap::new(), reste: 600 };
        let racine = p.nouveau().unwrap();
        ouvrir(&mut p, racine, cap, 16, &plages, &RAM).unwrap();
        for pl in plages {
            for a in (pl.debut..pl.fin).step_by(4096) {
                assert_eq!(p.traduire(racine, 16, a), Some(a));
                assert_eq!(p.traduire(racine, 17, a), None);
                assert_eq!(p.traduire(racine, 0x110, a), None);
            }
            for a in [pl.debut - 1, pl.fin] { assert_eq!(p.traduire(racine, 16, a), None) }
        }
        for r in RAM {
            for a in (r.debut..r.fin).step_by(0x37_1000) { assert_eq!(p.traduire(racine, 16, a), None) }
        }
        // Même fonction ouverte deux fois : refusé.
        assert_eq!(ouvrir(&mut p, racine, cap, 16, &plages, &RAM), Err(Refus::Reservation));
    }
    let mut p = Pages { p: BTreeMap::new(), reste: 600 };
    let racine = p.nouveau().unwrap();
    for m in [
        Plage { debut: 0x5a5f_e000, fin: 0x5a60_0000 },
        Plage { debut: 0x5b00_0800, fin: 0x5b10_0000 },
        Plage { debut: 0x5b00_0000, fin: 0x5b00_0000 },
        Plage { debut: 0xfec0_0000, fin: 0xfee0_1000 },
        Plage { debut: 5 << 32, fin: 7 << 32 },
        Plage { debut: 1 << 47, fin: (1 << 48) + 4096 },
    ] {
        assert_eq!(ouvrir(&mut p, racine, CAPS[0].1, 16, &[m], &RAM), Err(Refus::Reservation), "{m:x?}");
    }
    assert_eq!(ouvrir(&mut p, racine, CAPS[0].1 & !(1 << 10), 16, &plages, &RAM), Err(Refus::Capacite));
    p.reste = 3;
    assert_eq!(ouvrir(&mut p, racine, CAPS[0].1, 16, &plages, &RAM), Err(Refus::Memoire));
    // Échec avant publication du contexte : la racine reste en refus total.
    assert_eq!(p.traduire(racine, 16, 0x6000_0000), None);
}

/// Traduction d'un accès en lecture ou en écriture, domaine de l'envoi.
fn acces(p: &Pages, racine: u64, rid: u16, iova: u64, ecrit: bool) -> Option<u64> {
    let e = p.lire(racine, usize::from(rid >> 8) * 2);
    let c = if e & 1 != 0 { p.lire(e & !4095, usize::from(rid & 255) * 2) } else { 0 };
    if c & 1 == 0 || iova >> 48 != 0 { return None }
    assert_eq!(p.lire(e & !4095, usize::from(rid & 255) * 2 + 1), 0x202);
    let mut t = c & !4095;
    for n in (0..4).rev() {
        let e = p.lire(t, (iova >> (12 + 9 * n)) as usize & 511);
        if e & if ecrit { 2 } else { 1 } == 0 { return None }
        assert_eq!(e & 128, 0);
        t = e & !4095;
    }
    Some(t | iova & 4095)
}

#[test]
fn deux_pages_accordees_puis_retirees() {
    const CARTE: u16 = 0xfe;
    let cap = CAPS[3].1;
    let occupes: Vec<Plage> = RAM.into_iter().chain([
        // Écran du Dynabook : bases hautes, tailles inconnues.
        Plage { debut: 0x40_0000_0000, fin: fin_naturelle(0x40_0000_0000) },
        Plage { debut: 0x60_0000_0000, fin: fin_naturelle(0x60_0000_0000) },
    ]).collect();
    let b = adresse_vide(cap, &occupes).unwrap();
    assert_eq!(b, 0x20_0000_0000);
    let voulu = [
        Accord { adresse: b + 0x5000, page: 0x7000_1000, droits: LECTURE | ECRITURE },
        Accord { adresse: b + 0x7000, page: 0x7000_9000, droits: LECTURE },
        Accord { adresse: b + 0x9000, page: 0x7000_b000, droits: ECRITURE },
    ];
    let mut p = Pages { p: BTreeMap::new(), reste: 60 };
    let racine = p.nouveau().unwrap();
    // Une autre fonction du même bus existe déjà : elle ne doit pas changer.
    ouvrir(&mut p, racine, cap, 16, &[Plage { debut: 0x6000_0000, fin: 0x6000_2000 }], &RAM).unwrap();
    let ctx = accorder(&mut p, racine, cap, CARTE, &voulu, &occupes).unwrap();
    for (a, l, e) in [
        (b + 0x5010, Some(0x7000_1010), Some(0x7000_1010)), (b + 0x7004, Some(0x7000_9004), None),
        (b + 0x9008, None, Some(0x7000_b008)), (b + 0xa000, None, None),
        (b + 0x4fff, None, None), (b + 0x6000, None, None), (b + 0x8000, None, None), (b, None, None),
        (0x7000_1000, None, None), (0x7000_9000, None, None), (0xfee0_0000, None, None), (0, None, None),
    ] {
        assert_eq!((acces(&p, racine, CARTE, a, false), acces(&p, racine, CARTE, a, true)), (l, e), "{a:x}");
        for autre in [0xf8, 0xfb, 0xfc, 0xfd, 0xe8, 0x1fe] { assert_eq!(acces(&p, racine, autre, a, false), None); }
    }
    for r in RAM {
        for a in (r.debut..r.fin).step_by(0x137_1000) { assert_eq!(acces(&p, racine, CARTE, a, false), None) }
    }
    assert_eq!(accorder(&mut p, racine, cap, CARTE, &voulu, &occupes), Err(Refus::Reservation));
    retirer(&mut p, ctx, CARTE);
    for a in voulu { for e in [false, true] { assert_eq!(acces(&p, racine, CARTE, a.adresse, e), None) } }
    assert_eq!(p.traduire(racine, 16, 0x6000_1000), Some(0x6000_1000));
}

#[test]
fn accords_refuses() {
    let cap = CAPS[3].1;
    let b = 0x20_0000_0000;
    let bon = Accord { adresse: b, page: 0x7000_1000, droits: LECTURE | ECRITURE };
    let essai = |cap, v: &[Accord], o: &[Plage], reste| {
        let mut p = Pages { p: BTreeMap::new(), reste };
        let racine = p.nouveau().unwrap();
        let r = accorder(&mut p, racine, cap, 0xfe, v, o);
        // Tout refus laisse la carte sans aucun droit.
        if r.is_err() { assert_eq!(acces(&p, racine, 0xfe, b, false), None) }
        r.map(|_| ())
    };
    assert_eq!(essai(cap, &[bon], &RAM, 60), Ok(()));
    for m in [
        Accord { adresse: b + 1, ..bon }, Accord { page: 0x7000_1008, ..bon }, Accord { page: 0, ..bon }, Accord { droits: 0, ..bon }, Accord { droits: 7, ..bon },
        Accord { adresse: 0x7000_1000, ..bon }, Accord { adresse: b + ETENDUE, ..bon }, Accord { adresse: b - 4096, ..bon },
    ] { assert_eq!(essai(cap, &[m], &RAM, 60), Err(Refus::Reservation), "{m:x?}"); }
    assert_eq!(essai(cap, &[bon, Accord { page: 0x7000_2000, ..bon }], &RAM, 60), Err(Refus::Reservation));
    assert_eq!(essai(cap, &[bon, Accord { adresse: b + 4096, ..bon }], &RAM, 60), Err(Refus::Reservation));
    assert_eq!(essai(cap & !(1 << 10), &[bon], &RAM, 60), Err(Refus::Capacite));
    assert_eq!(essai(cap | 1 << 4, &[bon], &RAM, 60), Err(Refus::Capacite));
    for reste in 1..6 { assert_eq!(essai(cap, &[bon], &RAM, reste), Err(Refus::Memoire)); }
    // L'adresse prévue est occupée : une autre étendue est choisie, donc refus ici.
    let o = [Plage { debut: b + 0x1000, fin: b + 0x2000 }];
    assert_eq!(adresse_vide(cap, &o), Some(0x10_0000_0000));
    assert_eq!(essai(cap, &[bon], &o, 60), Err(Refus::Reservation));
    // Tout est occupé, ou l'unité ne traduit pas si haut.
    assert_eq!(adresse_vide(cap, &[Plage { debut: 0, fin: 1 << 39 }]), None);
    assert_eq!(adresse_vide(cap & !(63 << 16) | 35 << 16, &[]), Some(0x8_0000_0000));
    assert_eq!((fin_naturelle(0x603d00_0000), fin_naturelle(1 << 63)), (0x603e00_0000, u64::MAX));
}
