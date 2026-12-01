use super::*;

const GROUP: Group = Group { unit: 2, group: 7 };
const PID: u64 = 9;
const BOOT: [u8; 16] = [3; 16];

#[test]
fn deux_contextes_legacy_avec_largeurs_distinctes() {
    use tables::{Contexte, Erreur, Feuille, Registres, Table, verifier};
    let mut pages = [[0u8; 4096]; 9];
    let pa = |i: usize| (1 + i as u64) * 4096;
    let mut inscrire = |p: usize, i: usize, v: u64| {
        pages[p][8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    };
    inscrire(0, 0, pa(1) | 1);
    for (rid, did, aw, first) in [(7, 1, 1, 2), (9, 2, 2, 5)] {
        inscrire(1, rid * 2, pa(first) | 1);
        inscrire(1, rid * 2 + 1, did << 8 | aw);
    }
    for (p, index) in [(2, 0), (3, 0), (5, 1), (6, 0), (7, 0)] {
        inscrire(p, index, pa(p + 1) | 3);
    }
    inscrire(4, 0, 0x90001);
    inscrire(8, 0, 0xa0002);
    let tables: Vec<_> = pages.iter().enumerate().map(|(i, copie)| Table { cadre: pa(i), copie }).collect();
    let contextes = [Contexte { rid: 7, did: 1 }, Contexte { rid: 9, did: 2 }];
    let mut feuilles = [Feuille { did: 1, iova: 0, cadre: 0x90000, droits: 1 },
                        Feuille { did: 2, iova: 1 << 39, cadre: 0xa0000, droits: 2 }];
    let regs = |cap| Registres { version: 16, cap, gsts: 0xc0000000, racine: pa(0), bits_physiques: 48 };
    let cap = (47 << 16) | (3 << 9);
    assert_eq!(verifier(regs(cap), &tables, &contextes, &feuilles), Ok(()));
    for bit in [9, 10] {
        assert_eq!(verifier(regs(cap ^ (1 << bit)), &tables, &contextes, &feuilles), Err(Erreur::Mode));
    }
    assert_eq!(verifier(regs((38 << 16) | (3 << 9)), &tables, &contextes, &feuilles), Err(Erreur::Permission));
    feuilles[1].droits = 3;
    assert_eq!(verifier(regs(cap), &tables, &contextes, &feuilles), Err(Erreur::Permission));
}

#[test]
fn plan_prive_39_bits_cadres_discontinus_et_reserve_insuffisante() {
    use tables::{Erreur, Feuille, construire_traductions};
    let cap = (38 << 16) | (1 << 9);
    let cadres = [0x8000, 0x3000, 0xb000];
    let a = Feuille { iova: 0x4000, did: 2, droits: 1, cadre: 0x12000 };
    let b = Feuille { iova: 0x5000, droits: 2, cadre: 0x10000, ..a };
    let construire = |pool: &[u64], feuilles: &[Feuille]| {
        construire_traductions(cap, 39, 1, 2, pool, feuilles)
    };
    let plan = construire(&cadres, &[a, b]).unwrap();
    assert_eq!(plan.len(), 3 * 512);
    assert_eq!((plan[0], plan[512], plan[1028], plan[1029]), (0x3003, 0xb003, 0x12001, 0x10002));
    assert_eq!(plan.iter().filter(|v| **v != 0).count(), 4);
    assert_eq!(construire(&cadres[..2], &[a]).err(), Some(Erreur::Memoire));
    assert_eq!(construire(&[0x8000, 0x3000, 0x8000], &[a]).err(), Some(Erreur::Provenance));
    for faux in [Feuille { did: 1, ..b }, Feuille { iova: a.iova, ..b }, Feuille { cadre: a.cadre, ..b },
                 Feuille { cadre: cadres[2], ..b }, Feuille { droits: 4, ..b }, Feuille { iova: 1 << 39, ..b }] {
        assert_eq!(construire(&cadres, &[a, faux]).err(), Some(Erreur::Permission));
    }
}
const PAGE: Page = Page {
    frame: 0x1000,
    iova: 0x8000,
    direction: Direction::ReadByDevice,
};

#[derive(Default)]
struct Model {
    events: Vec<&'static str>,
    blocked: Option<&'static str>,
    pins: usize,
    reponse: Option<Confirmation>,
    translated: bool,
    executing: bool,
    denied_source: bool,
}
impl Model {
    fn event(&mut self, tag: &'static str) -> Result<()> {
        self.events.push(tag);
        if self.blocked == Some(tag) {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }
}
impl Unit for Model {
    fn permits_group(&self, group: Group, pid: u64) -> bool {
        group == GROUP && pid == PID && !self.denied_source
    }
    fn attach_closed(&mut self, _: Token) -> Result<()> {
        assert!(!self.executing && !self.translated);
        self.event("attach")
    }
    fn pin(&mut self, token: Token, page: Page) -> Result<()> {
        if (token.owner, page.frame, page.direction) != (PID, PAGE.frame, PAGE.direction) {
            return Err(Error::Denied);
        }
        self.event("pin")?;
        self.pins += 1;
        Ok(())
    }
    fn configure_page(&mut self, _: Token, _: Page) -> Result<()> {
        assert!(self.pins > 0);
        self.translated = true;
        self.event("map")
    }
    fn verifier_preparation(&self, token: Token, pages: &[Option<Page>]) -> Result<Preparation> {
        if self.blocked == Some("relecture")
            || token.owner != PID
            || pages != [Some(PAGE)]
            || !self.translated
        {
            return Err(Error::Denied);
        }
        let base = 0x10000;
        let mut raw = [[0u8; 4096]; 6];
        let put = |p: &mut [u8; 4096], i: usize, v: u64| {
            p[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes())
        };
        put(&mut raw[0], 0, base + 4096 | 1);
        put(&mut raw[1], 14, base + 8192 | 1);
        put(&mut raw[1], 15, 0x102);
        for i in 2..5 {
            put(&mut raw[i], 0, base + (i as u64 + 1) * 4096 | 3);
        }
        put(&mut raw[5], 8, PAGE.frame | 1);
        let mem: Vec<_> = raw
            .iter()
            .enumerate()
            .map(|(i, copie)| tables::Table {
                cadre: base + 4096 * i as u64,
                copie,
            })
            .collect();
        let route = interruptions::Route {
            index: 1,
            rid: 7,
            destination: 0,
            vecteur: 0x56,
        };
        let mut irte = [0; 32];
        irte[16..24].copy_from_slice(&0x560001u64.to_le_bytes());
        irte[24..32].copy_from_slice(&0x40007u64.to_le_bytes());
        if self.blocked == Some("sid-irq") {
            irte[24] ^= 1;
        }
        let cadre_irq = if self.blocked == Some("irq-dans-dma") {
            PAGE.frame
        } else {
            0x2000
        };
        let titulaire = if self.blocked == Some("attribution-perimee") {
            Token {
                epoch: token.epoch - 1,
                ..token
            }
        } else {
            token
        };
        verifier_preparation_vtd(
            token,
            pages,
            AttributionVtd {
                mode_irq: interruptions::ModeDestination::Apic32,
                titulaire,
                rid: 7,
                did: 1,
                fsts: match self.blocked {
                    Some("faute-absente") => None,
                    Some("faute-dma") => Some((2, 2)),
                    Some("debordement-fautes") => Some((1, 1)),
                    Some("faute-queue") => Some((16, 16)),
                    Some("faute-effacee") => Some((2, 0)),
                    _ => Some((0, 0)),
                },
                interruptions: interruptions::TableIrq {
                    gsts: 0xc3000000,
                    irta: cadre_irq | 0x800,
                    cadre: cadre_irq,
                    octets: &irte,
                    routes: &[route],
                },
            },
            tables::Registres {
                version: 16,
                cap: (47 << 16) | (1 << 10),
                gsts: 0xc3000000,
                racine: base,
                bits_physiques: 48,
            },
            &mem,
            &[tables::Contexte { rid: 7, did: 1 }],
            &[tables::Feuille {
                did: 1,
                iova: PAGE.iova,
                cadre: PAGE.frame,
                droits: 1,
            }],
        )
    }
    fn publish_and_open(&mut self, _: Token) -> Result<()> {
        assert!(self.translated && self.pins > 0);
        self.event("sync")?;
        self.executing = true;
        self.event("open")
    }
    fn confirmer_retrait(&mut self, token: Token, etape: Retrait) -> Result<Confirmation> {
        match etape {
            Retrait::Drainage => {
                self.event("drain")?;
                self.executing = false;
            }
            Retrait::Interruptions => {
                self.event("irq")?;
            }
            Retrait::Traductions => {
                self.event("invalidate")?;
                self.event("confirm")?;
                self.translated = false;
            }
        }
        Ok(self.reponse.unwrap_or(Confirmation { token, etape }))
    }
    fn unpin(&mut self, _: Token, _: Page) {
        assert!(!self.executing && !self.translated);
        self.events.push("unpin");
        self.pins -= 1;
    }
}

#[test]
fn dma_physique_ferme_et_aucun_effet_sans_isolation() {
    assert_eq!(physical_domain(GROUP, PID), Err(Error::Denied));
    let mut d = Domain::<_, 1>::new(
        GROUP,
        Model {
            denied_source: true,
            ..Default::default()
        },
        BOOT,
        1,
    );
    assert_eq!(d.attach(PID), Err(Error::Denied));
    assert!(d.unit.events.is_empty());
}

#[test]
fn droits_sens_quotas_et_proprietaire() {
    let mut d = Domain::<_, 1>::new(GROUP, Model::default(), BOOT, 1);
    let t = d.attach(PID).unwrap();
    assert_eq!(d.publish(PID, t), Err(Error::Denied));
    assert_eq!(d.map(PID + 1, t, PAGE), Err(Error::Denied));
    for bad in [Page { frame: 1, ..PAGE }, Page { iova: 0, ..PAGE }] {
        assert_eq!(d.map(PID, t, bad), Err(Error::Geometry));
    }
    for bad in [
        Page {
            frame: 0xa000,
            ..PAGE
        },
        Page {
            direction: Direction::WrittenByDevice,
            ..PAGE
        },
    ] {
        assert_eq!(d.map(PID, t, bad), Err(Error::Denied));
    }
    assert_eq!(d.unit.events, ["attach"]);
    d.map(PID, t, PAGE).unwrap();
    assert_eq!(d.map(PID, t, PAGE), Err(Error::Busy));
    assert_eq!(
        d.map(
            PID,
            t,
            Page {
                frame: 0x9000,
                iova: 0xa000,
                ..PAGE
            }
        ),
        Err(Error::Exhausted)
    );
    d.publish(PID, t).unwrap();
    assert_eq!(d.map(PID, t, PAGE), Err(Error::Denied));
    assert!(d.unit.executing);
    d.revoke(PID, t).unwrap();
    assert_eq!(
        d.unit.events,
        [
            "attach",
            "pin",
            "map",
            "sync",
            "open",
            "drain",
            "irq",
            "invalidate",
            "confirm",
            "unpin"
        ]
    );
    assert_eq!(d.unit.pins, 0);
}

#[test]
fn faute_partagee_ou_non_observable_interdit_une_nouvelle_publication() {
    for cas in ["faute-absente", "faute-dma", "debordement-fautes", "faute-queue", "faute-effacee"] {
        let mut d = Domain::<_, 1>::new(GROUP, Model::default(), BOOT, 1);
        let t = d.attach(PID).unwrap();
        d.map(PID, t, PAGE).unwrap();
        d.unit.blocked = Some(cas);
        assert_eq!(d.publish(PID, t), Err(Error::Quarantined));
        assert!(!d.unit.executing);
        assert_eq!(d.unit.pins, 1);
        assert_eq!(d.attach(PID), Err(Error::Busy));
    }
}

#[test]
fn pages_retenues_apres_retrait_non_confirme_et_capacite_perimee() {
    for blocked in ["drain", "irq", "invalidate", "confirm"] {
        let mut d = Domain::<_, 1>::new(GROUP, Model::default(), BOOT, 1);
        let t = d.attach(PID).unwrap();
        d.map(PID, t, PAGE).unwrap();
        d.publish(PID, t).unwrap();
        d.unit.blocked = Some(blocked);
        assert_eq!(d.revoke(PID, t), Err(Error::Quarantined));
        assert_eq!(d.attach(PID), Err(Error::Busy));
        assert_eq!(d.map(PID, t, PAGE), Err(Error::Denied));
        assert_eq!(d.unit.pins, 1);
        assert!(!d.unit.events.contains(&"unpin"));
        d.unit.blocked = None;
        d.retire().unwrap();
        let new = d.attach(PID).unwrap();
        assert_ne!(t, new);
        assert_eq!(d.revoke(PID, t), Err(Error::Denied));
        assert_eq!(d.unit.pins, 0);
    }
}

#[test]
fn mapping_et_publication_partiels_conservent_les_cadres() {
    for blocked in [
        "attach",
        "map",
        "relecture",
        "sid-irq",
        "irq-dans-dma",
        "attribution-perimee",
        "sync",
        "open",
    ] {
        let mut d = Domain::<_, 1>::new(
            GROUP,
            Model {
                blocked: Some(blocked),
                ..Default::default()
            },
            BOOT,
            1,
        );
        let result = d
            .attach(PID)
            .and_then(|t| d.map(PID, t, PAGE).and_then(|_| d.publish(PID, t)));
        assert_eq!(result, Err(Error::Quarantined));
        assert_eq!(d.unit.pins, usize::from(blocked != "attach"));
        assert_eq!(d.attach(PID), Err(Error::Busy));
        d.unit.blocked = None;
        d.retire().unwrap();
        assert_eq!(d.unit.pins, 0);
    }
}

#[test]
fn recus_hors_instance_ou_hors_etape_conservent_tous_les_cadres() {
    let mut d = Domain::<_, 1>::new(GROUP, Model::default(), BOOT, 1);
    let t = d.attach(PID).unwrap();
    d.map(PID, t, PAGE).unwrap();
    d.publish(PID, t).unwrap();
    for (token, etape) in [
        (
            Token {
                demarrage: [1; 16],
                ..t
            },
            Retrait::Drainage,
        ),
        (
            Token {
                incarnation: 2,
                ..t
            },
            Retrait::Drainage,
        ),
        (Token { epoch: 0, ..t }, Retrait::Drainage),
        (
            Token {
                owner: PID + 1,
                ..t
            },
            Retrait::Drainage,
        ),
        (
            Token {
                group: Group {
                    unit: GROUP.unit,
                    group: GROUP.group + 1,
                },
                ..t
            },
            Retrait::Drainage,
        ),
        (t, Retrait::Traductions),
    ] {
        d.unit.reponse = Some(Confirmation { token, etape });
        assert_eq!(d.revoke(PID, t), Err(Error::Quarantined));
        assert_eq!(d.unit.pins, 1);
        assert!(!d.unit.events.contains(&"unpin"));
    }
    d.unit.reponse = None;
    d.retire().unwrap();
    assert_eq!(d.unit.pins, 0);
}

#[test]
fn drhd_exige_une_page_mmio_uc_unique_et_lisible() {
    use super::lecture::page_mmio_efi;
    let mut descriptor = [0u8; 48];
    descriptor[..4].copy_from_slice(&11u32.to_le_bytes());
    descriptor[8..16].copy_from_slice(&0xfed90000u64.to_le_bytes());
    descriptor[24..32].copy_from_slice(&1u64.to_le_bytes());
    descriptor[32..40].copy_from_slice(&1u64.to_le_bytes());
    let ok = |d: &[u8]| page_mmio_efi(d, 48, 0xfed90000, &[0xfed90000]).is_ok();
    assert!(ok(&descriptor));
    assert!(!ok(&descriptor.repeat(2)));
    assert!(!ok(&descriptor[..47]));
    for (offset, value) in [(0, 7u64), (24, 2), (24, u64::MAX), (32, 0x2001), (32, 8)] {
        let mut d = descriptor;
        d[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        assert!(!ok(&d));
    }
}

#[test]
fn routes_exigent_mode_source_vecteur_et_destination_exacts() {
    use super::interruptions::{ModeDestination, Route, TableIrq};
    for (mode, shift) in [(ModeDestination::Apic8, 40), (ModeDestination::Apic32, 32)] {
        let mut image = [0u8; 32];
        let route = Route {
            index: 1,
            rid: 0x28,
            destination: 0x32,
            vecteur: 0x54,
        };
        image[16..24].copy_from_slice(&((0x32u64 << shift) | (0x54 << 16) | 1).to_le_bytes());
        image[24..32].copy_from_slice(&(0x40028u64).to_le_bytes());
        let check = |bytes: &[u8], routes: &[Route], m| {
            TableIrq {
                gsts: 0x03000000,
                irta: 0x1000
                    | if mode == ModeDestination::Apic32 {
                        2048
                    } else {
                        0
                    },
                cadre: 0x1000,
                octets: bytes,
                routes,
            }
            .verifier_mode(48, m)
        };
        assert!(check(&image, &[route], mode));
        assert!(!check(&image, &[route, route], mode));
        assert!(!check(&image, &[Route { rid: 0x29, ..route }], mode));
        assert!(!check(
            &image,
            &[Route {
                destination: 0x100,
                ..route
            }],
            mode
        ));
        assert!(!check(
            &image,
            &[Route {
                vecteur: 0x55,
                ..route
            }],
            mode
        ));
        image[24 + 2] ^= 4;
        assert!(!check(&image, &[route], mode));
    }
}

#[test]
fn purge_iec_refuse_les_changements_et_attend_la_completion_effective() {
    use super::iec::{File, invalider};
    #[repr(align(4096))]
    struct PageTest([u64; 512]);
    let mut regs = PageTest([0; 512]);
    let mut queue = PageTest([0; 512]);
    let mut statut = 7u32;
    regs.0[3] = 0x07000000u64 << 32;
    regs.0[0x90 / 8] = 0x201000;
    regs.0[0xb8 / 8] = 0x200003;
    let mut f = File {
        registres: regs.0.as_mut_ptr() as usize,
        queue_va: queue.0.as_mut_ptr() as usize,
        queue_pa: 0x201000,
        irta: 0x200003,
        wait_va: (&mut statut as *mut u32) as usize,
        wait_pa: 0x202000,
    };
    let tenter = |f: &File, n| unsafe { invalider(f, 5, n, || true) };
    assert!(!tenter(&f, 0));
    f.wait_pa = 0x200010;
    assert!(!tenter(&f, 1));
    f.wait_pa = 0x202000;
    regs.0[0x80 / 8] = 16;
    assert!(!tenter(&f, 1));
    regs.0[0x80 / 8] = 0;
    regs.0[0x30 / 8] = 2u64 << 32;
    assert!(!tenter(&f, 1));
    regs.0[0x30 / 8] = 0;
    assert_eq!(queue.0[..4], [0; 4]);
    assert_eq!(statut, 7);
    assert!(!tenter(&f, 9));
    assert_eq!(statut, 0);
    assert_eq!(regs.0[0x88 / 8], 32);
    assert_eq!(
        queue.0[..4],
        [5u64 << 32 | 0x14, 0, 9u64 << 32 | 0x25, 0x202000]
    );
    assert!(!tenter(&f, 10));
}
