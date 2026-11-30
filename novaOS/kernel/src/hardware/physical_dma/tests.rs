use super::*;

const GROUP: Group = Group { unit: 2, group: 7 };
const PID: u64 = 9;
const BOOT: [u8; 16] = [3; 16];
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
                titulaire,
                rid: 7,
                did: 1,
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
