// SPDX-License-Identifier: MIT
use super::*;

fn acs_pont(off: usize) -> Option<u32> {
    Some(match off {
        0 => 0x12341234,
        4 => 1 << 20,
        8 => 0x06040000,
        12 => 1 << 16,
        0x18 => 0x040400,
        0x34 => 0x40,
        0x40 => 0x00420010,
        0x68 => 0,
        0x100 => 0x1000d,
        0x104 => 0x001f001f,
        _ => return None,
    })
}

#[test]
fn hpet_borne_au_groupe_alias_et_controles_acs_du_chemin() {
    let fs = fonctions();
    let mut t = table(&[record(0, 1, 9, U2, None, &scope(4, 0, &[[12, 0]]))]);
    t[37] = 1;
    checksum(&mut t);
    assert_eq!(Inventaire::decouvrir(&[&t], &fs).err(), Some(Refus::Ambigu));
    let g = Inventaire::decouvrir_groupes(&[&t], &fs).unwrap();
    assert_eq!(g.groupe_dma(NIC, false), Ok((U2, 48, vec![NIC.rid])));
    assert_eq!(g.groupe_dma(SATA, false), Err(Refus::Ambigu));
    assert_eq!(g.groupe_dma(USB, false), Err(Refus::Portee));
    let pont = || PontIsole::lire(PONT, acs_pont).unwrap();
    assert_eq!(
        g.groupe_avec_ponts(USB, false, &[pont()]),
        Ok((U2, 48, vec![USB.rid, ALIAS.rid]))
    );
    assert_eq!(
        g.groupe_avec_ponts(USB, false, &[pont(), pont()]),
        Err(Refus::Portee)
    );
    assert_eq!(
        g.groupe_avec_ponts(ALIAS, false, &[pont()]),
        Err(Refus::Alias)
    );
    assert_eq!(g.racine_neuve_possible(USB), Err(Refus::Portee));
    let mut alias = fs.clone();
    alias[4].titulaire = Some(NIC);
    let g = Inventaire::decouvrir_groupes(&[&t], &alias).unwrap();
    assert_eq!(g.groupe_dma(NIC, false), Err(Refus::Ambigu));
}

#[test]
fn preuve_acs_absente_perimee_ou_non_isolante_refusee() {
    for (offset, valeur) in [
        (0x104, 0x0000001f), // Capacités du pont présentes, contrôles désactivés.
        (0x104, 0x000f001f),
        (0x104, 0x005f005f),
        (0x68, 32),
        (0x34, 0x41),
        (0x100, 0x1001000d),
        (0x18, 0x030400),
    ] {
        assert!(
            PontIsole::lire(PONT, |off| if off == offset {
                Some(valeur)
            } else {
                acs_pont(off)
            })
            .is_err()
        );
    }
    let mut tours = 0;
    assert_eq!(
        PontIsole::lire(PONT, |off| {
            if off == 4 {
                tours += 1;
            }
            if off == 0x18 && tours == 2 {
                Some(0x050400)
            } else {
                acs_pont(off)
            }
        }),
        Err(Refus::Continuite)
    );
}

#[test]
fn pci_conventionnel_refuse_capacites_inconnues_cycles_et_pcie() {
    let cap = |id, lien| {
        configuration_pci_conventionnelle(|off| match off {
            6 => 16,
            0x34 => 0x40,
            0x40 => id,
            0x41 => lien,
            0x50 => 0x11,
            _ => 0,
        })
    };
    assert!(cap(9, 0x50));
    for (id, lien) in [(0x10, 0), (7, 0), (0xff, 0), (9, 0x40), (1, 0x43)] {
        assert!(!cap(id, lien));
    }
}

#[test]
fn fenetre_subordonnee_ne_remplace_pas_le_pont_manquant() {
    let mut fs = fonctions();
    fs[0].pont = Some((3, 4));
    let mut t = table(&[defaut()]);
    t[37] = 1;
    checksum(&mut t);
    assert_eq!(
        Inventaire::decouvrir_groupes(&[&t], &fs).err(),
        Some(Refus::Portee)
    );
}

#[test]
fn perimetre_commun_independant_de_l_ordre_mais_pas_des_voisins() {
    let mut t = table(&[defaut()]);
    t[37] = 1;
    checksum(&mut t);
    let calcul = |fs: &[Fonction]| {
        Inventaire::decouvrir_groupes(&[&t], fs)
            .unwrap()
            .perimetre_froid(NIC)
            .unwrap()
    };
    let mut fs = vec![pci(NIC, 0x020000), pci(SATA, 0x010000)];
    let p = calcul(&fs);
    fs.reverse();
    assert_eq!(p, calcul(&fs));
    fs[0].classe = 0x020000;
    assert_ne!(p, calcul(&fs));
    fs[0].titulaire = Some(NIC);
    assert_ne!(p, calcul(&fs));
    assert_ne!(p, calcul(&fs[1..]));
}

#[test]
fn racine_partagee_lie_aussi_irq_et_reservations_du_voisin() {
    let fs = [pci(NIC, 0x020000), pci(SATA, 0x010000)];
    let lire = |records: &[Vec<u8>]| {
        let mut t = table(records);
        t[37] = 1;
        checksum(&mut t);
        Inventaire::decouvrir_groupes(&[&t], &fs)
            .unwrap()
            .perimetre_froid(NIC)
    };
    let simple = lire(&[defaut()]).unwrap();
    let avec_irq = lire(&[record(0, 1, 9, U2, None, &scope(4, 0, &[[12, 0]]))]).unwrap();
    assert_ne!(simple, avec_irq);
    assert_eq!(
        lire(&[
            defaut(),
            record(1, 0, 9, Z, Some(Z + 4095), &scope(1, 0, &[[12, 0]]))
        ]),
        Err(Refus::Reservation)
    );
}

#[test]
fn pch_ne_confond_pas_cap_et_controle() {
    let lire = |ctl, entete| {
        PontIsole::lire(PONT, |o| match o {
            0 => Some(0xa1108086),
            0x100 => Some(0x14010003),
            0x140 => Some(entete),
            0x144 => Some(31),
            0x148 => Some(ctl),
            _ => acs_pont(o),
        })
    };
    assert!(lire(31, 0x1000d).is_ok());
    assert_eq!(lire(0, 0x1000d), Err(Refus::Permission));
    assert_eq!(lire(15, 0x1000d), Err(Refus::Permission));
    assert_eq!(lire(31, 0x1481000d), Err(Refus::Portee));
}

mod partage {
    use super::*;
    use crate::remise_plateforme::{
        partage::{self as p, Passage::*},
        *,
    };
    use core::cell::Cell;
    struct Banc<'a> {
        voisin: p::Patrimoine<'a>,
        b: p::Bail,
        lot: &'a [Mapping],
        j: Vec<p::Intervalle>,
        borne: Cell<usize>,
        perdre_fenetres: Option<usize>,
        perdre_commutation: Option<usize>,
        figer: Option<usize>,
        sid: Vec<u16>,
        etapes: usize,
        reserve: bool,
        isole: bool,
        perte: Option<usize>,
        incident: &'a Cell<bool>,
    }
    impl Plateforme for Banc<'_> {
        fn constater(&self) -> Option<Vue<'_>> {
            Some(self.voisin.vue)
        }
        fn reserver_ferme(&mut self, v: Vue<'_>) -> Reservation {
            if v != self.voisin.vue || self.reserve {
                return Reservation::Refus;
            }
            self.reserve = true;
            Reservation::Gelee
        }
        fn achever(&mut self, etape: Etape, numero: u64) -> Option<Accuse<'_>> {
            assert!(self.reserve);
            assert_eq!(ORDRE[self.etapes], etape);
            self.etapes += 1;
            let n = self.sid.len() - usize::from(self.perte == Some(self.etapes));
            Some(Accuse {
                vue: self.voisin.vue,
                etape,
                numero,
                termines: &self.sid[..n],
            })
        }
        fn sceller_ferme(&mut self, v: Vue<'_>) -> bool {
            v == self.voisin.vue && self.etapes == 11
        }
    }
    impl p::Surveillance for Banc<'_> {
        fn observer(&self) -> Option<p::Observation<'_>> {
            let n = self.borne.get();
            if self.figer != Some(n) {
                self.borne.set(n + 1)
            }
            Some(p::Observation {
                patrimoine: if self.perdre_commutation == Some(n) {
                    p::Patrimoine {
                        commutation_ram: None,
                        ..self.voisin
                    }
                } else if self.perdre_fenetres == Some(n) {
                    p::Patrimoine {
                        decodages: &[],
                        ..self.voisin
                    }
                } else {
                    self.voisin
                },
                bail: self.b,
                lot: self.lot,
                intervalles: self.j.get(..n)?,
                maintenant: n as u64,
                incident: self.incident.get().then_some(2),
            })
        }
        fn isoler(&mut self, l: Liaison) {
            assert!(self.reserve && !self.isole);
            assert_eq!(l, self.voisin.vue.lien);
            self.isole = true
        }
    }
    #[test]
    fn bases_et_attributions_independantes() {
        let reg = |mots| p::RegistresBar { adresse: NIC, mots };
        let regs = reg(&[0x8004, 0, 1, 0x100c, 64, 0]);
        assert_eq!(
            regs.bases().unwrap(),
            [Some(0x8000), None, None, Some(0x4000001000), None, None]
        );
        for r in [
            reg(&[4, 0]),
            reg(&[0, 4]),
            reg(&[6, 0]),
            reg(&[0x8000, 0x8000]),
            reg(&[u32::MAX, 0]),
        ] {
            assert!(r.bases().is_err());
        }
        let fs = [pci(NIC, 0x020000)];
        let bar = page(0x8000);
        let zones = [bar, page(0x4000001000)].map(|pci| p::Fenetre {
            cpu: pci.debut,
            pci,
        });
        let x = p::Exclusions::verifier(&zones, 48, bar).unwrap();
        let [a, b] = zones.map(|z| p::AffectationBar {
            adresse: NIC,
            pci: z.pci,
        });
        let verifier = |liste: &[p::AffectationBar]| x.confronter(&fs, &[regs], liste, NIC, bar);
        assert!(verifier(&[a, b]).is_ok());
        for v in [
            [b, a],
            [a, a],
            [a, p::AffectationBar { adresse: USB, ..b }],
            [
                a,
                p::AffectationBar {
                    pci: page(0x9000),
                    ..b
                },
            ],
            [
                p::AffectationBar {
                    pci: Plage {
                        debut: bar.debut,
                        octets: 2048,
                    },
                    ..a
                },
                b,
            ],
        ] {
            assert!(verifier(&v).is_err());
        }
        assert!(verifier(&[a]).is_err());
        assert!(
            x.confronter(&fs, &[reg(&[0x8000, 0, 0, 0, 0, 0])], &[a, b], NIC, bar)
                .is_err()
        );
        assert!(x.confronter(&fs, &[], &[a, b], NIC, bar).is_err());
    }
    #[test]
    fn unite_conservee_groupe_strict_voisin_rmrr_et_journal() {
        let mut fs = fonctions();
        fs[2].classe = 0x0c0330;
        let mut t = table(&[
            defaut(),
            record(1, 0, 9, Z, Some(Z + 4095), &scope(1, 0, &[[12, 0]])),
        ]);
        t[37] = 1;
        checksum(&mut t);
        let inv = Inventaire::decouvrir_groupes(&[&t], &fs).unwrap();
        assert!(inv.unite_froide_singleton(NIC, false).is_err());
        let ponts = [PontIsole::lire(PONT, acs_pont).unwrap()];
        let l = Liaison {
            boot: [1; 32],
            carte_finale: [2; 32],
            generation: 7,
            titulaire: [3; 32],
            segment: 9,
            unite: U2,
            cible: NIC.rid,
            rtaddr: 0x100000,
            gsts: 0xc7000000,
            perimetre: [4; 32],
        };
        let c = [
            (PONT, PONT, 1),
            (NIC, NIC, 2),
            (SATA, SATA, 3),
            (USB, USB, 4),
            (ALIAS, USB, 4),
        ]
        .map(|(s, a, d)| Consommateur {
            sid: s.rid,
            alias: a.rid,
            domaine: d,
            contrat: [5; 32],
        });
        let v = Vue {
            lien: l,
            consommateurs: &c,
            irq: &[],
            reservations: &[(SATA.rid, page(Z))],
        };
        let m = |did, z| Mapping {
            domaine: domaine(U2, did),
            traduction: Traduction {
                iova: z,
                ram: page(z),
                droits: Droits::LectureEcriture,
            },
        };
        let registres: Vec<_> = fs
            .iter()
            .map(|f| p::RegistresBar {
                adresse: f.adresse,
                mots: if f.adresse == NIC {
                    &[0x700000, 0, 0, 0, 0, 0]
                } else if f.pont.is_some() {
                    &[0; 2]
                } else {
                    &[0; 6]
                },
            })
            .collect();
        let voisin = p::Patrimoine {
            commutation_ram: None,
            registres_bar: &registres,
            barres: &[p::AffectationBar {
                adresse: NIC,
                pci: page(0x700000),
            }],
            vue: v,
            voisins: &[m(3, Z)],
            decodages: &[p::Fenetre {
                pci: page(0x700000),
                cpu: 0x700000,
            }],
            protegees: &[Plage {
                debut: l.rtaddr,
                octets: 16384,
            }],
            routes: &[(SATA.rid, 2, 70)],
            stockage: [6; 32],
            garde: [7; 32],
        };
        let b = p::Bail {
            source: NIC,
            incarnation: 8,
            bar: page(0x700000),
            epoque: 7,
            titulaire: 3,
            demarrage: [1; 16],
            pci: (0x15fc8086, 0x02000020),
            service: [l.rtaddr, 0x101007, 0x102000, 0x103000],
            did: 2,
            index: 3,
            vecteur: 71,
        };
        let incident = Cell::new(false);
        let lot = [m(2, 0x600000)];
        let neuf = || Banc {
            voisin,
            b,
            lot: &lot,
            borne: Cell::new(5),
            perdre_fenetres: None,
            perdre_commutation: None,
            figer: None,
            j: [PremierePage, RepriseEfi, SortieEfi, Recouvrement, Noyau]
                .into_iter()
                .chain(core::iter::repeat_n(Noyau, 96))
                .enumerate()
                .map(|(i, phase)| p::Intervalle {
                    debut: i as u64,
                    fin: i as u64 + 1,
                    phase,
                    carte: l.carte_finale,
                    lien: l,
                    garde: voisin.garde,
                    pieces: core::array::from_fn(|source| {
                        let mut piece = [0; 32];
                        piece[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
                        piece[8] = source as u8;
                        piece
                    }),
                })
                .collect(),
            sid: c.iter().map(|c| c.sid).collect(),
            etapes: 0,
            reserve: false,
            isole: false,
            perte: None,
            incident: &incident,
        };
        // Même remise, autre mécanisme de séparation. Les deux entrées
        // restent disjointes, aucune preuve RAM ne produit de garde Live.
        {
            use crate::trajets::{CommutateurRam, Entree, Flux, Lecture};
            let ports = [Lecture::lire(PONT, pci_ram).unwrap()];
            assert!(PontIsole::lire(PONT, pci_ram).is_err());
            let lignes = c.map(|x| Entree {
                sid: Adresse {
                    segment: 9,
                    rid: x.sid,
                },
                titulaire: Adresse {
                    segment: 9,
                    rid: x.alias,
                },
                port: (x.sid >> 8 == 4).then_some(PONT),
                domaine: x.domaine,
                requete: None,
                completion: None,
                traduite: None,
            });
            let r = CommutateurRam {
                lien: l,
                generation: b.incarnation,
                ports: &ports,
                entrees: &lignes,
                interruptions: &[(SATA.rid, 2, 70), (NIC.rid, 3, 71)],
            };
            let vu = p::Patrimoine {
                commutation_ram: Some(r),
                ..voisin
            };
            let mut a = neuf();
            a.voisin = vu;
            assert!(
                inv.reprendre_protegee(&mut a, vu, b, &lot, &ponts, false)
                    .is_err()
            );
            let mut garde = inv
                .reprendre_sur_trajets_ram(&mut a, vu, b, &lot, false)
                .unwrap();
            garde.verifier(b, &lot).unwrap();
            incident.set(true);
            assert!(garde.verifier(b, &lot).is_err());
            incident.set(false);
            assert!(garde.verifier(b, &lot).is_err());
            drop(garde);
            assert!(a.isole && a.reserve);
            let mut a = neuf();
            a.voisin = vu;
            a.perdre_commutation = Some(9);
            assert_eq!(
                inv.reprendre_sur_trajets_ram(&mut a, vu, b, &lot, false)
                    .err(),
                Some(Issue::Quarantaine)
            );
            assert!(a.isole && a.reserve);
            macro_rules! refus {
                ($r:expr) => {{
                    let mut a = neuf();
                    a.voisin.commutation_ram = Some($r);
                    let v = a.voisin;
                    assert_eq!(
                        inv.reprendre_sur_trajets_ram(&mut a, v, b, &lot, false)
                            .err(),
                        Some(Issue::Refus)
                    );
                    assert!(!a.reserve && a.etapes == 0);
                }};
            }
            for (s, d) in [
                (NIC, SATA),
                (SATA, NIC),
                (ALIAS, NIC),
                (NIC, ALIAS),
                (NIC, NIC),
            ] {
                for f in [Flux::Requete, Flux::Completion, Flux::Traduit] {
                    assert_eq!(r.achemine(s, d, f), Ok(false));
                    let mut e = lignes;
                    let ligne = e.iter_mut().find(|a| a.sid == s).unwrap();
                    match f {
                        Flux::Requete => ligne.requete = Some(d),
                        Flux::Completion => ligne.completion = Some(d),
                        Flux::Traduit => ligne.traduite = Some(d),
                    }
                    let change = CommutateurRam { entrees: &e, ..r };
                    assert_eq!(change.achemine(s, d, f), Ok(true));
                    if s != d {
                        assert_eq!(change.achemine(d, s, f), Ok(false))
                    }
                    refus!(change);
                }
            }
            refus!(CommutateurRam {
                generation: b.incarnation - 1,
                ..r
            });
            refus!(CommutateurRam { ports: &[], ..r });
            refus!(CommutateurRam {
                entrees: &lignes[1..],
                ..r
            });
            refus!(CommutateurRam {
                interruptions: &[(SATA.rid, 2, 71), (NIC.rid, 3, 70)],
                ..r
            });
            let mut e = lignes;
            e[4].titulaire = NIC;
            refus!(CommutateurRam { entrees: &e, ..r });
            let autre =
                [
                    Lecture::lire(PONT, |i| if i == 0 { Some(0x19018086) } else { pci_ram(i) })
                        .unwrap(),
                ];
            refus!(CommutateurRam { ports: &autre, ..r });
            for legacy in [None, Some(8 << 16), Some(1 << 22)] {
                let ports = [
                    Lecture::lire(PONT, |i| if i == 0x3c { legacy } else { pci_ram(i) }).unwrap(),
                ];
                refus!(CommutateurRam { ports: &ports, ..r });
            }
            let mut gpu = fs.clone();
            gpu[2].classe = 0x030000;
            let mut a = neuf();
            a.voisin = vu;
            assert!(
                Inventaire::decouvrir_groupes(&[&t], &gpu)
                    .unwrap()
                    .reprendre_sur_trajets_ram(&mut a, vu, b, &lot, false)
                    .is_err()
            );
            assert!(!a.reserve);
        }
        // Une base hors inventaire, même chez un voisin, interdit la prise.
        let mut autres = registres.clone();
        autres[1].mots = &[0xfe010000, 0, 0, 0, 0, 0];
        let mut a = neuf();
        a.voisin.registres_bar = &autres;
        let v = a.voisin;
        assert_eq!(
            inv.reprendre_protegee(&mut a, v, b, &lot, &ponts, false)
                .err(),
            Some(Issue::Refus)
        );
        assert!(!a.reserve);
        // Conflit avec la RAM, le voisin ou le service avant toute réservation.
        for cible in [0x600000, Z, l.rtaddr] {
            let mut zones = [
                voisin.decodages[0],
                p::Fenetre {
                    pci: page(cible),
                    cpu: cible,
                },
            ];
            zones.sort_unstable_by_key(|z| z.cpu);
            let mut a = neuf();
            a.voisin.decodages = &zones;
            let v = a.voisin;
            assert_eq!(
                inv.reprendre_protegee(&mut a, v, b, &lot, &ponts, false)
                    .err(),
                Some(Issue::Refus)
            );
            assert!(!a.reserve && a.etapes == 0);
        }
        // Collision sur le bus uniquement. La destination RAM reste valide.
        let mut bus_seul = lot;
        bus_seul[0].traduction.iova = b.bar.debut;
        let mut a = neuf();
        a.lot = &bus_seul;
        assert_eq!(
            inv.reprendre_protegee(&mut a, voisin, b, &bus_seul, &ponts, false)
                .err(),
            Some(Issue::Refus)
        );
        assert!(!a.reserve && a.etapes == 0);
        let mut a = neuf();
        a.voisin.decodages = &[];
        assert_eq!(
            inv.reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                .err(),
            Some(Issue::Refus)
        );
        assert!(!a.reserve);
        // Perte de la carte des décodeurs après la réservation.
        let mut a = neuf();
        a.perdre_fenetres = Some(9);
        assert_eq!(
            inv.reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                .err(),
            Some(Issue::Quarantaine)
        );
        assert!(a.reserve && a.isole);
        // Même préfixe correct, mais l'horloge ne progresse plus.
        for n in [5, 9] {
            let mut a = neuf();
            a.figer = Some(n);
            assert_eq!(
                inv.reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                    .err(),
                Some(if n == 5 {
                    Issue::Refus
                } else {
                    Issue::Quarantaine
                })
            );
            assert_eq!(a.isole, n != 5);
        }
        // Relectures partielles des deux veto observés. Toutes les
        // autres valeurs restent celles de la fixture.
        for gsts in [0x40000000, 0x47000000, 0xc7800000] {
            let mut a = neuf();
            a.voisin.vue.lien.gsts = gsts;
            for x in &mut a.j {
                x.lien = a.voisin.vue.lien
            }
            let v = a.voisin;
            assert_eq!(
                inv.reprendre_protegee(&mut a, v, b, &lot, &ponts, false)
                    .err(),
                Some(Issue::Refus)
            );
            assert!(!a.reserve)
        }
        assert_eq!(
            PontIsole::lire(PONT, |o| match o {
                0 => Some(0xa1138086),
                0x104 => Some(15),
                0x108 => Some(0),
                _ => acs_pont(o),
            }),
            Err(Refus::Permission)
        );
        // Une reprise peut changer la carte. La sortie doit sceller la dernière,
        // sans emprunter deux fois la même pièce, même sur une autre source.
        {
            let mut a = neuf();
            a.j[0].carte = [9; 32];
            let mut g = inv
                .reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                .unwrap();
            g.verifier(b, &lot).unwrap();
        }
        for faute in 0..5 {
            let mut a = neuf();
            match faute {
                0 => a.j[1].pieces[3] = a.j[1].pieces[0],
                1 => a.j[4].pieces[2] = a.j[0].pieces[1],
                2 => a.j[1].carte = [9; 32],
                3 => a.j[5].pieces[0] = a.j[4].pieces[3],
                _ => a.j[6].pieces[3] = a.j[0].pieces[0],
            }
            let issue = inv
                .reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                .err();
            // La sixième tranche est lue juste avant la réservation, la
            // septième juste après. Aucun accès ne doit suivre le doute.
            let reserve = faute == 4;
            let attendu = if reserve {
                Issue::Quarantaine
            } else {
                Issue::Refus
            };
            assert_eq!(issue, Some(attendu), "journal incohérent {faute}");
            assert_eq!((a.reserve, a.isole, a.etapes), (reserve, reserve, 0));
        }
        for faute in 0..16 {
            let mut a = neuf();
            match faute {
                0 => a.j[2].debut += 1,
                1 => a.j[3].carte = [9; 32],
                2 => a.j[0].phase = Noyau,
                3 => a.j[1].lien.generation += 1,
                4 => a.j[4].garde = [0; 32],
                5 => a.j[4].fin += 1,
                6 => a.voisin.routes = &[],
                7 => a.voisin.stockage = [9; 32],
                8 => a.b.incarnation += 1,
                9 => a.voisin.vue.reservations = &[],
                10 => a.voisin.protegees = &[],
                11 => a.voisin.voisins = &[],
                12 => a.voisin.routes = &[(SATA.rid, 3, 70)],
                13 => a.reserve = true,
                14 => a.j[2].pieces[2] = [0; 32],
                _ => a.j[2].phase = RepriseEfi,
            }
            let attendu = if (6..=12).contains(&faute) && faute != 7 {
                a.voisin
            } else {
                voisin
            };
            assert_eq!(
                inv.reprendre_protegee(&mut a, attendu, b, &lot, &ponts, false)
                    .err(),
                Some(Issue::Refus)
            );
            assert!(!a.isole && a.etapes == 0);
        }
        for z in [Z, U2, l.rtaddr, u64::MAX, 0, 1 << 48] {
            let autre = [m(2, z)];
            let mut a = neuf();
            a.lot = &autre;
            assert_eq!(
                inv.reprendre_protegee(&mut a, voisin, b, &autre, &ponts, false)
                    .err(),
                Some(Issue::Refus)
            );
            assert!(!a.reserve)
        }
        assert!(
            inv.reprendre_protegee(&mut neuf(), voisin, b, &lot, &[], false)
                .is_err()
        );
        let mut gpu = fs.clone();
        gpu[2].classe = 0x030000;
        assert!(
            Inventaire::decouvrir_groupes(&[&t], &gpu)
                .unwrap()
                .reprendre_protegee(&mut neuf(), voisin, b, &lot, &ponts, false)
                .is_err()
        );
        for n in 1..=11 {
            let mut a = neuf();
            a.perte = Some(n);
            assert_eq!(
                inv.reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                    .err(),
                Some(Issue::Quarantaine)
            );
            assert!(a.reserve && a.isole && a.etapes == n)
        }
        for tardif in [false, true] {
            incident.set(false);
            let mut a = neuf();
            let mut g = inv
                .reprendre_protegee(&mut a, voisin, b, &lot, &ponts, false)
                .unwrap();
            g.verifier(b, &lot).unwrap();
            incident.set(tardif);
            let mut ancien = b;
            if !tardif {
                ancien.incarnation -= 1
            }
            assert!(g.verifier(ancien, &lot).is_err());
            incident.set(false);
            assert!(g.verifier(b, &lot).is_err());
            drop(g);
            assert!(a.isole && a.reserve)
        }
    }
}

#[test]
fn journal_efi_reprises_et_pertes_irreversibles() {
    use crate::remise_plateforme::{
        Liaison,
        partage::{Chronique, Evenement::*, Mesure},
    };
    let l = Liaison {
        boot: [1; 32],
        carte_finale: [0; 32],
        generation: 3,
        titulaire: [2; 32],
        segment: 0,
        unite: 4096,
        cible: 5,
        rtaddr: 8192,
        gsts: 0xc7000000,
        perimetre: [3; 32],
    };
    let mesures = |n: u64| {
        core::array::from_fn::<_, 4, _>(|i| Mesure {
            debut: n,
            fin: n + 1,
            generation: 3,
            incidents: 0,
            piece: {
                let mut p = [0; 32];
                p[..8].copy_from_slice(&(4 * n + i as u64 + 1).to_le_bytes());
                p
            },
        })
    };
    let debut = || Chronique::nouvelle(l, [5; 32]);
    let mut simple = debut();
    simple
        .ajouter(Initial { cle: 0 }, [4; 32], mesures(0))
        .unwrap();
    simple
        .ajouter(Sortie { cle: 0 }, [4; 32], mesures(1))
        .unwrap();
    simple.ajouter(Relais, [4; 32], mesures(2)).unwrap();
    assert!(simple.lire(3).is_none());
    simple.ajouter(Controle, [4; 32], mesures(3)).unwrap();
    assert_eq!(simple.lire(4).unwrap().len(), 4);
    assert!(simple.lire(5).is_none());
    simple.perdre();
    assert!(simple.lire(4).is_none());
    let mut annonce = Chronique::nouvelle(
        Liaison {
            carte_finale: [4; 32],
            ..l
        },
        [5; 32],
    );
    assert!(
        annonce
            .ajouter(Initial { cle: 7 }, [4; 32], mesures(0))
            .is_none()
    );
    let mut j = debut();
    j.ajouter(Initial { cle: 7 }, [1; 32], mesures(0)).unwrap();
    j.ajouter(
        CleRefusee {
            ancienne: 7,
            nouvelle: 2,
        },
        [9; 32],
        mesures(1),
    )
    .unwrap();
    j.ajouter(Sortie { cle: 2 }, [9; 32], mesures(2)).unwrap();
    assert!(j.lire(3).is_none());
    j.ajouter(Relais, [9; 32], mesures(3)).unwrap();
    j.ajouter(Controle, [9; 32], mesures(4)).unwrap();
    let v = j.lire(5).unwrap();
    assert!(v.iter().all(|x| x.lien.carte_finale == [9; 32]));
    assert_eq!(v[0].carte, [1; 32]);
    assert_eq!(v[0].pieces, mesures(0).map(|m| m.piece));
    let limite = (crate::BUDGET_DEFAUT / core::mem::size_of_val(&v[0])) as u64;
    for n in 5..limite {
        j.ajouter(Controle, [9; 32], mesures(n)).unwrap()
    }
    assert!(j.lire(limite).is_some());
    assert!(j.ajouter(Controle, [9; 32], mesures(limite)).is_none());
    assert!(j.lire(limite).is_none());
    for faute in 0..15 {
        let mut j = debut();
        j.ajouter(Initial { cle: 7 }, [1; 32], mesures(0)).unwrap();
        j.ajouter(
            CleRefusee {
                ancienne: 7,
                nouvelle: 2,
            },
            [4; 32],
            mesures(1),
        )
        .unwrap();
        let mut e = Sortie { cle: 2 };
        let mut carte = [4; 32];
        let mut m = mesures(2);
        match faute {
            0 => e = Sortie { cle: 7 },
            1 => e = Relais,
            2 => {
                e = CleRefusee {
                    ancienne: 2,
                    nouvelle: 2,
                }
            }
            3 => carte = [1; 32],
            4 => m[0].debut += 1,
            5 => m[1].fin += 1,
            6 => m[2].generation += 1,
            7 => m[3].piece = [0; 32],
            8 => m[1].piece = m[0].piece,
            9 => m[0].piece = mesures(0)[0].piece,
            10 => {
                e = CleRefusee {
                    ancienne: 7,
                    nouvelle: 3,
                }
            }
            n => m[n - 11].incidents = 1,
        }
        assert!(j.ajouter(e, carte, m).is_none());
        assert!(j.ajouter(Sortie { cle: 2 }, [4; 32], mesures(2)).is_none());
        assert!(j.lire(3).is_none());
    }
}

// Une projection partielle ne délivre aucun titre, même si les fenêtres sont
// parfaitement lisibles. Essais de chaîne non monotone et des deux sens.
fn pci_ram(i: usize) -> Option<u32> {
    match i {
        4 => Some((1 << 20) | 2),
        32 | 36 => Some(0xfff0),
        0x3c => Some(0),
        0x104 => Some(0),
        _ => acs_pont(i),
    }
}
#[test]
fn chaines_etendues_bornees_et_dispositions() {
    use trajets::*;
    let lire = |p: Adresse, mods: &[(usize, u32)]| {
        Lecture::lire(p, |i| {
            mods.iter()
                .find(|x| x.0 == i)
                .map(|x| x.1)
                .or_else(|| pci_ram(i))
        })
    };
    let t = id(0, 28);
    let mut mots = vec![
        (0, 0xa0bf8086),
        (8, 0x06040020),
        (0x100, 0x22010001),
        (0x220, 0x1501000d),
        (0x224, 0x1f),
        (0x150, 0x1001f),
    ];
    let a = lire(t, &mots).unwrap();
    assert_eq!(a.chaine(), (3, true, true, Some(0x220)));
    assert_eq!(a.acs(), Some((31, 0)));
    for f in [Flux::Requete, Flux::Completion, Flux::Traduit] {
        assert_eq!(a.controle(f), Some(false))
    }
    mots[0].1 = 0x9a238086;
    assert_eq!(lire(t, &mots).unwrap().acs(), None);
    for h in [
        0x1001000d, 0x2241000d, 0x2221000d, 0x1101000d, 0xffc1000d, 0x0001000d,
    ] {
        let r = lire(
            PONT,
            &[
                (0x100, h),
                (0x104, 0),
                (0x110, 0x1000d),
                (0x114, 0),
                (0xffc, 0x1000d),
            ],
        );
        if h == 0x1000d {
            assert!(r.is_ok())
        } else {
            assert!(r.is_err())
        }
    }
    let split = [
        (0, 0xa1108086),
        (8, 0x060400f1),
        (0x100, 0x14010001),
        (0x140, 0x1000d),
        (0x144, 15),
    ];
    assert!(lire(t, &split).is_err());
    let mut v = split.to_vec();
    v.push((0x148, 0));
    assert_eq!(lire(t, &v).unwrap().acs(), Some((15, 0)));
    v.last_mut().unwrap().1 = 16;
    assert!(lire(t, &v).is_err());
    let mut n = 0;
    assert_eq!(
        Lecture::lire(PONT, |i| if i == 0x104 {
            n += 1;
            Some(if n == 1 { 0 } else { 1 })
        } else {
            pci_ram(i)
        }),
        Err(Refus::Continuite)
    );
}
#[test]
fn deux_sens_alias_et_limites_decodeur() {
    use trajets::*;
    let ps = [Lecture::lire(PONT, |i| if i == 32 { Some(0x700070) } else { pci_ram(i) }).unwrap()];
    let mut fs = fonctions();
    let carte = Carte::verifier(&fs, &ps).unwrap();
    let z = Plage {
        debut: 0x700000,
        octets: 0x100000,
    };
    let actif = [Lecture::lire(PONT, |i| {
        if i == 0x104 {
            Some(0x0008000f)
        } else {
            pci_ram(i)
        }
    })
    .unwrap()];
    let asym = Carte::verifier(&fs, &actif).unwrap();
    let sens = asym.lecture_non_postee(NIC, ALIAS).unwrap();
    assert_eq!(sens.requete, Portee::Racine);
    assert_eq!(sens.retour, Portee::Active);
    assert_eq!(sens.amont, [Portee::Racine, Portee::Inconnue]);
    let inverse = asym.lecture_non_postee(ALIAS, NIC).unwrap();
    assert_eq!(inverse.requete, Portee::Inactive);
    assert_eq!(inverse.retour, Portee::Racine);
    assert_eq!(asym.attribuer(ALIAS, NIC), Ok((USB, NIC)));
    let t = carte.vers_affectation(NIC, ALIAS, z).unwrap();
    assert_eq!(
        (t.entree, t.sortie, t.titulaire_destination),
        (None, Some(PONT), Some(USB))
    );
    let t = carte
        .vers_affectation(
            ALIAS,
            NIC,
            Plage {
                debut: 0x800000,
                octets: 1,
            },
        )
        .unwrap();
    assert_eq!(
        (t.entree, t.sortie, t.titulaire_source),
        (Some(PONT), None, Some(USB))
    );
    assert!(carte.vers_affectation(ALIAS, NIC, z).is_err());
    for (a, n) in [(0x6fffff, 2), (0x7fffff, 2), (0, 0), (u64::MAX, 2)] {
        assert!(
            carte
                .decodeur(Plage {
                    debut: a,
                    octets: n
                })
                .is_err()
        );
    }
    assert!(Carte::verifier(&fs, &[]).is_err());
    assert!(Carte::verifier(&fs, &[ps[0], ps[0]]).is_err());
    fs[2].titulaire = Some(NIC);
    assert!(Carte::verifier(&fs, &ps).is_err());
}
