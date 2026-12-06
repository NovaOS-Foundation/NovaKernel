// SPDX-License-Identifier: MIT
//! Remise coopérative fermée. L'ancien propriétaire reste seul écrivain
//! pendant les barrières. Le successeur reçoit la garde sans droit de
//! remplacer la racine, de rouvrir les sources ou de recycler les pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Racine {
    pub rtps: bool,
    pub tes: bool,
    pub installee: bool,
}
impl Racine {
    pub fn lire(gsts: u32, presente: bool) -> Self {
        Self {
            rtps: gsts & (1 << 30) != 0,
            tes: gsts & (1 << 31) != 0,
            installee: presente,
        }
    }
    pub fn heritee(self) -> bool {
        self.rtps || self.tes || self.installee
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liaison {
    pub boot: [u8; 32],
    pub carte_finale: [u8; 32],
    pub generation: u64,
    pub titulaire: [u8; 32],
    pub segment: u16,
    pub unite: u64,
    pub cible: u16,
    pub rtaddr: u64,
    pub gsts: u32,
    // Empreinte canonique des voisins, alias, RMRR, tables, routes (y compris
    // IOAPIC et HPET) et pages épinglées. Produite indépendamment du cédant.
    pub perimetre: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consommateur {
    pub sid: u16,
    pub alias: u16,
    pub domaine: u16,
    pub contrat: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vue<'a> {
    pub lien: Liaison,
    pub consommateurs: &'a [Consommateur],
    pub irq: &'a [crate::SourceInterruption],
    pub reservations: &'a [(u16, crate::Plage)],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Etape {
    Geler,
    Stop,
    DrainerLectures,
    DrainerEcritures,
    PurgerIrq,
    Contextes,
    Iotlb,
    Atc,
    Iec,
    Barriere,
    Ceder,
}
pub const ORDRE: [Etape; 11] = [
    Etape::Geler,
    Etape::Stop,
    Etape::PurgerIrq,
    Etape::Contextes,
    Etape::Iotlb, // demander DR/DW selon les capacités, puis vérifier leur achèvement
    Etape::DrainerLectures,
    Etape::DrainerEcritures,
    Etape::Atc,
    Etape::Iec,
    Etape::Barriere,
    Etape::Ceder,
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accuse<'a> {
    pub vue: Vue<'a>,
    pub etape: Etape,
    pub numero: u64,
    pub termines: &'a [u16],
}
#[derive(Debug, PartialEq, Eq)]
pub enum Issue {
    Refus,
    Quarantaine,
    GardeFermee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reservation {
    Refus,
    Incertain,
    Gelee,
}

/// Adaptateur privilégié obligatoire. Authentifie le titulaire indépendamment
/// de RTADDR et compare au relevé local après EBS. Réserve une génération
/// monotone non rejouable en quarantaine AVANT tout effet. Sur interruption
/// le gel persiste même sans retour Rust. Jamais deux écrivains. Chaque
/// réponse observe la fin matérielle pour tous les SID (ou l'inapplicabilité
/// établie, par exemple ATS absent). Aucune attente temporelle ne vaut preuve.
/// Ceder retire atomiquement l'ancien écrivain sous gel. Le dernier contrôle
/// vérifie incarnation, absence de faute/IRQ en vol et conservation intégrale.
/// Seul le succès lève la quarantaine vers une garde encore fermée.
pub trait Plateforme {
    /// Refus est réservé à une absence certaine d'effet. Sur réponse
    /// perdue, conserver le gel et retourner Incertain.
    fn reserver_ferme(&mut self, attendu: Vue<'_>) -> Reservation;
    fn constater(&self) -> Option<Vue<'_>>;
    fn achever(&mut self, etape: Etape, numero: u64) -> Option<Accuse<'_>>;
    fn sceller_ferme(&mut self, attendu: Vue<'_>) -> bool;
}
impl crate::Inventaire<'_> {
    /// Comparaison exhaustive avec les affectations résolues localement.
    /// Aucun ensemble vide fourni par le cédant ne peut masquer un voisin.
    pub fn remettre_ferme(&self, p: &mut impl Plateforme, v: Vue<'_>) -> Issue {
        let l = v.lien;
        if self.valider_titulaires().is_err()
            || !self
                .sources_irq
                .iter()
                .filter(|s| s.unite == l.unite)
                .eq(v.irq.iter())
            || self.fonctions.len() != self.affectation.len()
        {
            return Issue::Refus;
        }
        let mut n = 0;
        let mut reservations = v.reservations.iter();
        for (i, (f, &u)) in self.fonctions.iter().zip(&self.affectation).enumerate() {
            if u != l.unite {
                continue;
            }
            n += 1;
            let sid = f.adresse.rid;
            let Some(c) = v.consommateurs.iter().find(|c| c.sid == sid) else {
                return Issue::Refus;
            };
            if f.adresse.segment != l.segment
                || f.titulaire
                    != Some(crate::Adresse {
                        segment: l.segment,
                        rid: c.alias,
                    })
                || !v
                    .consommateurs
                    .iter()
                    .any(|a| a.sid == c.alias && a.domaine == c.domaine)
                || (sid == l.cible && (f.classe >> 8 != 0x0200 || c.alias != sid))
                || (sid != l.cible && c.alias == l.cible)
            {
                return Issue::Refus;
            }
            for (ensemble, plage) in &self.reservations {
                if ensemble.contient(i) && reservations.next() != Some(&(sid, *plage)) {
                    return Issue::Refus;
                }
            }
        }
        if n != v.consommateurs.len() || reservations.next().is_some() {
            return Issue::Refus;
        }
        remettre(p, v)
    }
}
fn remettre(p: &mut impl Plateforme, v: Vue<'_>) -> Issue {
    let l = v.lien;
    let r = Racine::lire(l.gsts, l.rtaddr != 0);
    if !r.rtps
        || !r.installee
        || l.rtaddr & 4095 != 0
        || l.unite == 0
        || l.unite & 4095 != 0
        || l.generation == 0
        || [l.boot, l.carte_finale, l.titulaire, l.perimetre].contains(&[0; 32])
        || !v.consommateurs.iter().any(|c| c.sid == l.cible)
        || v.consommateurs.iter().any(|c| c.contrat == [0; 32])
        || v.consommateurs.windows(2).any(|w| w[0].sid >= w[1].sid)
        || p.constater() != Some(v)
    {
        return Issue::Refus;
    }
    match p.reserver_ferme(v) {
        Reservation::Refus => return Issue::Refus,
        Reservation::Incertain => return Issue::Quarantaine,
        Reservation::Gelee => (),
    }
    for (i, etape) in ORDRE.into_iter().enumerate() {
        let numero = i as u64 + 1;
        if p.constater() != Some(v) {
            return Issue::Quarantaine;
        }
        let Some(a) = p.achever(etape, numero) else {
            return Issue::Quarantaine;
        };
        if a.vue != v
            || a.etape != etape
            || a.numero != numero
            || !a
                .termines
                .iter()
                .copied()
                .eq(v.consommateurs.iter().map(|c| c.sid))
            || p.constater() != Some(v)
        {
            return Issue::Quarantaine;
        }
    }
    if p.sceller_ferme(v) {
        Issue::GardeFermee
    } else {
        Issue::Quarantaine
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    // SID et GSTS du QR. Racine, contrats et acquittements fictifs.
    const SID: [u16; 18] = [
        0, 0x68, 0x6a, 0xa0, 0xa2, 0xa3, 0xa8, 0xaa, 0xb0, 0xe0, 0xe8, 0xf8, 0xfb, 0xfc, 0xfd,
        0xfe, 0x5700, 0x5800,
    ];
    struct Banc<'a> {
        v: Vue<'a>,
        reserve: bool,
        scelle: bool,
        n: usize,
        panne: Option<(usize, u8)>,
    }
    impl Plateforme for Banc<'_> {
        fn reserver_ferme(&mut self, _: Vue<'_>) -> Reservation {
            if core::mem::replace(&mut self.reserve, true) {
                Reservation::Refus
            } else if self.panne == Some((usize::MAX, 0)) {
                Reservation::Incertain
            } else {
                Reservation::Gelee
            }
        }
        fn constater(&self) -> Option<Vue<'_>> {
            Some(self.v)
        }
        fn achever(&mut self, e: Etape, numero: u64) -> Option<Accuse<'_>> {
            assert!(self.reserve && !self.scelle);
            assert_eq!(e, ORDRE[self.n]);
            let mut a = Accuse {
                vue: self.v,
                etape: e,
                numero,
                termines: &SID,
            };
            let i = self.n;
            self.n += 1;
            if let Some((j, k)) = self.panne.filter(|x| x.0 == i) {
                match k {
                    0 => return None,
                    1 => a.numero -= 1,
                    2 => a.termines = &SID[..17],
                    3 => a.vue.lien.generation += 1,
                    4 => self.v.lien.carte_finale = [7; 32],
                    5 => self.v.lien.perimetre = [9; 32],
                    6 => self.v.lien.rtaddr += 4096,
                    7 => self.v.lien.gsts ^= 1 << 31,
                    8 => a.etape = ORDRE[(j + 1) % ORDRE.len()],
                    _ => self.v.lien.titulaire = [8; 32],
                }
            }
            Some(a)
        }
        fn sceller_ferme(&mut self, v: Vue<'_>) -> bool {
            self.scelle = self.v == v && self.n == ORDRE.len() && self.panne.is_none();
            self.scelle
        }
    }
    #[test]
    fn dix_huit_sources_et_interruption_a_chaque_frontiere() {
        let c: Vec<_> = SID
            .iter()
            .map(|&sid| Consommateur {
                sid,
                alias: sid,
                domaine: 1,
                contrat: [4; 32],
            })
            .collect();
        let adr = |rid| crate::Adresse { segment: 0, rid };
        let irq = [(3, 2, 0xf7), (4, 0, 0xf6)].map(|(type_portee, numero, rid)| {
            crate::SourceInterruption {
                adresse: adr(rid),
                pci_visible: false,
                type_portee,
                numero,
                unite: 0xfed91000,
            }
        });
        let fs = SID.map(|rid| crate::Fonction {
            adresse: adr(rid),
            titulaire: Some(adr(rid)),
            classe: if rid == 0xfe { 0x020000 } else { 0 },
            pont: None,
        });
        let mut inv = crate::Inventaire {
            fonctions: &fs,
            unites: alloc::vec![0xfed91000],
            affectation: alloc::vec![0xfed91000;18],
            reservations: Vec::new(),
            bits: 39,
            drapeaux: 0,
            sources_irq: irq.to_vec(),
        };
        let v = Vue {
            lien: Liaison {
                boot: [1; 32],
                carte_finale: [2; 32],
                generation: 1,
                titulaire: [3; 32],
                segment: 0,
                unite: 0xfed91000,
                cible: 0xfe,
                rtaddr: 0x1000,
                gsts: 0x40000000,
                perimetre: [5; 32],
            },
            consommateurs: &c,
            irq: &irq,
            reservations: &[],
        };
        let banc = |panne| Banc {
            v,
            reserve: false,
            scelle: false,
            n: 0,
            panne,
        };
        let mut perdu = banc(Some((usize::MAX, 0)));
        assert_eq!(inv.remettre_ferme(&mut perdu, v), Issue::Quarantaine);
        assert!(perdu.reserve && !perdu.scelle && perdu.n == 0);
        let mut alias = c.clone();
        alias[17].alias = 0xfe;
        for mauvais in [
            Vue {
                consommateurs: &alias,
                ..v
            },
            Vue {
                irq: &irq[..1],
                ..v
            },
            Vue {
                consommateurs: &c[..17],
                ..v
            },
        ] {
            let mut b = banc(None);
            b.v = mauvais;
            assert_eq!(inv.remettre_ferme(&mut b, mauvais), Issue::Refus);
            assert!(!b.reserve);
        }
        let mut ensemble = crate::Ensemble::vide(18).unwrap();
        ensemble.ajouter(17).unwrap();
        inv.reservations.push((
            ensemble,
            crate::Plage {
                debut: 4096,
                octets: 4096,
            },
        ));
        let mut b = banc(None);
        assert_eq!(inv.remettre_ferme(&mut b, v), Issue::Refus);
        assert!(!b.reserve);
        inv.reservations.clear();
        let mut b = banc(None);
        let mut inconnu = v;
        inconnu.lien.titulaire = [0; 32];
        b.v = inconnu;
        assert_eq!(inv.remettre_ferme(&mut b, inconnu), Issue::Refus);
        assert!(!b.reserve);
        b.v = v;
        b.v.consommateurs = &c[..17];
        assert_eq!(inv.remettre_ferme(&mut b, v), Issue::Refus);
        b.v = v;
        assert_eq!(inv.remettre_ferme(&mut b, v), Issue::GardeFermee);
        assert_eq!(inv.remettre_ferme(&mut b, v), Issue::Refus);
        let mut fin = banc(Some((ORDRE.len(), 0)));
        assert_eq!(inv.remettre_ferme(&mut fin, v), Issue::Quarantaine);
        assert!(fin.reserve && !fin.scelle && fin.n == ORDRE.len());
        for i in 0..ORDRE.len() {
            for k in 0..10 {
                let mut b = banc(Some((i, k)));
                assert_eq!(inv.remettre_ferme(&mut b, v), Issue::Quarantaine);
                assert!(b.reserve && !b.scelle);
                assert_ne!(inv.remettre_ferme(&mut b, v), Issue::GardeFermee);
                assert_eq!(b.n, (i + 1).min(ORDRE.len()));
            }
        }
    }
    #[test]
    fn rtps_sans_tes_interdit_la_voie_froide() {
        for g in [0, 1 << 30, 1 << 31, 3 << 30] {
            for present in [false, true] {
                let r = Racine::lire(g, present);
                assert_eq!(r.heritee(), g != 0 || present);
                assert_eq!((r.rtps, r.tes), (g & (1 << 30) != 0, g & (1 << 31) != 0))
            }
        }
    }
}

/// Ultime interverrouillage sous l'exclusivité du chemin froid existant.
/// Ne suit jamais RTADDR et n'émet aucune commande en cas de divergence.
pub fn installer_froide(
    mut gsts: impl FnMut() -> u32,
    rtaddr: impl FnOnce() -> u64,
    installer: impl FnOnce(),
) -> bool {
    let g = gsts();
    if g != 0 || Racine::lire(g, rtaddr() != 0).heritee() || gsts() != g {
        return false;
    }
    installer();
    true
}
#[test]
fn aucune_ecriture_sur_heritage_ou_interruption() {
    for (a, b, r, ok) in [
        (0, 0, 0, true),
        (0, 0, 4096, false),
        (1 << 30, 1 << 30, 4096, false),
        (1 << 31, 1 << 31, 0, false),
        (0, 1 << 30, 0, false),
    ] {
        let mut valeurs = [a, b].into_iter();
        let mut appels = 0;
        assert_eq!(
            installer_froide(|| valeurs.next().unwrap(), || r, || appels += 1),
            ok
        );
        assert_eq!(appels, usize::from(ok));
    }
}
