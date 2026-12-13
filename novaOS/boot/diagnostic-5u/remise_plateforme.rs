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
        if !self.inventaire_concorde(v) {
            return Issue::Refus;
        }
        remettre(p, v)
    }

    fn inventaire_concorde(&self, v: Vue<'_>) -> bool {
        let l = v.lien;
        if self.valider_titulaires().is_err()
            || !self
                .sources_irq
                .iter()
                .filter(|s| s.unite == l.unite)
                .eq(v.irq.iter())
            || self.fonctions.len() != self.affectation.len()
        {
            return false;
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
                return false;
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
                return false;
            }
            for (ensemble, plage) in &self.reservations {
                if ensemble.contient(i) && reservations.next() != Some(&(sid, *plage)) {
                    return false;
                }
            }
        }
        if n != v.consommateurs.len() || reservations.next().is_some() {
            return false;
        }
        true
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

/// Remise protégée de laboratoire. L'unité conserve sa racine traduite.
/// Ce chemin ne construit ni Token natif ni autorisation de changer RTADDR.
/// Les plages et comptes sont ceux du gestionnaire privilégié indépendant.
/// Une plateforme réelle devrait garantir l'exhaustivité depuis la première
/// page, les agents persistants et le gel jusque dans les échecs. Aucun
/// producteur Live. Les observations du banc sont strictement synthétiques.
pub mod partage {
    use super::*;
    use crate::{Adresse, Fonction, Inventaire, Mapping, Plage, PontIsole, Refus, Resultat};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Passage {
        PremierePage,
        RepriseEfi,
        SortieEfi,
        Recouvrement,
        Noyau,
    }

    /// Intervalles semi-ouverts d'un même compteur. Chaque intervalle
    /// atteste une couverture continue, jamais une paire de photos finales.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Intervalle {
        pub debut: u64,
        pub fin: u64,
        pub phase: Passage,
        /// Références aux quatre observations du producteur privilégié
        /// (traduction, interruptions, agents persistants, exclusion PCI).
        /// Le modèle exige chaque pièce à chaque intervalle. Leur authenticité
        /// et la couverture temporelle sont des hypothèses explicites du banc.
        pub pieces: [[u8; 32]; 4],
        pub carte: [u8; 32],
        pub lien: Liaison,
        pub garde: [u8; 32],
    }

    /// Veto de préservation pour un voisin explicitement désigné. Les données
    /// de l'observateur sont épinglées sous garde, sans appel au stockage.
    /// Ce profil de lecture témoin couvre un seul bloc logique de 512 octets.
    pub mod voisin {
        use super::*;
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum Commande {
            Nvme { nsid: u32, sqid: u16, cid: u16 },
            Ahci { port: u8, slot: u8 },
        }
        impl Commande {
            fn classe(self) -> Option<u32> {
                match self {
                    Self::Nvme { nsid, sqid, .. } if nsid != 0 && nsid != u32::MAX && sqid != 0 => {
                        Some(0x010802)
                    }
                    Self::Ahci { port, slot } if port < 32 && slot < 32 => Some(0x010601),
                    _ => None,
                }
            }
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Ressources {
            pub adresse: Adresse,
            pub unite: u64,
            pub did: u16,
            pub bar: Plage,
            pub index: u16,
            pub vecteur: u8,
            pub destination: u32,
            pub generation: u64,
        }
        impl Ressources {
            // Le partage décrit le consommateur même avant qu'un bail réseau
            // existe. Cette comparaison ne prouve ni garde ni droit d'accès.
            fn decrit(self, inv: &Inventaire<'_>, vue: Vue<'_>, classe: u32) -> bool {
                self.adresse.segment == vue.lien.segment
                    && self.unite == vue.lien.unite
                    && self.generation != 0
                    && self.destination != u32::MAX
                    && inv.classe(self.adresse) == Ok(classe)
                    && inv.unite(self.adresse) == Ok(self.unite)
                    && vue
                        .consommateurs
                        .iter()
                        .any(|a| a.sid == self.adresse.rid && a.domaine == self.did)
            }
        }

        /// Emprunt de titres MMIO sous la garde du stockage. Un titre peut
        /// couvrir plusieurs pages contiguës du même détenteur. Les plages
        /// sont en coordonnées PCI, sans translation CPU dans ce profil.
        #[cfg(any(target_os = "macos", all(target_os = "none", target_arch = "x86_64")))]
        #[derive(Clone, Copy)]
        pub struct TitreBar {
            pub adresse: Adresse,
            pub did: u16,
            pub plage: Plage,
            pub proprietaire: u64,
            pub generation: u64,
        }

        /// Constat sur les seuls titres fournis par le stockage. La route,
        /// le mapping CPU et la continuité restent à vérifier séparément.
        #[cfg(any(target_os = "macos", all(target_os = "none", target_arch = "x86_64")))]
        #[derive(Debug, Clone, Copy, Eq, PartialEq)]
        pub enum CouvertureBar {
            Absente,
            Invalide,
            Complete,
        }

        /// Le BAR vient de l'affectation PCI. La source indépendante des
        /// titres fournit ses plages ordonnées, sans limite de taille fixe.
        /// Une liste vide ne couvre aucune page, même si le BAR est mappé.
        #[cfg(any(target_os = "macos", all(target_os = "none", target_arch = "x86_64")))]
        pub fn couverture_bar(
            adresse: Adresse,
            did: u16,
            bar: Plage,
            largeur: u8,
            proprietaire: u64,
            generation: u64,
            titres: Option<&[TitreBar]>,
        ) -> CouvertureBar {
            let Some(titres) = titres else {
                return CouvertureBar::Absente;
            };
            if did == 0
                || proprietaire == 0
                || generation == 0
                || !(12..=64).contains(&largeur)
                || !bar.octets.is_power_of_two()
                || bar.debut % bar.octets != 0
            {
                return CouvertureBar::Invalide;
            }
            let Ok(dernier) = fin(bar, largeur) else {
                return CouvertureBar::Invalide;
            };
            // Bornes inclusives comme Exclusions. Ne pas former la borne
            // exclusive au-delà de u64::MAX. Une affectation adjacente
            // est permise, aucune superposition même sur une seule page.
            let mut precedent = None;
            let mut couvert: Option<u64> = None;
            for t in titres {
                let p = t.plage;
                let Ok(borne) = fin(p, largeur) else {
                    return CouvertureBar::Invalide;
                };
                if precedent.is_some_and(|x| x >= p.debut) {
                    return CouvertureBar::Invalide;
                }
                precedent = Some(borne);
                if borne < bar.debut || p.debut > dernier {
                    continue;
                }
                if t.adresse != adresse
                    || t.did != did
                    || t.proprietaire != proprietaire
                    || t.generation != generation
                    || borne > dernier
                    || Some(p.debut) != couvert.map_or(Some(bar.debut), |x| x.checked_add(1))
                {
                    return CouvertureBar::Invalide;
                }
                couvert = Some(borne);
            }
            if couvert == Some(dernier) {
                CouvertureBar::Complete
            } else {
                CouvertureBar::Invalide
            }
        }

        /// Projection privée hôte. Le superviseur fournit l'affectation PCI
        /// intégrale et, séparément, le préfixe mappé depuis la même base.
        /// Ni une longueur de mapping ni la liste des titres ne donnent à
        /// elles seules la taille du BAR. L'exhaustivité des titres ordonnés,
        /// leur provenance et leur maintien restent à la charge du fournisseur.
        #[cfg(target_os = "macos")]
        pub struct Detention<'a> {
            pub ressources: Ressources,
            pub proprietaire: u64,
            pub largeur: u8,
            pub titres: &'a [TitreBar],
            pub producteur: [u8; 32],
            pub boot: [u8; 32],
            pub mapping: Plage,
        }

        #[cfg(target_os = "macos")]
        impl Detention<'_> {
            /// Veto descriptif NVMe seul. L'appelant confronte le producteur
            /// et la période aux pièces indépendantes de la garde en cours.
            pub fn confronter(
                &self,
                inv: &Inventaire<'_>,
                vue: Vue<'_>,
                attendu: Ressources,
                proprietaire: u64,
            ) -> bool {
                let r = self.ressources;
                let bar = r.bar;
                if self.boot == [0; 32]
                    || self.boot != vue.lien.boot
                    || self.producteur == [0; 32]
                    || self.proprietaire != proprietaire
                    || self.largeur != inv.bits
                    || r != attendu
                    || r.adresse.rid == vue.lien.cible
                    || !(32..255).contains(&r.vecteur)
                    || !r.decrit(inv, vue, 0x010802)
                    || self.mapping.debut != bar.debut
                {
                    return false;
                }
                if couverture_bar(
                    r.adresse,
                    r.did,
                    bar,
                    self.largeur,
                    proprietaire,
                    r.generation,
                    Some(self.titres),
                ) != CouvertureBar::Complete
                {
                    return false;
                }
                // La fenêtre utilisée peut être plus courte que le BAR.
                // L'exclusion porte en revanche sur toute l'affectation PCI.
                let pages = inv
                    .unites
                    .iter()
                    .copied()
                    .chain((vue.lien.rtaddr != 0).then_some(vue.lien.rtaddr));
                let mut exclues = pages
                    .map(|debut| Plage {
                        debut,
                        octets: 4096,
                    })
                    .chain(inv.reservations.iter().map(|(_, p)| *p));
                self.mapping.octets <= bar.octets
                    && fin(self.mapping, self.largeur).is_ok()
                    && exclues.all(|p| croise(p, bar, self.largeur) == Ok(false))
            }
        }
        #[derive(Clone, Copy)]
        pub struct Reference<'a> {
            pub bail: Bail,
            pub ressources: Ressources,
            pub producteur: [u8; 32],
            pub commande: Commande,
            pub lba: u64,
            pub donnees: &'a [u8; 512],
            // Lectures, écritures, FLUSH à l'ouverture de l'intervalle.
            pub compteurs: [u64; 3],
        }
        #[derive(Clone, Copy)]
        pub struct Lecture {
            pub commande: Commande,
            pub lba: u64,
            pub nombre_blocs: u32,
            // Opcode observé sur la soumission (NVMe Read ou ATA READ DMA EXT).
            pub opcode: u8,
            pub soumise: u64,
            pub terminee: u64,
            pub retour: Commande,
            pub statut: u16, // statut normalisé par le producteur indépendant
            pub donnees: [u8; 512],
        }
        impl Lecture {
            /// Rapproche une commande attribuée, son retour, son intervalle et le bloc complet.
            /// La désignation du voisin, la provenance et la couverture restent à la charge de l'appelant.
            pub fn conforme(&self, commande: Commande, lba: u64, fin: u64, attendu: &[u8; 512]) -> bool {
                self.commande == commande && self.retour == commande && self.lba == lba
                    && self.opcode == match commande { Commande::Nvme { .. } => 2, Commande::Ahci { .. } => 0x25 }
                    && self.nombre_blocs == 1 && self.statut == 0
                    && self.soumise < self.terminee && self.terminee <= fin && &self.donnees == attendu
            }
        }
        pub struct Observation {
            pub origine: Liaison,
            pub bail: Bail,
            pub producteur: [u8; 32],
            pub ressources: Ressources,
            pub classe: u32,
            pub debut: u64,
            pub fin: u64,
            pub pertes: u64,
            pub compteurs: [u64; 3],
            pub lecture: Lecture,
        }
        // L'observateur couvre sans trou le préfixe [debut,fin), y compris
        // réinitialisation des compteurs et remplacement suivi de restauration.
        // La mesure n'est jamais construite par le code de décision.
        pub trait Observateur {
            fn constater(&self) -> Option<Observation>;
        }
        pub struct Suivi<'a> {
            reference: Reference<'a>,
            source: &'a dyn Observateur,
            derniere: core::cell::Cell<Option<(u64, u64, u64, u64)>>,
            debut_retrait: Option<u64>,
        }
        impl<'a> Suivi<'a> {
            pub fn nouveau(reference: Reference<'a>, source: &'a dyn Observateur) -> Self {
                Self {
                    reference,
                    source,
                    derniere: core::cell::Cell::new(None),
                    debut_retrait: None,
                }
            }
            pub(super) fn attribue(
                &self,
                inv: &Inventaire<'_>,
                p: Patrimoine<'_>,
                b: Bail,
            ) -> Option<()> {
                let r = self.reference.ressources;
                let c = self.reference.commande.classe()?;
                (self.reference.bail == b
                    && self.reference.producteur != [0; 32]
                    && r.adresse != b.source
                    && r.did != b.did
                    && r.decrit(inv, p.vue, c)
                    && p.barres
                        .iter()
                        .any(|a| a.adresse == r.adresse && a.pci == r.bar)
                    && p.routes.contains(&(r.adresse.rid, r.index, r.vecteur))
                    && p.voisins
                        .iter()
                        .any(|m| m.domaine.unite == r.unite && m.domaine.did == r.did))
                .then_some(())
            }
            pub(super) fn controler(&self, lien: Liaison, maintenant: u64) -> Option<()> {
                let r = self.reference;
                let o = self.source.constater()?;
                let q = o.lecture;
                let [n, e, f] = o.compteurs;
                (o.origine == lien
                    && o.bail == r.bail
                    && o.producteur == r.producteur
                    && o.ressources == r.ressources
                    && o.classe == r.commande.classe()?
                    && o.debut == 0
                    && o.fin == maintenant
                    && o.pertes == 0
                    && e == r.compteurs[1]
                    && f == r.compteurs[2]
                    && n > r.compteurs[0]
                    && q.conforme(r.commande, r.lba, o.fin, r.donnees))
                    .then_some(())?;
                if let Some((fin, ancien, soumise, terminee)) = self.derniere.get() {
                    (o.fin > fin
                        && (if n == ancien {
                            (q.soumise, q.terminee) == (soumise, terminee)
                        } else {
                            n > ancien && q.soumise >= terminee && q.terminee > terminee
                        }))
                    .then_some(())?;
                }
                self.derniere.set(Some((o.fin, n, q.soumise, q.terminee)));
                Some(())
            }
            pub(super) fn commencer(&mut self) -> Option<()> {
                let (fin, ..) = self.derniere.get()?;
                self.debut_retrait.is_none().then_some(())?;
                self.debut_retrait = Some(fin);
                Some(())
            }
            pub(super) fn depuis_retrait(&self) -> Option<()> {
                let apres = self.debut_retrait?;
                let (fin, _, soumise, _) = self.derniere.get()?;
                (apres > 0 && soumise >= apres && fin > apres).then_some(())
            }
        }
    }

    /// Tous les domaines voisins, y compris ceux sans traduction de pages.
    /// Les témoins comprennent les droits CPU/IRQ, le stockage et ses compteurs.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Patrimoine<'a> {
        pub commutation_ram: Option<crate::trajets::CommutateurRam<'a>>,
        pub vue: Vue<'a>,
        pub voisins: &'a [Mapping],
        pub protegees: &'a [Plage],
        pub registres_bar: &'a [RegistresBar<'a>],
        pub barres: &'a [AffectationBar],
        pub decodages: &'a [Fenetre], // fenêtres stables sous la même garde
        pub routes: &'a [(u16, u16, u8)], // SID, index, vecteur
        pub stockage: [u8; 32],
        pub garde: [u8; 32], // identité des barrières et exclusion des autres écrivains
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Bail {
        pub source: Adresse,
        pub incarnation: u64,
        pub bar: Plage,
        pub epoque: u64,
        pub titulaire: u64,
        pub demarrage: [u8; 16],
        pub pci: (u32, u32),
        /// Racine, IRTA (256 entrées), file et page WAIT du profil.
        pub service: [u64; 4],
        pub did: u16,
        pub index: u16,
        pub vecteur: u8,
    }
    pub struct Observation<'a> {
        pub patrimoine: Patrimoine<'a>,
        pub bail: Bail,
        pub lot: &'a [Mapping],
        pub intervalles: &'a [Intervalle],
        pub maintenant: u64,
        pub incident: Option<u64>,
    }
    /// L'observateur doit figer le journal append-only avant chaque réponse,
    /// signaler toute rupture même transitoire et conserver la réservation
    /// durable par défaut (y compris perte de la garde ou abandon Rust).
    pub trait Surveillance: Plateforme {
        fn observer(&self) -> Option<Observation<'_>> {
            None
        }
        /// Emprunt borné pour les producteurs qui scellent sous verrou.
        /// L'absence de rappel refuse la borne.
        fn consulter(&self, lire: impl FnOnce(Observation<'_>)) {
            if let Some(o) = self.observer() {
                lire(o)
            }
        }
        /// Fermer seulement la cible. Conserver la racine, les voisins et
        /// toutes les réservations incertaines. Aucun recyclage implicite.
        fn isoler(&mut self, lien: Liaison);
    }

    /// Journal produit au fil des transitions sous exclusion du banc.
    /// Les clefs EFI sont opaques. Seule leur égalité a un sens.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Evenement {
        Initial { cle: u64 },
        CleRefusee { ancienne: u64, nouvelle: u64 },
        Sortie { cle: u64 },
        Relais,
        Controle,
    }
    /// Chaque source indépendante couvre exactement la même tranche.
    /// Un compteur d'incident non nul reste rédhibitoire même après retour
    /// à l'état initial. Ces références locales ne sont pas des signatures.
    #[derive(Clone, Copy)]
    pub struct Mesure {
        pub debut: u64,
        pub fin: u64,
        pub generation: u64,
        pub incidents: u64,
        pub piece: [u8; 32],
    }

    // Une Observation peut provenir directement de Surveillance, sans passer
    // par Chronique. Les quatre sources exigent des pièces propres à la borne.
    fn pieces_fraiches(prefixe: &[Intervalle], pieces: &[[u8; 32]; 4]) -> bool {
        pieces.iter().enumerate().all(|(i, piece)| {
            *piece != [0; 32]
                && !pieces[..i].contains(piece)
                && !prefixe.iter().any(|x| x.pieces.contains(piece))
        })
    }

    pub struct Chronique {
        lien: Liaison,
        garde: [u8; 32],
        cle: Option<u64>,
        perdue: bool,
        lignes: alloc::vec::Vec<Intervalle>,
    }
    impl Chronique {
        /// Au départ, la carte de sortie est inconnue. Refuser toute valeur
        /// anticipée. Aucun intervalle n'est visible avant le relais complet.
        pub fn nouvelle(lien: Liaison, garde: [u8; 32]) -> Self {
            Self {
                lien,
                garde,
                cle: None,
                perdue: lien.carte_finale != [0; 32],
                lignes: alloc::vec::Vec::new(),
            }
        }
        pub fn perdre(&mut self) {
            self.perdue = true;
        }
        pub fn ajouter(
            &mut self,
            evenement: Evenement,
            carte: [u8; 32],
            mesures: [Mesure; 4],
        ) -> Option<()> {
            use Evenement::*;
            use Passage::*;
            if core::mem::replace(&mut self.perdue, true) {
                return None;
            }
            let precedent = self.lignes.last();
            let debut = precedent.map_or(0, |x| x.fin);
            let fin = mesures[0].fin;
            if self.garde == [0; 32]
                || self.lien.generation == 0
                || carte == [0; 32]
                || fin <= debut
                || self.lignes.len() >= crate::BUDGET_DEFAUT / core::mem::size_of::<Intervalle>()
            {
                return None;
            }
            let pieces = mesures.map(|m| m.piece);
            if !pieces_fraiches(&self.lignes, &pieces) {
                return None;
            }
            for m in &mesures {
                if m.debut != debut
                    || m.fin != fin
                    || m.generation != self.lien.generation
                    || m.incidents != 0
                {
                    return None;
                }
            }
            let (phase, cle) = match (precedent.map(|x| x.phase), evenement) {
                (None, Initial { cle }) => (PremierePage, Some(cle)),
                (Some(PremierePage | RepriseEfi), CleRefusee { ancienne, nouvelle })
                    if Some(ancienne) == self.cle && ancienne != nouvelle =>
                {
                    (RepriseEfi, Some(nouvelle))
                }
                (Some(PremierePage | RepriseEfi), Sortie { cle })
                    if self.cle == Some(cle) && precedent?.carte == carte =>
                {
                    (SortieEfi, None)
                }
                (Some(SortieEfi), Relais) if carte == self.lien.carte_finale => {
                    (Recouvrement, None)
                }
                (Some(Recouvrement | Noyau), Controle) if carte == self.lien.carte_finale => {
                    (Noyau, None)
                }
                _ => return None,
            };
            if self.lignes.len() == self.lignes.capacity() {
                // Croissance par petits blocs dans le quota logique existant.
                let places = crate::BUDGET_DEFAUT / core::mem::size_of::<Intervalle>();
                self.lignes
                    .try_reserve_exact((places - self.lignes.len()).min(16))
                    .ok()?;
            }
            if phase == SortieEfi {
                // Sceller une seule fois le rattachement au démarrage. Garder
                // intactes les cartes successives, mesures, bornes et phases.
                self.lien.carte_finale = carte;
                for x in &mut self.lignes {
                    x.lien.carte_finale = carte
                }
            }
            self.lignes.push(Intervalle {
                debut,
                fin,
                phase,
                pieces,
                carte,
                lien: self.lien,
                garde: self.garde,
            });
            self.cle = cle;
            self.perdue = false;
            Some(())
        }
        pub fn lire(&self, maintenant: u64) -> Option<&[Intervalle]> {
            let fin = self.lignes.last()?;
            (!self.perdue && fin.phase == Passage::Noyau && fin.fin == maintenant)
                .then_some(&self.lignes)
        }
    }

    // HAW ne donne pas la largeur IOVA de l'arbre. Le profil de
    // laboratoire impose 4 niveaux et des pages de 4 Kio.
    fn fin(p: Plage, bits: u8) -> Resultat<u64> {
        if p.debut == 0 || p.octets == 0 || (p.debut | p.octets) & 4095 != 0 {
            return Err(Refus::Plage);
        }
        let f = p.debut.checked_add(p.octets - 1).ok_or(Refus::Plage)?;
        if bits < 64 && f >= 1u64 << bits {
            return Err(Refus::Plage);
        }
        Ok(f)
    }
    fn croise(a: Plage, b: Plage, bits: u8) -> Resultat<bool> {
        let (x, y) = (fin(a, bits)?, fin(b, bits)?);
        Ok(a.debut <= y && b.debut <= x)
    }
    fn iova(m: Mapping) -> Plage {
        Plage {
            debut: m.traduction.iova,
            octets: m.traduction.ram.octets,
        }
    }

    /// Fenêtre productrice en coordonnées PCI et base correspondante côté CPU.
    /// La collecte doit couvrir les décodeurs, alias et changements sous garde.
    /// Une liste seule ne démontre ni cette couverture ni le routage ACS.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Fenetre {
        pub pci: Plage,
        pub cpu: u64,
    }

    /// Vue empruntée sans allocation, triée par base. Ce premier consommateur
    /// n'admet que les fenêtres sans translation des deux configurations étudiées.
    pub struct Exclusions<'a> {
        zones: &'a [Fenetre],
        bits: u8,
    }

    impl<'a> Exclusions<'a> {
        pub fn verifier(zones: &'a [Fenetre], bits: u8, bar: Plage) -> Resultat<Self> {
            if !(12..=64).contains(&bits) {
                return Err(Refus::Plage);
            }
            let dernier = fin(bar, bits)?;
            let mut couvert = false;
            let mut precedent = None;
            for z in zones {
                let borne = fin(z.pci, bits)?;
                if z.cpu != z.pci.debut || precedent.is_some_and(|p| p >= z.pci.debut) {
                    return Err(Refus::Portee);
                }
                couvert |= z.cpu <= bar.debut && dernier <= borne;
                precedent = Some(borne);
            }
            if !couvert {
                return Err(Refus::Portee);
            }
            Ok(Self { zones, bits })
        }

        fn hors(&self, plage: Plage, bits: u8) -> Resultat<()> {
            let dernier = fin(plage, bits)?;
            // La dernière fenêtre dont la base précède la fin suffit,
            // y compris si la traduction commence avant la fenêtre.
            let i = self.zones.partition_point(|z| z.pci.debut <= dernier);
            if i != 0 && fin(self.zones[i - 1].pci, self.bits)? >= plage.debut {
                return Err(Refus::Permission);
            }
            Ok(())
        }

        /// Deux vérifications indépendantes. L'adresse émise sur le bus peut
        /// rencontrer un décodeur avant même la marche des tables VT-d.
        pub fn traduction(&self, bus: Plage, ram: Plage) -> Resultat<()> {
            if bus.octets != ram.octets {
                return Err(Refus::Plage);
            }
            self.hors(bus, 48)?;
            self.hors(ram, self.bits)
        }
    }

    /// Les mots PCI suivent l'ordre des emplacements physiques. Un BAR 64 bits
    /// en occupe deux. Les indices du producteur PI ne servent pas de numéros PCI.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct RegistresBar<'a> {
        pub adresse: Adresse,
        pub mots: &'a [u32],
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct AffectationBar {
        pub adresse: Adresse,
        pub pci: Plage,
    }

    impl RegistresBar<'_> {
        /// Conserver aussi les bases affectées avec décodage temporairement coupé.
        /// Un mot nul ne prouve pas l'absence de décodeur. L'inventaire des
        /// ressources non affectées, alias, ROM et fenêtres fixes reste exigé.
        pub fn bases(self) -> Resultat<[Option<u64>; 6]> {
            if !matches!(self.mots.len(), 2 | 6) {
                return Err(Refus::Portee);
            }
            let mut bases = [None; 6];
            let mut i = 0;
            while i < self.mots.len() {
                let slot = i;
                let bas = self.mots[i];
                i += 1;
                if bas == u32::MAX || bas & 3 == 3 {
                    return Err(Refus::Portee);
                }
                if bas == 0 || bas & 1 != 0 {
                    continue;
                }
                let mut a = u64::from(bas & !15);
                match bas & 6 {
                    0 => (),
                    4 => {
                        a |= u64::from(*self.mots.get(i).ok_or(Refus::Portee)?) << 32;
                        i += 1;
                    }
                    _ => return Err(Refus::Portee),
                }
                if a == 0 || bases.contains(&Some(a)) {
                    return Err(Refus::Ambigu);
                }
                bases[slot] = Some(a);
            }
            Ok(bases)
        }
    }

    /// Rapprochement ciblé du BAR0 d'une fonction terminale déjà identifiée.
    /// Les six mots PCI sont exigés, y compris le mot haut d'un BAR 64 bits.
    /// Une autre base mémoire nécessiterait une autre affectation. Cette vue
    /// ne prouve ni l'inventaire du bus ni les titres des pages du stockage.
    #[cfg(any(target_os = "macos", all(target_os = "none", target_arch = "x86_64")))]
    pub fn verifier_affectation_nvme(
        adresse: Adresse,
        bar: Plage,
        largeur: u8,
        registres: RegistresBar<'_>,
        affectation: AffectationBar,
        zones: &[Fenetre],
    ) -> bool {
        let Ok(exclusions) = Exclusions::verifier(zones, largeur, bar) else {
            return false;
        };
        exclusions
            .rapprocher_barres(
                core::iter::once((adresse, 6)),
                &[registres],
                &[affectation],
                adresse,
                bar,
            )
            .is_ok()
    }

    impl Exclusions<'_> {
        /// Vérifier les deux inventaires sous la même garde. L'ordre des fonctions
        /// est celui de l'inventaire déjà unique. Les attributions mémoire sont
        /// triées par adresse de bus. Le rapprochement ne délivre aucun titre PI.
        pub fn confronter(
            &self,
            fonctions: &[Fonction],
            registres: &[RegistresBar<'_>],
            barres: &[AffectationBar],
            cible: Adresse,
            bar0: Plage,
        ) -> Resultat<()> {
            self.rapprocher_barres(
                fonctions
                    .iter()
                    .map(|f| (f.adresse, if f.pont.is_some() { 2 } else { 6 })),
                registres,
                barres,
                cible,
                bar0,
            )
        }

        // L'appelant fixe le nombre de mots de chaque fonction attendue
        // indépendamment des mots reçus. Couvrir chaque affectation et
        // retrouver le BAR physique d'indice zéro de la fonction cible.
        fn rapprocher_barres(
            &self,
            fonctions: impl ExactSizeIterator<Item = (Adresse, usize)>,
            registres: &[RegistresBar<'_>],
            barres: &[AffectationBar],
            cible: Adresse,
            bar0: Plage,
        ) -> Resultat<()> {
            if fonctions.len() != registres.len() {
                return Err(Refus::Portee);
            }
            let mut precedent = None;
            for a in barres {
                let p = a.pci;
                if p.octets < 16
                    || !p.octets.is_power_of_two()
                    || p.debut % p.octets != 0
                    || precedent.is_some_and(|fin| fin >= p.debut)
                {
                    return Err(Refus::Plage);
                }
                let dernier = p.debut.checked_add(p.octets - 1).ok_or(Refus::Plage)?;
                let i = self.zones.partition_point(|z| z.pci.debut <= p.debut);
                if i == 0 || dernier > fin(self.zones[i - 1].pci, self.bits)? {
                    return Err(Refus::Couverture);
                }
                precedent = Some(dernier);
            }
            let mut trouve = false;
            let mut n = 0usize;
            for ((adresse, mots), r) in fonctions.zip(registres) {
                if r.adresse != adresse || r.mots.len() != mots {
                    return Err(Refus::Portee);
                }
                for (i, base) in r.bases()?.into_iter().enumerate() {
                    let Some(a) = base else { continue };
                    let j = barres
                        .binary_search_by_key(&a, |x| x.pci.debut)
                        .map_err(|_| Refus::Couverture)?;
                    let x = barres[j];
                    if x.adresse != adresse {
                        return Err(Refus::Permission);
                    }
                    if r.mots[i] & 6 == 0 && a + (x.pci.octets - 1) > u64::from(u32::MAX) {
                        return Err(Refus::Plage);
                    }
                    if adresse == cible && i == 0 {
                        if trouve || x.pci != bar0 {
                            return Err(Refus::Ambigu);
                        }
                        trouve = true;
                    }
                    n = n.checked_add(1).ok_or(Refus::Limite)?;
                }
            }
            if !trouve || n != barres.len() {
                return Err(Refus::Couverture);
            }
            Ok(())
        }
    }

    #[cfg(test)]
    #[test]
    fn exclusions_avant_et_apres_traduction() {
        let p = |debut| Plage {
            debut,
            octets: 4096,
        };
        let z = |debut| Fenetre {
            pci: p(debut),
            cpu: debut,
        };
        let (a, b) = (z(0x700000), z(0x603c000000));
        let zones = [a, b];
        let x = Exclusions::verifier(&zones, 48, a.pci).unwrap();
        assert_eq!(x.traduction(p(0x6ff000), p(0x701000)), Ok(()));
        for v in zones {
            assert_eq!(x.traduction(v.pci, p(4096)), Err(Refus::Permission));
            assert_eq!(x.traduction(p(4096), v.pci), Err(Refus::Permission));
            let traverse = Plage {
                debut: v.cpu - 4096,
                octets: 12288,
            };
            assert_eq!(
                x.traduction(
                    traverse,
                    Plage {
                        debut: 4096,
                        ..traverse
                    }
                ),
                Err(Refus::Permission)
            );
        }
        for mauvais in [
            &[][..],
            &[b],
            &[b, a],
            &[a, a],
            &[a, Fenetre { cpu: 4096, ..b }],
            &[a, z(1 << 48)],
            &[a, z(0x700001)],
        ] {
            assert!(Exclusions::verifier(mauvais, 48, a.pci).is_err());
        }
        assert!(x.traduction(p(1 << 48), p(4096)).is_err());
        assert!(
            x.traduction(
                p(4096),
                Plage {
                    debut: 4096,
                    octets: 8192
                }
            )
            .is_err()
        );
        let dernier = z(u64::MAX - 4095);
        let bord = [dernier];
        let y = Exclusions::verifier(&bord, 64, dernier.pci).unwrap();
        assert_eq!(y.traduction(p(4096), dernier.pci), Err(Refus::Permission));
        assert!(
            Exclusions::verifier(
                &bord,
                64,
                Plage {
                    debut: dernier.cpu,
                    octets: 8192
                }
            )
            .is_err()
        );
    }

    impl Inventaire<'_> {
        fn partage(
            &self,
            p: Patrimoine<'_>,
            b: Bail,
            ponts: &[PontIsole],
            x2: bool,
            lot: &[Mapping],
        ) -> Resultat<()> {
            let v = p.vue;
            let l = v.lien;
            // Le choix du silicium reste celui du Port. Exiger TES, RTPS, QIES,
            // IRES et IRTPS, sans transmission directe compatible (CFIS).
            let (base, bits, alias) = if let Some(r) = p.commutation_ram {
                if !ponts.is_empty() {
                    return Err(Refus::Ambigu);
                }
                r.verifier(self.fonctions, p, b)?;
                self.groupe_controle(b.source, x2, |a, _| {
                    // Carte::verifier a déjà lié les bus exacts de chaque port.
                    r.ports
                        .iter()
                        .any(|q| q.adresse() == a)
                        .then_some(())
                        .ok_or(Refus::Couverture)
                })?
            } else {
                self.groupe_avec_ponts(b.source, x2, ponts)?
            };
            // Premier profil protégé limité à une NIC sans alias. Les alias
            // des voisins conservent leur domaine. Tous les ponts de l'unité
            // exigent une preuve, y compris les trajets hors chemin de la NIC.
            if alias != [b.source.rid]
                || b.source.segment != l.segment
                || b.source.rid != l.cible
                || self.classe(b.source)? != 0x020000
                || base != l.unite
                || b.incarnation == 0
                || b.epoque != l.generation
                || b.titulaire == 0
                || b.demarrage == [0; 16]
                || b.demarrage != l.boot[..16]
                || b.pci.1 >> 8 != 0x020000
                || b.did == 0
                || b.vecteur < 32
                || b.vecteur == 255
                || lot.is_empty()
                || l.rtaddr & 4095 != 0
                || l.gsts & 0xc780_0000 != 0xc700_0000
                || p.garde == [0; 32]
                || p.stockage == [0; 32]
            {
                return Err(Refus::Portee);
            }
            let exclusions = Exclusions::verifier(p.decodages, bits, b.bar)?;
            exclusions.confronter(self.fonctions, p.registres_bar, p.barres, b.source, b.bar)?;
            if p.protegees
                .iter()
                .any(|&a| croise(a, b.bar, bits) != Ok(false))
                || self.unites.iter().any(|&a| {
                    croise(
                        Plage {
                            debut: a,
                            octets: 4096,
                        },
                        b.bar,
                        bits,
                    ) != Ok(false)
                })
            {
                return Err(Refus::Permission);
            }
            // Tout pont du segment doit être couvert, même si sa propre
            // fonction dépend d'une autre unité. Un chemin incomplet bloque.
            let mut n = 0;
            for (f, &u) in self.fonctions.iter().zip(&self.affectation) {
                // Un GPU ou une fonction opaque reste un veto, même hors DRHD.
                if (f.classe == 0x060400) != f.pont.is_some()
                    || !matches!(
                        f.classe,
                        0x020000 | 0x060400 | 0x010601 | 0x010802 | 0x0c0330
                    )
                {
                    return Err(Refus::Role);
                }
                if let Some(buses) = f.pont {
                    n += 1;
                    if p.commutation_ram.is_none()
                        && ponts
                            .iter()
                            .filter(|a| a.adresse == f.adresse && a.buses == buses)
                            .count()
                            != 1
                    {
                        return Err(Refus::Portee);
                    }
                }
                if u != base {
                    continue;
                }
                if matches!(f.classe, 0x010601 | 0x010802) {
                    let sid = f.adresse.rid;
                    let c = v
                        .consommateurs
                        .iter()
                        .find(|c| c.sid == sid)
                        .ok_or(Refus::Stockage)?;
                    if !p.voisins.iter().any(|m| m.domaine.did == c.domaine)
                        || !p.routes.iter().any(|r| r.0 == sid)
                    {
                        return Err(Refus::Stockage);
                    }
                }
            }
            if n != p.commutation_ram.map_or(ponts.len(), |r| r.ports.len())
                || v.consommateurs.len() < 2
            {
                return Err(Refus::Portee);
            }
            for (i, c) in v.consommateurs.iter().enumerate() {
                if c.domaine == 0
                    || (c.sid == l.cible) != (c.domaine == b.did)
                    || v.consommateurs[..i]
                        .iter()
                        .any(|a| (a.alias == c.alias) != (a.domaine == c.domaine))
                {
                    return Err(Refus::Domaine);
                }
            }
            for (i, &(s, k, t)) in p.routes.iter().enumerate() {
                if s == l.cible
                    || k == b.index
                    || t == b.vecteur
                    || t < 32
                    || t == 255
                    || !v.consommateurs.iter().any(|c| c.sid == s)
                    || p.routes[..i].iter().any(|&(_, a, z)| a == k || z == t)
                {
                    return Err(Refus::Ambigu);
                }
            }
            let racine = Plage {
                debut: l.rtaddr,
                octets: 4096,
            };
            fin(racine, bits)?;
            if !p.protegees.iter().any(|&z| {
                z.debut <= racine.debut && fin(z, bits).is_ok_and(|f| f >= racine.debut + 4095)
            }) {
                return Err(Refus::Permission);
            }
            for &z in p.protegees {
                fin(z, bits)?;
            }
            // Profil IRTA de 256 entrées, sans compatibilité IRQ directe.
            if b.index >= 256
                || p.routes.iter().any(|r| r.1 >= 256)
                || b.service[0] != l.rtaddr
                || b.service[1] & 4095 != 7
            {
                return Err(Refus::Portee);
            }
            let [rt, ir, q, w] = b.service;
            let pages = [rt, ir & !4095, q, w];
            for (i, &addr) in pages.iter().enumerate() {
                let z = Plage {
                    debut: addr,
                    octets: 4096,
                };
                fin(z, bits)?;
                exclusions.hors(z, bits)?;
                if pages[..i].contains(&addr)
                    || self.unites.contains(&addr)
                    || !p
                        .protegees
                        .iter()
                        .any(|&a| a.debut <= addr && fin(a, bits).is_ok_and(|f| f >= addr + 4095))
                {
                    return Err(Refus::Permission);
                }
            }
            // Les fenêtres réservées à un voisin restent en identité.
            // Le bail Ethernet ne peut jamais partager leur mémoire.
            let tous = || p.voisins.iter().chain(lot);
            for (i, &m) in tous().enumerate() {
                let r = m.traduction.ram;
                fin(r, bits)?;
                if croise(r, b.bar, bits)? {
                    return Err(Refus::Permission);
                }
                exclusions.traduction(iova(m), r)?;
                // Quatre niveaux et une page par entrée du bail Ethernet.
                if i >= p.voisins.len() && r.octets != 4096 {
                    return Err(Refus::Plage);
                }
                if m.domaine.unite != base
                    || (i >= p.voisins.len()) != (m.domaine.did == b.did)
                    || !v.consommateurs.iter().any(|c| c.domaine == m.domaine.did)
                {
                    return Err(Refus::Domaine);
                }
                for &z in p.protegees {
                    if croise(r, z, bits)? {
                        return Err(Refus::Permission);
                    }
                }
                for &a in &self.unites {
                    if croise(
                        r,
                        Plage {
                            debut: a,
                            octets: 4096,
                        },
                        bits,
                    )? {
                        return Err(Refus::Permission);
                    }
                }
                for &a in tous().take(i) {
                    if croise(r, a.traduction.ram, bits)?
                        || (m.domaine == a.domaine && croise(iova(m), iova(a), 48)?)
                    {
                        return Err(Refus::Permission);
                    }
                }
            }
            for &(sid, z) in v.reservations {
                let did = v
                    .consommateurs
                    .iter()
                    .find(|c| c.sid == sid)
                    .ok_or(Refus::Reservation)?
                    .domaine;
                if !p
                    .voisins
                    .iter()
                    .any(|m| m.domaine.did == did && m.traduction.ram == z && iova(*m) == z)
                {
                    return Err(Refus::Reservation);
                }
            }
            Ok(())
        }
    }

    /// Origine protégée non copiable, sans conversion en origine froide
    /// ou dormante. La racine, les voisins et les réservations restent en place.
    #[must_use]
    pub struct Protegee<'a, P: Surveillance> {
        source: &'a mut P,
        voisin: Option<voisin::Suivi<'a>>,
        attendu: Patrimoine<'a>,
        bail: Bail,
        lot: &'a [Mapping],
        journal: core::cell::RefCell<alloc::vec::Vec<Intervalle>>,
        perdue: core::cell::Cell<bool>,
        reserve: bool,
    }
    impl<P: Surveillance> Protegee<'_, P> {
        fn isoler(&mut self) {
            if self.reserve {
                self.source.isoler(self.attendu.vue.lien);
                self.reserve = false;
            }
        }
        fn continuite(&self) -> Option<()> {
            if self.perdue.replace(true) {
                return None;
            }
            let mut ok = None;
            self.source.consulter(|o| ok = self.controler(o));
            ok?;
            self.perdue.set(false);
            Some(())
        }
        fn controler(&self, o: Observation<'_>) -> Option<()> {
            if o.bail != self.bail
                || o.lot != self.lot
                || o.incident.is_some()
                || o.patrimoine != self.attendu
                || self.source.constater() != Some(self.attendu.vue)
            {
                return None;
            }
            let mut j = self.journal.try_borrow_mut().ok()?;
            // Le producteur scelle une nouvelle borne à chaque observation.
            // Le préfixe précédent est immuable. Rejouer la dernière vue
            // ne couvre jamais une commande venant de se terminer.
            if o.intervalles.len() <= j.len()
                || o.intervalles.len() > crate::BUDGET_DEFAUT / core::mem::size_of::<Intervalle>()
                || !o.intervalles.starts_with(&j)
            {
                return None;
            }
            let l = self.attendu.vue.lien;
            let mut fin = j.last().map_or(0, |x| x.fin);
            let mut phase = j.last().map(|x| x.phase);
            use Passage::*;
            for (i, x) in o.intervalles.iter().enumerate().skip(j.len()) {
                let prefixe = &o.intervalles[..i];
                if x.debut != fin
                    || x.fin <= fin
                    || x.lien != l
                    || !pieces_fraiches(prefixe, &x.pieces)
                    || (x.phase == SortieEfi && prefixe.last()?.carte != x.carte)
                    || x.garde != self.attendu.garde
                    || x.carte == [0; 32]
                    || !matches!(
                        (phase, x.phase),
                        (None, PremierePage)
                            | (Some(PremierePage | RepriseEfi), RepriseEfi | SortieEfi)
                            | (Some(SortieEfi), Recouvrement)
                            | (Some(Recouvrement | Noyau), Noyau)
                    )
                    || (matches!(x.phase, SortieEfi | Recouvrement | Noyau)
                        && x.carte != l.carte_finale)
                {
                    return None;
                }
                fin = x.fin;
                phase = Some(x.phase);
            }
            if phase != Some(Noyau) || fin != o.maintenant {
                return None;
            }
            if let Some(voisin) = &self.voisin {
                voisin.controler(l, fin)?;
            }
            let suite = &o.intervalles[j.len()..];
            j.try_reserve_exact(suite.len()).ok()?;
            j.extend_from_slice(suite);
            Some(())
        }
        /// Mémoriser sous la même garde la borne observée avant retrait.
        pub fn commencer_retrait_stockage(
            &mut self,
            lien: Liaison,
            b: Bail,
            lot: &[Mapping],
        ) -> Resultat<()> {
            self.verifier_pour(Some(lien), b, lot)?;
            if self
                .voisin
                .as_mut()
                .and_then(voisin::Suivi::commencer)
                .is_none()
            {
                self.perdue.set(true);
                self.isoler();
                return Err(Refus::Stockage);
            }
            Ok(())
        }

        /// Relecture terminale après la borne enregistrée. Le demandeur ne
        /// fournit ni horodatage ni accord de restitution.
        pub fn verifier_fin_stockage(
            &mut self,
            lien: Liaison,
            b: Bail,
            lot: &[Mapping],
        ) -> Resultat<()> {
            self.verifier_pour(Some(lien), b, lot)?;
            if self
                .voisin
                .as_ref()
                .and_then(voisin::Suivi::depuis_retrait)
                .is_none()
            {
                self.perdue.set(true);
                self.isoler();
                return Err(Refus::Stockage);
            }
            Ok(())
        }

        /// Veto aux bornes du bail, sous la même exclusion. Ne libère rien.
        pub fn verifier(&mut self, b: Bail, lot: &[Mapping]) -> Resultat<()> {
            self.verifier_pour(Some(self.attendu.vue.lien), b, lot)
        }
        /// Le courtier indique l'origine qu'il conserve sous exclusion. Le
        /// préfixe de démarrage du jeton seul ne lie ni carte ni voisins.
        /// Aucun droit d'accès supplémentaire ne découle de ce recoupement.
        pub fn verifier_pour(
            &mut self,
            lien: Option<Liaison>,
            b: Bail,
            lot: &[Mapping],
        ) -> Resultat<()> {
            if lien != Some(self.attendu.vue.lien)
                || b != self.bail
                || lot != self.lot
                || self.continuite().is_none()
            {
                self.perdue.set(true);
                self.isoler();
                return Err(Refus::Continuite);
            }
            Ok(())
        }
    }
    impl<P: Surveillance> Drop for Protegee<'_, P> {
        fn drop(&mut self) {
            self.isoler();
        }
    }

    // Adaptateur privé : chaque constat de la remise historique contrôle
    // également la continuité. Aucun appelant ne peut rejouer la cession
    // en invoquant directement les méthodes de Plateforme sur la garde.
    struct Controle<'b, 'a, P: Surveillance>(&'b mut Protegee<'a, P>);
    impl<P: Surveillance> Plateforme for Controle<'_, '_, P> {
        fn constater(&self) -> Option<Vue<'_>> {
            self.0.continuite()?;
            Some(self.0.attendu.vue)
        }
        fn reserver_ferme(&mut self, v: Vue<'_>) -> Reservation {
            if self.constater() != Some(v) {
                return Reservation::Refus;
            }
            self.0.reserve = true;
            let r = self.0.source.reserver_ferme(v);
            self.0.reserve = r != Reservation::Refus;
            r
        }
        fn achever(&mut self, e: Etape, n: u64) -> Option<Accuse<'_>> {
            self.0.continuite()?;
            self.0.source.achever(e, n)
        }
        fn sceller_ferme(&mut self, v: Vue<'_>) -> bool {
            self.constater() == Some(v)
                && self.0.source.sceller_ferme(v)
                && self.constater() == Some(v)
        }
    }
    /// Résultat du commutateur en mémoire. Aucun accès à Protegee ni
    /// conversion en origine utilisable par un courtier matériel.
    #[must_use]
    pub struct GardeRam<'a, P: Surveillance>(Protegee<'a, P>);
    impl<P: Surveillance> GardeRam<'_, P> {
        pub fn verifier(&mut self, b: Bail, lot: &[Mapping]) -> Resultat<()> {
            self.0.verifier(b, lot)
        }
        pub fn verifier_pour(
            &mut self,
            lien: Option<Liaison>,
            b: Bail,
            lot: &[Mapping],
        ) -> Resultat<()> {
            self.0.verifier_pour(lien, b, lot)
        }
    }

    impl Inventaire<'_> {
        pub fn reprendre_sur_trajets_ram<'a, P: Surveillance>(
            &self,
            p: &'a mut P,
            attendu: Patrimoine<'a>,
            bail: Bail,
            lot: &'a [Mapping],
            x2: bool,
        ) -> core::result::Result<GardeRam<'a, P>, Issue> {
            if attendu.commutation_ram.is_none() {
                return Err(Issue::Refus);
            }
            self.garder(p, attendu, bail, lot, &[], x2, None)
                .map(GardeRam)
        }

        /// Origine réservée au modèle de racine active conservée. Le producteur
        /// fournit un registre complet indépendant, une génération non rejouable
        /// et une protection couvrant aussi les agents persistants et routes P2P.
        /// Aucun effet sur les tables matérielles. Lors de toute incertitude après
        /// réservation la plateforme garde la propriété et toutes les ressources.
        pub fn reprendre_protegee<'a, P: Surveillance>(
            &self,
            p: &'a mut P,
            attendu: Patrimoine<'a>,
            bail: Bail,
            lot: &'a [Mapping],
            ponts: &[PontIsole],
            x2: bool,
        ) -> core::result::Result<Protegee<'a, P>, Issue> {
            if attendu.commutation_ram.is_some() {
                return Err(Issue::Refus);
            }
            self.garder(p, attendu, bail, lot, ponts, x2, None)
        }

        /// Variante à choisir avant le gel. Un témoin absent ne permet aucun
        /// repli vers une reprise générique pendant la même tentative.
        pub fn reprendre_avec_stockage<'a, P: Surveillance>(
            &self,
            p: &'a mut P,
            attendu: Patrimoine<'a>,
            bail: Bail,
            lot: &'a [Mapping],
            ponts: &[PontIsole],
            x2: bool,
            voisin: voisin::Suivi<'a>,
        ) -> core::result::Result<Protegee<'a, P>, Issue> {
            if attendu.commutation_ram.is_some() || voisin.attribue(self, attendu, bail).is_none() {
                return Err(Issue::Refus);
            }
            self.garder(p, attendu, bail, lot, ponts, x2, Some(voisin))
        }

        fn garder<'a, P: Surveillance>(
            &self,
            p: &'a mut P,
            attendu: Patrimoine<'a>,
            bail: Bail,
            lot: &'a [Mapping],
            ponts: &[PontIsole],
            x2: bool,
            voisin: Option<voisin::Suivi<'a>>,
        ) -> core::result::Result<Protegee<'a, P>, Issue> {
            self.partage(attendu, bail, ponts, x2, lot)
                .map_err(|_| Issue::Refus)?;
            let mut g = Protegee {
                source: p,
                voisin,
                reserve: false,
                attendu,
                bail,
                lot,
                journal: Default::default(),
                perdue: core::cell::Cell::new(false),
            };
            match self.remettre_ferme(&mut Controle(&mut g), attendu.vue) {
                Issue::GardeFermee => Ok(g),
                e => Err(e),
            }
        }
    }

    /// Remise coopérative strictement RAM. Aucun pointeur EFI, aucun appel Live.
    /// Les identifiants sont locaux à un démarrage. Le profil accepte un seul
    /// enfant terminal, aucun autre consommateur de la cible. Une énumération
    /// incomplète doit échouer avant sa réduction à cette forme.
    pub mod cooperation {
        use super::*;
        use crate::pcie::roles;
        type Empreinte = [u8; 32];
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Agent {
            pub binding: u64,
            pub image: u64,
            pub mesure: Empreinte,
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Cible {
            pub racine: u64,
            pub nic: u64,
            pub enfant: u64,
            pub bus: Agent,
            pub pilote: Agent,
        }
        impl Cible {
            fn valide(self) -> bool {
                Relations::de(self).identites()
                    && self.bus.mesure != [0; 32]
                    && self.pilote.mesure != [0; 32]
            }
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Portee {
            pub origine: Liaison, // carte finale encore inconnue
            pub garde: Empreinte,
            pub stockage: Empreinte,
            pub bail: Bail,
            pub cible: Cible,
        }
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Operation {
            Inventaire,
            Detacher { nic: u64, binding: u64, enfant: u64 },
            Carte,
            Sortir { cle: u64 },
            Relais,
            Controle,
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum Ouverture {
            Gestion {
                controleur: u64,
                agent: u64,
            },
            Enfant {
                controleur: u64,
                agent: u64,
                enfant: u64,
            },
        }
        /// Chaque vue est rattachée par le producteur à une acquisition sous le
        /// gel du Point. Le numéro de handle n'a de sens que dans cette origine.
        #[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
        pub struct OrigineUsages {
            pub boot: [u8; 32],
            pub generation: u64,
            pub incarnation: u64,
            pub rang: u64,
        }

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
        pub enum Protocole {
            Racine,
            Pci,
            /// Identifiant injectif dans le dictionnaire du relevé.
            Autre(u64),
            /// Protocole de test du seul transport de coopération EFI.
            Auxiliaire,
        }

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
        pub struct Usage {
            pub hote: u64,
            pub agent: u64,
            pub controleur: Option<u64>,
            pub protocole: Protocole,
            pub attribut: u32,
            pub compte: u32,
        }

        #[derive(Clone, Copy)]
        pub struct InventaireUsages<'a> {
            pub origine: OrigineUsages,
            pub complet: bool,
            pub usages: &'a [Usage],
            pub liaisons: &'a [(u64, u64)],
            pub stockage: &'a [u64],
            pub demarrage: &'a [u64],
            /// Usage agrégé sans détail. Un ControllerHandle nul observé
            /// (BY_HANDLE_PROTOCOL par exemple) est au contraire une donnée.
            pub sans_cible: bool,
        }

        /// Deux acquisitions du même périmètre, avant toute sélection. Le
        /// producteur doit fournir une référence indépendante de la lecture,
        /// collectée sous la même garde. Des adresses disjointes et des listes
        /// égales ne démontrent jamais, à elles seules, cette indépendance.
        #[derive(Clone, Copy)]
        pub struct Dependances<'a> {
            pub lecture: InventaireUsages<'a>,
            pub reference: InventaireUsages<'a>,
        }

        /// Indicateurs cumulatifs sans titre. Une observation partielle peut
        /// révéler un conflit mais ne peut jamais certifier une absence.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct AnalyseUsages {
            pub invalide: bool,
            pub forme: bool,
            pub consultation: bool,
            pub gestion: bool,
            pub descendant: bool,
            pub parents_multiples: bool,
            pub image_partagee: bool,
            pub stockage: bool,
            pub demarrage: bool,
            pub sans_cible: bool,
            pub limite: bool,
            pub incomplet: bool,
        }

        impl AnalyseUsages {
            pub fn motif(&self) -> &'static str {
                for (present, nom) in [
                    (self.invalide, "invalide"),
                    (self.forme, "forme"),
                    (self.consultation, "consultation"),
                    (self.gestion, "gestion"),
                    (self.descendant, "descendant"),
                    (self.parents_multiples, "parents_multiples"),
                    (self.image_partagee, "image_partagee"),
                    (self.stockage, "stockage"),
                    (self.demarrage, "demarrage"),
                    (self.sans_cible, "sans_cible"),
                    (self.limite, "limite"),
                    (self.incomplet, "incomplet"),
                ] {
                    if present {
                        return nom;
                    }
                }
                "ok"
            }
        }

        /// Projection exhaustive des relations affectées. Les mesures d'image
        /// viennent du vérificateur de provenance indépendant des noms déclarés.
        /// Les handles sans rapport restent dans le périmètre surveillé des voisins.
        #[derive(Clone, Copy)]
        pub struct Graphe<'a> {
            pub lignes: &'a [(Ouverture, u32)],
            /// Déclarations Driver Binding. Mesures des images obtenues à part.
            pub liaisons: &'a [(u64, u64)],
            pub images: &'a [Agent],
            pub complet: bool,
            pub enfant_present: bool,
            pub dependance_demarrage: bool,
            pub dependances: Dependances<'a>,
        }
        // Forme commune des ouvertures affectées. Aucun droit, gel ou témoin
        // d'identité d'image ne peut être produit à partir de ces relations.
        struct Relations {
            racine: u64,
            nic: u64,
            enfant: u64,
            bus: (u64, u64),
            pilote: (u64, u64),
        }
        impl Relations {
            fn de(c: Cible) -> Self {
                Self {
                    racine: c.racine,
                    nic: c.nic,
                    enfant: c.enfant,
                    bus: (c.bus.binding, c.bus.image),
                    pilote: (c.pilote.binding, c.pilote.image),
                }
            }

            fn identites(&self) -> bool {
                let h = [
                    self.racine,
                    self.nic,
                    self.enfant,
                    self.bus.0,
                    self.pilote.0,
                ];
                h.iter()
                    .enumerate()
                    .all(|(i, x)| *x != 0 && !h[..i].contains(x))
                    && self.bus.1 != self.pilote.1
                    && [self.bus, self.pilote]
                        .iter()
                        .all(|(b, i)| *i != 0 && (i == b || !h.contains(i)))
            }

            fn concordent(
                &self,
                avant: bool,
                lignes: &[(Ouverture, u32)],
                liaisons: &[(u64, u64)],
            ) -> bool {
                use Ouverture::*;
                let attendu = [
                    (
                        Enfant {
                            controleur: self.racine,
                            agent: self.bus.0,
                            enfant: self.nic,
                        },
                        1,
                    ),
                    (
                        Gestion {
                            controleur: self.nic,
                            agent: self.pilote.0,
                        },
                        1,
                    ),
                    (
                        Enfant {
                            controleur: self.nic,
                            agent: self.pilote.0,
                            enfant: self.enfant,
                        },
                        1,
                    ),
                ];
                let attendu = &attendu[..if avant { 3 } else { 1 }];
                liaisons.len() == 2
                    && liaisons.contains(&self.bus)
                    && liaisons.contains(&self.pilote)
                    && lignes.len() == attendu.len()
                    && attendu.iter().all(|x| lignes.contains(x))
            }
        }

        /// Observation privée avant transfert. Les couples portent les identités
        /// locales (DriverBindingHandle, ImageHandle). Même un accord complet
        /// reste insuffisant pour produire une Cible ou entrer dans produire.
        #[cfg(feature = "observation-efi")]
        pub fn verifier_relations(
            racine: u64,
            nic: u64,
            enfant: u64,
            bus: (u64, u64),
            pilote: (u64, u64),
            lignes: &[(Ouverture, u32)],
            liaisons: &[(u64, u64)],
        ) -> bool {
            let r = Relations {
                racine,
                nic,
                enfant,
                bus,
                pilote,
            };
            r.identites() && r.concordent(true, lignes, liaisons)
        }

        // Les deux inventaires bruts restent distincts des trois lignes
        // projetées. Tri sans allocation après une réservation vérifiée :
        // la multiplicité est une valeur, jamais un nombre de copies à créer.
        use alloc::vec::Vec;

        fn reserver<T>(n: usize, budget: &mut usize) -> Option<Vec<T>> {
            *budget = budget.checked_sub(n.checked_mul(core::mem::size_of::<T>())?)?;
            let mut v = Vec::new();
            v.try_reserve_exact(n).ok()?;
            let excedent = v.capacity().checked_sub(n)?;
            *budget = budget.checked_sub(excedent.checked_mul(core::mem::size_of::<T>())?)?;
            Some(v)
        }

        fn trier<T: Ord + Copy>(v: &[T], budget: &mut usize) -> Option<Vec<T>> {
            let mut copie = reserver(v.len(), budget)?;
            copie.extend_from_slice(v);
            copie.sort_unstable();
            Some(copie)
        }

        #[derive(PartialEq, Eq)]
        struct Releve {
            usages: Vec<Usage>,
            liaisons: Vec<(u64, u64)>,
            stockage: Vec<u64>,
            demarrage: Vec<u64>,
        }

        impl Releve {
            fn octets(&self) -> Option<usize> {
                fn capacite<T>(v: &Vec<T>) -> Option<usize> {
                    v.capacity().checked_mul(core::mem::size_of::<T>())
                }
                capacite(&self.usages)?
                    .checked_add(capacite(&self.liaisons)?)?
                    .checked_add(capacite(&self.stockage)?)?
                    .checked_add(capacite(&self.demarrage)?)
            }

            fn de(v: &InventaireUsages<'_>, budget: &mut usize) -> Option<Self> {
                Some(Self {
                    usages: trier(v.usages, budget)?,
                    liaisons: trier(v.liaisons, budget)?,
                    stockage: trier(v.stockage, budget)?,
                    demarrage: trier(v.demarrage, budget)?,
                })
            }
        }

        impl InventaireUsages<'_> {
            fn intervalles(&self) -> Option<[(usize, usize); 4]> {
                fn intervalle<T>(s: &[T]) -> Option<(usize, usize)> {
                    let debut = s.as_ptr() as usize;
                    let fin = debut.checked_add(s.len().checked_mul(core::mem::size_of::<T>())?)?;
                    Some((debut, fin))
                }
                Some([
                    intervalle(self.usages)?,
                    intervalle(self.liaisons)?,
                    intervalle(self.stockage)?,
                    intervalle(self.demarrage)?,
                ])
            }
        }

        impl Dependances<'_> {
            fn distinctes(&self) -> Option<()> {
                let a = self.lecture.intervalles()?;
                let b = self.reference.intervalles()?;
                a.iter()
                    .all(|&(i, j)| b.iter().all(|&(x, y)| i == j || x == y || j <= x || y <= i))
                    .then_some(())
            }
        }

        // Les sommets sont les identités effectivement rencontrées. Ni le
        // nombre maximal de handles, ni leur plus grande valeur, ni les
        // dimensions du transport EFI v6 ne dimensionnent ce travail.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        enum Cle {
            Controleur(u64),
            Ouvreur(u64),
            Image(u64),
        }

        struct Sommet {
            cle: Cle,
            chef: usize,
            rang: u8,
            premier: u64,
            multiple: bool,
        }

        /// Composantes de dépendance sans choix d'ordre de retrait. Les liens
        /// orientés 08 et les rôles sont conservés dans le relevé pour la
        /// qualification, indépendamment de la fermeture transitive.
        struct Composantes(Vec<Sommet>);

        impl Composantes {
            fn relever(r: &Relations, v: &Releve, budget: &mut usize) -> Option<Self> {
                use Cle::*;
                let n = v
                    .usages
                    .len()
                    .checked_mul(3)?
                    .checked_add(v.liaisons.len().checked_mul(2)?)?
                    .checked_add(4)?;
                let mut sommets = reserver(n, budget)?;
                let mut ajouter = |cle| {
                    sommets.push(Sommet {
                        cle,
                        chef: 0,
                        rang: 0,
                        premier: 0,
                        multiple: false,
                    })
                };
                ajouter(Controleur(r.nic));
                ajouter(Controleur(r.enfant));
                ajouter(Ouvreur(r.pilote.0));
                ajouter(Image(r.pilote.1));
                for u in &v.usages {
                    ajouter(Controleur(u.hote));
                    ajouter(Ouvreur(u.agent));
                    if let Some(c) = u.controleur {
                        ajouter(Controleur(c));
                    }
                }
                for &(b, i) in &v.liaisons {
                    ajouter(Ouvreur(b));
                    ajouter(Image(i));
                }
                sommets.sort_unstable_by_key(|s| s.cle);
                sommets.dedup_by_key(|s| s.cle);
                for (i, s) in sommets.iter_mut().enumerate() {
                    s.chef = i;
                }
                // Un même handle de cette acquisition peut apparaître avec
                // plusieurs rôles. Propager le doute, sans jamais fabriquer
                // de relation de gestion, d'enfant ou de liaison à une image.
                let mut g = Self(sommets);
                for i in 0..g.0.len() {
                    let cle = g.0[i].cle;
                    let h = match cle {
                        Controleur(h) | Ouvreur(h) => h,
                        Image(_) => continue,
                    };
                    if cle == Controleur(h) && g.indice(Ouvreur(h)).is_some() {
                        g.reunir(cle, Ouvreur(h))?;
                    }
                    if g.indice(Image(h)).is_some() {
                        g.reunir(cle, Image(h))?;
                    }
                }
                Some(g)
            }

            fn indice(&self, cle: Cle) -> Option<usize> {
                self.0.binary_search_by_key(&cle, |s| s.cle).ok()
            }

            fn chef(&self, mut i: usize) -> usize {
                while self.0[i].chef != i {
                    i = self.0[i].chef;
                }
                i
            }

            fn reunir(&mut self, a: Cle, b: Cle) -> Option<()> {
                let mut i = self.chef(self.indice(a)?);
                let mut j = self.chef(self.indice(b)?);
                if i != j {
                    if self.0[i].rang < self.0[j].rang {
                        core::mem::swap(&mut i, &mut j);
                    } else if self.0[i].rang == self.0[j].rang {
                        self.0[i].rang = self.0[i].rang.checked_add(1)?;
                    }
                    self.0[j].chef = i;
                }
                Some(())
            }

            fn rattacher(&mut self, cle: Cle, source: u64) -> Option<()> {
                let i = self.indice(cle)?;
                let s = &mut self.0[i];
                s.multiple |= s.premier != 0 && s.premier != source;
                s.premier = source;
                Some(())
            }
        }

        #[derive(PartialEq, Eq)]
        enum Role {
            Pont,
            VersNic,
            Pilote,
            VersEnfant,
            Auxiliaire,
            Autre,
        }

        impl Role {
            fn retire(&self) -> bool {
                matches!(self, Self::Pilote | Self::VersEnfant | Self::Auxiliaire)
            }
        }

        impl Relations {
            fn role(&self, u: &Usage, aux: Option<u64>) -> Role {
                let source = match u.protocole {
                    Protocole::Racine if u.hote == self.racine && u.agent == self.bus.0 => {
                        roles::Source::Racine
                    }
                    Protocole::Pci if u.agent == self.pilote.0 => roles::Source::Pci,
                    Protocole::Auxiliaire
                        if u.agent == self.pilote.0
                            && aux == Some(u.hote)
                            && u.controleur == Some(u.hote)
                            && u.attribut == 16
                            && u.compte == 1 =>
                    {
                        return Role::Auxiliaire;
                    }
                    _ => return Role::Autre,
                };
                match roles::role(source, self.nic, u.hote, u.controleur, u.attribut, u.compte) {
                    roles::Role::Pont => Role::Pont,
                    roles::Role::VersNic => Role::VersNic,
                    roles::Role::Pilote => Role::Pilote,
                    roles::Role::VersEnfant if u.controleur == Some(self.enfant) => {
                        Role::VersEnfant
                    }
                    _ => Role::Autre,
                }
            }

            fn analyser(
                &self,
                v: &Releve,
                avant: bool,
                aux: Option<u64>,
                budget: &mut usize,
            ) -> Option<AnalyseUsages> {
                use Cle::*;
                let mut a = AnalyseUsages::default();
                let mut graphe = Composantes::relever(self, v, budget)?;
                let nic = Controleur(self.nic);
                graphe.reunir(nic, Controleur(self.enfant))?;
                graphe.reunir(nic, Ouvreur(self.pilote.0))?;
                graphe.reunir(nic, Image(self.pilote.1))?;

                a.invalide = !self.identites()
                    || aux.is_some_and(|h| {
                        [
                            0,
                            self.racine,
                            self.nic,
                            self.enfant,
                            self.bus.0,
                            self.bus.1,
                            self.pilote.0,
                            self.pilote.1,
                        ]
                        .contains(&h)
                    });
                for liste in [&v.stockage, &v.demarrage] {
                    a.invalide |= liste.first() == Some(&0) || liste.windows(2).any(|p| p[0] == p[1]);
                }
                // Ni fusion de deux bindings, ni inférence de leur identité
                // à partir d'une simple égalité avec un numéro d'image.
                a.invalide |= v.liaisons.windows(2).any(|p| p[0].0 == p[1].0);
                for &(b, i) in &v.liaisons {
                    a.invalide |= b == 0 || i == 0 || aux == Some(b) || aux == Some(i);
                    graphe.reunir(Ouvreur(b), Image(i))?;
                    graphe.rattacher(Image(i), b)?;
                    a.invalide |= [b, i].iter().any(|h| [self.nic, self.enfant].contains(h));
                }

                a.invalide |= v.usages.windows(2).any(|p| {
                    let mut premier = p[0];
                    premier.compte = p[1].compte;
                    premier == p[1]
                });
                // Même diagnostic local que sur une liste PCI empruntée.
                // L'identité des rôles et la couverture sont vérifiées à part.
                let pci = |u: &Usage| u.protocole == Protocole::Pci && u.hote == self.nic;
                let mut direct = roles::Pli::nouveau(self.nic);
                direct.liste(
                    roles::Source::Pci,
                    self.nic,
                    v.usages.iter().filter(|u| pci(u)).map(|u| {
                        (
                            (u.agent != 0).then_some(u.agent),
                            u.controleur,
                            u.attribut,
                            u.compte,
                        )
                    }),
                );
                let direct = direct.diagnostic();
                a.consultation = direct.consultation;
                let (mut bus, mut gestion, mut enfant, mut auxiliaire) = (false, false, false, false);
                for u in &v.usages {
                    a.invalide |= u.hote == 0
                        || u.controleur == Some(0)
                        || roles::invalide(
                            u.hote,
                            (u.agent != 0).then_some(u.agent),
                            u.controleur,
                            u.attribut,
                            u.compte,
                        );
                    if u.attribut == 8 {
                        if let Some(c) = u.controleur {
                            graphe.rattacher(Controleur(c), u.hote)?;
                        }
                    }
                    let role = self.role(u, aux);
                    // L'auxiliaire EFI désigné ne peut avoir d'autre rôle,
                    // même dans une branche qui semblerait indépendante.
                    if role != Role::Auxiliaire {
                        a.invalide |= u.protocole == Protocole::Auxiliaire
                            || aux.is_some_and(|h| u.hote == h || u.agent == h || u.controleur == Some(h));
                    }
                    match role {
                        // La gestion du pont et le seul arc conservé vers la
                        // NIC ne rendent pas tous les frères dépendants.
                        Role::Pont => continue,
                        Role::VersNic => {
                            bus = true;
                            continue;
                        }
                        Role::Pilote => gestion = true,
                        Role::VersEnfant => enfant = true,
                        Role::Auxiliaire => auxiliaire = true,
                        Role::Autre => (),
                    }
                    graphe.reunir(Controleur(u.hote), Ouvreur(u.agent))?;
                    if let Some(c) = u.controleur {
                        graphe.reunir(Controleur(u.hote), Controleur(c))?;
                    }
                }
                a.forme = !bus
                    || avant && direct.agent_discordant
                    || gestion != avant
                    || enfant != avant
                    || auxiliaire != (avant && aux.is_some())
                    || !v.liaisons.contains(&self.bus)
                    || !v.liaisons.contains(&self.pilote);

                let groupe = graphe.chef(graphe.indice(nic)?);
                let concerne = |cle| graphe.indice(cle).is_some_and(|i| graphe.chef(i) == groupe);
                for s in &graphe.0 {
                    if s.multiple && (concerne(s.cle) || s.cle == Image(self.bus.1)) {
                        match s.cle {
                            Controleur(_) => a.parents_multiples = true,
                            Image(_) => a.image_partagee = true,
                            Ouvreur(_) => (),
                        }
                    }
                }
                for u in &v.usages {
                    let role = self.role(u, aux);
                    // Même si le pont est hors du sous-arbre retiré, sa
                    // propre gestion ne peut être contradictoire. Conserver
                    // ses autres enfants quand le même bus les gère.
                    if role == Role::Autre && u.hote == self.racine && u.protocole == Protocole::Racine {
                        a.gestion |=
                            matches!(u.attribut, 16 | 32 | 48) || u.attribut == 8 && u.agent != self.bus.0;
                    }
                    if (role == Role::Autre && concerne(Controleur(u.hote))) || (!avant && role.retire()) {
                        a.consultation |= !pci(u) && matches!(u.attribut, 1 | 2 | 4);
                        a.gestion |= matches!(u.attribut, 8 | 16 | 32 | 48);
                        a.descendant |= u.attribut == 8 && [self.nic, self.enfant].contains(&u.hote);
                    }
                }
                let atteint = |&h: &u64| {
                    concerne(Controleur(h)) || concerne(Ouvreur(h)) || concerne(Image(h)) || aux == Some(h)
                };
                a.stockage = v.stockage.iter().any(atteint);
                a.demarrage = v.demarrage.iter().any(atteint);
                Some(a)
            }
        }

        /// Lecture structurelle de laboratoire. N'exige aucune Cible mesurée
        /// et ne donne ni droit, ni attestation de couverture ou de provenance.
        pub fn analyser_usages(
            racine: u64,
            nic: u64,
            enfant: u64,
            bus: (u64, u64),
            pilote: (u64, u64),
            inventaire: InventaireUsages<'_>,
            avant: bool,
            auxiliaire: Option<u64>,
        ) -> AnalyseUsages {
            let r = Relations {
                racine,
                nic,
                enfant,
                bus,
                pilote,
            };
            let mut budget = crate::BUDGET_DEFAUT;
            let mut analyse = Releve::de(&inventaire, &mut budget)
                .and_then(|v| r.analyser(&v, avant, auxiliaire, &mut budget))
                .unwrap_or(AnalyseUsages {
                    limite: true,
                    ..Default::default()
                });
            analyse.sans_cible = inventaire.sans_cible;
            analyse.incomplet = !inventaire.complet;
            analyse
        }

        impl Graphe<'_> {
            // Le gel vérifie déjà Portee au complet par Constat::verifier.
            // Le rattachement doit aussi être propre à chacune des deux vues.
            fn exact(&self, q: &Point, avant: bool, aux: Option<u64>, budget: usize) -> Option<Releve> {
                let origine = OrigineUsages {
                    boot: q.portee.origine.boot,
                    generation: q.portee.origine.generation,
                    incarnation: q.portee.bail.incarnation,
                    rang: q.rang,
                };
                self.controler(q.portee.cible, origine, avant, aux, budget)
            }

            fn controler(
                &self,
                c: Cible,
                origine: OrigineUsages,
                avant: bool,
                aux: Option<u64>,
                mut budget: usize,
            ) -> Option<Releve> {
                let (lecture, reference) = (&self.dependances.lecture, &self.dependances.reference);
                for v in [lecture, reference] {
                    if v.origine != origine || !v.complet || v.sans_cible {
                        return None;
                    }
                }
                self.dependances.distinctes()?;
                let mut v = Releve::de(lecture, &mut budget)?;
                if v != Releve::de(reference, &mut budget)? {
                    return None;
                }
                let r = Relations::de(c);
                if r.analyser(&v, avant, aux, &mut budget)? != AnalyseUsages::default()
                    || !self.projection(c, avant)
                {
                    return None;
                }
                // Le reliquat attendu est possédé par le noyau. Aucun emprunt
                // de la source ne traverse la demande de déconnexion.
                if avant {
                    // Prévoir dès maintenant le même travail de relecture
                    // avec, en plus, le reliquat épinglé à travers l'arrêt.
                    budget.checked_sub(v.octets()?)?;
                    v.usages.retain(|u| !r.role(u, aux).retire());
                }
                Some(v)
            }

            fn projection(&self, c: Cible, avant: bool) -> bool {
                let r = Relations::de(c);
                self.complet
                    && !self.dependance_demarrage
                    && self.enfant_present == avant
                    && r.concordent(avant, self.lignes, self.liaisons)
                    && self.images.len() == 2
                    && self.images.contains(&c.bus)
                    && self.images.contains(&c.pilote)
            }
        }

        #[cfg(test)]
        mod usages_tests {
            use super::*;
            use Protocole::*;

            const BUS: Agent = Agent {
                binding: 4,
                image: 4,
                mesure: [4; 32],
            };
            const PILOTE: Agent = Agent {
                binding: 5,
                image: 6,
                mesure: [5; 32],
            };
            const CIBLE: Cible = Cible {
                racine: 1,
                nic: 2,
                enfant: 3,
                bus: BUS,
                pilote: PILOTE,
            };
            const LIENS: [(u64, u64); 2] = [(4, 4), (5, 6)];
            const TRIO: [(Ouverture, u32); 3] = [
                (
                    Ouverture::Enfant {
                        controleur: 1,
                        agent: 4,
                        enfant: 2,
                    },
                    1,
                ),
                (
                    Ouverture::Gestion {
                        controleur: 2,
                        agent: 5,
                    },
                    1,
                ),
                (
                    Ouverture::Enfant {
                        controleur: 2,
                        agent: 5,
                        enfant: 3,
                    },
                    1,
                ),
            ];
            const fn ligne(hote: u64, agent: u64, c: u64, protocole: Protocole, attribut: u32) -> Usage {
                Usage {
                    hote,
                    agent,
                    controleur: Some(c),
                    protocole,
                    attribut,
                    compte: 1,
                }
            }
            const PONT: Usage = ligne(1, 4, 1, Racine, 16);
            const VERS_NIC: Usage = ligne(1, 4, 2, Racine, 8);
            const GESTION: Usage = ligne(2, 5, 2, Pci, 16);
            const FILS: Usage = ligne(2, 5, 3, Pci, 8);
            const AUX: Usage = ligne(7, 5, 7, Auxiliaire, 16);

            #[derive(Clone)]
            struct Source {
                origine: OrigineUsages,
                usages: Vec<Usage>,
                liens: Vec<(u64, u64)>,
                stockage: Vec<u64>,
                demarrage: Vec<u64>,
            }
            impl Source {
                fn nouvelle(avant: bool) -> Self {
                    let mut usages = alloc::vec![PONT, VERS_NIC, ligne(1, 4, 80, Racine, 8)];
                    if avant {
                        usages.extend([GESTION, FILS]);
                    }
                    Self {
                        origine: origine(avant),
                        usages,
                        liens: LIENS.to_vec(),
                        stockage: alloc::vec![80, 81],
                        demarrage: alloc::vec![81],
                    }
                }
                fn vue(&self) -> InventaireUsages<'_> {
                    InventaireUsages {
                        usages: &self.usages,
                        liaisons: &self.liens,
                        stockage: &self.stockage,
                        demarrage: &self.demarrage,
                        origine: self.origine,
                        complet: true,
                        sans_cible: false,
                    }
                }
                fn analyse(&self) -> AnalyseUsages {
                    analyser_usages(1, 2, 3, LIENS[0], LIENS[1], self.vue(), true, None)
                }
                fn juger(&self, avant: bool, aux: Option<u64>) -> Option<Releve> {
                    let mut reference = self.clone();
                    reference.liens.reverse();
                    reference.usages.reverse();
                    reference.stockage.reverse();
                    comparer(self.vue(), reference.vue(), avant, aux)
                }
            }

            fn origine(avant: bool) -> OrigineUsages {
                OrigineUsages {
                    boot: [1; 32],
                    generation: 5,
                    incarnation: 8,
                    rang: if avant { 1 } else { 2 },
                }
            }
            fn comparer(
                lecture: InventaireUsages<'_>,
                reference: InventaireUsages<'_>,
                avant: bool,
                aux: Option<u64>,
            ) -> Option<Releve> {
                avec_budget(lecture, reference, avant, aux, crate::BUDGET_DEFAUT)
            }

            fn avec_budget(
                lecture: InventaireUsages<'_>,
                reference: InventaireUsages<'_>,
                avant: bool,
                aux: Option<u64>,
                budget: usize,
            ) -> Option<Releve> {
                Graphe {
                    lignes: &TRIO[..if avant { 3 } else { 1 }],
                    liaisons: &LIENS,
                    images: &[BUS, PILOTE],
                    complet: true,
                    enfant_present: avant,
                    dependance_demarrage: false,
                    dependances: Dependances { lecture, reference },
                }
                .controler(CIBLE, origine(avant), avant, aux, budget)
            }

            #[test]
            fn auxiliaire_designe_et_disparition() {
                let mut v = Source::nouvelle(true);
                let mut fin = Source::nouvelle(false);
                let ordinaire = v.juger(true, None).unwrap();
                assert!(ordinaire == fin.juger(false, None).unwrap());
                assert!(v.juger(true, Some(7)).is_none());
                v.usages.push(AUX);
                assert!(v.juger(true, None).is_none());
                assert!(v.juger(true, Some(3)).is_none());
                let reste = v.juger(true, Some(7)).unwrap();
                assert!(reste == ordinaire);
                assert!(reste == fin.juger(false, Some(7)).unwrap());
                fin.usages.push(AUX);
                assert!(fin.juger(false, Some(7)).is_none());
                fin.usages.pop();
                fin.stockage.push(1000);
                assert!(reste != fin.juger(false, Some(7)).unwrap());
                for autre in [
                    Usage { agent: 9, ..AUX },
                    Usage { compte: 2, ..AUX },
                    Usage { attribut: 2, ..AUX },
                    Usage {
                        controleur: Some(9),
                        ..AUX
                    },
                    Usage {
                        protocole: Pci,
                        ..AUX
                    },
                    ligne(8, 5, 8, Auxiliaire, 16),
                ] {
                    *v.usages.last_mut().unwrap() = autre;
                    assert!(v.juger(true, Some(7)).is_none());
                }
                *v.usages.last_mut().unwrap() = AUX;
                for extra in [
                    AUX,
                    ligne(7, 9, 7, Autre(4), 4),
                    ligne(90, 9, 7, Pci, 8),
                    ligne(90, 7, 90, Pci, 16),
                ] {
                    v.usages.push(extra);
                    assert!(v.juger(true, Some(7)).is_none());
                    v.usages.pop();
                }
                v.stockage.push(7);
                assert!(v.juger(true, Some(7)).is_none());
                v.stockage.pop();
                v.demarrage.push(7);
                assert!(v.juger(true, Some(7)).is_none());
            }

            #[test]
            fn deux_acquisitions_completes_a_la_meme_borne() {
                for avant in [true, false] {
                    let a = Source::nouvelle(avant);
                    let b = Source::nouvelle(avant);
                    let (x, y) = (a.vue(), b.vue());
                    assert!(comparer(x, y, avant, None).is_some());
                    assert!(comparer(x, x, avant, None).is_none());
                    let o = x.origine;
                    for autre in [
                        OrigineUsages {
                            rang: o.rang + 1,
                            ..o
                        },
                        OrigineUsages { generation: 7, ..o },
                        OrigineUsages {
                            incarnation: 2,
                            ..o
                        },
                        OrigineUsages { boot: [2; 32], ..o },
                    ] {
                        let faux = InventaireUsages {
                            origine: autre,
                            ..x
                        };
                        assert!(comparer(faux, y, avant, None).is_none());
                        assert!(comparer(y, faux, avant, None).is_none());
                    }
                    for faux in [
                        InventaireUsages {
                            complet: false,
                            ..x
                        },
                        InventaireUsages {
                            sans_cible: true,
                            ..x
                        },
                        InventaireUsages {
                            usages: &x.usages[1..],
                            ..x
                        },
                        InventaireUsages {
                            liaisons: &x.liaisons[1..],
                            ..x
                        },
                        InventaireUsages {
                            demarrage: &[],
                            ..x
                        },
                        InventaireUsages {
                            stockage: &x.stockage[..1],
                            ..x
                        },
                        InventaireUsages {
                            demarrage: &y.stockage[1..],
                            ..x
                        },
                    ] {
                        assert!(comparer(faux, y, avant, None).is_none());
                        assert!(comparer(y, faux, avant, None).is_none());
                    }
                }
            }

            #[test]
            fn gestion_et_enfant_de_meme_compte_mais_agents_distincts() {
                let mut v = Source::nouvelle(true);
                assert_eq!(v.analyse().motif(), "ok");
                v.usages.iter_mut().find(|u| **u == FILS).unwrap().agent = 9;
                let a = v.analyse();
                assert!(a.forme && a.gestion && a.descendant);
                assert!(v.juger(true, None).is_none());
                v.usages.reverse();
                assert_eq!(a, v.analyse());
            }

            #[test]
            fn diagnostic_transitif_sans_confusion_de_roles() {
                let mut v = Source::nouvelle(true);
                assert_eq!(v.analyse().motif(), "ok");
                v.usages.push(ligne(8000, 5, 8000, Pci, 16));
                assert_eq!(v.analyse().motif(), "gestion");
                v.usages.pop();
                v.usages.extend([
                    ligne(3, 10, 701, Autre(10), 8),
                    ligne(702, 11, 701, Autre(11), 8),
                    ligne(81, 12, 81, Autre(12), 4),
                ]);
                v.liens.extend([(10, 13), (11, 14), (12, 14)]);
                let a = v.analyse();
                assert!(a.gestion && a.consultation && a.stockage && a.demarrage);
                assert!(a.descendant && a.parents_multiples && a.image_partagee);
                assert_eq!(a.motif(), "consultation");
                v.usages.reverse();
                v.liens.reverse();
                assert_eq!(v.analyse(), a);
                v.liens[0].1 = 15;
                let b = v.analyse();
                assert!(b.gestion && b.descendant && b.parents_multiples);
                assert!(!b.consultation && !b.stockage && !b.demarrage && !b.image_partagee);
                v.usages.push(Usage {
                    controleur: None,
                    compte: u32::MAX,
                    ..ligne(2, 19, 2, Pci, 1)
                });
                let c = v.analyse();
                assert!(c.consultation && !c.sans_cible && !c.invalide);
            }

            #[test]
            fn gestion_de_racine_observee_sans_ambiguite() {
                let v = Source::nouvelle(true);
                let mut essais = [false; 6];
                for (i, autre) in [
                    PONT,
                    Usage { compte: 2, ..PONT },
                    Usage { agent: 16, ..PONT },
                    Usage {
                        controleur: Some(81),
                        ..PONT
                    },
                    Usage {
                        attribut: 48,
                        ..PONT
                    },
                    Usage {
                        attribut: 32,
                        ..PONT
                    },
                ]
                .iter()
                .enumerate()
                {
                    let mut cas = v.clone();
                    if i < 2 {
                        cas.usages[0] = *autre;
                    } else {
                        cas.usages.push(*autre);
                    }
                    essais[i] = cas.juger(true, None).is_some();
                }
                assert_eq!(essais, [true, false, false, false, false, false]);
                let mut cas = v.clone();
                cas.liens.push((7, BUS.image));
                assert!(cas.analyse().image_partagee);
                let mut cas = v.clone();
                cas.usages.push(ligne(81, CIBLE.enfant, 81, Autre(2), 4));
                assert!(cas.analyse().consultation);
                let mut cas = v.clone();
                cas.usages
                    .push(ligne(PILOTE.image, 80, PILOTE.image, Autre(2), 2));
                assert!(cas.analyse().consultation);
                let mut cas = v;
                cas.usages.remove(0);
                assert!(cas.juger(true, None).is_some());
            }

            #[test]
            fn budget_inclut_la_couverture_epinglee() {
                let v = Source::nouvelle(true);
                let reference = v.clone();
                let mut disponible = crate::BUDGET_DEFAUT;
                let premier = Releve::de(&v.vue(), &mut disponible).unwrap();
                let _ = Releve::de(&reference.vue(), &mut disponible).unwrap();
                Relations::de(CIBLE)
                    .analyser(&premier, true, None, &mut disponible)
                    .unwrap();
                let minimum = crate::BUDGET_DEFAUT - disponible + premier.octets().unwrap();
                let accord = |budget| avec_budget(v.vue(), reference.vue(), true, None, budget);
                assert!(accord(minimum - 1).is_none());
                let reste = accord(minimum).unwrap();
                let fin = Source::nouvelle(false);
                let seconde = fin.clone();
                let budget = minimum - reste.octets().unwrap();
                assert!(reste == avec_budget(fin.vue(), seconde.vue(), false, None, budget).unwrap());
            }

            #[test]
            fn depassement_et_identifiants_discontinus() {
                let mut v = Source::nouvelle(true);
                for i in 0..300 {
                    v.usages.push(ligne(u64::MAX - i, 4, 80, Autre(2), 4));
                }
                assert!(v.juger(true, None).is_some());
                v.usages.push(Usage { compte: 2, ..PONT });
                assert!(v.analyse().invalide);
                v.usages.resize(
                    crate::BUDGET_DEFAUT / core::mem::size_of::<Usage>() + 1,
                    PONT,
                );
                assert!(v.analyse().limite);
                assert!(v.juger(true, None).is_none());
                let mut budget = usize::MAX;
                assert!(reserver::<Usage>(usize::MAX, &mut budget).is_none());
            }
        }

        #[cfg(all(test, feature = "observation-efi"))]
        #[test]
        fn formes_de_remise_sans_titre() {
            use Ouverture::*;
            let lignes = [
                (
                    Gestion {
                        controleur: 2,
                        agent: 9,
                    },
                    1,
                ),
                (
                    Enfant {
                        controleur: 2,
                        agent: 9,
                        enfant: 8,
                    },
                    1,
                ),
                (
                    Enfant {
                        controleur: 3,
                        agent: 5,
                        enfant: 2,
                    },
                    1,
                ),
            ];
            let liens = [(9, 9), (5, 11)];
            let observer = |enfant, l: &[(Ouverture, u32)], b: &[(u64, u64)]| {
                verifier_relations(3, 2, enfant, (5, 11), (9, 9), l, b)
            };
            assert!(observer(8, &lignes, &liens));
            assert!(!observer(0, &lignes, &liens));
            assert!(!observer(8, &lignes[..2], &liens));
            assert!(!observer(8, &lignes, &[liens[0]; 2]));
            let mut double = lignes;
            double[1].1 = 2;
            assert!(!observer(8, &double, &liens));
            let cible = Cible {
                racine: 3,
                nic: 2,
                enfant: 8,
                bus: Agent {
                    binding: 5,
                    image: 11,
                    mesure: [1; 32],
                },
                pilote: Agent {
                    binding: 9,
                    image: 9,
                    mesure: [2; 32],
                },
            };
            let vide = InventaireUsages {
                origine: OrigineUsages::default(),
                complet: false,
                usages: &[],
                liaisons: &[],
                stockage: &[],
                demarrage: &[],
                sans_cible: false,
            };
            let mut g = Graphe {
                dependances: Dependances { lecture: vide, reference: vide },
                lignes: &lignes,
                liaisons: &liens,
                images: &[],
                complet: true,
                enfant_present: true,
                dependance_demarrage: false,
            };
            assert!(!g.projection(cible, true));
            let images = [cible.bus, cible.pilote];
            g.images = &images;
            assert!(g.projection(cible, true));
            assert!(!g.projection(cible, false));
            g.lignes = &lignes[2..];
            g.enfant_present = false;
            assert!(g.projection(cible, false));
            assert!(!g.projection(cible, true));
            g.dependance_demarrage = true;
            assert!(!g.projection(cible, false));
        }
        /// Témoin privilégié indépendant du retour EFI. None signifie inconnu.
        /// Les cinq soldes portent respectivement sur prêts, DMA, écritures
        /// postées, IRQ et callbacks. Le producteur exige en plus les achèvements
        /// des invalidations et le retrait effectif des droits du gestionnaire.
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Solde {
            pub restes: [u64; 5],
            pub repos: bool,
            pub dma_invalide: bool,
            pub irq_invalidee: bool,
            pub droits_retires: bool,
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Point {
            pub portee: Portee,
            pub rang: u64,
            pub tentative: u64,
            pub operation: Operation,
        }
        pub struct Constat {
            pub point: Point,
            pub gel_exclusif: bool,
            pub fermeture_autorisee: bool,
            pub agents_bornes: bool,
            pub pertes: u64,
            pub solde: Option<Solde>,
        }
        impl Constat {
            fn verifier(self, p: Point) -> Option<()> {
                (self.point == p
                    && self.gel_exclusif
                    && self.fermeture_autorisee
                    && self.agents_bornes
                    && self.pertes == 0
                    && (p.operation == Operation::Inventaire
                        || self.solde
                            == Some(Solde {
                                restes: [0; 5],
                                repos: true,
                                dma_invalide: true,
                                irq_invalidee: true,
                                droits_retires: true,
                            })))
                .then_some(())
            }
        }
        pub enum Reponse {
            Carte { cle: u64, empreinte: Empreinte },
            CleRefusee,
            Sortie,
            Relais,
            Controle,
        }
        /// Contrat du producteur privilégié du banc. Geler réserve une génération
        /// unique, en rétention durable même sur abandon. Avant le premier effet,
        /// garantir la garde depuis la première page et interdire toute reconnexion.
        /// Chaque constat couvre sans trou le préfixe depuis le gel (pertes latentes).
        /// Après la première tentative de sortie, seules carte et sortie restent
        /// des appels EFI. Aucun accès aux protocoles pour obtenir les soldes.
        pub trait Producteur {
            /// Désignation explicite avant le gel. Uniquement dans le banc
            /// EFI x64 qui possède ce protocole auxiliaire de test.
            #[cfg(all(target_os = "uefi", target_arch = "x86_64", feature = "observation-efi"))]
            fn auxiliaire(&self) -> Option<u64> {
                None
            }
            fn geler(&mut self, portee: Portee, avant: Patrimoine<'_>, lot: &[Mapping]) -> bool;
            fn inventaire(&mut self, p: Point) -> Option<(Constat, Graphe<'_>)>;
            /// Une seule demande explicite. Retour absent sur tout statut
            /// autre que succès. Relire le graphe même en cas de succès.
            fn detacher(&mut self, p: Point) -> Option<(Constat, Graphe<'_>)>;
            fn avancer(&mut self, p: Point) -> Option<(Constat, Reponse)>;
            /// Mesures des quatre sources communes à la surveillance noyau.
            /// La première tranche inclut inventaire, arrêt et première carte.
            /// Après un rejet la tranche suivante inclut rejet et nouvelle carte.
            fn sceller(&mut self, e: Evenement, carte: Empreinte) -> Option<[Mesure; 4]>;
        }
        #[must_use]
        pub struct Remise<'a> {
            cartes: alloc::vec::Vec<(u64, Empreinte)>,
            portee: Portee,
            journal: Chronique,
            avant: Patrimoine<'a>,
            lot: &'a [Mapping],
            ponts: &'a [PontIsole],
            x2: bool,
        }
        impl<'a> Remise<'a> {
            /// Recouper avec le journal du transport EFI avant consommation.
            /// Chaque ligne porte clé, empreinte brute et succès de la sortie.
            /// Une seule notification finale est exigée par ce profil de banc.
            /// Une divergence consomme la pièce, sans libérer le gel.
            pub fn recouper_sorties(
                self,
                appels: &[(u64, [u8; 32], bool)],
                notifications: usize,
            ) -> Option<Self> {
                if notifications != 1 || appels.is_empty() || appels.len() != self.cartes.len() {
                    return None;
                }
                for (i, &(cle, carte, succes)) in appels.iter().enumerate() {
                    if self.cartes[i] != (cle, carte) || succes != (i + 1 == appels.len()) {
                        return None;
                    }
                }
                Some(self)
            }
        }
        pub fn produire<'a>(
            inv: &Inventaire<'_>,
            p: &mut impl Producteur,
            cible: Cible,
            avant: Patrimoine<'a>,
            bail: Bail,
            lot: &'a [Mapping],
            ponts: &'a [PontIsole],
            x2: bool,
        ) -> Option<Remise<'a>> {
            if avant.commutation_ram.is_some() {
                return None;
            }
            if !inv.inventaire_concorde(avant.vue)
                || avant.vue.consommateurs.iter().any(|c| c.contrat == [0; 32])
                || avant
                    .vue
                    .consommateurs
                    .windows(2)
                    .any(|w| w[0].sid >= w[1].sid)
            {
                return None;
            }
            inv.partage(avant, bail, ponts, x2, lot).ok()?;
            let t = Portee {
                origine: avant.vue.lien,
                garde: avant.garde,
                stockage: avant.stockage,
                bail,
                cible,
            };
            #[cfg(all(target_os = "uefi", target_arch = "x86_64", feature = "observation-efi"))]
            let aux = p.auxiliaire();
            #[cfg(not(all(target_os = "uefi", target_arch = "x86_64", feature = "observation-efi")))]
            let aux = None;
            let l = t.origine;
            let c = t.cible;
            if !c.valide()
                || l.carte_finale != [0; 32]
                || l.generation == 0
                || l.generation != t.bail.epoque
                || l.cible != t.bail.source.rid
                || l.segment != t.bail.source.segment
                || [l.boot, l.titulaire, l.perimetre, t.garde, t.stockage].contains(&[0; 32])
                || !p.geler(t, avant, lot)
            {
                return None;
            }
            let mut rang = 0u64;
            let mut point = |operation, tentative| {
                rang = rang.checked_add(1)?;
                Some(Point {
                    portee: t,
                    rang,
                    tentative,
                    operation,
                })
            };
            let q = point(Operation::Inventaire, 0)?;
            let (a, g) = p.inventaire(q)?;
            a.verifier(q)?;
            let attendu = g.exact(&q, true, aux, crate::BUDGET_DEFAUT)?;
            let disponible = crate::BUDGET_DEFAUT.checked_sub(attendu.octets()?)?;
            // UEFI 2.11 DisconnectController : le dernier enfant entraîne également
            // l'arrêt de la gestion. Aucun second appel global de rattrapage.
            let q = point(
                Operation::Detacher {
                    nic: c.nic,
                    binding: c.pilote.binding,
                    enfant: c.enfant,
                },
                0,
            )?;
            let (a, g) = p.detacher(q)?;
            a.verifier(q)?;
            if g.exact(&q, false, aux, disponible)? != attendu {
                return None;
            }
            drop(attendu);
            let mut j = Chronique::nouvelle(l, t.garde);
            let mut tentative = 1u64;
            let mut cartes = alloc::vec::Vec::new();
            let mut precedente = None;
            let carte = loop {
                let q = point(Operation::Carte, tentative)?;
                let (a, r) = p.avancer(q)?;
                a.verifier(q)?;
                let Reponse::Carte { cle, empreinte } = r else {
                    return None;
                };
                let e = match precedente {
                    None => Evenement::Initial { cle },
                    Some(ancienne) => Evenement::CleRefusee {
                        ancienne,
                        nouvelle: cle,
                    },
                };
                j.ajouter(e, empreinte, p.sceller(e, empreinte)?)?;
                // Même budget d'inventaire que la chronique. Réserver avant la sortie.
                if cartes.len() >= crate::BUDGET_DEFAUT / core::mem::size_of::<(u64, Empreinte)>() {
                    return None;
                }
                cartes.try_reserve(1).ok()?;
                cartes.push((cle, empreinte));
                let q = point(Operation::Sortir { cle }, tentative)?;
                let (a, r) = p.avancer(q)?;
                a.verifier(q)?;
                match r {
                    Reponse::CleRefusee => {
                        precedente = Some(cle);
                        tentative = tentative.checked_add(1)?;
                    }
                    Reponse::Sortie => {
                        let e = Evenement::Sortie { cle };
                        j.ajouter(e, empreinte, p.sceller(e, empreinte)?)?;
                        break empreinte;
                    }
                    _ => return None,
                }
            };
            for (op, e) in [
                (Operation::Relais, Evenement::Relais),
                (Operation::Controle, Evenement::Controle),
            ] {
                let q = point(op, tentative)?;
                let (a, r) = p.avancer(q)?;
                a.verifier(q)?;
                matches!(
                    (op, r),
                    (Operation::Relais, Reponse::Relais) | (Operation::Controle, Reponse::Controle)
                )
                .then_some(())?;
                j.ajouter(e, carte, p.sceller(e, carte)?)?;
            }
            Some(Remise {
                cartes,
                portee: t,
                journal: j,
                avant,
                lot,
                ponts,
                x2,
            })
        }
        /// Comparer sous exclusion au registre privilégié du gel et consommer
        /// le droit de relève une seule fois. La rétention des ressources
        /// reste acquise sur échec, y compris après cette consommation.
        pub trait Destinataire: Surveillance {
            fn consommer_gel(&mut self, portee: Portee) -> bool;
        }
        impl Inventaire<'_> {
            /// Consommation unique. Relire le préfixe entier sur le moniteur
            /// local avant toute cession. Les contrôles historiques restent actifs
            /// à chaque borne suivante. Aucun titre matériel ne sort de ce chemin.
            pub fn reprendre_cooperative_ram<'a, P: Destinataire>(
                &self,
                preuve: Remise<'_>,
                cible: Cible,
                source: &'a mut P,
                attendu: Patrimoine<'a>,
                bail: Bail,
                lot: &'a [Mapping],
                ponts: &[PontIsole],
                x2: bool,
            ) -> core::result::Result<GardeRam<'a, P>, Issue> {
                let l = attendu.vue.lien;
                let t = Portee {
                    origine: Liaison {
                        carte_finale: [0; 32],
                        ..l
                    },
                    garde: attendu.garde,
                    stockage: attendu.stockage,
                    bail,
                    cible,
                };
                let mut initial = attendu;
                initial.vue.lien = t.origine;
                if preuve.avant != initial
                    || preuve.lot != lot
                    || preuve.ponts != ponts
                    || preuve.x2 != x2
                    || preuve.portee != t
                    || preuve.journal.lien != l
                    || attendu.commutation_ram.is_some()
                    || self.partage(attendu, bail, ponts, x2, lot).is_err()
                    || !source.consommer_gel(t)
                {
                    return Err(Issue::Quarantaine);
                }
                let mut g = Protegee {
                    voisin: None,
                    source,
                    attendu,
                    bail,
                    lot,
                    journal: Default::default(),
                    perdue: core::cell::Cell::new(false),
                    reserve: false,
                };
                if g.continuite().is_none()
                    || !g.journal.borrow().starts_with(&preuve.journal.lignes)
                {
                    return Err(Issue::Quarantaine);
                }
                if self.remettre_ferme(&mut Controle(&mut g), attendu.vue) != Issue::GardeFermee {
                    return Err(Issue::Quarantaine);
                }
                Ok(GardeRam(g))
            }
        }
    }
}
