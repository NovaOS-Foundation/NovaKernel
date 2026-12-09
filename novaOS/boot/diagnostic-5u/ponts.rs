// SPDX-License-Identifier: MIT
//! Validation passive des contrôles ACS sur un port PCIe énuméré. L'appelant
//! fournit un espace de configuration identifié et stable pendant la lecture.
use super::{Adresse, Refus, Resultat};

#[derive(Debug, PartialEq, Eq)]
pub struct PontIsole {
    pub(super) adresse: Adresse,
    pub(super) buses: (u8, u8),
}

#[path = "acs_intel.rs"]
mod intel;

impl PontIsole {
    pub fn lire(adresse: Adresse, mut mot: impl FnMut(usize) -> Option<u32>) -> Resultat<Self> {
        fn relever(
            adresse: Adresse,
            mot: &mut impl FnMut(usize) -> Option<u32>,
        ) -> Resultat<((u8, u8), usize, u32, u32, u32, (usize, u32))> {
            let mut r = |n| mot(n).filter(|v| *v != u32::MAX).ok_or(Refus::Portee);
            let ident = r(0)?;
            if matches!(ident as u16, 0 | 0xffff) {
                return Err(Refus::Portee);
            }
            let separe = intel::acs_separe(ident);
            if r(8)? >> 8 != 0x060400 || (r(12)? >> 16) & 127 != 1 || r(4)? & (1 << 20) == 0 {
                return Err(Refus::Portee);
            }
            let bus = r(0x18)?;
            let (primaire, secondaire, fin) = (bus as u8, (bus >> 8) as u8, (bus >> 16) as u8);
            if u16::from(primaire) != adresse.rid >> 8 || secondaire <= primaire || fin < secondaire
            {
                return Err(Refus::Portee);
            }
            let mut p = (r(0x34)? & 255) as usize;
            let mut vus = 0u64;
            let mut express = None;
            while p != 0 {
                if !(0x40..=0xfc).contains(&p) || p % 4 != 0 || vus & (1 << (p / 4)) != 0 {
                    return Err(Refus::Portee);
                }
                vus |= 1 << (p / 4);
                let h = r(p)?;
                if h as u8 == 0x10 {
                    // Port racine / port descendant PCIe. Les ponts de conversion
                    // PCI et les liens à ARI forwarding actif demandent une autre preuve.
                    if express.is_some()
                        || !matches!((h >> 20) & 15, 4 | 6)
                        || (h >> 16) & 15 != 2
                        || p > 0xd4
                        || r(p + 0x28)? & (1 << 5) != 0
                    {
                        return Err(Refus::Portee);
                    }
                    express = Some((p, h));
                }
                p = ((h >> 8) & 255) as usize;
            }
            let (pex, pcie) = express.ok_or(Refus::Portee)?;
            p = 0x100;
            let mut acs = None;
            loop {
                let h = r(p)?;
                if h == 0 {
                    break;
                }
                let id = h as u16;
                // Les capacités inconnues requièrent une analyse avant admission.
                // Longueurs minimales des en-têtes consultés : AER de port racine,
                // numéro de série (valeur non lue) et ACS.
                let taille = match (id, (h >> 16) & 15) {
                    (1, 1 | 2) => 56,
                    (3, 1) => 12,
                    (0x0d, 1) => {
                        if separe {
                            12
                        } else {
                            8
                        }
                    }
                    _ => return Err(Refus::Portee),
                };
                let suivant = (h >> 20) as usize;
                if suivant != 0 && (suivant < p + taille || suivant > 4092 || suivant % 4 != 0) {
                    return Err(Refus::Portee);
                }
                if p + taille > 4096 {
                    return Err(Refus::Portee);
                }
                if id == 0x0d {
                    if acs.is_some() || (h >> 16) & 15 != 1 || p > 0xff8 {
                        return Err(Refus::Portee);
                    }
                    acs = Some(p);
                }
                if suivant == 0 {
                    break;
                }
                p = suivant;
            }
            // Ne lire le contrôle qu'après validation de la chaîne complète.
            let p = acs.ok_or(Refus::Portee)?;
            let v = if separe {
                if (pcie >> 20) & 15 != 4 {
                    return Err(Refus::Portee);
                }
                intel::joindre_acs(r(p + 4)?, r(p + 8)?).ok_or(Refus::Permission)?
            } else {
                r(p + 4)?
            };
            let (cap, ctrl) = (v as u16, (v >> 16) as u16);
            // Source Validation, Translation Blocking, P2P Request &
            // Completion Redirect, Upstream Forwarding ; pas de Direct
            // Translated P2P. Profils plus permissifs non admis.
            if cap & 0x1f != 0x1f || ctrl & 0x1f != 0x1f || ctrl & !cap != 0 || ctrl & 0x40 != 0 {
                return Err(Refus::Permission);
            }
            Ok(((secondaire, fin), pex, pcie, bus, ident, (p, v)))
        }
        let a = relever(adresse, &mut mot)?;
        if a != relever(adresse, &mut mot)? {
            return Err(Refus::Continuite);
        }
        Ok(Self {
            adresse,
            buses: a.0,
        })
    }
}

/// Lecture de topologie et qualification par trajet. Ne produit jamais un
/// PontIsole. Aucune opération de configuration PCI ou de délégation Live.
pub mod trajets {
    use crate::{Adresse, Fonction, Plage, Position, Refus, Resultat};
    use alloc::vec::Vec;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Disposition {
        Separee,  // PCH 100, erratum 23
        Compacte, // PCH mobile 500
        Indeterminee,
        Banc, // uniquement le commutateur en mémoire
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Lecture {
        adresse: Adresse,
        ident: u32,
        revision: u8,
        buses: (u8, u8),
        commande: u16,
        // Une absence de relevé à 3c ne signifie pas ISA/VGA désactivés.
        heritage: Option<u16>,
        memoire: [Option<Plage>; 2],
        disposition: Disposition,
        acs: Option<(u16, u16)>,
        position: Option<u16>,
        nombre: u16,
        retour: bool,
        opaque: bool,
    }

    fn fin(z: Plage) -> Resultat<u64> {
        z.debut
            .checked_add(z.octets.checked_sub(1).ok_or(Refus::Plage)?)
            .ok_or(Refus::Plage)
    }
    fn touche(x: Plage, y: Plage) -> Resultat<bool> {
        Ok(x.debut <= fin(y)? && y.debut <= fin(x)?)
    }
    fn contient(x: Plage, y: Plage) -> Resultat<bool> {
        Ok(x.debut <= y.debut && fin(y)? <= fin(x)?)
    }
    fn fenetre(v: u32, haut: Option<(u32, u32)>, pref: bool) -> Resultat<Option<Plage>> {
        let mode = v & 15;
        if mode != (v >> 16) & 15 || mode > u32::from(pref) {
            return Err(Refus::Plage);
        }
        let (a, b) = if mode == 1 {
            haut.ok_or(Refus::Couverture)?
        } else {
            (0, 0)
        };
        let debut = (u64::from(a) << 32) | u64::from((v & 0xfff0) << 16);
        let dernier = (u64::from(b) << 32) | u64::from(v | 0xfffff);
        if debut > dernier {
            return Ok(None);
        }
        Ok(Some(Plage {
            debut,
            octets: (dernier - debut).checked_add(1).ok_or(Refus::Plage)?,
        }))
    }
    // Un bit par DWORD de l'espace étendu PCIe de 4096 octets.
    fn occuper(v: &mut [u64; 16], p: usize, n: usize) -> Resultat<()> {
        if p < 256 || p % 4 != 0 || n % 4 != 0 || p.checked_add(n).is_none_or(|x| x > 4096) {
            return Err(Refus::Portee);
        }
        for i in p / 4..(p + n) / 4 {
            let b = 1u64 << (i % 64);
            if v[i / 64] & b != 0 {
                return Err(Refus::Ambigu);
            }
            v[i / 64] |= b;
        }
        Ok(())
    }
    impl Lecture {
        pub fn identite(self) -> (u32, u8) {
            (self.ident, self.revision)
        }
        pub fn adresse(self) -> Adresse {
            self.adresse
        }
        pub fn fenetres(self) -> [Option<Plage>; 2] {
            self.memoire
        }
        pub fn disposition(self) -> Disposition {
            self.disposition
        }
        pub fn acs(self) -> Option<(u16, u16)> {
            self.acs
        }
        /// Observation élémentaire, jamais une décision globale. Aucun bit
        /// absent ne devient une propriété fixe présumée du complexe racine.
        pub fn controle(self, flux: Flux) -> Option<bool> {
            let masque = match flux {
                Flux::Requete => 4,
                Flux::Completion => 8,
                Flux::Traduit => 2,
            };
            self.bit(masque)
        }
        fn bit(self, masque: u16) -> Option<bool> {
            let (cap, ctl) = self.acs?;
            (cap & masque != 0).then_some(ctl & masque != 0)
        }
        pub fn heritage(self) -> Option<u16> {
            self.heritage
        }
        pub fn chaine(self) -> (u16, bool, bool, Option<u16>) {
            (self.nombre, self.retour, self.opaque, self.position)
        }
        /// Deux lectures cohérentes d'un instantané sous garde externe.
        /// L'égalité des mots n'établit aucune continuité entre les lectures.
        pub fn lire(a: Adresse, mut mot: impl FnMut(usize) -> Option<u32>) -> Resultat<Self> {
            let controle_pont = mot(0x3c);
            if controle_pont == Some(u32::MAX) {
                return Err(Refus::Couverture);
            }
            let mut journal = Vec::new();
            let mut r = |n: usize| -> Resultat<u32> {
                let v = mot(n).ok_or(Refus::Couverture)?;
                crate::ajouter(&mut journal, (n, v))?;
                Ok(v)
            };
            let ident = r(0)?;
            let classe = r(8)?;
            let revision = classe as u8;
            let commande = r(4)?;
            let bus = r(24)?;
            let buses = ((bus >> 8) as u8, (bus >> 16) as u8);
            if a.rid >> 8 != 0
                || matches!(ident as u16, 0 | 0xffff)
                || classe >> 8 != 0x060400
                || r(12)? >> 16 & 127 != 1
                || commande == u32::MAX
                || commande & (1 << 20) == 0
                || bus as u8 != 0
                || buses.0 == 0
                || buses.1 < buses.0
            {
                return Err(Refus::Portee);
            }
            let mut p = (r(0x34)? & 255) as usize;
            let mut express = false;
            let mut classique_opaque = false;
            let mut vus = 0u64;
            while p != 0 {
                if !(0x40..=0xfc).contains(&p) || p % 4 != 0 || vus & (1 << (p / 4)) != 0 {
                    return Err(Refus::Ambigu);
                }
                let h = r(p)?;
                let n = if h as u8 == 0x10 {
                    if express || p > 0xc4 || (h >> 16) & 255 != 0x42 || r(p + 0x28)? & 32 != 0 {
                        return Err(Refus::Portee);
                    }
                    express = true;
                    15
                } else {
                    classique_opaque = true;
                    1
                };
                let masque = ((1u64 << n) - 1) << (p / 4);
                if vus & masque != 0 {
                    return Err(Refus::Ambigu);
                }
                vus |= masque;
                p = (h >> 8 & 255) as usize;
            }
            if !express {
                return Err(Refus::Portee);
            }
            let v = r(36)?;
            let haut = if v & 1 != 0 {
                Some((r(40)?, r(44)?))
            } else {
                None
            };
            let memoire = [fenetre(r(32)?, None, false)?, fenetre(v, haut, true)?];
            if let [Some(x), Some(y)] = memoire {
                if touche(x, y)? {
                    return Err(Refus::Ambigu);
                }
            }
            let disposition = match (a.rid, ident, revision) {
                (0xe0, 0xa1108086, 0xf1) | (0xe3, 0xa1138086, 0xf1) => Disposition::Separee,
                (0xe0, 0xa0bf8086, 0x20) | (0xe8, 0xa0b08086, 0x20) => Disposition::Compacte,
                (_, 0x12341234, 0) => Disposition::Banc,
                _ => Disposition::Indeterminee,
            };
            let mut l = Self {
                adresse: a,
                ident,
                revision,
                buses,
                commande: commande as u16,
                heritage: controle_pont.map(|x| (x >> 16) as u16),
                memoire,
                disposition,
                acs: None,
                position: None,
                nombre: 0,
                retour: false,
                opaque: classique_opaque,
            };
            let mut pris = [0; 16];
            p = 0x100;
            while p != 0 {
                occuper(&mut pris, p, 4)?;
                let h = r(p)?;
                if h == u32::MAX {
                    return Err(Refus::Couverture);
                }
                if h == 0 && p == 0x100 {
                    break;
                }
                let suivant = (h >> 20) as usize;
                // Bornes minimales pour les formats à longueur variable.
                // Leur contenu non établi reste opaque et ne donne aucun droit.
                let n = match (h as u16, (h >> 16) & 15) {
                    (13, 1) => {
                        if l.position.replace(p as u16).is_some() {
                            return Err(Refus::Ambigu);
                        }
                        let taille = if disposition == Disposition::Separee {
                            12
                        } else {
                            8
                        };
                        occuper(&mut pris, p + 4, taille - 4)?;
                        let v = r(p + 4)?;
                        if v == u32::MAX {
                            return Err(Refus::Couverture);
                        }
                        l.acs = match disposition {
                            Disposition::Separee => {
                                if p != 0x140 {
                                    return Err(Refus::Portee);
                                }
                                let c = r(p + 8)?;
                                if v > 31 || c > 31 {
                                    return Err(Refus::Permission);
                                }
                                Some((v as u16, c as u16))
                            }
                            Disposition::Compacte if p != 0x220 => return Err(Refus::Portee),
                            Disposition::Compacte | Disposition::Banc => {
                                Some((v as u16, (v >> 16) as u16))
                            }
                            Disposition::Indeterminee => {
                                l.opaque = true;
                                None
                            }
                        };
                        if let Some((cap, ctl)) = l.acs {
                            if ctl & !cap != 0 || cap & !31 != 0 {
                                return Err(Refus::Permission);
                            }
                        }
                        4
                    }
                    (0, 0) => {
                        l.opaque = true;
                        4
                    }
                    (1, 1 | 2) => {
                        l.opaque = true;
                        56
                    }
                    (2 | 5, 1) => {
                        l.opaque = true;
                        28
                    }
                    (0x19, 1) => {
                        l.opaque = true;
                        16
                    }
                    (0x1d, 1) => {
                        l.opaque = true;
                        12
                    }
                    (0x1e, 1) => {
                        l.opaque = true;
                        16
                    }
                    (0x1f, 1) => {
                        l.opaque = true;
                        12
                    }
                    _ => {
                        l.opaque = true;
                        4
                    }
                };
                if n > 4 {
                    occuper(&mut pris, p + 4, n - 4)?
                }
                l.nombre += 1;
                l.retour |= suivant != 0 && suivant < p;
                p = suivant;
            }
            if journal.into_iter().any(|(i, v)| mot(i) != Some(v)) || mot(0x3c) != controle_pont {
                return Err(Refus::Continuite);
            }
            Ok(l)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Trajet {
        pub source: Adresse,
        pub destination: Adresse,
        pub titulaire_source: Option<Adresse>,
        pub titulaire_destination: Option<Adresse>,
        pub entree: Option<Adresse>,
        pub sortie: Option<Adresse>,
    }

    /// Une racine et un niveau de ports, comme les deux relevés. Un bus
    /// simplement inclus dans une plage subordonnée ne donne aucune parenté.
    pub struct Carte<'a> {
        fs: &'a [Fonction],
        ports: &'a [Lecture],
    }
    impl<'a> Carte<'a> {
        pub fn verifier(fs: &'a [Fonction], ports: &'a [Lecture]) -> Resultat<Self> {
            crate::valider_fonctions(fs, &mut Position::Inventaire)?;
            let c = Self { fs, ports };
            let segment = fs[0].adresse.segment;
            if fs.iter().any(|f| f.adresse.segment != segment)
                || fs.iter().filter(|f| f.pont.is_some()).count() != ports.len()
            {
                return Err(Refus::Portee);
            }
            for (i, p) in ports.iter().enumerate() {
                if c.f(p.adresse)?.pont != Some(p.buses)
                    || ports[..i]
                        .iter()
                        .any(|q| !(p.buses.1 < q.buses.0 || q.buses.1 < p.buses.0))
                {
                    return Err(Refus::Ambigu);
                }
                for a in p.memoire.into_iter().flatten() {
                    for z in ports[..i].iter().flat_map(|q| q.memoire).flatten() {
                        if touche(a, z)? {
                            return Err(Refus::Ambigu);
                        }
                    }
                }
            }
            for f in fs {
                let parent = c.parent(f.adresse)?;
                if let Some(t) = f.titulaire {
                    if c.f(t)?.titulaire != Some(t) || c.parent(t)? != parent {
                        return Err(Refus::Alias);
                    }
                }
            }
            Ok(c)
        }
        fn f(&self, a: Adresse) -> Resultat<&Fonction> {
            self.fs
                .iter()
                .find(|f| f.adresse == a)
                .ok_or(Refus::Couverture)
        }
        fn parent(&self, a: Adresse) -> Resultat<Option<Adresse>> {
            let bus = a.pci().bus;
            if bus == 0 {
                return Ok(None);
            }
            Ok(Some(
                self.ports
                    .iter()
                    .find(|p| p.buses.0 == bus)
                    .ok_or(Refus::Couverture)?
                    .adresse,
            ))
        }
        pub fn trajet(&self, s: Adresse, d: Adresse) -> Resultat<Trajet> {
            Ok(Trajet {
                source: s,
                destination: d,
                titulaire_source: self.f(s)?.titulaire,
                titulaire_destination: self.f(d)?.titulaire,
                entree: self.parent(s)?,
                sortie: self.parent(d)?,
            })
        }
        /// L'absence de titulaire exclut toute décision de réemploi, même
        /// si chaque plage PI a une sortie ordinaire unique.
        pub fn attribuer(&self, s: Adresse, d: Adresse) -> Resultat<(Adresse, Adresse)> {
            let t = self.trajet(s, d)?;
            Ok((
                t.titulaire_source.ok_or(Refus::Alias)?,
                t.titulaire_destination.ok_or(Refus::Alias)?,
            ))
        }
        /// Décodage mémoire ordinaire descendant seulement. Un résultat
        /// négatif ne couvre ni un alias, ni le complexe racine, ni une IRQ.
        pub fn decodeur(&self, z: Plage) -> Resultat<Option<Adresse>> {
            fin(z)?;
            for p in self.ports {
                for f in p.memoire.into_iter().flatten() {
                    if touche(f, z)? {
                        if p.commande & 2 == 0 || !contient(f, z)? {
                            return Err(Refus::Plage);
                        }
                        return Ok(Some(p.adresse));
                    }
                }
            }
            Ok(None)
        }
        pub fn vers_affectation(&self, s: Adresse, d: Adresse, z: Plage) -> Resultat<Trajet> {
            let t = self.trajet(s, d)?;
            if self.decodeur(z)? != t.sortie {
                return Err(Refus::Couverture);
            }
            Ok(t)
        }
    }

    /// Exigences locales, évaluées séparément sur le trajet aller et le
    /// trajet de retour. L'absence de port externe n'atteste rien sur le RC.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Portee {
        Racine,
        Inconnue,
        Inactive,
        Active,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AllerRetour {
        pub aller: Trajet,
        pub requete: Portee,
        pub traduit: Portee,
        pub retour: Portee,
        pub validation: [Portee; 2],
        pub amont: [Portee; 2],
    }
    impl Carte<'_> {
        fn local(
            &self,
            port: Option<Adresse>,
            f: impl FnOnce(Lecture) -> Option<bool>,
        ) -> Resultat<Portee> {
            let Some(a) = port else {
                return Ok(Portee::Racine);
            };
            let p = self
                .ports
                .iter()
                .find(|p| p.adresse == a)
                .ok_or(Refus::Couverture)?;
            Ok(match f(*p) {
                None => Portee::Inconnue,
                Some(false) => Portee::Inactive,
                Some(true) => Portee::Active,
            })
        }
        pub fn redirection(&self, s: Adresse, d: Adresse, flux: Flux) -> Resultat<Portee> {
            self.local(self.trajet(s, d)?.entree, |p| p.controle(flux))
        }
        /// Lecture non postée s -> d. La complétion est émise par d.
        /// Ne jamais utiliser CR du demandeur comme preuve de son retour.
        /// UF est relevé sans présumer si la racine exige cette fonction.
        pub fn lecture_non_postee(&self, s: Adresse, d: Adresse) -> Resultat<AllerRetour> {
            let t = self.trajet(s, d)?;
            Ok(AllerRetour {
                aller: t,
                requete: self.redirection(s, d, Flux::Requete)?,
                traduit: self.redirection(s, d, Flux::Traduit)?,
                retour: self.redirection(d, s, Flux::Completion)?,
                validation: [
                    self.local(t.entree, |p| p.bit(1))?,
                    self.local(t.sortie, |p| p.bit(1))?,
                ],
                amont: [
                    self.local(t.entree, |p| p.bit(16))?,
                    self.local(t.sortie, |p| p.bit(16))?,
                ],
            })
        }
        /// Preuve spatiale bornée à un décodeur mémoire de pont descendant.
        /// Ni l'itinéraire des complétions ni les alias ne se déduisent de z.
        pub fn hors_fenetre(&self, port: Adresse, z: Plage) -> Resultat<bool> {
            fin(z)?;
            let p = self
                .ports
                .iter()
                .find(|p| p.adresse == port)
                .ok_or(Refus::Couverture)?;
            for w in p.memoire.into_iter().flatten() {
                if touche(w, z)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
    use crate::remise_plateforme::{
        Liaison,
        partage::{Bail, Patrimoine},
    };

    /// Commutation en mémoire uniquement. Chaque entrée est un RID physique,
    /// y compris les alias. Le modèle a une seule sortie possible par classe
    /// de trafic pair et par entrée. None ferme cette sortie pour tout destinataire.
    /// Les trois sélections sont indépendantes de la traduction et de l'IR.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Entree {
        pub sid: Adresse,
        pub titulaire: Adresse,
        pub port: Option<Adresse>,
        pub domaine: u16,
        pub requete: Option<Adresse>,
        pub completion: Option<Adresse>,
        pub traduite: Option<Adresse>,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Flux {
        Requete,
        Completion,
        Traduit,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct CommutateurRam<'a> {
        pub lien: Liaison,
        pub generation: u64,
        pub ports: &'a [Lecture],
        pub entrees: &'a [Entree],
        /// Table installée des interruptions armables, cible comprise.
        pub interruptions: &'a [(u16, u16, u8)],
    }
    impl CommutateurRam<'_> {
        fn entree(&self, s: Adresse) -> Resultat<Entree> {
            let mut it = self.entrees.iter().filter(|e| e.sid == s);
            let e = *it.next().ok_or(Refus::Couverture)?;
            if it.next().is_some() {
                return Err(Refus::Ambigu);
            }
            Ok(e)
        }
        /// Fonction de transfert du modèle fermé. Même règle pour les
        /// retours vers le port d'entrée. Aucun accès de configuration réel.
        pub fn achemine(&self, s: Adresse, d: Adresse, f: Flux) -> Resultat<bool> {
            let e = self.entree(s)?;
            self.entree(d)?;
            let vers = match f {
                Flux::Requete => e.requete,
                Flux::Completion => e.completion,
                Flux::Traduit => e.traduite,
            };
            if let Some(x) = vers {
                self.entree(x)?;
            }
            Ok(vers == Some(d))
        }
        pub(crate) fn verifier(&self, fs: &[Fonction], p: Patrimoine<'_>, b: Bail) -> Resultat<()> {
            let carte = Carte::verifier(fs, self.ports)?;
            if self.lien != p.vue.lien
                || self.generation != b.incarnation
                || self.ports.is_empty()
                || self.entrees.len() != fs.len()
                || p.vue.consommateurs.len() != fs.len()
            {
                return Err(Refus::Couverture);
            }
            for port in self.ports {
                // Seule la fabrique RAM possède cette sémantique fermée.
                // Même des bits ACS identiques sur du silicium ne suffisent pas.
                if port.heritage.is_none_or(|x| x & 0x5c != 0)
                    || port.disposition != Disposition::Banc
                    || port.opaque
                    || port.nombre != 1
                    || port.acs != Some((0, 0))
                    || port.commande & 2 == 0
                {
                    return Err(Refus::Permission);
                }
                for z in port.memoire.into_iter().flatten() {
                    if !p.decodages.iter().any(|d| contient(d.pci, z) == Ok(true)) {
                        return Err(Refus::Couverture);
                    }
                }
            }
            for f in fs {
                let a = f.adresse;
                let e = self.entree(a)?;
                let c = p
                    .vue
                    .consommateurs
                    .iter()
                    .find(|c| c.sid == a.rid)
                    .ok_or(Refus::Couverture)?;
                if carte.attribuer(a, b.source)? != (e.titulaire, b.source)
                    || e.titulaire.rid != c.alias
                    || e.domaine != c.domaine
                    || e.port != carte.parent(a)?
                {
                    return Err(Refus::Alias);
                }
                // Chaque sortie programmée ouvre un chemin nominatif, même
                // vers soi. La décision est linéaire en nombre de sorties
                // par RID et ne matérialise pas de matrice quadratique.
                for (flux, vers) in [
                    (Flux::Requete, e.requete),
                    (Flux::Completion, e.completion),
                    (Flux::Traduit, e.traduite),
                ] {
                    if let Some(d) = vers {
                        carte.trajet(a, d)?;
                        if self.achemine(a, d, flux)? {
                            return Err(Refus::Permission);
                        }
                    }
                }
            }
            for a in p.barres {
                carte.vers_affectation(b.source, a.adresse, a.pci)?;
            }
            if self.interruptions.len() != p.routes.len().checked_add(1).ok_or(Refus::Limite)? {
                return Err(Refus::Couverture);
            }
            for r in
                p.routes
                    .iter()
                    .copied()
                    .chain(core::iter::once((b.source.rid, b.index, b.vecteur)))
            {
                if self.interruptions.iter().filter(|&&a| a == r).count() != 1 {
                    return Err(Refus::Permission);
                }
            }
            Ok(())
        }
    }
}
