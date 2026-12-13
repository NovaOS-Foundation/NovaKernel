//! Capacités de l'endpoint liées à l'isolation. L'appelant fournit une vue
//! ECAM en lecture seule de la fonction identifiée et garantit sa stabilité.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    Limite,
    Table,
    Portee,
    Ambigu,
    Couverture,
    Alias,
    Role,
    Unite,
    Domaine,
    Plage,
    Permission,
    Reservation,
    Stockage,
    Continuite,
}

pub(super) type Resultat<T> = Result<T, Refus>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CapacitesEndpoint {
    acs: Option<(u16, u16)>,
    ats: Option<bool>,
    pri: Option<bool>,
    pasid: Option<bool>,
}

impl CapacitesEndpoint {
    /// Ce backend ne possède ni cache de traductions de périphérique ni file
    /// de requêtes PRI. Même désactivée, une telle capacité nécessite une
    /// preuve de fin d'incarnation distincte avant remise.
    pub fn compatible_sans_cache(&self) -> bool {
        self.ats.is_none()
            && self.pri.is_none()
            && self.pasid.is_none()
            && self
                .acs
                .is_none_or(|(cap, ctl)| ctl & !cap == 0 && ctl & (1 << 6) == 0)
    }

    pub fn lire(mut dword: impl FnMut(usize) -> Option<u32>) -> Resultat<Self> {
        let mut mesures = Self::default();
        let mut off = 256;
        let mut vus = 0u32;
        loop {
            let h = dword(off).ok_or(Refus::Portee)?;
            if off == 256 && h == 0 {
                return Ok(mesures);
            }
            let id = (h & 65535) as u16;
            let version = (h >> 16) & 15;
            let octets = match (id, version) {
                (1, 1 | 2) => 44, // AER d'un endpoint
                (3, 1) => 12,     // DSN : seule l'en-tête est lue
                (0x0d | 0x0f | 0x1b, 1) => 8,
                (0x13, 1) => 16,
                _ => return Err(Refus::Portee),
            };
            let fin = off + octets;
            let suivant = (h >> 20) as usize;
            if fin > 4096
                || vus & (1 << id) != 0
                || suivant != 0 && (suivant < fin || suivant > 4092 || suivant % 4 != 0)
            {
                return Err(Refus::Portee);
            }
            vus |= 1 << id;
            if matches!(id, 0x0d | 0x0f | 0x13 | 0x1b) {
                let info = dword(off + 4)
                    .filter(|v| *v != u32::MAX)
                    .ok_or(Refus::Portee)?;
                match id {
                    0x0d => mesures.acs = Some((info as u16, (info >> 16) as u16)),
                    0x0f => mesures.ats = Some(info & (1 << 31) != 0),
                    0x13 => mesures.pri = Some(info & 1 != 0),
                    _ => mesures.pasid = Some(info & (1 << 16) != 0),
                }
            }
            if suivant == 0 {
                return Ok(mesures);
            }
            off = suivant;
        }
    }
}

/// Fonction type 0 dont la plateforme a établi le bus PCI conventionnel.
pub fn configuration_pci_conventionnelle(mut lire: impl FnMut(usize) -> u8) -> bool {
    if lire(0x0e) & 127 != 0 || lire(6) & 16 == 0 {
        return false;
    }
    let mut p = usize::from(lire(0x34));
    let mut vus = 0u64;
    while p != 0 {
        if !(0x40..=0xfc).contains(&p) || p % 4 != 0 || vus & (1 << (p / 4)) != 0 {
            return false;
        }
        vus |= 1 << (p / 4);
        // Power management, MSI, vendor-specific, MSI-X. Un contrôleur PCI-X
        // ou PCIe, une capacité inconnue, une liste tronquée restent refusés.
        if !matches!(lire(p), 1 | 5 | 9 | 0x11) {
            return false;
        }
        p = usize::from(lire(p + 1));
    }
    vus != 0
}

/// Noyau sans allocation partagé entre la lecture des listes EFI et
/// l'analyse du graphe complet. Les identités n'ont qu'une égalité locale.
pub(crate) mod roles {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Source {
        Racine,
        Pci,
    }

    /// Rôle local, sans présumer l'identité de son titulaire ni de l'image.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Role {
        Pont,
        VersNic,
        Pilote,
        VersEnfant,
        Autre,
    }

    pub(crate) fn role<I: Copy + Eq>(
        source: Source,
        nic: I,
        hote: I,
        controleur: Option<I>,
        attribut: u32,
        compte: u32,
    ) -> Role {
        match (source, controleur, attribut, compte) {
            (Source::Racine, Some(c), 16, 1) if c == hote => Role::Pont,
            (Source::Racine, Some(c), 8, 1) if c == nic => Role::VersNic,
            (Source::Pci, Some(c), 16, 1) if hote == nic && c == nic => Role::Pilote,
            (Source::Pci, Some(_), 8, 1) if hote == nic => Role::VersEnfant,
            _ => Role::Autre,
        }
    }

    pub(crate) fn invalide<I: Copy + Eq>(
        hote: I,
        agent: Option<I>,
        controleur: Option<I>,
        attribut: u32,
        compte: u32,
    ) -> bool {
        agent.is_none()
            || compte == 0
            || !matches!(attribut, 1 | 2 | 4 | 8 | 16 | 32 | 48)
            || matches!(attribut, 8 | 16 | 48) && controleur.is_none()
            || attribut == 8 && controleur == Some(hote)
    }

    /// Une liste n'établit ni continuité, ni couverture indépendante.
    /// Les témoins ci-dessous portent seulement sur ses relations directes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Diagnostic {
        pub(crate) lignes_racine: u64,
        pub(crate) lignes_pci: u64,
        pub(crate) agent_commun: Option<bool>,
        pub(crate) agent_discordant: bool,
        pub(crate) invalide: bool,
        pub(crate) forme: bool,
        pub(crate) consultation: bool,
        pub(crate) gestion: bool,
        pub(crate) descendant: bool,
        pub(crate) parents_multiples: bool,
        pub(crate) incomplet: bool,
        pub(crate) inconnus: bool,
    }

    enum Vu<T> {
        Aucun,
        Unique(T),
        Plusieurs,
    }

    impl<T: Copy> Vu<T> {
        fn ajouter(&mut self, valeur: T) {
            *self = match self {
                Self::Aucun => Self::Unique(valeur),
                _ => Self::Plusieurs,
            };
        }
        fn unique(&self) -> Option<T> {
            match self {
                Self::Unique(v) => Some(*v),
                _ => None,
            }
        }
    }

    /// Un pli par cible et par relevé. Chaque pont livre sa liste entière
    /// une fois. Aucun pointeur de liste, image ou identité ne sort du pli.
    pub(crate) struct Pli<I> {
        nic: I,
        bilan: Diagnostic,
        listes: [bool; 2],
        racine: Option<I>,
        bus: Vu<Option<I>>,
        pilote: Vu<Option<I>>,
        enfant: Vu<(Option<I>, Option<I>)>,
    }

    impl<I: Copy + Eq> Pli<I> {
        pub(crate) fn nouveau(nic: I) -> Self {
            Self {
                nic,
                bilan: Diagnostic {
                    lignes_racine: 0,
                    lignes_pci: 0,
                    agent_commun: None,
                    agent_discordant: false,
                    invalide: false,
                    forme: false,
                    consultation: false,
                    gestion: false,
                    descendant: false,
                    parents_multiples: false,
                    incomplet: true,
                    inconnus: false,
                },
                listes: [false; 2],
                racine: None,
                bus: Vu::Aucun,
                pilote: Vu::Aucun,
                enfant: Vu::Aucun,
            }
        }

        pub(crate) fn liste(
            &mut self,
            source: Source,
            hote: I,
            lignes: impl IntoIterator<Item = (Option<I>, Option<I>, u32, u32)>,
        ) {
            let d = &mut self.bilan;
            let pci = source == Source::Pci;
            let deja = core::mem::replace(&mut self.listes[usize::from(pci)], true);
            d.invalide |= pci && (deja || hote != self.nic);
            // Les autres enfants d'un pont ne sont pas eux-mêmes des
            // dépendances. Une gestion contradictoire du pont ciblé l'est.
            let (mut vise, mut contradiction, mut gere) = (false, false, false);
            let mut agent_pont = None;
            for (agent, c, t, n) in lignes {
                let compteur = if pci {
                    &mut d.lignes_pci
                } else {
                    &mut d.lignes_racine
                };
                if let Some(suivant) = compteur.checked_add(1) {
                    *compteur = suivant;
                } else {
                    d.invalide = true;
                }
                d.inconnus |= agent.is_none() || matches!(t, 8 | 16 | 48) && c.is_none();
                d.invalide |= invalide(hote, agent, c, t, n);
                let r = role(source, self.nic, hote, c, t, n);
                let unique = agent.filter(|_| n == 1);
                if pci {
                    if hote != self.nic {
                        continue;
                    }
                    match t {
                        16 => {
                            self.pilote.ajouter(unique);
                            d.forme |= r != Role::Pilote;
                            d.gestion |= r != Role::Pilote;
                        }
                        8 => {
                            self.enfant.ajouter((unique, c));
                            d.descendant |= r != Role::VersEnfant || c == Some(hote);
                        }
                        1 | 2 | 4 => d.consultation = true,
                        32 | 48 => d.gestion = true,
                        _ => (),
                    }
                } else {
                    if matches!(t, 8 | 16) && agent.is_some() {
                        contradiction |= agent_pont.is_some() && agent != agent_pont;
                        agent_pont = agent;
                    }
                    if matches!(t, 16 | 32 | 48) {
                        contradiction |= gere || r != Role::Pont;
                        gere = true;
                    }
                    if c == Some(self.nic) {
                        if t == 8 {
                            vise = true;
                            d.parents_multiples |= self.racine.is_some_and(|x| x != hote);
                            self.racine = Some(hote);
                            self.bus.ajouter(unique);
                            d.gestion |= r != Role::VersNic;
                        } else {
                            d.consultation |= matches!(t, 1 | 2 | 4);
                            d.gestion |= matches!(t, 16 | 32 | 48);
                        }
                    }
                }
            }
            d.gestion |= vise && contradiction;
        }

        pub(crate) fn diagnostic(&self) -> Diagnostic {
            let mut d = self.bilan;
            let pilote = self.pilote.unique().flatten();
            let enfant = self.enfant.unique();
            let bus = self.bus.unique().flatten();
            d.agent_commun = pilote.zip(enfant.and_then(|x| x.0)).map(|(p, e)| p == e);
            d.agent_discordant = d.agent_commun == Some(false);
            d.inconnus |= self.listes != [true, true];
            d.descendant |= matches!(self.enfant, Vu::Plusieurs) || d.agent_discordant;
            d.gestion |= d.descendant
                || matches!(self.pilote, Vu::Plusieurs)
                || matches!(self.bus, Vu::Plusieurs);
            if let (Some(b), Some(p), Some((_, Some(c))), Some(h)) =
                (bus, pilote, enfant, self.racine)
            {
                let ids = [self.nic, b, p, c, h];
                d.invalide |= ids.iter().enumerate().any(|(i, x)| ids[..i].contains(x));
            }
            d.forme |= bus.is_none()
                || d.agent_commun != Some(true)
                || enfant.and_then(|x| x.1).is_none()
                || d.invalide;
            d
        }
    }
}

#[cfg(test)]
mod tests_roles {
    use super::roles::{Diagnostic, Pli, Source::*};

    // Les identités n'ont ni ordre, ni format numérique dans le diagnostic.
    #[derive(Copy, Clone, PartialEq, Eq)]
    struct Id(u8);

    type Ligne = (Option<Id>, Option<Id>, u32, u32);
    const PONT: Ligne = (Some(Id(4)), Some(Id(1)), 16, 1);
    const NIC: Ligne = (Some(Id(4)), Some(Id(2)), 8, 1);
    const VOISIN: Ligne = (Some(Id(4)), Some(Id(80)), 8, 1);
    const GESTION: Ligne = (Some(Id(5)), Some(Id(2)), 16, 1);
    const ENFANT: Ligne = (Some(Id(5)), Some(Id(3)), 8, 1);

    fn cible(pci: impl IntoIterator<Item = Ligne>) -> Diagnostic {
        let mut p = Pli::nouveau(Id(2));
        p.liste(Racine, Id(1), [PONT, NIC, VOISIN]);
        p.liste(Pci, Id(2), pci);
        p.diagnostic()
    }

    #[test]
    fn meme_reduction_agents_differents() {
        let a = cible([GESTION, ENFANT]);
        assert!(!a.forme && !a.invalide && !a.gestion && !a.inconnus);
        assert!(a.incomplet && !a.consultation && !a.descendant);
        assert_eq!(a.agent_commun, Some(true));
        let autre = (Some(Id(9)), ENFANT.1, 8, 1);
        let b = cible([GESTION, autre]);
        assert_eq!(
            (a.lignes_pci, a.lignes_racine),
            (b.lignes_pci, b.lignes_racine)
        );
        assert_eq!(b.agent_commun, Some(false));
        assert!(b.agent_discordant && b.gestion && b.descendant && b.forme && b.incomplet);
        assert_eq!(b, cible([autre, GESTION]));
    }

    #[test]
    fn absence_ambiguite_et_nullite() {
        let mut p = Pli::nouveau(Id(2));
        p.liste(Pci, Id(2), [GESTION, ENFANT]);
        assert!(p.diagnostic().inconnus);
        p.liste(Racine, Id(1), []);
        assert!(!p.diagnostic().inconnus && p.diagnostic().forme);
        for autre in [
            (None, ENFANT.1, 8, 1),
            (ENFANT.0, ENFANT.1, 8, 0),
            (ENFANT.0, ENFANT.1, 8, 2),
        ] {
            let d = cible([GESTION, autre]);
            assert_eq!(d.agent_commun, None);
            assert!(d.incomplet && d.forme && !d.agent_discordant);
        }
        for lignes in [[GESTION, ENFANT, ENFANT], [GESTION, ENFANT, GESTION]] {
            let d = cible(lignes);
            assert!(d.forme && d.gestion && d.incomplet);
            assert_eq!(d.agent_commun, None);
        }
        let d = cible([GESTION, (ENFANT.0, None, 8, 1)]);
        assert_eq!(d.agent_commun, Some(true));
        assert!(d.invalide && d.inconnus && d.forme);
        let d = cible([GESTION, (ENFANT.0, GESTION.1, 8, 1)]);
        assert!(d.invalide && d.descendant);
        let d = cible([(GESTION.0, ENFANT.1, 16, 1), ENFANT]);
        assert!(d.forme && d.gestion);
        let d = cible([(None, GESTION.1, 16, 1), ENFANT]);
        assert!(d.invalide && d.inconnus);
    }

    #[test]
    fn consultations_et_surplus_restent_visibles() {
        for t in [1, 2, 4] {
            let d = cible([GESTION, ENFANT, (Some(Id(11)), None, t, u32::MAX)]);
            assert!(d.consultation && d.incomplet);
            assert!(!d.forme && !d.inconnus && !d.invalide);
            assert_eq!(d.lignes_pci, 3);
        }
        for t in [32, 48] {
            let d = cible([GESTION, ENFANT, (Some(Id(11)), GESTION.1, t, 1)]);
            assert!(d.gestion && d.incomplet && !d.forme && !d.consultation);
        }
    }

    #[test]
    fn parents_distincts_et_ponts_hors_cible() {
        let mut p = Pli::nouveau(Id(2));
        p.liste(Pci, Id(2), [ENFANT, GESTION]);
        p.liste(Racine, Id(17), [(Some(Id(20)), Some(Id(18)), 8, 1)]);
        p.liste(Racine, Id(1), [VOISIN, NIC, PONT]);
        let d = p.diagnostic();
        assert_eq!((d.lignes_racine, d.lignes_pci), (4, 2));
        assert!(!d.parents_multiples && !d.gestion && !d.forme);
        p.liste(Racine, Id(19), [NIC]);
        let d = p.diagnostic();
        assert!(d.parents_multiples && d.forme && d.gestion && d.incomplet);
        let mut p = Pli::nouveau(Id(2));
        p.liste(Racine, Id(1), [(Some(Id(7)), VOISIN.1, 8, 1), NIC]);
        p.liste(Pci, Id(2), [GESTION, ENFANT]);
        let d = p.diagnostic();
        assert!(d.gestion && !d.forme && !d.parents_multiples);
    }

    #[test]
    fn liste_pci_etrangere_et_collision_de_roles() {
        let mut p = Pli::nouveau(Id(2));
        p.liste(Pci, Id(3), [GESTION, ENFANT]);
        assert!(p.diagnostic().invalide);
        assert_eq!(p.diagnostic().agent_commun, None);
        for c in [1, 2, 4, 5] {
            let d = cible([GESTION, (ENFANT.0, Some(Id(c)), 8, 1)]);
            assert!(d.invalide && d.incomplet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacites_traductions_et_redirections() {
        for id in [0x0f, 0x13, 0x1b] {
            for ctl in [0, 0x80010001] {
                let c =
                    CapacitesEndpoint::lire(|o| Some(if o == 256 { id | 0x10000 } else { ctl }))
                        .unwrap();
                assert!(!c.compatible_sans_cache());
            }
        }
        for (reg, ok) in [
            (0x0001_0001, true),
            (0x0040_0040, false),
            (0x0002_0001, false),
        ] {
            let c =
                CapacitesEndpoint::lire(|o| Some(if o == 256 { 0x1000d } else { reg })).unwrap();
            assert_eq!(c.compatible_sans_cache(), ok);
        }
        for h in [
            0x10410001, 0x0fc10003, 0x10010003, 0x0030001, 0x10010, 0xffffffff,
        ] {
            assert!(CapacitesEndpoint::lire(|_| Some(h)).is_err());
        }
        let mut lectures = 0;
        let c = CapacitesEndpoint::lire(|o| {
            lectures += 1;
            match o {
                256 => Some(0x14020001),
                320 => Some(0x10003),
                _ => None,
            }
        })
        .unwrap();
        assert!(c.compatible_sans_cache());
        assert_eq!(lectures, 2);
    }
}
