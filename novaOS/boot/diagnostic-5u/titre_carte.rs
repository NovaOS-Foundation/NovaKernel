// SPDX-License-Identifier: MIT
//! Titre à usage unique sur la BAR0 d'un I219 : émis au plus une fois par
//! démarrage, consommé par valeur, jamais copiable. Aucun accès matériel ici.
use super::garde_pmr::Plage;

/// I219-V13 du Dynabook TECRA A50-J.
pub const IDENT: u32 = 0x15fc_8086;
pub const CLASSE: u32 = 0x02_0000;
pub const RID: u16 = 0x1f << 3 | 6;
pub const OCTETS: u64 = 0x2_0000;
pub const PAGES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Le guichet a déjà servi, même pour un refus.
    Consomme,
    Identite,
    Decodage,
    /// Bus mastering, MSI ou alimentation hors du repos attendu.
    Activite,
    Recouvrement,
    Page,
    /// La fonction ou le titre ne correspond plus au cliché d'émission.
    Perime,
}

/// Un titre de lecture n'arrête rien : il admet la carte telle que le firmware
/// l'a laissée, et n'autorise aucune écriture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Lecture,
    Prise,
}

/// Cliché de configuration lu deux fois par le noyau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cliche {
    pub rid: u16,
    pub ident: u32,
    pub commande: u16,
    /// Classe sur 24 bits et révision.
    pub classe_revision: u32,
    pub entete: u8,
    pub bars: [u32; 6],
    /// Registre PMCSR, ou `None` sans capacité d'alimentation.
    pub pmcsr: Option<u16>,
    /// Contrôle MSI, ou `None` sans capacité MSI.
    pub msi: Option<u16>,
}

impl Cliche {
    /// Partie immuable pendant toute la détention.
    fn fixe(&self) -> (u16, u32, u32, u8, [u32; 6]) {
        (self.rid, self.ident, self.classe_revision, self.entete, self.bars)
    }
}

/// Ni `Clone` ni `Copy`, champs privés : la consommation est vérifiée par le
/// compilateur. Lié au démarrage et au cliché complet de la fonction.
#[derive(Debug, PartialEq, Eq)]
pub struct Titre {
    demarrage: [u8; 16],
    cliche: Cliche,
    usage: Usage,
}

pub struct Guichet(bool);

impl Default for Guichet {
    fn default() -> Self {
        Self::nouveau()
    }
}

impl Guichet {
    pub const fn nouveau() -> Self {
        Self(false)
    }

    /// `occupes` : toute plage déjà attribuée (mémoire, firmware, écran,
    /// remappeurs, APIC, BAR et fenêtres des autres fonctions). Un refus
    /// ferme aussi le guichet : aucune seconde tentative avec d'autres faits.
    pub fn emettre(
        &mut self,
        usage: Usage,
        demarrage: [u8; 16],
        a: Cliche,
        b: Cliche,
        occupes: impl IntoIterator<Item = Plage>,
    ) -> Result<Titre, Refus> {
        if core::mem::replace(&mut self.0, true) {
            return Err(Refus::Consomme);
        }
        if demarrage == [0; 16] || a != b {
            return Err(Refus::Perime);
        }
        if a.rid != RID || a.ident != IDENT || a.classe_revision >> 8 != CLASSE || a.entete & 0x7f != 0 {
            return Err(Refus::Identite);
        }
        let base = u64::from(a.bars[0]);
        // BAR0 mémoire 32 bits non préchargeable, seule ressource de la fonction.
        if a.commande & 2 == 0 || base & (OCTETS - 1) != 0 || base < 0x10_0000
            || base + OCTETS > 1 << 32 || a.bars[1..] != [0; 5]
        {
            return Err(Refus::Decodage);
        }
        // Erratum 14 (630747) : aucun accès MMIO si la carte a pu quitter D3.
        // Seul un D0 sans PME en attente est admis.
        let active = a.commande & 4 != 0 || a.msi.is_none_or(|m| m & 1 != 0);
        if active && usage == Usage::Prise
            || a.pmcsr.is_none_or(|p| p & 0x8103 != 0)
        {
            return Err(Refus::Activite);
        }
        let bar = Plage { debut: base, fin: base + OCTETS };
        if occupes.into_iter().any(|o| o.debut >= o.fin || o.recouvre(bar)) {
            return Err(Refus::Recouvrement);
        }
        Ok(Titre { demarrage, cliche: a, usage })
    }
}

impl Titre {
    pub fn base(&self) -> u64 {
        u64::from(self.cliche.bars[0])
    }
    pub fn usage(&self) -> Usage {
        self.usage
    }
    pub fn commande(&self) -> u16 {
        self.cliche.commande
    }
    pub fn page(&self, n: usize) -> Result<u64, Refus> {
        if n >= PAGES {
            return Err(Refus::Page);
        }
        Ok(self.base() + n as u64 * 4096)
    }
    /// À chaque usage : même démarrage, même fonction, même BAR, D0, décodage
    /// ouvert. L'adresse demandée doit rester dans la BAR et sur un mot.
    pub fn recouper(&self, demarrage: [u8; 16], c: &Cliche, registre: usize) -> Result<usize, Refus> {
        if registre % 4 != 0 || registre >= OCTETS as usize {
            return Err(Refus::Page);
        }
        if demarrage != self.demarrage || c.fixe() != self.cliche.fixe()
            || c.commande & 2 == 0 || c.pmcsr.is_none_or(|p| p & 3 != 0)
        {
            return Err(Refus::Perime);
        }
        Ok(registre / 4096)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: [u8; 16] = [7; 16];
    fn c() -> Cliche {
        Cliche {
            rid: RID, ident: IDENT, commande: 0x402, classe_revision: 0x0200_0020, entete: 0,
            // Adresse relevée sur le Dynabook, en fin de fenêtre du pont hôte.
            bars: [0x8440_0000, 0, 0, 0, 0, 0], pmcsr: Some(0x2008), msi: Some(0x80),
        }
    }
    fn emettre(x: Cliche, o: &[Plage]) -> Result<Titre, Refus> {
        Guichet::nouveau().emettre(Usage::Prise, D, x, x, o.iter().copied())
    }

    #[test]
    fn la_lecture_admet_une_carte_active_mais_jamais_hors_d0() {
        let e = |x| Guichet::nouveau().emettre(Usage::Lecture, D, x, x, []);
        let t = e(Cliche { commande: 6, msi: Some(1), ..c() }).unwrap();
        assert_eq!(t.usage(), Usage::Lecture);
        assert_eq!(emettre(c(), &[]).unwrap().usage(), Usage::Prise);
        for x in [Cliche { pmcsr: Some(3), ..c() }, Cliche { pmcsr: Some(0x8000), ..c() }, Cliche { pmcsr: None, ..c() }] {
            assert_eq!(e(x), Err(Refus::Activite));
        }
    }

    #[test]
    fn un_seul_titre_par_demarrage_meme_apres_refus() {
        let mut g = Guichet::nouveau();
        let t = g.emettre(Usage::Prise, D, c(), c(), []).unwrap();
        assert_eq!((t.base(), t.page(31)), (0x8440_0000, Ok(0x8441_f000)));
        assert_eq!(t.page(32), Err(Refus::Page));
        assert_eq!(g.emettre(Usage::Prise, D, c(), c(), []), Err(Refus::Consomme));
        let mut g = Guichet::nouveau();
        assert_eq!(g.emettre(Usage::Prise, D, Cliche { ident: 0, ..c() }, c(), []), Err(Refus::Perime));
        assert_eq!(g.emettre(Usage::Prise, D, c(), c(), []), Err(Refus::Consomme));
    }

    #[test]
    fn identite_decodage_et_activite() {
        for (x, r) in [
            (Cliche { rid: RID ^ 1, ..c() }, Refus::Identite),
            (Cliche { ident: 0x15fb_8086, ..c() }, Refus::Identite),
            (Cliche { classe_revision: 0x0108_0220, ..c() }, Refus::Identite),
            (Cliche { entete: 1, ..c() }, Refus::Identite),
            (Cliche { commande: 0x400, ..c() }, Refus::Decodage),
            (Cliche { bars: [0x8440_0004, 0, 0, 0, 0, 0], ..c() }, Refus::Decodage),
            (Cliche { bars: [0x8441_0000, 0, 0, 0, 0, 0], ..c() }, Refus::Decodage),
            (Cliche { bars: [0; 6], ..c() }, Refus::Decodage),
            (Cliche { bars: [0x8440_0000, 1, 0, 0, 0, 0], ..c() }, Refus::Decodage),
            (Cliche { commande: 0x406, ..c() }, Refus::Activite),
            (Cliche { pmcsr: None, ..c() }, Refus::Activite),
            (Cliche { pmcsr: Some(3), ..c() }, Refus::Activite),
            (Cliche { pmcsr: Some(0x8000), ..c() }, Refus::Activite),
            (Cliche { pmcsr: Some(0x100), ..c() }, Refus::Activite),
            (Cliche { msi: Some(1), ..c() }, Refus::Activite),
            (Cliche { msi: None, ..c() }, Refus::Activite),
        ] {
            assert_eq!(emettre(x, &[]), Err(r), "{x:x?}");
        }
        assert!(emettre(Cliche { entete: 0x80, ..c() }, &[]).is_ok());
        assert_eq!(Guichet::nouveau().emettre(Usage::Prise, [0; 16], c(), c(), []), Err(Refus::Perime));
    }

    #[test]
    fn toute_plage_voisine_qui_deborde_est_refusee() {
        let p = |debut, fin| Plage { debut, fin };
        for o in [p(0x8441_f000, 0x8442_0000), p(0x843f_f000, 0x8440_0001), p(0, 1 << 40), p(5, 5)] {
            assert_eq!(emettre(c(), &[o]), Err(Refus::Recouvrement));
        }
        assert!(emettre(c(), &[p(0x8420_0000, 0x8440_0000), p(0x8442_0000, 0x8443_0000)]).is_ok());
    }

    #[test]
    fn recoupement_a_chaque_usage() {
        let t = emettre(c(), &[]).unwrap();
        assert_eq!(t.recouper(D, &c(), 0x5b54), Ok(5));
        // BME, INTx et MSI peuvent changer sous garde, pas l'identité.
        assert_eq!(t.recouper(D, &Cliche { commande: 6, msi: Some(1), ..c() }, 0), Ok(0));
        for (d, x, r) in [
            (D, c(), 0x2_0000), (D, c(), 2),
        ] {
            assert_eq!(t.recouper(d, &x, r), Err(Refus::Page));
        }
        for x in [
            Cliche { bars: [0x8442_0000, 0, 0, 0, 0, 0], ..c() },
            Cliche { ident: u32::MAX, ..c() },
            Cliche { commande: 0x400, ..c() },
            Cliche { pmcsr: Some(3), ..c() },
            Cliche { classe_revision: 0x0200_0021, ..c() },
        ] {
            assert_eq!(t.recouper(D, &x, 0), Err(Refus::Perime));
        }
        assert_eq!(t.recouper([8; 16], &c(), 0), Err(Refus::Perime));
    }
}
