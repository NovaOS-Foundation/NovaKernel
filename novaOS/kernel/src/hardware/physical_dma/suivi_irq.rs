// SPDX-License-Identifier: MIT
//! Un mot atomique ordonne réception, fermeture et incident. La fermeture
//! logicielle complète les barrières matérielles et la purge du vecteur.
use core::sync::atomic::{
    AtomicU64,
    Ordering::{AcqRel, Acquire},
};
// Les deux bits de phase sont décodés ensemble. Zéro reste réservé au
// suivi neuf, même après un cycle complet sans interruption.
const OUVERT: u64 = 1 << 63;
const DRAIN: u64 = 1 << 62;
const SCELLE: u64 = OUVERT | DRAIN;
const FAUTE: u64 = 1 << 61;
const MASQUE: u64 = FAUTE - 1;
pub struct Suivi(AtomicU64);
impl Suivi {
    pub const fn neuf() -> Self {
        Self(AtomicU64::new(0))
    }
    pub fn nombre(&self) -> u64 {
        self.0.load(Acquire) & MASQUE
    }
    pub fn incident(&self) -> bool {
        self.0.load(Acquire) & FAUTE != 0
    }
    pub fn ouvert(&self) -> bool {
        self.0.load(Acquire) & !MASQUE == OUVERT
    }
    // Une lecture unique contrôle la phase exacte, l'absence de faute
    // et le compte attendu. Le compte ne peut empiéter sur les bits d'état.
    pub(crate) fn gele_avec(&self, nombre: u64) -> bool {
        nombre <= MASQUE && self.0.load(Acquire) == (DRAIN | nombre)
    }
    pub(crate) fn scelle_avec(&self, nombre: u64) -> bool {
        nombre <= MASQUE && self.0.load(Acquire) == (SCELLE | nombre)
    }
    // Une première prise requiert un suivi vierge.
    pub(crate) fn disponible_pour_prise(&self) -> bool {
        self.0.load(Acquire) == 0
    }
    pub(crate) fn ouvrir_pour_prise(&self) -> bool {
        self.0.compare_exchange(0, OUVERT, AcqRel, Acquire).is_ok()
    }
    pub fn bloquer(&self) {
        self.0.fetch_or(FAUTE, AcqRel);
    }
    pub fn signaler(&self, valide: bool) {
        let _ = self.0.fetch_update(AcqRel, Acquire, |v| {
            Some(if valide && v & !MASQUE == OUVERT && v & MASQUE < MASQUE {
                v + 1
            } else {
                v | FAUTE
            })
        });
    }
    fn changer(&self, de: u64, vers: u64) -> bool {
        self.0
            .fetch_update(AcqRel, Acquire, |v| {
                (v & !MASQUE == de).then_some((v & MASQUE) | vers)
            })
            .is_ok()
    }
    // Les utilisateurs historiques, dont le 82574L, peuvent rouvrir
    // explicitement le suivi scellé et conservent leur décompte cumulatif.
    pub fn ouvrir(&self) -> bool {
        self.ouvrir_pour_prise() || self.changer(SCELLE, OUVERT)
    }
    pub fn geler(&self) -> bool {
        self.changer(OUVERT, DRAIN)
    }
    pub fn sceller(&self) -> bool {
        self.changer(DRAIN, SCELLE)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interruption_dans_la_fenetre_de_retrait() {
        let s = Suivi::neuf();
        assert!(s.ouvrir());
        s.signaler(true);
        assert_eq!(s.nombre(), 1);
        assert!(s.geler());
        assert!(!s.ouvert());
        s.signaler(true);
        assert!(!s.sceller());
        assert!(s.incident());
        assert!(!s.ouvrir());
        assert_eq!(s.nombre(), 1);
    }
    #[test]
    fn scellement_sans_irq_et_reouverture_explicite() {
        let s = Suivi::neuf();
        assert!(s.disponible_pour_prise());
        assert!(!s.gele_avec(0));
        assert!(!s.scelle_avec(0));
        assert!(s.ouvrir_pour_prise());
        assert!(s.ouvert());
        assert!(s.geler());
        assert!(s.gele_avec(0));
        assert!(!s.gele_avec(1));
        assert!(!s.gele_avec(DRAIN));
        assert!(!s.scelle_avec(0));
        assert!(!s.ouvrir());
        assert!(s.sceller());
        assert!(s.scelle_avec(0));
        assert!(!s.scelle_avec(1));
        assert!(!s.scelle_avec(SCELLE));
        assert!(!s.gele_avec(0));
        assert!(!s.ouvert());
        assert!(!s.disponible_pour_prise());
        assert!(!s.ouvrir_pour_prise());

        // Sans IRQ, un cycle historique entier laisse la même observation
        // scellée. La prise OEM n'autorise jamais cette réouverture.
        assert!(s.ouvrir());
        assert!(!s.scelle_avec(0));
        assert!(s.geler());
        assert!(s.sceller());
        assert!(s.scelle_avec(0));
        assert!(!s.ouvrir_pour_prise());
        s.signaler(true);
        assert!(s.incident());
        assert!(!s.scelle_avec(0));
        assert!(!s.ouvrir());
    }
    #[test]
    fn les_61_bits_du_compteur_survivent_au_scellement() {
        const MAX: u64 = (1 << 61) - 1;
        let s = Suivi(AtomicU64::new(OUVERT | (MAX - 1)));
        s.signaler(true);
        assert!(s.geler());
        assert!(s.gele_avec(MAX));
        assert!(s.sceller());
        assert!(s.scelle_avec(MAX));
        assert!(!s.ouvrir_pour_prise());
        assert!(s.ouvrir());
        assert_eq!(s.nombre(), MAX);
        s.signaler(true);
        assert!(s.incident());
        assert_eq!(s.nombre(), MAX);
        assert!(!s.geler());
    }
    #[test]
    fn retrait_et_alarme_persistante() {
        let s = Suivi::neuf();
        assert!(s.disponible_pour_prise());
        assert!(s.ouvrir_pour_prise());
        assert!(!s.disponible_pour_prise());
        assert!(s.geler());
        assert!(!s.disponible_pour_prise());
        assert!(!s.ouvrir_pour_prise());
        assert!(s.sceller());
        assert!(!s.sceller());
        for _ in 0..2 {
            assert!(s.ouvrir());
            assert!(!s.ouvrir());
            s.signaler(true);
            assert!(s.geler());
            assert!(s.sceller());
            assert!(!s.disponible_pour_prise());
            assert!(!s.ouvrir_pour_prise());
        }
        assert_eq!(s.nombre(), 2);
        s.signaler(true);
        assert!(!s.ouvrir());
        let s = Suivi(AtomicU64::new(OUVERT | MASQUE));
        s.signaler(true);
        assert!(s.incident());
        assert_eq!(s.nombre(), MASQUE);
        let s = Suivi::neuf();
        assert!(s.ouvrir());
        s.signaler(false);
        assert!(!s.geler());
        s.bloquer();
        assert!(s.incident());
    }
}

/// Comptabilité privée des deux bancs sérialisés. Un dépôt par sens peut
/// rester engagé. Les 256 indices du profil se répètent, jamais le rang.
/// Seul le courtier construit K et valide la provenance avant chaque appel.
/// Aucun descripteur matériel ne transporte ce K ou le numéro de tour.
pub(crate) mod files {
    // Aucun type PCI physique ni accès x86 dans ce contrôle commun.
    pub(crate) mod anneaux {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Mac {
            Tgp,
            Alx,
        }
        // Plan privé à une file par sens, 256 entrées et tampons de 2 Kio.
        // Les IOVA proviennent des pages réservées et traduites de cette cible.
        // Le canal privilégié conserve l'exclusion pendant toute la séquence.
        // Aucun transport Live, ni adresse MMIO dérivée d'une proposition.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub(crate) struct Bases {
            pub tx: u64,
            pub rx: u64,
            pub retour: Option<u64>,
        }
        pub(crate) type MotAnneau = (u16, u8, u32);
        pub(crate) type PlanAnneaux = [MotAnneau; 10];

        pub(crate) trait CanalAnneaux<C> {
            fn bases(&self, cible: C) -> Option<Bases>;
            fn deposer(&self, cible: C, mot: MotAnneau) -> Option<()>;
            fn observer(&self, cible: C, offset: u16) -> Option<u32>;
            // ALX charge les pointeurs par impulsion. Exiger l'image prise en
            // compte, jamais l'écho de l'ordre. Seule la RAM la fournit ici.
            fn charge_alx(&self, cible: C) -> Option<[u32; 9]>;
        }

        pub(crate) fn prescription(mac: Mac, b: Bases) -> Option<PlanAnneaux> {
            let pages = [Some(b.tx), Some(b.rx), b.retour];
            for (i, &a) in pages.iter().enumerate() {
                if let Some(p) = a {
                    if p == 0 || p % 4096 != 0 || pages[..i].contains(&a) {
                        return None;
                    }
                    p.checked_add(4096)?;
                }
            }
            let hi = |p: u64| (p >> 32) as u32;
            let mots = match mac {
                Mac::Tgp if b.retour.is_none() => [
                    (0x3800, b.tx as u32),
                    (0x3804, hi(b.tx)),
                    (0x3808, 4096),
                    (0x3810, 0),
                    (0x3818, 0),
                    (0x2800, b.rx as u32),
                    (0x2804, hi(b.rx)),
                    (0x2808, 4096),
                    (0x2810, 0),
                    (0x2818, 0),
                ],
                Mac::Alx => {
                    let r = b.retour?;
                    if hi(b.tx) != hi(b.rx) || hi(b.rx) != hi(r) {
                        return None;
                    }
                    [
                        (0x1544, hi(b.tx)),
                        (0x1580, b.tx as u32),
                        (0x1584, 256),
                        (0x1540, hi(b.rx)),
                        (0x1550, b.rx as u32),
                        (0x1560, 256),
                        (0x1564, 2048),
                        (0x1568, r as u32),
                        (0x1578, 256),
                        (0x1534, 1),
                    ]
                }
                _ => return None,
            };
            Some(mots.map(|(o, v)| (o, 32, v)))
        }

        #[test]
        fn geometrie_du_lot() {
            let tx = 0x1_0000_1000;
            let rx = tx + 4096;
            let t = Bases {
                tx,
                rx,
                retour: None,
            };
            let a = Bases {
                retour: Some(rx + 4096),
                ..t
            };
            assert_eq!(prescription(Mac::Tgp, t).unwrap()[1], (0x3804, 32, 1));
            assert_eq!(prescription(Mac::Alx, a).unwrap()[0], (0x1544, 32, 1));
            assert!(prescription(Mac::Tgp, a).is_none());
            assert!(prescription(Mac::Alx, t).is_none());
            for v in [0, tx, rx, rx + 1, 0x1000, u64::MAX - 4095] {
                assert!(
                    prescription(
                        Mac::Alx,
                        Bases {
                            retour: Some(v),
                            ..a
                        }
                    )
                    .is_none()
                );
            }
            for v in [0, tx, rx + 1, u64::MAX - 4095] {
                assert!(prescription(Mac::Tgp, Bases { rx: v, ..t }).is_none());
            }
        }

        pub(crate) fn programmer<C: Copy>(
            mac: Mac,
            cible: C,
            taille: usize,
            canal: &dyn CanalAnneaux<C>,
            proposition: PlanAnneaux,
            mut garde: impl FnMut() -> Option<()>,
        ) -> Option<()> {
            garde()?;
            let bases = canal.bases(cible)?;
            let plan = prescription(mac, bases)?;
            if plan != proposition || plan.iter().any(|&(o, _, _)| usize::from(o) + 4 > taille) {
                return None;
            }
            let mut verifier = || {
                garde()?;
                (canal.bases(cible)? == bases).then_some(())
            };
            let n = if mac == Mac::Alx { 9 } else { 10 };
            for &mot in &plan[..n] {
                verifier()?;
                canal.deposer(cible, mot)?;
                verifier()?;
                (canal.observer(cible, mot.0)? == mot.2).then_some(())?;
            }
            // Une écriture ultérieure peut avoir changé un mot déjà relu.
            // Vérifier l'ensemble, notamment avant l'impulsion ALX.
            for &(o, _, v) in &plan[..n] {
                verifier()?;
                (canal.observer(cible, o)? == v).then_some(())?;
            }
            if mac == Mac::Alx {
                verifier()?;
                canal.deposer(cible, plan[9])?;
                verifier()?;
                let charge = canal.charge_alx(cible)?;
                (charge == core::array::from_fn(|i| plan[i].2)).then_some(())?;
            }
            verifier()
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Compte {
        pub depots: u64,
        pub termines: u64,
        pub soldes: u64,
    }

    pub(crate) enum Action {
        Deposer,
        Completer,
        Solder,
    }
    pub(crate) enum Sens {
        Tx,
        Rx,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Bilan {
        pub tx: Compte,
        pub rx: Compte,
    }

    // Seul le rapprochement du journal privilégié construit ce constat.
    // Il ne dispense ni des relectures ni des barrières de retrait.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Constat<K>(K, Bilan);

    impl<K: Eq> Constat<K> {
        pub(crate) fn pour(&self, k: &K) -> Option<Bilan> {
            (&self.0 == k).then_some(self.1)
        }
    }

    pub(crate) struct Journal<K> {
        origine: K,
        courant: Bilan,
        perdu: bool,
    }

    impl<K: Eq> Journal<K> {
        pub(crate) fn neuf(origine: K) -> Self {
            Self {
                origine,
                courant: Bilan {
                    tx: Compte::default(),
                    rx: Compte::default(),
                },
                perdu: false,
            }
        }
        pub(crate) fn comptes(&self) -> Bilan {
            self.courant
        }

        /// Un événement étranger est rejeté sans toucher au nouveau bail.
        /// Une incohérence d'observation du titulaire courant est terminale.
        /// Refuser la pression avant publication, sans fabriquer de complétion.
        pub(crate) fn place(&self, k: &K, sens: Sens) -> Option<u64> {
            if self.perdu || *k != self.origine {
                return None;
            }
            let c = match sens {
                Sens::Tx => self.courant.tx,
                Sens::Rx => self.courant.rx,
            };
            (c.depots == c.soldes).then_some(())?;
            c.depots.checked_add(1)
        }
        pub(crate) fn noter(
            &mut self,
            k: &K,
            sens: Sens,
            action: Action,
            rang: u64,
            index: u8,
        ) -> Option<()> {
            if self.perdu || *k != self.origine {
                return None;
            }
            self.perdu = true;
            (rang.checked_sub(1)? % 256 == u64::from(index)).then_some(())?;
            let c = match sens {
                Sens::Tx => &mut self.courant.tx,
                Sens::Rx => &mut self.courant.rx,
            };
            match action {
                Action::Deposer if c.depots == c.soldes && rang == c.depots.checked_add(1)? => {
                    c.depots = rang
                }
                Action::Completer if c.depots == rang && rang == c.termines.checked_add(1)? => {
                    c.termines = rang
                }
                Action::Solder if c.termines == rang && rang == c.soldes.checked_add(1)? => {
                    c.soldes = rang
                }
                _ => return None,
            }
            self.perdu = false;
            Some(())
        }

        /// Le dernier RX offert sans réception peut rester dû au gestionnaire.
        /// Son retour exige encore la barrière DMA et le registre des prêts.
        pub(crate) fn rapprocher(&self, k: &K, tx: u64, rx: u64, offres: u64) -> Option<Constat<K>>
        where
            K: Copy,
        {
            let b = self.courant;
            (!self.perdu
                && *k == self.origine
                && b.tx
                    == Compte {
                        depots: tx,
                        termines: tx,
                        soldes: tx,
                    }
                && b.rx
                    == Compte {
                        depots: offres,
                        termines: rx,
                        soldes: rx,
                    }
                && offres.checked_sub(rx)? <= 1)
                .then_some(Constat(self.origine, b))
        }
    }

    #[cfg(test)]
    #[test]
    fn tours_et_epuisement() {
        use self::{Action::*, Sens::*};
        let mut j = Journal::neuf(7);
        for n in 1..=513 {
            let i = (n - 1) as u8;
            j.noter(&7, Tx, Deposer, n, i).unwrap();
            assert!(j.place(&7, Tx).is_none());
            assert!(j.noter(&6, Tx, Completer, n, i).is_none());
            j.noter(&7, Tx, Completer, n, i).unwrap();
            j.noter(&7, Tx, Solder, n, i).unwrap();
        }
        let bilan = j.rapprocher(&7, 513, 0, 0).unwrap();
        assert_eq!(bilan.pour(&7), Some(j.comptes()));
        assert!(bilan.pour(&8).is_none());
        assert!(j.noter(&7, Tx, Completer, 257, 0).is_none());
        assert!(j.rapprocher(&7, 513, 0, 0).is_none());
        let mut j = Journal::neuf(8);
        j.courant.rx = Compte {
            depots: u64::MAX,
            termines: u64::MAX,
            soldes: u64::MAX,
        };
        assert!(j.place(&8, Rx).is_none());
        assert!(j.noter(&8, Rx, Deposer, 0, 255).is_none());
        assert!(j.rapprocher(&8, 0, u64::MAX, u64::MAX).is_none());
    }
}
