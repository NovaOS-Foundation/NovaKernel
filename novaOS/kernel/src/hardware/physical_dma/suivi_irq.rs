// SPDX-License-Identifier: MIT
//! Un mot atomique ordonne réception, fermeture et incident. La fermeture
//! logicielle complète les barrières matérielles et la purge du vecteur.
use core::sync::atomic::{
    AtomicU64,
    Ordering::{AcqRel, Acquire},
};
const OUVERT: u64 = 1 << 63;
const DRAIN: u64 = 1 << 62;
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
    pub fn ouvrir(&self) -> bool {
        self.changer(0, OUVERT)
    }
    pub fn geler(&self) -> bool {
        self.changer(OUVERT, DRAIN)
    }
    pub fn sceller(&self) -> bool {
        self.changer(DRAIN, 0)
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
    fn retrait_et_alarme_persistante() {
        let s = Suivi::neuf();
        assert!(!s.sceller());
        for _ in 0..2 {
            assert!(s.ouvrir());
            assert!(!s.ouvrir());
            s.signaler(true);
            assert!(s.geler());
            assert!(s.sceller())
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
