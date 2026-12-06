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
