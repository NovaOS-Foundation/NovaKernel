// SPDX-License-Identifier: MIT
//! Transition RTPS seul vers une racine native vide. Aucune lecture indirecte.
//! L'appelant privilégié conserve le gel et les pages jusqu'aux invalidations
//! globales acquittées. Une erreur après la première écriture impose l'isolement.
use super::{ProfilUnite, garde::repos};
#[cfg(test)]
const RTPS: u32 = 1 << 30;

pub trait Registres {
    fn d(&self, o: usize) -> u32;
    fn q(&self, o: usize) -> u64;
    fn pointer(&mut self, n: u64);
    fn charger(&mut self);
    fn attendre_rtps(&self) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Echec {
    Refus,
    Quarantaine,
}

/// Le gel est maintenu par l'autorité de plateforme pendant toute la transition.
/// Son contrôle vivant doit inclure le démarrage, l'unité, tous les consommateurs,
/// les sources IRQ et la continuité de protection. Aucun booléen reçu par IPC.
pub fn reprendre(
    r: &mut impl Registres,
    p: ProfilUnite,
    ancienne: u64,
    nouvelle: u64,
    gel: impl Fn() -> bool,
) -> Result<(), Echec> {
    let stable = |r: &dyn Registres, a| gel() && repos(p, a, |o| r.d(o), |o| r.q(o)) && gel();
    if ancienne == 0
        || nouvelle == 0
        || nouvelle & 4095 != 0
        || ancienne == nouvelle
        || !stable(r, ancienne)
    {
        return Err(Echec::Refus);
    }
    r.pointer(nouvelle);
    // La relecture ordonnée de RTADDR vide l'écriture. RTPS peut encore
    // décrire l'ancienne sélection. Seule la commande suivante charge la table.
    if !stable(r, nouvelle) {
        return Err(Echec::Quarantaine);
    }
    r.charger();
    if !r.attendre_rtps() || !stable(r, nouvelle) {
        return Err(Echec::Quarantaine);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    const P: ProfilUnite = ProfilUnite {
        version: 16,
        cap: 96,
        ecap: 10,
    };
    struct Banc {
        etat: u32,
        ptr: u64,
        autre: usize,
        effets: u8,
        perte: bool,
        attente: bool,
    }
    impl Registres for Banc {
        fn d(&self, o: usize) -> u32 {
            if o == 28 {
                self.etat
            } else {
                u32::from(o == self.autre)
            }
        }
        fn q(&self, o: usize) -> u64 {
            if o == 32 {
                self.ptr
            } else {
                u64::from(o == self.autre)
            }
        }
        fn pointer(&mut self, n: u64) {
            assert_eq!(self.effets, 0);
            self.effets = 1;
            if !self.perte {
                self.ptr = n
            }
        }
        fn charger(&mut self) {
            assert_eq!(self.effets, 1);
            self.effets = 2
        }
        fn attendre_rtps(&self) -> bool {
            self.attente
        }
    }
    fn banc() -> Banc {
        Banc {
            etat: RTPS,
            ptr: 4096,
            autre: 0,
            effets: 0,
            perte: false,
            attente: true,
        }
    }
    #[test]
    fn dormante_sans_cession_et_sans_dereferencement() {
        let mut b = banc();
        assert_eq!(reprendre(&mut b, P, 4096, 8192, || true), Ok(()));
        assert_eq!((b.ptr, b.effets), (8192, 2));
        for etat in [0, RTPS | 1 << 31, RTPS | 1 << 25, RTPS | 1 << 26, RTPS | 1] {
            let mut b = banc();
            b.etat = etat;
            assert_eq!(reprendre(&mut b, P, 4096, 8192, || true), Err(Echec::Refus));
            assert_eq!(b.effets, 0)
        }
        for o in [0x34, 0x64, 0x80, 0x88, 0x90, 0xb8] {
            let mut b = banc();
            b.autre = o;
            assert!(reprendre(&mut b, P, 4096, 8192, || true).is_err());
            assert_eq!(b.effets, 0)
        }
        for (a, n) in [
            (0, 8192),
            (4096, 0),
            (4096, 4096),
            (8192, 4096),
            (4096, 8193),
        ] {
            let mut b = banc();
            assert!(reprendre(&mut b, P, a, n, || true).is_err());
            assert_eq!(b.effets, 0)
        }
    }
    #[test]
    fn perte_du_gel_ou_du_registre() {
        for i in 0..6 {
            let mut b = banc();
            let k = Cell::new(0);
            let e = reprendre(&mut b, P, 4096, 8192, || {
                let t = k.get();
                k.set(t + 1);
                t < i
            });
            assert_eq!(
                e,
                Err(if i < 2 {
                    Echec::Refus
                } else {
                    Echec::Quarantaine
                })
            );
            assert_eq!(b.effets, i / 2)
        }
        let mut b = banc();
        b.perte = true;
        assert_eq!(
            reprendre(&mut b, P, 4096, 8192, || true),
            Err(Echec::Quarantaine)
        );
        assert_eq!(b.effets, 1);
        let mut b = banc();
        b.attente = false;
        assert_eq!(
            reprendre(&mut b, P, 4096, 8192, || true),
            Err(Echec::Quarantaine)
        );
    }
}
