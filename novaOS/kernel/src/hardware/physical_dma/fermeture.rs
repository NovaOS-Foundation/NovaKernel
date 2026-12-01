// SPDX-License-Identifier: MIT
//! Fermeture individuelle après remise à froid par le propriétaire de la plateforme.
//! Les verrous de configuration et l'exclusion de toute nouvelle soumission sont
//! des préconditions de l'appelant. Ce contrôle ne produit aucun reçu de drainage.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Observation {
    pub commande: u16,
    pub statut_pcie: u16,
    pub moteurs_fermes: bool,
    pub unite_froide: bool,
}

pub(super) fn fermer_bme(
    initiale: u16,
    mut lire: impl FnMut() -> Observation,
    mut ecrire_commande: impl FnMut(u16),
) -> Result<(), &'static str> {
    let verifier = |o: Observation, attendue| {
        if o.commande != attendue || o.commande == u16::MAX {
            return Err("commande PCI devenue perimee");
        }
        if !o.moteurs_fermes || !o.unite_froide {
            return Err("remise froide perdue");
        }
        // PCIe Device Status, Transactions Pending. Sa valeur nulle ne couvre
        // pas les écritures postées. La provenance froide reste indispensable.
        if o.statut_pcie == u16::MAX || o.statut_pcie & 0x20 != 0 {
            return Err("transactions PCIe non resolues");
        }
        Ok(())
    };
    verifier(lire(), initiale)?;
    let fermee = initiale & !4;
    if fermee != initiale {
        ecrire_commande(fermee);
    }
    verifier(lire(), fermee)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aucun_autre_bit_et_aucune_ecriture_en_cas_de_doute() {
        let froid = Observation {
            commande: 0x407,
            statut_pcie: 0,
            moteurs_fermes: true,
            unite_froide: true,
        };
        for invalide in [
            Observation {
                commande: 7,
                ..froid
            },
            Observation {
                statut_pcie: 0x20,
                ..froid
            },
            Observation {
                moteurs_fermes: false,
                ..froid
            },
            Observation {
                unite_froide: false,
                ..froid
            },
        ] {
            assert!(fermer_bme(0x407, || invalide, |_| panic!("écriture")).is_err());
        }
        let cmd = core::cell::Cell::new(0x407);
        assert!(
            fermer_bme(
                0x407,
                || Observation {
                    commande: cmd.get(),
                    ..froid
                },
                |v| cmd.set(v)
            )
            .is_ok()
        );
        assert_eq!(cmd.get(), 0x403);
        assert!(
            fermer_bme(
                0x403,
                || Observation {
                    commande: cmd.get(),
                    ..froid
                },
                |_| panic!("réécriture")
            )
            .is_ok()
        );
        assert!(fermer_bme(0x407, || froid, |_| {}).is_err());
    }
}
