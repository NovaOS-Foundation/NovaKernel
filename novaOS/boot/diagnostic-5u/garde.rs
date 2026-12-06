// SPDX-License-Identifier: MIT
//! Identité du remappeur pendant une remise à froid. Jamais une autorisation DMA.
use super::{Adresse, Inventaire, Refus, Resultat, SourceInterruption, ajouter};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfilUnite {
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
}

impl ProfilUnite {
    pub fn stable(mut lire: impl FnMut() -> Self) -> Option<Self> {
        let p = lire();
        (p == lire() && p.version == 0x10 && p.cap != u64::MAX && p.ecap != u64::MAX).then_some(p)
    }

    /// Le moteur construit quatre niveaux, invalide par file avec drainage
    /// et remappe les interruptions. La lecture passive a son propre contrat.
    pub fn compatible(self, largeur: u8, x2: bool) -> bool {
        let Self { version, cap, ecap } = self;
        version == 0x10
            && (39..=48).contains(&largeur)
            && ((cap >> 16) & 63) + 1 >= u64::from(largeur)
            && cap & 7 != 7
            && cap & (1 << 10) != 0
            && cap & (3 << 54) == 3 << 54
            && cap & (1 << 4) == 0
            && (!x2 || ecap & 16 != 0)
            && ecap & 10 == 10
            && ecap != u64::MAX
    }
}

/// Périmètre exact soumis à la racine commune. Aucun hachage ni comparaison
/// limitée au seul SID demandeur. Une réservation ou un pont non remis
/// interdit toujours la création de cette racine.
#[derive(Debug, PartialEq, Eq)]
pub struct Perimetre {
    base: u64,
    drapeaux: u8,
    bits: u8,
    fonctions: Vec<(u16, u16, u32, Option<Adresse>)>,
    irq: Vec<SourceInterruption>,
}

impl Inventaire<'_> {
    pub fn perimetre_froid(&self, source: Adresse) -> Resultat<Perimetre> {
        self.valider_titulaires()?;
        self.racine_neuve_possible(source)?;
        let base = self.unite(source)?;
        let mut fonctions = Vec::new();
        for (f, &u) in self.fonctions.iter().zip(&self.affectation) {
            if u == base {
                if f.adresse.segment != source.segment {
                    return Err(Refus::Ambigu);
                }
                ajouter(
                    &mut fonctions,
                    (f.adresse.segment, f.adresse.rid, f.classe, f.titulaire),
                )?;
            }
        }
        fonctions.sort_unstable_by_key(|f| (f.0, f.1));
        let mut irq = Vec::new();
        for &i in &self.sources_irq {
            if i.unite == base {
                ajouter(&mut irq, i)?;
            }
        }
        irq.sort_unstable_by_key(|i| (i.adresse.segment, i.adresse.rid, i.type_portee, i.numero));
        Ok(Perimetre {
            base,
            drapeaux: self.drapeaux,
            bits: self.bits,
            fonctions,
            irq,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn six_lectures_physiques_et_mutations_simulees() {
        // 5722 puis 5725. Les deux lectures successives ci-dessous sont simulées.
        for (version, cap, ecap, attendu) in [
            (16, 0x1c0000c40660462, 0x7e3ff0505e, true),
            (16, 0xd2008c40660462, 0xf050da, true),
            (64, 0x1c0000c40660462, 0x29a00f0505e, false),
            (16, 0xd2008c40660462, 0xf050da, true),
            (16, 0xd2008c40660462, 0xf050da, true),
            (16, 0xd2008c40660462, 0xf050da, true),
        ] {
            let p = ProfilUnite { version, cap, ecap };
            assert_eq!(p.compatible(39, true), attendu);
            assert!(!p.compatible(48, true));
            for q in [
                ProfilUnite {
                    version: version ^ 1,
                    ..p
                },
                ProfilUnite { cap: cap ^ 1, ..p },
                ProfilUnite {
                    ecap: ecap ^ 1,
                    ..p
                },
            ] {
                let mut it = [p, q].into_iter();
                assert_eq!(ProfilUnite::stable(|| it.next().unwrap()), None);
            }
        }
    }
}

/// Seul BME peut changer. MSE doit être ouvert, la commande entière stable.
pub fn commande_emission(attendu: u16, a: u16, b: u16) -> Option<u16> {
    (a == attendu && b == a && a & 6 == 2).then_some(a | 4)
}

#[test]
fn bme_sans_modification_collaterale() {
    for c in 0..=u16::MAX {
        assert_eq!(
            commande_emission(c, c, c),
            if c & 6 == 2 { Some(c | 4) } else { None }
        );
    }
    for bit in 0..16 {
        assert_eq!(commande_emission(0x402, 0x402, 0x402 ^ (1 << bit)), None);
        assert_eq!(commande_emission(0x402 ^ (1 << bit), 0x402, 0x402), None);
    }
}

/// Condition nécessaire de la voie froide. Le titre exclusif et le drainage
/// de toutes les sources restent des préconditions distinctes de l'appelant.
/// Deux passages encadrés par GSTS. Aucun pointeur n'est suivi ni effacé.
pub fn vierge(p: ProfilUnite, d: impl FnMut(usize) -> u32, q: impl FnMut(usize) -> u64) -> bool {
    repos(p, 0, d, q)
}

// Profil classique sans file, table IRQ ou PMR héritée. Une autre barrière
// doit donc protéger la mémoire en continu, indépendamment de TES.
pub(crate) fn repos(
    p: ProfilUnite,
    racine: u64,
    mut d: impl FnMut(usize) -> u32,
    mut q: impl FnMut(usize) -> u64,
) -> bool {
    if p.version != 0x10 || p.ecap & 10 != 10 || p.ecap == u64::MAX || p.cap == u64::MAX {
        return false;
    }
    if racine & 4095 != 0 {
        return false;
    }
    let etat = if racine == 0 { 0 } else { 1 << 30 };
    let mots = [0x20, 0x80, 0x88, 0x90, 0xb8];
    for tour in 0..2 {
        if d(0x1c) != etat || d(0x34) != 0 || (p.cap & (3 << 5) != 0 && d(0x64) & 0x80000001 != 0) {
            return false;
        }
        for i in 0..mots.len() {
            let o = mots[if tour == 0 { i } else { mots.len() - 1 - i }];
            if q(o) != if o == 0x20 { racine } else { 0 } {
                return false;
            }
        }
        if d(0x34) != 0 || d(0x1c) != etat {
            return false;
        }
    }
    true
}

#[test]
fn heritage_independant_de_tes_et_changement_entre_passages() {
    let p = ProfilUnite {
        version: 0x10,
        cap: 0xd2008c40660462,
        ecap: 0xf050da,
    };
    assert!(vierge(p, |_| 0, |_| 0));
    for bit in [31, 30, 26, 25, 24] {
        assert!(!vierge(
            p,
            |o| if o == 0x1c { 1 << bit } else { 0 },
            |_| panic!("lecture après refus")
        ));
    }
    for off in [0x20, 0x80, 0x88, 0x90, 0xb8] {
        let mut vu = false;
        assert!(!vierge(
            p,
            |_| 0,
            |o| if o == off && core::mem::replace(&mut vu, true) {
                4096
            } else {
                0
            }
        ));
    }
    let mut n = 0;
    assert!(!vierge(
        p,
        |o| {
            if o == 0x1c {
                n += 1;
            }
            u32::from(n == 4)
        },
        |_| 0
    ));
    assert!(!vierge(
        ProfilUnite { ecap: 2, ..p },
        |_| panic!(),
        |_| panic!()
    ));
    assert!(!vierge(p, |o| u32::from(o == 0x34), |_| panic!()));
}
