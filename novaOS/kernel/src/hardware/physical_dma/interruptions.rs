// SPDX-License-Identifier: MIT
//! Relecture passive des IRTE VT-d compatibles avec le profil de remise.
//! Le superviseur fournit les octets épinglés et son registre indépendant de routes.
//! Cette comparaison ne prouve ni l'invalidation du cache IEC, ni le drainage du LAPIC.

#[derive(Clone, Copy)]
pub(crate) struct Route {
    pub index: u16,
    pub rid: u16,
    pub destination: u32,
    pub vecteur: u8,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModeDestination {
    Apic8,
    Apic32,
}

pub(crate) struct TableIrq<'a> {
    pub gsts: u32,
    pub irta: u64,
    pub cadre: u64,
    pub octets: &'a [u8],
    pub routes: &'a [Route],
}

impl TableIrq<'_> {
    pub fn verifier(&self, largeur: u8) -> bool {
        self.verifier_mode(largeur, ModeDestination::Apic32)
    }

    pub fn verifier_mode(&self, largeur: u8, mode: ModeDestination) -> bool {
        let etendu = mode == ModeDestination::Apic32;
        // Le superviseur fournit le mode attendu indépendamment de l'IRTA.
        if !(32..=52).contains(&largeur)
            || self.gsts & 0x0380_0000 != 0x0300_0000
            || self.irta & 0xff0 != if etendu { 0x800 } else { 0 }
            || self.cadre == 0
            || self.irta & !4095 != self.cadre
        {
            return false;
        }
        let entrees = 2usize << (self.irta & 15);
        let taille = 16 * entrees;
        if self.octets.len() != taille
            || self
                .cadre
                .checked_add(taille as u64)
                .is_none_or(|fin| fin > 1u64 << largeur)
        {
            return false;
        }
        for (i, r) in self.routes.iter().enumerate() {
            if usize::from(r.index) >= entrees
                || r.vecteur < 32
                || r.destination == u32::MAX
                || (!etendu && r.destination >= 0xff)
                || self.routes[..i].iter().any(|a| {
                    a.index == r.index || (a.destination, a.vecteur) == (r.destination, r.vecteur)
                })
            {
                return false;
            }
        }
        for (i, paire) in self.octets.chunks_exact(16).enumerate() {
            let lo = u64::from_le_bytes(paire[..8].try_into().unwrap());
            let hi = u64::from_le_bytes(paire[8..].try_into().unwrap());
            let attendu = self.routes.iter().find(|r| usize::from(r.index) == i);
            let mots = attendu.map_or((0, 0), |r| {
                (
                    (u64::from(r.destination) << if etendu { 32 } else { 40 })
                        | (u64::from(r.vecteur) << 16) | 1,
                    (1u64 << 18) | u64::from(r.rid),
                )
            });
            if (lo, hi) != mots {
                return false;
            }
        }
        true
    }

    pub fn contient_cadre(&self, cadre: u64) -> bool {
        cadre
            .checked_sub(self.cadre)
            .is_some_and(|off| off < self.octets.len() as u64)
    }
}
