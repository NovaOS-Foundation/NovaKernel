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
