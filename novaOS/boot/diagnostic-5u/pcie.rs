//! Capacités de l'endpoint liées à l'isolation. L'appelant fournit une vue
//! ECAM en lecture seule de la fonction identifiée et garantit sa stabilité.
use super::{Refus, Resultat};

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
