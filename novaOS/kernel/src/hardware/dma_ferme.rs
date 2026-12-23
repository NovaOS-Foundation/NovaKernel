//! v0.25.1 — DMA fermé par défaut dans le profil ordinaire.
//!
//! Le firmware peut laisser des contrôleurs (USB, stockage, réseau) en bus
//! mastering après la remise : un tel maître pourrait encore écrire dans des
//! cadres que NovaOS réemploie. Au démarrage, sur le BSP seul et avant le
//! premier processus, le noyau parcourt la hiérarchie PCI du segment 0 et coupe
//! le bit Bus Master Enable de chaque fonction terminale. Sous VT-d,
//! il ne touche pas aux ponts ; sans VT-d, il les coupe aussi. Le chargeur
//! NovaOS les a déjà coupés ; la garde permanente rouvre le seul chemin
//! d'une carte admise.
//!
//! Aucun pilote du profil ordinaire ne réactive le DMA hors d'un domaine IOMMU
//! (garde VT-d permanente sur PC, virtio-iommu sur ArmVirt) : le transport bloc exige le
//! domaine avant `Config::master(true)`.
use crate::hal::log;

const BUS_MASTER: u16 = 1 << 2;

fn lire(bus: u8, dev: u8, func: u8, off: u16) -> Option<u32> {
    let bdf = u16::from(bus) << 8 | u16::from(dev) << 3 | u16::from(func);
    #[cfg(target_arch = "x86_64")]
    {
        Some(super::pci_ports::port(bdf, usize::from(off), 4, None))
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::memory::firmware::virt_config_dword(0x0040_1000_0000 + (u64::from(bdf) << 12) + u64::from(off))
    }
}

fn ecrire_commande(bus: u8, dev: u8, func: u8, valeur: u16) -> Option<()> {
    let bdf = u16::from(bus) << 8 | u16::from(dev) << 3 | u16::from(func);
    #[cfg(target_arch = "x86_64")]
    {
        super::pci_ports::port(bdf, 4, 2, Some(u32::from(valeur)));
        Some(())
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::memory::firmware::virt_config_word_write(0x0040_1000_0000 + (u64::from(bdf) << 12) + 4, valeur)
    }
}

#[derive(Default)]
struct Bilan {
    fonctions: u32,
    coupees: u32,
    ponts: u32,
    ponts_ouverts: u32,
    echecs: u32,
    /// Pont hôte ou ISA dont le bit est câblé : pas de moteur DMA derrière.
    cables: u32,
}

fn parcourir(bus: u8, ecrans: &[u16], protege: bool, bilan: &mut Bilan, vus: &mut [u64; 4]) {
    // Un bus n'est visité qu'une fois, même si un pont mal configuré y renvoie.
    let (mot, bit) = (usize::from(bus) / 64, bus % 64);
    if vus[mot] & (1 << bit) != 0 {
        return;
    }
    vus[mot] |= 1 << bit;
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let Some(id) = lire(bus, dev, func, 0) else {
                bilan.echecs += 1;
                continue;
            };
            if id & 0xffff == 0xffff {
                // Le bus de la puce est lu en entier, même sans fonction 0.
                if func == 0 && bus != 0 {
                    break;
                }
                continue;
            }
            bilan.fonctions += 1;
            let entete = lire(bus, dev, func, 0xc).map_or(0, |v| (v >> 16) as u8);
            if entete & 0x7f != 1 {
                let commande = lire(bus, dev, func, 4).map_or(0, |v| v as u16);
                let ecran = ecrans.contains(&(u16::from(bus) << 8 | u16::from(dev) << 3 | u16::from(func)));
                if commande & BUS_MASTER != 0 && !ecran {
                    let coupee = ecrire_commande(bus, dev, func, commande & !BUS_MASTER).is_some()
                        && lire(bus, dev, func, 4).is_some_and(|v| v as u16 & BUS_MASTER == 0);
                    if coupee {
                        bilan.coupees += 1;
                        log(format_args!(
                            "DMA ferme {bus:02x}:{dev:02x}.{func} {:04x}:{:04x}",
                            id & 0xffff,
                            id >> 16
                        ));
                    } else if lire(bus, dev, func, 8).is_some_and(|v| matches!(v >> 16, 0x0600 | 0x0601)) {
                        // Les puces Intel gardent ce bit à 1 sur 00:00.0 et 00:1f.0.
                        bilan.cables += 1;
                    } else {
                        bilan.echecs += 1;
                        log(format_args!(
                            "DMA non ferme {bus:02x}:{dev:02x}.{func} {:04x}:{:04x} : la carte garde le bus",
                            id & 0xffff,
                            id >> 16
                        ));
                    }
                }
            } else {
                bilan.ponts += 1;
                // Sans VT-d, un pont coupé arrête aussi une carte branchée plus
                // tard ou qui ignorerait son propre bit. Aucun pilote n'en a besoin.
                #[cfg(target_arch = "x86_64")]
                if !protege {
                    let c = lire(bus, dev, func, 4).map_or(0, |v| v as u16);
                    ecrire_commande(bus, dev, func, c & !BUS_MASTER);
                    if lire(bus, dev, func, 4).is_none_or(|v| v as u16 & BUS_MASTER != 0) {
                        bilan.ponts_ouverts += 1;
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                let _ = protege;
                if let Some(secondaire) = lire(bus, dev, func, 0x18).map(|v| (v >> 8) as u8) {
                    if secondaire > bus {
                        parcourir(secondaire, ecrans, protege, bilan, vus);
                    }
                }
            }
            if func == 0 && entete & 0x80 == 0 {
                break;
            }
        }
    }
}

/// Coupe le DMA hérité, sauf celui des `ecrans` que VT-d va borner à leur plage
/// réservée. Une fonction qui garde le bus mastering arrête le démarrage, sauf
/// si `protege` : VT-d est prêt et la bloquera par défaut juste après.
pub(crate) fn fermer(ecrans: &[u16], protege: bool) {
    let mut bilan = Bilan::default();
    let mut vus = [0u64; 4];
    parcourir(0, ecrans, protege, &mut bilan, &mut vus);
    // Un PC peut avoir d'autres bus racines, qu'aucun pont n'annonce.
    #[cfg(target_arch = "x86_64")]
    for bus in 1..=255u8 {
        parcourir(bus, ecrans, protege, &mut bilan, &mut vus);
    }
    log(format_args!(
        "DMA ferme par defaut : fonctions={} maitres_coupes={} ponts={} echecs={} cables={} ponts_ouverts={}",
        bilan.fonctions, bilan.coupees, bilan.ponts, bilan.echecs, bilan.cables, bilan.ponts_ouverts
    ));
    assert!(
        protege || bilan.echecs == 0 || bilan.fonctions == 0,
        "DMA : un maître de bus hérité du firmware n'a pas pu être coupé. NovaOS refuse de démarrer"
    );
}
