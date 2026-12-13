//! Autorité et géométries du banc QEMU, absentes du noyau de distribution.
use super::super::{Bar, BarKind, Function};
use super::{Address, Error, Span};
extern crate alloc;
use alloc::vec::Vec;

pub(in super::super) fn extent(bar: Bar, size: u64) -> Result<Span, Error> {
    let (minimum, ceiling) = match bar.kind {
        BarKind::Io => (4, u64::from(u32::MAX)),
        BarKind::MemoryBelow1M => (16, (1 << 20) - 1),
        BarKind::Memory32 => (16, u64::from(u32::MAX)),
        BarKind::Memory64 => (16, u64::MAX),
    };
    if !size.is_power_of_two() || size < minimum || bar.base == 0 || bar.base % size != 0 {
        return Err(Error::Bar);
    }
    let last = bar
        .base
        .checked_add(size - 1)
        .filter(|&end| end <= ceiling)
        .ok_or(Error::Bar)?;
    Ok(Span {
        base: bar.base,
        last,
    })
}

/// Géométries du profil fixe du banc, comparées aux régions QMP par le banc.
/// Une correspondance sert à vérifier une attribution existante, sans sondage de BAR.
/// La voie d’inventaire ordinaire conserve une taille inconnue.
fn profile_bar(a: Address, f: &Function, index: usize) -> Option<(BarKind, bool, u64)> {
    use BarKind::{Io, Memory32, Memory64};
    match (a.device, a.function, f.vendor, f.device, index) {
        #[cfg(any(test, feature = "nvme-lab"))]
        (6, 0, 0x1b36, 0x0010, 0) => Some((Memory64, false, NVME_SIZE)),
        (6, 0, 0x1234, 0x11e8, 0) => Some((Memory32, false, EDU_SIZE)),
        (31, 2, 0x8086, 0x2922, 4) => Some((Io, false, 32)),
        (31, 2, 0x8086, 0x2922, 5) => Some((Memory32, false, 4096)),
        (31, 3, 0x8086, 0x2930, 4) => Some((Io, false, 64)),
        (1, 0, 0x1af4, 0x1004, 0) => Some((Io, false, 64)),
        (1, 0, 0x1af4, 0x1004, 1) => Some((Memory32, false, 4096)),
        (1, 0, 0x1af4, 0x1004, 4) => Some((Memory64, true, 16384)),
        _ => None,
    }
}

pub fn profile_extent(
    a: Address,
    f: &Function,
    index: usize,
    bar: Bar,
) -> Result<(Span, u64), Error> {
    let (kind, prefetch, size) = profile_bar(a, f, index).ok_or(Error::Bar)?;
    if kind != bar.kind || prefetch != bar.prefetchable {
        return Err(Error::Bar);
    }
    Ok((extent(bar, size)?, size))
}

/// Géométrie native du périphérique EDU du seul profil de laboratoire.
/// Aucun graphe PCI découvert ni identifiant seul ne peut accorder un mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EduBar {
    pub base: u64,
    pub size: u64,
    pub irq_pin: u8,
    pub irq_line: u8,
}

pub const EDU_SIZE: u64 = 1 << 20;
pub const Q35_LAB_SLOT: Address = Address {
    segment: 0,
    bus: 0,
    device: 6,
    function: 0,
};

// EDU et NVMe sont deux profils mutuellement exclusifs au même BDF de test.
pub const EDU: Address = Q35_LAB_SLOT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LabPlatform {
    #[cfg_attr(all(not(test), target_arch = "aarch64"), allow(dead_code))]
    Q35,
    #[cfg_attr(all(not(test), target_arch = "x86_64"), allow(dead_code))]
    Virt,
}

type Slot = (u8, u8, u16, u16, u8);
const Q35: &[Slot] = &[
    (0, 0, 0x8086, 0x29c0, 0),  // pont hôte
    (6, 0, 0x1234, 0x11e8, 1),  // EDU
    (31, 0, 0x8086, 0x2918, 0), // LPC
    (31, 2, 0x8086, 0x2922, 1), // AHCI
    (31, 3, 0x8086, 0x2930, 1), // SMBus
];
const VIRT: &[Slot] = &[
    (0, 0, 0x1b36, 0x0008, 0), // GPEX
    (1, 0, 0x1af4, 0x1004, 1), // contrôleur du CD UEFI
    (6, 0, 0x1234, 0x11e8, 1),
];

/// Ce contrat concerne les instances QEMU créées par le banc, sans hotplug, option
/// ROM active, VGA ou fonction additionnelle. Les tailles annoncées par le banc sont recoupées
/// avec la forme et la position lues sur la fonction avant toute attribution.
pub fn qualify_edu(
    platform: LabPlatform,
    functions: &[(Address, Function)],
) -> Result<EduBar, Error> {
    let (profile, aperture) = match platform {
        LabPlatform::Q35 => (
            Q35,
            Span {
                base: 0x8000_0000,
                last: 0xafff_ffff,
            },
        ),
        LabPlatform::Virt => (
            VIRT,
            Span {
                base: 0x1000_0000,
                last: 0x2fff_ffff,
            },
        ),
    };
    check_slots(profile, functions)?;
    let (_, edu) = functions
        .iter()
        .find(|(a, _)| *a == EDU)
        .ok_or(Error::Identity)?;
    let bar = edu.bars[0].ok_or(Error::Bar)?;
    if (edu.class, edu.subclass, edu.interface) != (0, 0xff, 0)
        || !edu.msi
        || edu.msi_armed
        || edu.msix
        || edu.command & 0x400 != 0
        || edu.bars[1..].iter().any(Option::is_some)
        || bar.kind != BarKind::Memory32
        || bar.prefetchable
    {
        return Err(Error::Bar);
    }
    let candidate = extent(bar, EDU_SIZE)?;
    if candidate.base < aperture.base || candidate.last > aperture.last {
        return Err(Error::Range);
    }
    drop(check_bars(functions)?);
    Ok(EduBar {
        base: bar.base,
        size: EDU_SIZE,
        irq_pin: edu.irq_pin,
        irq_line: edu.irq_line,
    })
}

fn check_slots(profile: &[Slot], functions: &[(Address, Function)]) -> Result<(), Error> {
    // Ce profil ne comporte aucun pont PCI-PCI. Un pont ajouté, même avec des
    // fenêtres fermées, invalide aussi le fait que le routage INTx est exclusif.
    if functions.len() != profile.len() {
        return Err(Error::Identity);
    }
    for &(dev, fun, vendor, device, pin) in profile {
        let addr = Address {
            segment: 0,
            bus: 0,
            device: dev,
            function: fun,
        };
        let (_, f) = functions
            .iter()
            .find(|(a, _)| *a == addr)
            .ok_or(Error::Identity)?;
        if (f.vendor, f.device, f.header, f.irq_pin) != (vendor, device, 0, pin) || f.rom_enabled {
            return Err(Error::Identity);
        }
    }
    Ok(())
}

#[cfg(feature = "nvme-registre-lab")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum Demandeur {
    Fonction(Address, usize, (u32, u32)),
    Processus(u64),
}

struct Occupation {
    io: bool,
    plage: Span,
    #[cfg(feature = "nvme-registre-lab")]
    demandeur: Demandeur,
}

// Même arbitre pour les BAR admis et les demandes logicielles ultérieures.
// Les bornes de Span sont inclusives. Les espaces mémoire et E/S sont disjoints.
fn inscrire(occupations: &mut Vec<Occupation>, nouvelle: Occupation) -> Result<(), Error> {
    if occupations
        .iter()
        .any(|o| o.io == nouvelle.io && o.plage.intersects(nouvelle.plage))
    {
        return Err(Error::Bar);
    }
    occupations.try_reserve(1).map_err(|_| Error::Budget)?;
    occupations.push(nouvelle);
    Ok(())
}

fn check_bars(functions: &[(Address, Function)]) -> Result<Vec<Occupation>, Error> {
    // La taille du profil bornera même une BAR dont la base est très alignée.
    // Un BAR non décrit ou une intersection entre deux propriétaires ferme l’accès.
    let mut occupied = Vec::new();
    // L'ancien contrôle temporaire préalloue les six emplacements par
    // en-tête de type 0. Le registre persistant croît dans inscrire selon
    // les seules plages présentes puis les demandes effectivement admises.
    #[cfg(not(feature = "nvme-registre-lab"))]
    occupied
        .try_reserve_exact(functions.len().checked_mul(6).ok_or(Error::Budget)?)
        .map_err(|_| Error::Budget)?;
    for &(a, f) in functions {
        for (i, bar) in f.bars.iter().enumerate() {
            let Some(bar) = bar else { continue };
            let (plage, _) = profile_extent(a, &f, i, *bar)?;
            inscrire(
                &mut occupied,
                Occupation {
                    io: bar.kind == BarKind::Io,
                    plage,
                    #[cfg(feature = "nvme-registre-lab")]
                    demandeur: Demandeur::Fonction(
                        a,
                        i,
                        (
                            (u32::from(f.device) << 16) | u32::from(f.vendor),
                            u32::from_be_bytes([0, f.class, f.subclass, f.interface]),
                        ),
                    ),
                },
            )?;
        }
    }
    Ok(occupied)
}

#[cfg(any(test, feature = "nvme-lab"))]
pub const NVME_SIZE: u64 = 16 * 1024;

/// Topologie fermée QEMU 11.1.3, un contrôleur sur le bus racine, sans pont
/// ni fonction voisine derrière le même groupe. La géométrie provient du
/// profil public Q35, max_ioqpairs=1, msix_qsize=2, sans CMB ni PMR.
#[cfg(any(test, feature = "nvme-lab"))]
#[cfg_attr(all(not(test), feature = "nvme-registre-lab"), allow(dead_code))]
pub fn qualify_nvme(functions: &[(Address, Function)]) -> Result<(u64, u16), Error> {
    let (_, base, commande) = admission_nvme(functions)?;
    Ok((base, commande))
}

#[cfg(any(test, feature = "nvme-lab"))]
fn admission_nvme(
    functions: &[(Address, Function)],
) -> Result<(Vec<Occupation>, u64, u16), Error> {
    let profile = [Q35[0], (6, 0, 0x1b36, 0x0010, 1), Q35[2], Q35[3], Q35[4]];
    check_slots(&profile, functions)?;
    let occupations = check_bars(functions)?;
    let f = &functions
        .iter()
        .find(|(a, _)| *a == Q35_LAB_SLOT)
        .ok_or(Error::Identity)?
        .1;
    if (f.class, f.subclass, f.interface) != (1, 8, 2)
        || !f.pcie
        || !f.msix
        || f.msi
        || f.command & 2 == 0
        || f.bars[1..].iter().any(Option::is_some)
    {
        return Err(Error::Bar);
    }
    let span = extent(f.bars[0].ok_or(Error::Bar)?, NVME_SIZE)?;
    if span.base != 0xc0_0000_0000 {
        return Err(Error::Range);
    }
    Ok((occupations, span.base, f.command))
}

/// Réservations du seul inventaire Q35 déjà qualifié par le superviseur.
/// Le registre suit l'admission puis le domaine. Ni titre de page ni droit
/// d'accès ne sont émis. Aucune opération ne cède un BAR de cette admission.
#[cfg(feature = "nvme-registre-lab")]
pub(crate) struct Registre {
    occupations: Vec<Occupation>,
    bail: Option<(u64, u64)>,
    derniere_epoque: u64,
    conserve: bool,
}

#[cfg(feature = "nvme-registre-lab")]
impl Registre {
    pub(crate) fn admettre_nvme(
        functions: &[(Address, Function)],
    ) -> Result<(Self, u64, u16), Error> {
        let (occupations, base, commande) = admission_nvme(functions)?;
        let registre = Self {
            occupations,
            bail: None,
            derniere_epoque: 0,
            conserve: false,
        };
        Ok((registre, base, commande))
    }

    /// Demande mémoire d'un autre processus du banc, identifié par son PID.
    /// La plage peut être plus petite qu'une page. L'inscription réussie
    /// exclut toute demande ultérieure recouvrante, même du même processus.
    pub(crate) fn reserver(
        &mut self,
        demandeur: u64,
        base: u64,
        octets: u64,
    ) -> Result<(), Error> {
        if demandeur == 0 || self.bail.is_some_and(|(pid, _)| pid == demandeur) {
            return Err(Error::Identity);
        }
        if base == 0 {
            return Err(Error::Range);
        }
        let last = octets
            .checked_sub(1)
            .and_then(|n| base.checked_add(n))
            .ok_or(Error::Range)?;
        inscrire(
            &mut self.occupations,
            Occupation {
                io: false,
                plage: Span { base, last },
                demandeur: Demandeur::Processus(demandeur),
            },
        )
    }

    /// Le moteur fournit le titulaire et l'époque, jamais la plage PCI.
    pub(crate) fn lier(&mut self, bail: (u64, u64)) -> Result<(), Error> {
        if self.conserve
            || self.bail.is_some()
            || bail.0 == 0
            || bail.1 <= self.derniere_epoque
        {
            return Err(Error::Identity);
        }
        self.bail = Some(bail);
        self.derniere_epoque = bail.1;
        Ok(())
    }

    /// Le superviseur appelle cette borne après ses contrôles de retrait.
    /// Il reste propriétaire des réservations PCI pendant le stationnement.
    pub(crate) fn retirer_confirme(&mut self, bail: (u64, u64)) -> Result<(), Error> {
        if self.conserve || self.bail != Some(bail) {
            return Err(Error::Identity);
        }
        self.bail = None;
        Ok(())
    }

    /// Retenir aussi l'identité du bail en cas d'abandon ou de quarantaine.
    pub(crate) fn conserver(&mut self) {
        self.conserve = true;
    }

    pub(crate) fn observer(&self, bail: (u64, u64)) -> Option<ReservationNvme<'_>> {
        let courant = self.bail.as_ref()?;
        if self.conserve || *courant != bail {
            return None;
        }
        // check_bars a inscrit chaque emplacement de la fonction une seule
        // fois. Les demandes postérieures ne peuvent pas ajouter de BAR.
        self.occupations.iter().find_map(|o| {
            let Demandeur::Fonction(adresse, index, identite) = o.demandeur else {
                return None;
            };
            if o.io || adresse != Q35_LAB_SLOT || index != 0 {
                return None;
            }
            let octets = o.plage.last.checked_sub(o.plage.base)?.checked_add(1)?;
            Some(ReservationNvme {
                adresse,
                index,
                identite,
                plage: (o.plage.base, octets),
                bail: courant,
            })
        })
    }
}

/// Emprunt descriptif du registre. Sa disparition ne libère rien.
#[cfg(feature = "nvme-registre-lab")]
pub(crate) struct ReservationNvme<'a> {
    adresse: Address,
    index: usize,
    identite: (u32, u32),
    plage: (u64, u64),
    bail: &'a (u64, u64),
}

#[cfg(feature = "nvme-registre-lab")]
impl ReservationNvme<'_> {
    pub(crate) fn adresse(&self) -> Address {
        self.adresse
    }

    pub(crate) fn index(&self) -> usize {
        self.index
    }

    pub(crate) fn identite(&self) -> (u32, u32) {
        self.identite
    }

    pub(crate) fn plage(&self) -> (u64, u64) {
        self.plage
    }

    pub(crate) fn bail(&self) -> (u64, u64) {
        *self.bail
    }
}
