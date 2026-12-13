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

// Les bornes de Span sont inclusives. Les espaces mémoire et E/S sont disjoints.
fn conflit(a: &Occupation, b: &Occupation) -> bool {
    a.io == b.io && a.plage.intersects(b.plage)
}

// Même arbitre pour les BAR admis et les demandes logicielles ultérieures.
fn inscrire(occupations: &mut Vec<Occupation>, nouvelle: Occupation) -> Result<(), Error> {
    if occupations.iter().any(|o| conflit(o, &nouvelle)) {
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

// Une identité par admission dans ce noyau. Le compteur ne publie aucune
// donnée du registre. Seule l'unicité de sa progression atomique est requise.
#[cfg(feature = "nvme-registre-lab")]
fn instance_suivante(compteur: &core::sync::atomic::AtomicU64) -> Result<u64, Error> {
    use core::sync::atomic::Ordering::Relaxed;
    compteur
        .try_update(Relaxed, Relaxed, |n| n.checked_add(1))
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(Error::Budget)
}

/// Déplacée avec le BAR. La clé identifie son registre, sans habilitation
/// de mapping et sans anticiper le détenteur d'un futur bail.
#[cfg(feature = "nvme-registre-lab")]
pub(crate) struct CleAdmission(u64);

#[cfg(feature = "nvme-registre-lab")]
struct BarNvme {
    adresse: Address,
    index: usize,
    identite: (u32, u32),
    plage: (u64, u64),
}

/// Réservations du seul inventaire Q35 déjà qualifié par le superviseur.
/// Le registre suit l'admission puis le domaine. Ni titre de page ni droit
/// d'accès ne sont émis. Aucune opération ne cède un BAR de cette admission.
#[cfg(feature = "nvme-registre-lab")]
pub(crate) struct Registre {
    instance: u64,
    base_cpu: Option<u64>,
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
        static INSTANCES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let registre = Self {
            instance: instance_suivante(&INSTANCES)?,
            base_cpu: None,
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

    // La fonction, l'emplacement physique et la totalité du BAR sont
    // ceux retenus dans check_bars. Une autre réservation mémoire, même
    // sur le suffixe hors préfixe CPU, empêcherait de conclure.
    fn bar_nvme(occupations: &[Occupation]) -> Result<BarNvme, Error> {
        let mut candidats = occupations.iter().enumerate().filter(|(_, o)| {
            matches!(o.demandeur, Demandeur::Fonction(Q35_LAB_SLOT, 0, _))
        });
        let (i, o) = candidats.next().ok_or(Error::Identity)?;
        if o.io
            || candidats.next().is_some()
            || occupations.iter().enumerate().any(|(j, autre)| {
                i != j && !autre.io && o.plage.intersects(autre.plage)
            })
        {
            return Err(Error::Bar);
        }
        let Demandeur::Fonction(adresse, index, identite) = o.demandeur else {
            return Err(Error::Identity);
        };
        let octets = o
            .plage
            .last
            .checked_sub(o.plage.base)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::Range)?;
        Ok(BarNvme {
            adresse,
            index,
            identite,
            plage: (o.plage.base, octets),
        })
    }

    /// Une seule émission, avant le premier bail. Le gestionnaire d'alias
    /// donne la base de son arène dédiée avant de proposer les deux couples.
    pub(crate) fn cle_admission(&mut self, base_cpu: u64) -> Result<CleAdmission, Error> {
        if self.conserve || self.base_cpu.is_some() || self.derniere_epoque != 0 {
            return Err(Error::Identity);
        }
        Self::fin_alignee(base_cpu, 2 * crate::memory::PAGE)?;
        self.base_cpu = Some(base_cpu);
        Ok(CleAdmission(self.instance))
    }

    pub(crate) fn meme_cle(&self, cle: &CleAdmission) -> bool {
        self.base_cpu.is_some() && self.instance == cle.0
    }

    // Le retrait reste nécessaire au stationnement de fin, mais ne permet
    // jamais une nouvelle pose une fois la première époque engagée.
    pub(crate) fn retrait_alias_possible(&self, cle: &CleAdmission) -> bool {
        self.meme_cle(cle) && !self.conserve && self.bail.is_none()
    }

    fn fin_alignee(base: u64, octets: u64) -> Result<u64, Error> {
        if base == 0 || base % crate::memory::PAGE != 0 || octets % crate::memory::PAGE != 0 {
            return Err(Error::Range);
        }
        octets
            .checked_sub(1)
            .and_then(|n| base.checked_add(n))
            .ok_or(Error::Range)
    }

    /// Vérifier tout le plan avant la pose. Les deux feuilles UC du profil
    /// sont celles des registres et des doorbells, dans cet ordre. Aucune
    /// déduction sur la présence, l'origine ou les permissions d'une feuille.
    pub(crate) fn verifier_alias(
        &self,
        cle: &CleAdmission,
        fonction: (u16, u16, u32, u32),
        index: usize,
        bar: (u64, u64),
        pages: &[(u64, u64)],
    ) -> Result<(), Error> {
        if self.derniere_epoque != 0 {
            return Err(Error::Identity);
        }
        self.verifier_retrait(cle, fonction, index, bar, pages)
    }

    /// Le repli confronte le plan complet, même après échec de la seconde
    /// pose. L'appelant reste tenu d'identifier chaque feuille acquise.
    pub(crate) fn verifier_retrait(
        &self,
        cle: &CleAdmission,
        fonction: (u16, u16, u32, u32),
        index: usize,
        bar: (u64, u64),
        pages: &[(u64, u64)],
    ) -> Result<(), Error> {
        use crate::memory::PAGE;
        if !self.retrait_alias_possible(cle) {
            return Err(Error::Identity);
        }
        let cpu = self.base_cpu.ok_or(Error::Identity)?;
        let r = Self::bar_nvme(&self.occupations)?;
        let a = r.adresse;
        let rid = u16::from_be_bytes([a.bus, (a.device << 3) | a.function]);
        if index != r.index || fonction != (a.segment, rid, r.identite.0, r.identite.1) {
            return Err(Error::Identity);
        }
        let dernier = Self::fin_alignee(bar.0, bar.1)?;
        if bar != r.plage {
            return Err(Error::Bar);
        }
        if pages.len() != 2 || Self::fin_alignee(bar.0, 2 * PAGE)? > dernier {
            return Err(Error::Range);
        }
        for (&(pa, va), decalage) in pages.iter().zip([0, PAGE]) {
            if bar.0.checked_add(decalage) != Some(pa) || cpu.checked_add(decalage) != Some(va) {
                return Err(Error::Range);
            }
        }
        Ok(())
    }

    pub(crate) fn observer(&self, bail: (u64, u64)) -> Option<ReservationNvme<'_>> {
        let courant = self.bail.as_ref()?;
        if self.conserve || *courant != bail {
            return None;
        }
        Some(ReservationNvme {
            bar: Self::bar_nvme(&self.occupations).ok()?,
            bail: courant,
        })
    }
}

/// Emprunt descriptif du registre. Sa disparition ne libère rien.
#[cfg(feature = "nvme-registre-lab")]
pub(crate) struct ReservationNvme<'a> {
    bar: BarNvme,
    bail: &'a (u64, u64),
}

#[cfg(feature = "nvme-registre-lab")]
impl ReservationNvme<'_> {
    pub(crate) fn adresse(&self) -> Address {
        self.bar.adresse
    }

    pub(crate) fn index(&self) -> usize {
        self.bar.index
    }

    pub(crate) fn identite(&self) -> (u32, u32) {
        self.bar.identite
    }

    pub(crate) fn plage(&self) -> (u64, u64) {
        self.bar.plage
    }

    pub(crate) fn bail(&self) -> (u64, u64) {
        *self.bail
    }
}

#[cfg(all(test, feature = "nvme-registre-lab"))]
#[test]
fn instance_nvme_sans_bouclage() {
    // Une source locale à la limite, sans modifier la série des admissions.
    let compteur = core::sync::atomic::AtomicU64::new(u64::MAX - 1);
    assert_eq!(instance_suivante(&compteur), Ok(u64::MAX));
    assert_eq!(instance_suivante(&compteur), Err(Error::Budget));
    assert_eq!(instance_suivante(&compteur), Err(Error::Budget));
}

#[cfg(all(test, feature = "nvme-registre-lab"))]
#[test]
fn alias_nvme_unicite_et_conflit_hors_prefixe() {
    // Entrées isolées du prédicat. Aucune admission, aucun bail et aucune
    // mutation du registre utilisé par le superviseur.
    let fonction = |base| Occupation {
        io: false,
        plage: Span { base, last: base + 0x3fff },
        demandeur: Demandeur::Fonction(Q35_LAB_SLOT, 0, (0x0010_1b36, 0x010802)),
    };
    let demande = |base| Occupation {
        io: false,
        plage: Span { base, last: base },
        demandeur: Demandeur::Processus(23),
    };
    assert!(Registre::bar_nvme(&[fonction(0x4000), demande(0x8000)]).is_ok());
    // Même emplacement désigné deux fois, même sans chevauchement.
    assert!(matches!(
        Registre::bar_nvme(&[fonction(0x4000), fonction(0x8000)]),
        Err(Error::Bar)
    ));
    // Seul le dernier octet est commun avec le demandeur étranger.
    assert!(matches!(
        Registre::bar_nvme(&[demande(0x7fff), fonction(0x4000)]),
        Err(Error::Bar)
    ));
}

/// Vérification descriptive des vues voisines. Aucune inscription
/// supplémentaire dans le registre Q35 et aucun titre émis.
#[cfg(any(
    all(test, target_os = "macos", feature = "nvme-registre-lab"),
    feature = "nvme-vues-lab"
))]
#[cfg_attr(test, allow(dead_code))] // Témoins de registre sans vues voisines.
pub(crate) mod vues {
    use super::{Address, Demandeur, Occupation, Registre, Span};
    #[cfg(all(test, target_os = "macos"))]
    use super::{Error, Vec, inscrire};
    #[cfg(feature = "nvme-vues-lab")]
    use super::{ReservationNvme, conflit};
    use crate::memory::PAGE;

    /// Segment, RID, identifiant PCI, classe sur 24 bits comme pour check_bars.
    pub(crate) type Fonction = (u16, u16, u32, u32);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Affectation {
        pub(crate) fonction: Fonction,
        pub(crate) index: usize,
        pub(crate) bus: u64,
        pub(crate) physique: u64,
        pub(crate) octets: u64,
        /// Base PCI de la fenêtre couvrante et nombre d’octets.
        pub(crate) parent: (u64, u64),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Refus {
        Identite,
        Indice,
        Plage,
        ConflitPci,
        Translation,
        Provenance,
        Affectation,
        Pages,
        ConflitVirtuel,
        #[cfg(all(test, target_os = "macos"))]
        Memoire,
    }

    #[derive(Clone, Copy)]
    pub(crate) struct Plan<'a> {
        pub(crate) base_cpu: usize,
        pub(crate) offsets: &'a [usize],
        pub(crate) pages: &'a [(usize, u64, usize)],
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) struct RegistreVues {
        largeur: u8,
        pci: Vec<Occupation>,
        affectations: Vec<Affectation>,
    }

    /// La provenance vient de l'emprunt du registre et de l'entrée unique
    /// retrouvée dans ce registre, jamais de l'égalité de deux descriptions.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) struct Reservation<'a> {
        registre: &'a RegistreVues,
        rang: usize,
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) struct Demande<'a> {
        pub(crate) reservation: Reservation<'a>,
        pub(crate) attendu: Affectation,
        pub(crate) base_cpu: usize,
        pub(crate) offsets: &'a [usize],
        pub(crate) pages: &'a [(usize, u64, usize)],
    }

    fn demandeur((segment, rid, id, classe): Fonction, index: usize) -> Demandeur {
        let [bus, df] = rid.to_be_bytes();
        let adresse = Address {
            segment,
            bus,
            device: df >> 3,
            function: df & 7,
        };
        Demandeur::Fonction(adresse, index, (id, classe))
    }

    fn plage(base: u64, octets: u64, bits: u8) -> Result<Span, Refus> {
        let last = Registre::fin_alignee(base, octets).map_err(|_| Refus::Plage)?;
        if bits < 64 && last >> bits != 0 {
            return Err(Refus::Plage);
        }
        Ok(Span { base, last })
    }

    fn bar(base: u64, octets: u64, bits: u8) -> Result<Span, Refus> {
        if !octets.is_power_of_two() || base % octets != 0 {
            return Err(Refus::Plage);
        }
        plage(base, octets, bits)
    }

    fn distinct(a: Demandeur, b: Demandeur) -> Result<(), Refus> {
        if let (Demandeur::Fonction(f, i, id), Demandeur::Fonction(g, j, autre)) = (a, b) {
            if f == g {
                if id != autre {
                    return Err(Refus::Identite);
                }
                if i == j {
                    return Err(Refus::Indice);
                }
            }
        }
        Ok(())
    }

    fn cible(classe: u32, index: usize, attendue: u32) -> Result<(), Refus> {
        if classe != attendue {
            return Err(Refus::Identite);
        }
        if index != 0 {
            return Err(Refus::Indice);
        }
        Ok(())
    }

    impl Affectation {
        /// Le profil exige l'identité PCI vers PA. Le contrôle de conflit
        /// sur tout le BAR couvre alors les deux espaces, même hors alias.
        fn decrire(&self, bits: u8, autres: &[Occupation]) -> Result<Occupation, Refus> {
            let (_, _, id, classe) = self.fonction;
            if matches!(id as u16, 0 | 0xffff) || classe > 0x00ff_ffff {
                return Err(Refus::Identite);
            }
            // Six emplacements physiques d'un en-tête PCI terminal.
            if self.index >= 6 {
                return Err(Refus::Indice);
            }
            let demandeur = demandeur(self.fonction, self.index);
            for o in autres {
                distinct(demandeur, o.demandeur)?;
            }
            if self.bus != self.physique {
                return Err(Refus::Translation);
            }
            let bus = bar(self.bus, self.octets, bits)?;
            let parent = plage(self.parent.0, self.parent.1, bits)?;
            if parent.base > bus.base || parent.last < bus.last {
                return Err(Refus::Plage);
            }
            Ok(Occupation {
                io: false,
                plage: bus,
                demandeur,
            })
        }
    }

    impl Plan<'_> {
        fn verifier(&self, physique: u64, octets: u64) -> Result<(), Refus> {
            // L'appelant détient la géométrie des pilotes et la base VA de
            // chaque arène indépendamment des propositions de feuilles.
            let page = usize::try_from(PAGE).map_err(|_| Refus::Pages)?;
            if self.base_cpu == 0
                || self.base_cpu % page != 0
                || self.pages.is_empty()
                || self.pages.len() != self.offsets.len()
                || self.offsets.windows(2).any(|p| p[0] >= p[1])
            {
                return Err(Refus::Pages);
            }
            for (&attendu, &(offset, pa, va)) in self.offsets.iter().zip(self.pages) {
                let delta = u64::try_from(offset).map_err(|_| Refus::Pages)?;
                if offset != attendu
                    || offset % page != 0
                    || delta.checked_add(PAGE).is_none_or(|fin| fin > octets)
                    || physique.checked_add(delta) != Some(pa)
                    || self.base_cpu.checked_add(offset) != Some(va)
                    || va.checked_add(page - 1).is_none()
                {
                    return Err(Refus::Pages);
                }
            }
            Ok(())
        }

        fn separer(&self, stockage: &Self) -> Result<(), Refus> {
            // Pages alignées de même taille et strictement ordonnées dans
            // chaque liste. Seules les VA demandées sont à départager. Les
            // trous dans la vue Ethernet ne constituent pas des mappings.
            let mut autres = stockage.pages.iter().peekable();
            for &(_, _, va) in self.pages {
                while autres.peek().is_some_and(|p| p.2 < va) {
                    autres.next();
                }
                if autres.peek().is_some_and(|p| p.2 == va) {
                    return Err(Refus::ConflitVirtuel);
                }
            }
            Ok(())
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    impl RegistreVues {
        pub(crate) fn verifier(affectations: &[Affectation], bits: u8) -> Result<Self, Refus> {
            if !(12..=64).contains(&bits) {
                return Err(Refus::Plage);
            }
            let mut pci = Vec::new();
            for a in affectations {
                let occupation = a.decrire(bits, &pci)?;
                inscrire(&mut pci, occupation).map_err(|e| match e {
                    Error::Budget => Refus::Memoire,
                    _ => Refus::ConflitPci,
                })?;
            }
            let mut descriptions = Vec::new();
            descriptions
                .try_reserve_exact(affectations.len())
                .map_err(|_| Refus::Memoire)?;
            descriptions.extend_from_slice(affectations);
            Ok(Self {
                pci,
                affectations: descriptions,
                largeur: bits,
            })
        }

        pub(crate) fn largeur(&self) -> u8 {
            self.largeur
        }

        pub(crate) fn reservation(
            &self,
            fonction: Fonction,
            index: usize,
        ) -> Option<Reservation<'_>> {
            let d = demandeur(fonction, index);
            let rang = self.pci.iter().position(|o| o.demandeur == d)?;
            Some(Reservation {
                registre: self,
                rang,
            })
        }

        fn confronter<'a>(&self, d: Demande<'a>, classe: u32) -> Result<Plan<'a>, Refus> {
            if !core::ptr::eq(d.reservation.registre, self) {
                return Err(Refus::Provenance);
            }
            let a = self.affectations[d.reservation.rang];
            if a.fonction != d.attendu.fonction {
                return Err(Refus::Identite);
            }
            cible(a.fonction.3, a.index, classe)?;
            if d.attendu.index != a.index {
                return Err(Refus::Indice);
            }
            if a != d.attendu {
                return Err(Refus::Affectation);
            }
            let plan = Plan {
                base_cpu: d.base_cpu,
                offsets: d.offsets,
                pages: d.pages,
            };
            plan.verifier(a.physique, a.octets)?;
            Ok(plan)
        }

        pub(crate) fn separer(
            &self,
            reseau: Demande<'_>,
            stockage: Demande<'_>,
        ) -> Result<(), Refus> {
            let mac = self.confronter(reseau, 0x020000)?;
            let nvme = self.confronter(stockage, 0x010802)?;
            mac.separer(&nvme)
        }
    }

    #[cfg(feature = "nvme-vues-lab")]
    impl Registre {
        /// Confronter les seuls plans proposés. Le registre de l'admission
        /// reste intact. L'inventaire Q35 ne donne pas de fenêtre parente
        /// pour le NVMe, ni de preuve de présence de la fonction Ethernet.
        pub(crate) fn separer_vues(
            &self,
            reservation: &ReservationNvme<'_>,
            bits: u8,
            reseau: Affectation,
            tiers: &[Affectation],
            mac: Plan<'_>,
            nvme: Plan<'_>,
        ) -> Result<(), Refus> {
            // Les références portent sur le couple stocké dans chaque
            // registre. Deux baux de valeurs identiques restent distincts.
            let courant = self.observer(reservation.bail()).ok_or(Refus::Provenance)?;
            if !core::ptr::eq(courant.bail, reservation.bail) {
                return Err(Refus::Provenance);
            }
            if courant.adresse() != reservation.adresse()
                || courant.identite() != reservation.identite()
            {
                return Err(Refus::Identite);
            }
            cible(courant.identite().1, courant.index(), 0x010802)?;
            if courant.index() != reservation.index() {
                return Err(Refus::Indice);
            }
            if courant.plage() != reservation.plage() {
                return Err(Refus::Affectation);
            }
            if !(12..=64).contains(&bits) {
                return Err(Refus::Plage);
            }
            let (base, octets) = courant.plage();
            bar(base, octets, bits)?;
            cible(reseau.fonction.3, reseau.index, 0x020000)?;

            // Les propositions sont comparées à toutes les occupations
            // réelles puis entre elles, sans copie du registre ni allocation.
            let propositions = core::iter::once(&reseau).chain(tiers);
            for (i, a) in propositions.clone().enumerate() {
                let occ = a.decrire(bits, &self.occupations)?;
                if self.occupations.iter().any(|o| conflit(o, &occ)) {
                    return Err(Refus::ConflitPci);
                }
                for b in propositions.clone().take(i) {
                    let autre = b.decrire(bits, &[])?;
                    distinct(occ.demandeur, autre.demandeur)?;
                    if conflit(&occ, &autre) {
                        return Err(Refus::ConflitPci);
                    }
                }
            }

            // Les deux pages Q35 sont les seules admises dans l'arène
            // conservée dès la pose. Le domaine vérifie ses reçus de pose.
            let page = usize::try_from(PAGE).map_err(|_| Refus::Pages)?;
            if nvme.offsets != [0, page]
                || self.base_cpu != Some(u64::try_from(nvme.base_cpu).map_err(|_| Refus::Pages)?)
            {
                return Err(Refus::Pages);
            }
            mac.verifier(reseau.physique, reseau.octets)?;
            nvme.verifier(base, octets)?;
            mac.separer(&nvme)
        }
    }
}
