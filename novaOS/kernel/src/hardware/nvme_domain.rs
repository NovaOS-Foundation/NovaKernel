//! Admission du seul NVMe Q35 sur 00:06.0, avant restitution des pages firmware.
//! Les adresses physiques, pages de tables, descripteurs et fenêtres UC restent au superviseur.
mod reuse;
pub(crate) use super::vtd_lab::Error;
use super::{
    discovery::{Config, Drhd, vtd},
    nvme::{Controller, Drained, Memory},
    pci_inventory::{self as pci, resources::lab},
    vtd_lab::{Engine, Invalidation, Lease, NvmeLayout},
};
use crate::{hal::log, memory, sched::Guard};
use alloc::vec::Vec;
use core::{
    mem::ManuallyDrop,
    sync::atomic::{AtomicBool, Ordering},
};

type Result<T> = core::result::Result<T, Error>;
const SID: u16 = 6 << 3;
const ID: u32 = 0x0010_1b36;
const PAGE: usize = 4096;
// Les slots UC du banc sont exclusifs entre les profils. 323 sert à l'AHCI.
const BAR_SLOT: usize = 324;

static DISCOVERED: AtomicBool = AtomicBool::new(false);

fn cfg(offset: usize, width: usize) -> u32 {
    super::pci_ports::port(SID, offset, width, None)
}
fn write_command(command: u16) {
    super::pci_ports::port(SID, 4, 2, Some(u32::from(command)));
}

/// Seuls les registres et les doorbells ont un alias UC. L'aire MSI-X
/// (0x2000) et son PBA (0x3000) restent hors de cet alias.
struct Bar {
    physical: u64,
    extent: u64,
    identity: (u16, u16, u32, u32),
    mapped: usize,
    command: u16,
    #[cfg(feature = "nvme-registre-lab")]
    cle: Option<lab::CleAdmission>,
    #[cfg(feature = "nvme-registre-lab")]
    alias: EtatAlias,
    #[cfg(feature = "nvme-registre-lab")]
    poses: [Option<(u64, u64)>; 2],
    #[cfg(feature = "nvme-registre-lab")]
    retrait_incertain: bool,
}
impl Bar {
    fn va(i: usize) -> u64 {
        memory::IO_BASE + (BAR_SLOT + i) as u64 * memory::PAGE
    }
    fn snapshot(&self, command: u16) -> bool {
        // Ces offsets sont propres au modèle QEMU 11.1.3 figé. Vérifier aussi le
        // chaînage avant de se servir des registres encodés à ces positions.
        cfg(0,4) == ID
            && cfg(4,2) == u32::from(command)
            && cfg(0x0e,1) == 0
            && cfg(0x34,1) == 0x40
            && cfg(0x40,4) & !0x4000_0000 == 0x0001_8011 // MSI-X désactivé, Function Mask libre
            && cfg(0x44,4) == 0x2000
            && cfg(0x48,4) == 0x3000
            && cfg(0x80,2) == 0x6010
            && cfg(0x60,2) == 0x0001
            && cfg(0x10,4) == (self.physical as u32 | 4)
            && cfg(0x14,4) == (self.physical >> 32) as u32
    }
    #[cfg(not(feature = "nvme-registre-lab"))]
    fn map(&mut self) -> Result<()> {
        for i in 0..2 {
            memory::map_io(self.physical + i * memory::PAGE, Self::va(i as usize))
                .map_err(|_| Error::Memory)?;
            self.mapped += 1;
        }
        Ok(())
    }
    #[cfg(not(feature = "nvme-registre-lab"))]
    fn unmap(&mut self) -> Result<()> {
        while self.mapped != 0 {
            let i = self.mapped - 1;
            memory::unmap_lab_io(self.physical + i as u64 * memory::PAGE, Self::va(i))
                .map_err(|_| Error::Quarantine)?;
            self.mapped = i;
        }
        Ok(())
    }
    #[cfg(feature = "nvme-registre-lab")]
    fn map(&mut self, registre: &mut lab::Registre, phase: PhaseAlias) -> Result<()> {
        // La variante exclusive refuse aussi une feuille identique préexistante.
        self.mapper_avec(registre, phase, |pa, va| {
            memory::map_io_nvme_exclusif(pa, va).is_ok()
        })
        .map_err(|_| Error::Memory)
    }

    #[cfg(feature = "nvme-registre-lab")]
    fn unmap(
        &mut self,
        registre: &mut lab::Registre,
        phase: PhaseAlias,
        abandon: bool,
    ) -> Result<()> {
        let retirer = |pa, va| memory::unmap_lab_io(pa, va).is_ok();
        if abandon {
            self.abandonner_avec(registre, phase, retirer)
        } else {
            self.retirer_avec(registre, phase, retirer)
        }
        .map_err(|_| Error::Quarantine)
    }

    fn prepared_queues(&self, memory: &Memory) -> bool {
        if self.mapped != 2 {
            return false;
        }
        // Sûreté : relecture avant ouverture de BME des registres de la
        // paire admin du courtier ; les valeurs sont comparées au bail actuel.
        let base = Self::va(0);
        let r32 = |o: u64| unsafe { ((base + o) as *const u32).read_volatile() };
        let r64 = |o: u64| unsafe { ((base + o) as *const u64).read_volatile() };
        r32(0x14) & 1 == 0
            && r32(0x1c) == 0
            && r32(0x24) == 0x000f_000f
            && r64(0x28) == memory.iova[0]
            && r64(0x30) == memory.iova[1]
    }
    fn clear_prepared(&self, memory: &Memory) -> bool {
        if !self.fenced() || self.mapped != 2 {
            return false;
        }
        let base = Self::va(0);
        // Sûreté : aucune tentative d'ouverture BME depuis prepare ; seul le
        // courtier a pu préparer ces registres. Refuser tout autre pointeur.
        unsafe {
            let cc = (base + 0x14) as *const u32;
            let csts = (base + 0x1c) as *const u32;
            let aqa = (base + 0x24) as *mut u32;
            let asq = (base + 0x28) as *mut u64;
            let acq = (base + 0x30) as *mut u64;
            if cc.read_volatile() != 0
                || csts.read_volatile() != 0
                || ![0, 0x000f_000f].contains(&aqa.read_volatile())
                || ![0, memory.iova[0]].contains(&asq.read_volatile())
                || ![0, memory.iova[1]].contains(&acq.read_volatile())
            {
                return false;
            }
            aqa.write_volatile(0);
            asq.write_volatile(0);
            acq.write_volatile(0);
        }
        self.fenced() && self.virgin()
    }
    fn virgin(&self) -> bool {
        if self.mapped != 2 {
            return false;
        }
        // Sûreté : les deux feuilles UC sont réservées à ce BAR identifié ; la
        // lecture ci-dessous ne change aucun registre, même en cas de refus.
        let base = Self::va(0);
        let r32 = |o: u64| unsafe { ((base + o) as *const u32).read_volatile() };
        let r64 = |o: u64| unsafe { ((base + o) as *const u64).read_volatile() };
        let cc = r32(0x14);
        let csts = r32(0x1c);
        let aqa = r32(0x24);
        let asq = r64(0x28);
        let acq = r64(0x30);
        let clean = (cc, csts, aqa, asq, acq) == (0, 0, 0, 0, 0);
        log(format_args!(
            "NVME etat initial CC={cc:#x} CSTS={csts:#x} AQA={aqa:#x} ASQ={asq:#x} ACQ={acq:#x} vierge={clean}"
        ));
        clean
    }
    fn fenced(&self) -> bool {
        self.snapshot(self.command)
    }
    fn master(&self, open: bool) -> bool {
        let (old, new) = if open {
            (self.command, self.command | 4)
        } else {
            (self.command | 4, self.command)
        };
        if !self.snapshot(old) {
            return false;
        }
        write_command(new);
        self.snapshot(new)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DataPage {
    Mapped,
    UntilRead,
    Withheld,
}
impl DataPage {
    fn mapped(self) -> bool {
        self != Self::Withheld
    }
}

pub(crate) struct Admission {
    // Une sortie anticipée de discover ou new n'autorise aucune réattribution.
    stockage: ManuallyDrop<Stockage>,
    source: Option<bool>,
    phase2_media: bool,
    retirement: Invalidation,
    data_page: DataPage,
    bar: Bar,
    drhd: Drhd,
    #[cfg(feature = "nvme-registre-lab")]
    registre: ManuallyDrop<lab::Registre>,
}

impl Admission {
    /// À conserver avant de déplacer le BAR et le DRHD dans le domaine.
    /// Le SID du profil Q35 vient de l'emplacement cible, la base et la
    /// largeur de l'unité viennent de DMAR. Aucune nouvelle interrogation.
    pub(crate) fn origine(&self) -> Origine {
        Origine::relever(
            &self.bar,
            (self.drhd.base(), self.drhd.host_bits()),
            self.drhd.sid(),
            self.phase2_media,
        )
    }

    pub(crate) fn identity(&self) -> [u64; 4] {
        [
            u64::from(self.drhd.sid()),
            u64::from(self.bar.identity.2),
            u64::from(self.bar.identity.3),
            self.bar.physical,
        ]
    }
}

/// Exécuté sur le BSP avant les AP. Le chemin de refus conserve les pages
/// firmware. Il n'ouvre jamais le décodage mémoire pour inspecter une fonction.
pub(crate) fn discover() -> Option<Admission> {
    if crate::smp::index() != 0 || DISCOVERED.swap(true, Ordering::AcqRel) {
        return None;
    }
    let mut functions = Vec::new();
    functions.try_reserve_exact(5).ok()?;
    let mut complete = true;
    pci::enumerate(
        &mut Config,
        pci::BusRange {
            segment: 0,
            first: 0,
            last: 0,
        },
        |a, f| match f {
            Ok(f) if functions.len() < 5 => functions.push((a, f)),
            _ => complete = false,
        },
    )
    .ok()?;
    if !complete {
        return None;
    }
    #[cfg(not(feature = "nvme-registre-lab"))]
    let (mut bar, old) = Bar::admitted(&functions)?;
    #[cfg(feature = "nvme-registre-lab")]
    let (mut bar, old, registre) = Bar::admettre_registre(&functions)?;
    // Avant les AP, aucun mutex d'ordonnanceur. En cas d'abandon avant
    // Domain, conserver cet inventaire unique jusqu'à l'arrêt du banc.
    // DISCOVERED interdit définitivement une seconde acquisition.
    #[cfg(feature = "nvme-registre-lab")]
    let mut registre = ManuallyDrop::new(registre);
    let physical = bar.physical;
    let drhd = vtd::q35_drhd(lab::Q35_LAB_SLOT)?;
    if drhd.sid() != SID || !memory::firmware::unlisted_extent(physical, bar.extent) {
        return None;
    }
    let ahci = functions
        .iter()
        .find(|(a, _)| (a.device, a.function) == (31, 2))?
        .1;
    let abar = ahci.bars[5]?.base;
    if ahci.command & 2 == 0
        || super::pci_ports::port(0xfa, 0x24, 4, None) as u64 != abar
        || !vtd::ahci_ports(abar, false)
    {
        return None;
    }
    if !bar.snapshot(old) {
        return None;
    }
    // La fonction et le BAR ont traversé le profil PCI, les exclusions
    // et la relecture. Le gestionnaire local retient l'étendue entière
    // avant tout alias NVMe. Il ne reçoit aucun titre du firmware.
    let stockage = ManuallyDrop::new(Stockage::reserver(
        attribution_pci::Source::prendre().ok()?,
        &bar,
        (drhd.base(), drhd.host_bits()),
    )?);
    log(format_args!(
        "ATTRIBUTION admission sid={} index=0 octets={} titulaire=absent",
        bar.identity.1, bar.extent
    ));
    // Si le BAR ou le domaine est incertain, aucune autre adoption dans ce boot.
    #[cfg(not(feature = "nvme-registre-lab"))]
    let pose = bar.map();
    #[cfg(feature = "nvme-registre-lab")]
    let pose = bar.map(&mut registre, PhaseAlias::Admission);
    #[cfg(not(feature = "nvme-registre-lab"))]
    let retrait = |bar: &mut Bar, _| bar.unmap();
    #[cfg(feature = "nvme-registre-lab")]
    let mut retrait =
        |bar: &mut Bar, abandon| bar.unmap(&mut registre, PhaseAlias::Admission, abandon);
    if pose.is_err() || !bar.virgin() || !bar.snapshot(old) {
        let _ = retrait(&mut bar, true);
        return None;
    }
    write_command(bar.command);
    if !bar.fenced() || !vtd::quiesce_peers(&functions, lab::Q35_LAB_SLOT) {
        let _ = retrait(&mut bar, true);
        return None;
    }
    log(format_args!(
        "NVME PCI 0000:00:06.0 1b36:0010 classe=010802 BAR0={physical:#x} taille=16384 PCIe=true MSI=false MSI-X=2 desactivee INTx=masquee SID={SID} BME=0"
    ));
    // L'admission ne possède aucun alias MMIO. Un refus du gestionnaire Ring 3
    // avant la création du domaine peut la laisser tomber sans ressource à rendre.
    retrait(&mut bar, false).ok()?;
    let scenario = crate::boot::scenario();
    Some(Admission {
        stockage,
        bar,
        drhd,
        #[cfg(feature = "nvme-registre-lab")]
        registre,
        phase2_media: scenario.starts_with(b"nvme-rw-"),
        retirement: match scenario {
            b"nvme-rw-qi-error" => Invalidation::InvalidContext,
            b"nvme-rw-qi-delay" => Invalidation::ReceiptDelayed,
            _ => Invalidation::Global,
        },
        source: match scenario {
            b"nvme-rw-dma-fault" => Some(false),
            b"nvme-rw-recover" | b"nvme-rw-rights" => None,
            name if name.starts_with(b"nvme-rw-") => Some(true),
            _ => None,
        },
        data_page: match scenario {
            b"nvme-permission" => DataPage::Withheld,
            b"nvme-permission-read" => DataPage::UntilRead,
            _ => DataPage::Mapped,
        },
    })
}

enum State {
    Parked,
    Prepared,
    Active,
    Quarantine,
    Finished,
}
/// Une instance physique encore fermée depuis sa préparation vérifiée.
pub(super) struct Unstarted<'a> {
    bar: &'a Bar,
    lease: Lease,
}
impl Unstarted<'_> {
    pub(super) fn confirmed(&self, lease: Lease) -> bool {
        self.lease == lease && self.bar.fenced() && self.bar.virgin()
    }
}
pub(crate) struct Domain {
    stockage: Option<Stockage>,
    source: Option<bool>,
    phase2_media: bool,
    retirement: Invalidation,
    data_page: DataPage,
    bar: Bar,
    engine: ManuallyDrop<Engine>,
    lease: Option<Lease>,
    memory: Option<Memory>,
    state: State,
    reuse: Option<reuse::Probe>,
    #[cfg(feature = "nvme-registre-lab")]
    registre: Option<lab::Registre>,
}

// Debut emprunt voisin.
use super::attribution_pci;

// Le même propriétaire logiciel suit la plage pendant l'admission,
// entre deux baux et après la dernière dépose. Ni l'identité de domaine
// ni le propriétaire ne sont disponibles au moment de la réservation.
struct Stockage {
    source: attribution_pci::Source,
    jeton: attribution_pci::Jeton,
    unite: (u64, u8),
}

impl Stockage {
    fn reserver(mut source: attribution_pci::Source, bar: &Bar, unite: (u64, u8)) -> Option<Self> {
        // BAR0 physique est imposé par l'admission NVMe, sans index PI déduit.
        let jeton = source
            .reserver(bar.identity, 0, (bar.physical, bar.extent), unite)
            .ok()?;
        Some(Self {
            source,
            jeton,
            unite,
        })
    }

    fn disponible(&self, bar: &Bar, unite: (u64, u8)) -> bool {
        self.unite == unite
            && self.source.reservee(
                &self.jeton,
                bar.identity,
                0,
                (bar.physical, bar.extent),
                unite,
            )
    }

    fn lier(&mut self, bar: &Bar, vue: &super::vtd_lab::EmpruntNvme<'_>) -> bool {
        self.disponible(bar, (vue.unite, vue.largeur))
            && bar.identity.1 == vue.sid
            && self
                .source
                .lier(&self.jeton, (vue.bail.owner(), vue.bail.epoch()), vue.did)
                .is_ok()
    }

    fn retirer(&mut self, bar: &Bar, bail: (u64, u64)) -> bool {
        self.source.retirer_confirme(&self.jeton, bail).is_ok() && self.disponible(bar, self.unite)
    }

    fn conserver(&mut self) {
        self.source.conserver(&self.jeton);
    }
}

#[cfg(feature = "nvme-registre-lab")]
pub(crate) use super::pci_inventory::Error as ErreurRegistre;

impl Bar {
    /// La géométrie vient du profil Q35 déjà qualifié. Ce traitement de
    /// l'inventaire en mémoire n'effectue aucun nouveau cycle PCI.
    #[cfg(any(test, not(feature = "nvme-registre-lab")))]
    fn admitted(functions: &[(pci::Address, pci::Function)]) -> Option<(Self, u16)> {
        let (physical, old) = lab::qualify_nvme(functions)
            .map_err(|e| log(format_args!("NVME admission PCI refusee {e:?}")))
            .ok()?;
        Self::decrire(functions, physical, old)
    }

    #[cfg(feature = "nvme-registre-lab")]
    fn admettre_registre(
        functions: &[(pci::Address, pci::Function)],
    ) -> Option<(Self, u16, lab::Registre)> {
        let (mut registre, physical, old) = lab::Registre::admettre_nvme(functions)
            .map_err(|e| log(format_args!("NVME admission PCI refusee {e:?}")))
            .ok()?;
        let (mut bar, old) = Self::decrire(functions, physical, old)?;
        bar.cle = Some(registre.cle_admission(Self::va(0)).ok()?);
        Some((bar, old, registre))
    }

    fn decrire(
        functions: &[(pci::Address, pci::Function)],
        physical: u64,
        old: u16,
    ) -> Option<(Self, u16)> {
        let (a, f) = functions.iter().find(|(a, _)| *a == lab::Q35_LAB_SLOT)?;
        let (_, extent) = lab::profile_extent(*a, f, 0, f.bars[0]?).ok()?;
        let rid = u16::from_be_bytes([a.bus, (a.device << 3) | a.function]);
        let id = (u32::from(f.device) << 16) | u32::from(f.vendor);
        let class = u32::from_be_bytes([0, f.class, f.subclass, f.interface]);
        Some((
            Self {
                physical,
                extent,
                identity: (a.segment, rid, id, class),
                mapped: 0,
                command: (old & !4) | 0x400,
                #[cfg(feature = "nvme-registre-lab")]
                cle: None,
                #[cfg(feature = "nvme-registre-lab")]
                alias: EtatAlias::Attente(PhaseAlias::Admission),
                #[cfg(feature = "nvme-registre-lab")]
                poses: [None; 2],
                #[cfg(feature = "nvme-registre-lab")]
                retrait_incertain: false,
            },
            old,
        ))
    }
}

// Debut alias NVMe.
#[cfg(feature = "nvme-registre-lab")]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum PhaseAlias {
    Admission,
    Domaine,
}

#[cfg(feature = "nvme-registre-lab")]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum EtatAlias {
    Attente(PhaseAlias),
    Pose(PhaseAlias),
    Repli(PhaseAlias),
    Ferme,
    Retenu,
}

#[cfg(feature = "nvme-registre-lab")]
impl Bar {
    fn incertain(&self) -> bool {
        self.retrait_incertain
    }

    // Deux pages du profil (registres et doorbells). La table MSI-X et
    // son PBA restent hors de ce préfixe et dans la réservation PCI.
    fn pages_alias(&self) -> Option<[(u64, u64); 2]> {
        Some([
            (self.physical, Self::va(0)),
            (self.physical.checked_add(memory::PAGE)?, Self::va(1)),
        ])
    }

    fn concorde_alias(&self, pages: &[(u64, u64); 2]) -> bool {
        !self.incertain()
            && self.mapped <= pages.len()
            && self
                .poses
                .iter()
                .enumerate()
                .all(|(i, recu)| *recu == (i < self.mapped).then_some(pages[i]))
    }

    fn alias_domaine(&self, registre: &lab::Registre) -> bool {
        self.alias == EtatAlias::Pose(PhaseAlias::Domaine)
            && self.mapped == self.poses.len()
            && self.cle.as_ref().is_some_and(|c| registre.meme_cle(c))
            && self.pages_alias().is_some_and(|p| self.concorde_alias(&p))
    }

    fn verifier_pages(
        &self,
        registre: &lab::Registre,
        pose: bool,
    ) -> core::result::Result<[(u64, u64); 2], ErreurRegistre> {
        let cle = self.cle.as_ref().ok_or(ErreurRegistre::Identity)?;
        let pages = self.pages_alias().ok_or(ErreurRegistre::Range)?;
        if !self.concorde_alias(&pages) {
            return Err(ErreurRegistre::Identity);
        }
        let bar = (self.physical, self.extent);
        if pose {
            registre.verifier_alias(cle, self.identity, 0, bar, &pages)?;
        } else {
            registre.verifier_retrait(cle, self.identity, 0, bar, &pages)?;
        }
        Ok(pages)
    }

    fn retenir_alias(&mut self, registre: &mut lab::Registre) {
        self.alias = EtatAlias::Retenu;
        if self.cle.as_ref().is_some_and(|c| registre.meme_cle(c)) {
            registre.conserver();
        }
    }

    fn mapper_avec(
        &mut self,
        registre: &mut lab::Registre,
        phase: PhaseAlias,
        mut poser: impl FnMut(u64, u64) -> bool,
    ) -> core::result::Result<(), ErreurRegistre> {
        if self.alias != EtatAlias::Attente(phase) || self.mapped != 0 {
            return Err(ErreurRegistre::Identity);
        }
        let pages = self.verifier_pages(registre, true).inspect_err(|_| {
            self.retenir_alias(registre);
        })?;
        // Une erreur de pose exclusive n'a publié aucune nouvelle feuille.
        // Le seul repli possible porte sur les poses déjà confirmées.
        self.alias = EtatAlias::Repli(phase);
        for (page, (pa, va)) in pages.into_iter().enumerate() {
            let confirme = poser(pa, va);
            if confirme {
                self.poses[page] = Some((pa, va));
                self.mapped += 1;
            }
            #[cfg(target_os = "none")]
            self.tracer_alias(phase, "map", page, pa, confirme);
            if !confirme {
                return Err(ErreurRegistre::NotReady);
            }
        }
        self.alias = EtatAlias::Pose(phase);
        Ok(())
    }

    // Échec d'une vérification après les poses, notamment avant la création
    // du moteur. Même un repli intégral ne permet aucune reprise.
    fn abandonner_avec(
        &mut self,
        registre: &mut lab::Registre,
        phase: PhaseAlias,
        retirer: impl FnMut(u64, u64) -> bool,
    ) -> core::result::Result<(), ErreurRegistre> {
        if self.alias == EtatAlias::Pose(phase) {
            self.alias = EtatAlias::Repli(phase);
        }
        self.retirer_avec(registre, phase, retirer)
    }

    fn retirer_avec(
        &mut self,
        registre: &mut lab::Registre,
        phase: PhaseAlias,
        mut retirer: impl FnMut(u64, u64) -> bool,
    ) -> core::result::Result<(), ErreurRegistre> {
        let repli = self.alias == EtatAlias::Repli(phase);
        if !repli && self.alias != EtatAlias::Pose(phase) {
            return Err(ErreurRegistre::Identity);
        }
        let pages = self.verifier_pages(registre, false).inspect_err(|_| {
            self.retenir_alias(registre);
        })?;
        if !repli && self.mapped != pages.len() {
            self.retenir_alias(registre);
            return Err(ErreurRegistre::Identity);
        }
        while self.mapped > 0 {
            let page = self.mapped - 1;
            let (pa, va) = pages[page];
            // Une invalidation sans acquittement peut arrêter le noyau
            // après suppression de la feuille. Seul le retour positif
            // acquitte la page et autorise le retrait de la précédente.
            self.retrait_incertain = true;
            let confirme = retirer(pa, va);
            if confirme {
                self.retrait_incertain = false;
                self.poses[page] = None;
                self.mapped = page;
            } else {
                self.retenir_alias(registre);
            }
            #[cfg(target_os = "none")]
            self.tracer_alias(phase, "unmap", page, pa, confirme);
            if !confirme {
                return Err(ErreurRegistre::NotReady);
            }
        }
        if repli {
            self.retenir_alias(registre);
        } else if phase == PhaseAlias::Admission {
            self.alias = EtatAlias::Attente(PhaseAlias::Domaine);
        } else {
            self.alias = EtatAlias::Ferme;
            registre.conserver();
        }
        Ok(())
    }

    #[cfg(target_os = "none")]
    fn tracer_alias(&self, phase: PhaseAlias, geste: &str, page: usize, pa: u64, confirme: bool) {
        log(format_args!(
            "ALIAS NVME phase={phase:?} geste={geste} sid={} index=0 page={page} pa={pa:#x} octets={} confirme={confirme} maintien={} incertain={}",
            self.identity.1,
            memory::PAGE,
            self.mapped,
            self.incertain()
        ));
    }
}
// Fin alias NVMe.

/// Données descriptives de l'admission. Ni propriétaire futur ni époque
/// anticipée. La copie des valeurs ne confère aucun droit d'accès.
pub(crate) struct Origine {
    identite: (u16, u16, u32, u32),
    bar: (u64, u64),
    unite: (u64, u8),
    sid: u16,
    phase2_media: bool,
}

impl Origine {
    fn relever(bar: &Bar, unite: (u64, u8), sid: u16, phase2_media: bool) -> Self {
        Self {
            identite: bar.identity,
            bar: (bar.physical, bar.extent),
            unite,
            sid,
            phase2_media,
        }
    }

    #[cfg(test)]
    pub(crate) fn fictive(
        inventaire: &[(pci::Address, pci::Function)],
        unite: (u64, u8),
        sid: u16,
        phase2_media: bool,
    ) -> Option<Self> {
        let (bar, _) = Bar::admitted(inventaire)?;
        Some(Self::relever(&bar, unite, sid, phase2_media))
    }
}

/// Vue sans mutation ni nouvelle observation matérielle. L'emprunt garde
/// ensemble le domaine et le bail publié.
/// Elle ne prouve ni titre par page, ni origine antérieure au démarrage.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Emprunt<'a> {
    domaine: &'a Domain,
    moteur: super::vtd_lab::EmpruntNvme<'a>,
    fenetre: (u64, u64),
}

#[cfg(feature = "nvme-registre-lab")]
impl Domain {
    // L'inventaire réserve le BAR PCI entier. Le préfixe UC et les
    // feuilles de traduction DMA ne donnent pas cette étendue.
    fn reservation_bar(&self, bail: (u64, u64)) -> Option<lab::ReservationNvme<'_>> {
        let registre = self.registre.as_ref()?;
        if !self.bar.alias_domaine(registre) {
            return None;
        }
        let vue = registre.observer(bail)?;
        let a = vue.adresse();
        let rid = u16::from_be_bytes([a.bus, (a.device << 3) | a.function]);
        let (id, classe) = vue.identite();
        (a == lab::Q35_LAB_SLOT
            && vue.index() == 0
            && vue.bail() == bail
            && (a.segment, rid, id, classe) == self.bar.identity
            && vue.plage() == (self.bar.physical, self.bar.extent))
            .then_some(vue)
    }

    /// La référence expire avec l'emprunt. Toute perte de la publication
    /// VT-d du même domaine invalide aussi cette vue de la réservation.
    pub(crate) fn registre_nvme(&self) -> Option<lab::ReservationNvme<'_>> {
        self.reservation_bar(self.emprunter_voisin()?.bail())
    }

    /// Demande logicielle au gestionnaire qui possède déjà les plages.
    /// Aucun mapping ou droit matériel n'est attaché à son résultat.
    pub(crate) fn demander_bar(
        &mut self,
        demandeur: u64,
        base: u64,
        octets: u64,
    ) -> core::result::Result<(), ErreurRegistre> {
        self.registre
            .as_mut()
            .ok_or(ErreurRegistre::NotReady)?
            .reserver(demandeur, base, octets)
    }

    // Une discordance ferme aussi les consultations suivantes, même si
    // les valeurs redeviennent identiques avant le traitement de l'erreur.
    fn registre_concordant(&mut self) -> bool {
        if self.registre_nvme().is_some() {
            return true;
        }
        self.conserver_registre();
        false
    }

    // Ces deux transitions se font sous l'emprunt exclusif du domaine
    // pendant que sa vue au superviseur est fermée.
    fn lier_registre(&mut self, lease: Lease) -> bool {
        let bail = (lease.owner(), lease.epoch());
        matches!(self.state, State::Quarantine)
            && self.lease == Some(lease)
            && self
                .registre
                .as_ref()
                .is_some_and(|r| self.bar.alias_domaine(r))
            && self.registre.as_mut().is_some_and(|r| r.lier(bail).is_ok())
            && self.reservation_bar(bail).is_some()
    }

    // Seule l'association au pilote est retirée. Le BAR reste réservé
    // entre deux baux, même après restitution des pages DMA.
    fn retirer_registre(&mut self, lease: Lease) -> bool {
        let bail = (lease.owner(), lease.epoch());
        matches!(self.state, State::Quarantine)
            && self.lease == Some(lease)
            && self.reservation_bar(bail).is_some()
            && self
                .registre
                .as_mut()
                .is_some_and(|r| r.retirer_confirme(bail).is_ok())
    }

    fn conserver_registre(&mut self) {
        if let Some(registre) = self.registre.as_mut() {
            registre.conserver();
        }
    }
}

impl Domain {
    /// Après préparation réussie, confronter le résultat de la fermeture
    /// au dernier bail. L'absence de vue seule ne prouve aucun drainage.
    pub(crate) fn fin_emprunt(&self, quarantaine: bool, bail: (u64, u64), did: u16) -> bool {
        if let Some(local) = self.stockage.as_ref() {
            let attendu = if quarantaine {
                attribution_pci::Refus::Conservee
            } else {
                attribution_pci::Refus::SansBail
            };
            if local.source.emprunter(&local.jeton).err() != Some(attendu)
                || local.disponible(&self.bar, local.unite) == quarantaine
            {
                return false;
            }
        }
        if self.emprunter_voisin().is_some() || !self.engine.fin_emprunt(quarantaine, bail, did) {
            return false;
        }
        if quarantaine {
            matches!(self.state, State::Quarantine)
                && self.lease.is_some_and(|l| (l.owner(), l.epoch()) == bail)
                && self.memory.as_ref().is_some_and(|m| m.epoch == bail.1)
        } else {
            matches!(self.state, State::Parked) && self.lease.is_none() && self.memory.is_none()
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn emprunter_voisin(&self) -> Option<Emprunt<'_>> {
        if !matches!(self.state, State::Prepared | State::Active) || self.bar.mapped != 2 {
            return None;
        }
        let moteur = self.engine.emprunter_nvme(self.lease?)?;
        let mem = self.memory.as_ref()?;
        let bar = &self.bar;
        let va = u64::try_from(mem.bar).ok()?;
        let octets = u64::try_from(mem.len).ok()?;
        let dernier = bar.physical.checked_add(bar.extent.checked_sub(1)?)?;
        if moteur.sid != bar.identity.1
            || !(12..=64).contains(&moteur.largeur)
            || (moteur.largeur < 64 && dernier >= 1u64 << moteur.largeur)
            || bar.physical == 0
            || !bar.extent.is_power_of_two()
            || bar.physical % bar.extent != 0
            || mem.epoch != moteur.bail.epoch()
            || mem.phase2_media != self.phase2_media
            || mem.len != bar.mapped.checked_mul(PAGE)?
            || va != Bar::va(0)
            || va.checked_add(octets.checked_sub(1)?).is_none()
            || octets > bar.extent
        {
            return None;
        }
        Some(Emprunt {
            domaine: self,
            moteur,
            fenetre: (va, octets),
        })
    }
}

#[cfg_attr(not(test), allow(dead_code))]
impl Emprunt<'_> {
    /// L'emprunt expire avant toute transition du moteur. L'absence du
    /// gestionnaire dans les anciens témoins reste distincte d'un refus.
    pub(crate) fn titres(
        &self,
    ) -> core::result::Result<Option<attribution_pci::Emprunt<'_>>, attribution_pci::Refus> {
        self.domaine
            .stockage
            .as_ref()
            .map(|s| s.source.emprunter(&s.jeton))
            .transpose()
    }

    /// Le PID vient du groupe de processus. Les adresses de Memory sont
    /// deux copies du même résultat de prepare, sans nouvelle lecture DMA.
    pub(crate) fn concorde(&self, origine: &Origine, pid: u64, ressources: &Memory) -> bool {
        let Some(m) = self.domaine.memory.as_ref() else {
            return false;
        };
        let Memory {
            phase2_media,
            epoch,
            bar,
            len,
            cpu,
            iova,
        } = ressources;
        self.identite() == origine.identite
            && self.bar_pci() == origine.bar
            && self.unite() == origine.unite
            && self.moteur.sid == origine.sid
            && self.bail() == (pid, *epoch)
            && origine.phase2_media == *phase2_media
            && m.phase2_media == *phase2_media
            && m.epoch == *epoch
            && m.bar == *bar
            && m.len == *len
            && m.cpu == *cpu
            && m.iova == *iova
    }

    pub(crate) fn bar_pci(&self) -> (u64, u64) {
        (self.domaine.bar.physical, self.domaine.bar.extent)
    }
    /// Base virtuelle CPU et longueur en octets du seul préfixe mappé.
    pub(crate) fn mapping(&self) -> (u64, u64) {
        self.fenetre
    }
    pub(crate) fn identite(&self) -> (u16, u16, u32, u32) {
        self.domaine.bar.identity
    }
    pub(crate) fn bail(&self) -> (u64, u64) {
        (self.moteur.bail.owner(), self.moteur.bail.epoch())
    }
    pub(crate) fn actif(&self) -> bool {
        matches!(self.domaine.state, State::Active)
    }
    pub(crate) fn unite(&self) -> (u64, u8) {
        (self.moteur.unite, self.moteur.largeur)
    }
    pub(crate) fn did(&self) -> Option<u16> {
        self.moteur.did
    }
    pub(crate) fn route(&self) -> Option<(u16, u8, u32)> {
        self.moteur.route
    }
}

// Résultats descriptifs seulement. Aucune adresse virtuelle, clé de
// réservation, référence de feuille ou capacité ne sort des emprunts.
#[cfg(feature = "nvme-vues-lab")]
pub(crate) struct VuesVoisines {
    pub(crate) sid: u16,
    pub(crate) index: usize,
    pub(crate) base: u64,
    pub(crate) octets: u64,
    pub(crate) mapping: u64,
    pub(crate) feuilles: usize,
    pub(crate) tgp: u64,
    pub(crate) offsets: [usize; 2],
    pub(crate) tiers: u64,
    pub(crate) alias: lab::vues::Refus,
    pub(crate) suffixe: lab::vues::Refus,
}

#[cfg(feature = "nvme-vues-lab")]
impl Domain {
    /// Les seuls descripteurs consultés sont ceux des deux poses du
    /// domaine. Les propositions restent des nombres, même en collision.
    #[inline(never)]
    pub(crate) fn verifier_vues(
        &self,
        bail: (u64, u64),
    ) -> core::result::Result<Option<VuesVoisines>, &'static str> {
        use lab::vues::{Affectation, Plan, Refus};
        let (reservation, voisin) = match (self.registre_nvme(), self.emprunter_voisin()) {
            (None, None) if !matches!(self.state, State::Prepared | State::Active) => {
                return Ok(None);
            }
            (Some(r), Some(v)) => (r, v),
            _ => return Err("emprunts NVMe incomplets"),
        };
        let (segment, sid, id, classe) = voisin.identite();
        let a = reservation.adresse();
        let (base, octets) = reservation.plage();
        let (va, mapping) = voisin.mapping();
        if self.phase2_media
            || reservation.bail() != voisin.bail()
            || reservation.identite() != (id, classe)
            || (segment, sid)
                != (
                    a.segment,
                    u16::from_be_bytes([a.bus, a.device << 3 | a.function]),
                )
            || reservation.index() != 0
            || voisin.bar_pci() != (base, octets)
            || octets != lab::NVME_SIZE
            || mapping != 2 * memory::PAGE
        {
            return Err("ressources NVMe discordantes");
        }
        if bail != voisin.bail() {
            return Ok(None);
        }
        let registre = self.registre.as_ref().ok_or("registre absent")?;
        // registre_nvme a déjà contrôlé alias_domaine, la clé de la même
        // admission et la concordance des deux reçus de pose avec Bar::va.
        let [Some((pa0, va0)), Some((pa1, va1))] = self.bar.poses else {
            return Err("poses NVMe incomplètes");
        };
        if va != va0 {
            return Err("base NVMe discordante");
        }
        let adresse = |n| usize::try_from(n).map_err(|_| "adresse NVMe hors limites");
        let pages = [(0, pa0, adresse(va0)?), (PAGE, pa1, adresse(va1)?)];
        let nvme = Plan {
            base_cpu: adresse(va)?,
            offsets: &[0, PAGE],
            pages: &pages,
        };

        // Candidat fictif, distinct de tout inventaire Q35. Sa fenêtre
        // n'atteste aucun pont. Les décalages proviennent du pilote.
        let tgp = Affectation {
            fonction: (0, 8, 0x15fc_8086, 0x020000),
            index: 0,
            bus: 0x8100_0000,
            physique: 0x8100_0000,
            octets: 128 * 1024,
            parent: (0x8100_0000, 128 * 1024),
        };
        let offsets = super::physical_dma::plan_tgp(tgp.fonction.2, tgp.fonction.3, tgp.octets)
            .ok_or("plan TGP inconnu")?;
        // La dernière page est hors du préfixe CPU. Une fonction fictive
        // de 4 Kio peut la revendiquer sans désaligner un BAR TGP de 128 Kio.
        let fin = base.checked_add(octets).ok_or("fin PCI hors limites")?;
        let tiers = fin
            .checked_sub(memory::PAGE)
            .filter(|&p| base.checked_add(mapping).is_some_and(|limite| p >= limite))
            .ok_or("suffixe NVMe absent")?;
        let pretention = Affectation {
            fonction: (0, 16, 0x1234_abcd, 0xff0000),
            index: 0,
            bus: tiers,
            physique: tiers,
            octets: memory::PAGE,
            parent: (tiers, memory::PAGE),
        };
        let confronter = |origine: usize, autres: &[Affectation]| {
            let page = |o: usize| {
                let pa = tgp.physique.checked_add(u64::try_from(o).ok()?)?;
                Some((o, pa, origine.checked_add(o)?))
            };
            let demandes = [
                page(offsets[0]).ok_or(Refus::Pages)?,
                page(offsets[1]).ok_or(Refus::Pages)?,
            ];
            let mac = Plan {
                base_cpu: origine,
                offsets: &offsets,
                pages: &demandes,
            };
            registre.separer_vues(&reservation, voisin.unite().1, tgp, autres, mac, nvme)
        };
        // Deuxième VA proposée juste après le préfixe, puis sur sa dernière
        // page. Aucune des deux propositions n'est envoyée au gestionnaire MMU.
        let collision = pages[1].2.checked_sub(offsets[1]).ok_or("base VA TGP")?;
        let libre = collision.checked_add(PAGE).ok_or("fin VA TGP")?;
        confronter(libre, &[]).map_err(|_| "plan TGP disjoint refusé")?;
        let Err(alias @ Refus::ConflitVirtuel) = confronter(collision, &[]) else {
            return Err("conflit de vues non établi");
        };
        let Err(suffixe @ Refus::ConflitPci) = confronter(libre, &[pretention]) else {
            return Err("conflit du suffixe non établi");
        };
        for &(_, pa, va) in &pages {
            if !memory::vue_io_exacte(pa, va) {
                return Err("feuille NVMe discordante");
            }
        }
        Ok(Some(VuesVoisines {
            sid,
            index: reservation.index(),
            base,
            octets,
            mapping,
            feuilles: pages.len(),
            tgp: tgp.bus,
            offsets,
            tiers,
            alias,
            suffixe,
        }))
    }
}
// Fin emprunt voisin.

impl Domain {
    pub(crate) fn new(mut admission: Admission) -> Result<Self> {
        if !admission.stockage.disponible(
            &admission.bar,
            (admission.drhd.base(), admission.drhd.host_bits()),
        ) || !admission.bar.fenced()
        {
            return Err(Error::Denied);
        }
        #[cfg(not(feature = "nvme-registre-lab"))]
        let pose = admission.bar.map();
        #[cfg(feature = "nvme-registre-lab")]
        let pose = admission
            .bar
            .map(&mut admission.registre, PhaseAlias::Domaine);
        #[cfg(not(feature = "nvme-registre-lab"))]
        let repli = Bar::unmap;
        #[cfg(feature = "nvme-registre-lab")]
        let mut repli =
            |bar: &mut Bar| bar.unmap(&mut admission.registre, PhaseAlias::Domaine, true);
        if let Err(e) = pose {
            repli(&mut admission.bar)?;
            return Err(e);
        }
        if !admission.bar.virgin() || !admission.bar.fenced() {
            repli(&mut admission.bar)?;
            return Err(Error::Denied);
        }
        let engine = match Engine::initialize(admission.drhd) {
            Ok(engine) => engine,
            Err(e) => {
                #[cfg(feature = "nvme-registre-lab")]
                repli(&mut admission.bar)?;
                #[cfg(not(feature = "nvme-registre-lab"))]
                let _ = repli(&mut admission.bar);
                return Err(e);
            }
        };
        Ok(Self {
            stockage: Some(ManuallyDrop::into_inner(admission.stockage)),
            data_page: admission.data_page,
            source: admission.source,
            phase2_media: admission.phase2_media,
            retirement: admission.retirement,
            bar: admission.bar,
            engine: ManuallyDrop::new(engine),
            lease: None,
            memory: None,
            state: State::Parked,
            reuse: None,
            #[cfg(feature = "nvme-registre-lab")]
            registre: Some(ManuallyDrop::into_inner(admission.registre)),
        })
    }

    pub(crate) fn arm_reuse_probe(&mut self) -> Result<()> {
        if self.reuse.is_some()
            || !matches!(self.state, State::Parked)
            || self.source != Some(true)
            || !self.engine.parked()
            || !self.bar.fenced()
        {
            return Err(Error::Denied);
        }
        self.reuse = Some(reuse::Probe::new());
        Ok(())
    }

    pub(crate) fn trace_owners(&self) -> Result<()> {
        let lease = self.lease.ok_or(Error::Denied)?;
        if !matches!(self.state, State::Prepared) || !self.engine.exact_nvme(lease, self.layout()) {
            return Err(Error::Denied);
        }
        for slot in 0..self.layout().pages() as u8 {
            let pa = self.engine.nvme_page_pa(lease, slot).ok_or(Error::Denied)?;
            log(format_args!(
                "NVME P3 bail epoque={} pid={} slot={slot} iova={:#x} gpa={pa:#x}",
                lease.epoch(),
                lease.owner(),
                lease.iova(slot)
            ));
        }
        Ok(())
    }

    pub(crate) fn witness_pages(&self) -> usize {
        self.reuse.as_ref().map_or(0, reuse::Probe::pages)
    }

    pub(crate) fn observe_parked_witnesses(&self) -> Result<()> {
        if !matches!(self.state, State::Parked)
            || self.lease.is_some()
            || self.memory.is_some()
            || !self.bar.fenced()
            || !self.engine.parked()
        {
            return Err(Error::Quarantine);
        }
        self.reuse.as_ref().ok_or(Error::Denied)?.observe(false)
    }

    pub(crate) fn observe_readback(&self, proof: &Drained<'_>) -> Result<()> {
        let lease = self.lease.ok_or(Error::Denied)?;
        let memory = self.memory.as_ref().ok_or(Error::Denied)?;
        if !matches!(self.state, State::Active)
            || self.source.is_some()
            || !self.bar.snapshot(self.bar.command | 4)
            || !self.dma_clean()
            || !self.engine.exact_nvme(lease, self.layout())
            || !proof.confirmed(memory)
        {
            return Err(Error::Quarantine);
        }
        self.reuse.as_ref().ok_or(Error::Denied)?.observe(true)
    }

    fn layout(&self) -> NvmeLayout {
        NvmeLayout {
            data: self.data_page.mapped(),
            source: self.source,
        }
    }

    pub(crate) fn prepare(&mut self, owner: u64) -> Result<Memory> {
        if !matches!(self.state, State::Parked)
            || !self
                .stockage
                .as_ref()
                .is_some_and(|s| s.disponible(&self.bar, s.unite))
            || !self.bar.fenced()
            || !self.bar.virgin()
        {
            return Err(Error::Denied);
        }
        let lease = self.engine.attach(owner)?;
        self.lease = Some(lease);
        self.state = State::Quarantine;
        #[cfg(feature = "nvme-registre-lab")]
        if lease.owner() != owner || !self.lier_registre(lease) {
            self.conserver_registre();
            return Err(Error::Quarantine);
        }
        let layout = self.layout();
        for slot in 0..layout.pages() as u8 {
            if let Err(e) = self.engine.map_nvme(lease, slot, layout) {
                self.engine.cancel_preparation(lease)?;
                #[cfg(feature = "nvme-registre-lab")]
                if !self.retirer_registre(lease) {
                    return Err(Error::Quarantine);
                }
                self.lease = None;
                self.state = State::Parked;
                return Err(e);
            }
        }
        self.engine.publish(lease)?;
        if !self.engine.exact_nvme(lease, self.layout()) {
            return Err(Error::Quarantine);
        }
        // Seule la publication relue par le moteur donne le DID du bail.
        // Les erreurs restent en quarantaine, sans présenter de vue préparée.
        let vue = self.engine.emprunter_nvme(lease).ok_or(Error::Quarantine)?;
        if lease.owner() != owner
            || !self
                .stockage
                .as_mut()
                .is_some_and(|s| s.lier(&self.bar, &vue))
        {
            return Err(Error::Quarantine);
        }
        let mut cpu = [0; 6];
        let mut iova = [0; 6];
        for (slot, address) in cpu[..layout.pages()].iter_mut().enumerate() {
            iova[slot] = lease.iova(slot as u8);
            *address = self
                .engine
                .page_address(lease, slot as u8, layout.mapped(slot))
                .ok_or(Error::Quarantine)?;
        }
        let memory = Memory {
            phase2_media: self.phase2_media,
            bar: Bar::va(0) as usize,
            len: 2 * PAGE,
            cpu,
            iova,
            epoch: lease.epoch(),
        };
        self.memory = Some(memory);
        self.state = State::Prepared;
        let (leaves, rights) = match (self.data_page.mapped(), self.source) {
            (true, Some(true)) => (6, "R,W,R,W,W,R"),
            (true, _) => (5, "R,W,R,W,W"),
            (false, _) => (4, "R,W,R,W"),
        };
        log(format_args!(
            "NVME VT-d SID={SID} DID=1 epoque={} feuilles={leaves} droits={rights} autres=0 service=8 BME=0",
            lease.epoch()
        ));
        if self.reuse.as_ref().is_some_and(|p| !p.first()) {
            self.trace_owners()?;
            self.reuse
                .as_mut()
                .unwrap()
                .reopen(&self.engine, lease, &memory)?;
        }
        Ok(memory)
    }
    // Les deux chemins de fin appellent ceci après confirmation du
    // moteur et retrait de la liaison de laboratoire éventuelle. Aucun
    // retrait de l'attribution depuis une simple absence de vue.
    fn fin_stockage(&mut self, lease: Lease) -> Result<()> {
        let bail = (lease.owner(), lease.epoch());
        if self.lease != Some(lease)
            || !matches!(self.state, State::Quarantine)
            || !self
                .stockage
                .as_mut()
                .is_some_and(|s| s.retirer(&self.bar, bail))
        {
            return Err(Error::Quarantine);
        }
        log(format_args!(
            "ATTRIBUTION retrait pid={} epoque={} reservation=maintenue",
            bail.0, bail.1
        ));
        Ok(())
    }

    pub(crate) fn cancel_prepared(&mut self) -> Result<()> {
        let _guard = Guard::new();
        if !matches!(self.state, State::Prepared) {
            return Err(Error::Denied);
        }
        #[cfg(feature = "nvme-registre-lab")]
        if !self.registre_concordant() {
            return Err(Error::Quarantine);
        }
        self.state = State::Quarantine;
        let lease = self.lease.ok_or(Error::Denied)?;
        let memory = self.memory.as_ref().ok_or(Error::Denied)?;
        self.engine.close(lease)?;
        if !self.bar.clear_prepared(memory) {
            return Err(Error::Quarantine);
        }
        self.engine.retire_unstarted_nvme(
            lease,
            &Unstarted {
                bar: &self.bar,
                lease,
            },
        )?;
        if !self.engine.parked() {
            return Err(Error::Quarantine);
        }
        #[cfg(feature = "nvme-registre-lab")]
        if !self.retirer_registre(lease) {
            return Err(Error::Quarantine);
        }
        self.fin_stockage(lease)?;
        self.lease = None;
        self.memory = None;
        self.state = State::Parked;
        log(format_args!(
            "NVME preparation annulee epoque={} BME=0 WAIT=confirme pages_restituees={}",
            lease.epoch(),
            self.layout().pages()
        ));
        Ok(())
    }
    pub(crate) fn enable(&mut self) -> Result<()> {
        let _guard = Guard::new();
        let lease = self.lease.ok_or(Error::Denied)?;
        #[cfg(feature = "nvme-registre-lab")]
        if !self.registre_concordant() {
            return Err(Error::Quarantine);
        }
        if !matches!(self.state, State::Prepared)
            || !self.engine.exact_nvme(lease, self.layout())
            || !self
                .memory
                .as_ref()
                .is_some_and(|m| self.bar.prepared_queues(m))
        {
            return Err(Error::Denied);
        }
        self.state = State::Quarantine;
        if !self.bar.master(true) {
            return Err(Error::Quarantine);
        }
        self.state = State::Active;
        Ok(())
    }
    /// Le canal de faute n’est jamais acquitté pendant un bail NVMe.
    /// Le superviseur sonde après la complétion et avant livraison au client.
    pub(crate) fn dma_clean(&self) -> bool {
        matches!(self.state, State::Active) && self.lease.is_some_and(|l| self.engine.clean_nvme(l))
    }

    /// Témoin en lecture seule. Aucune adresse, commande ou donnée ne vient
    /// du client. Le seul changement est de retirer la permission DATA. Le
    /// cadre témoin reste épinglé, comme les quatre pages des files.
    pub(crate) fn deny_read_data(&mut self, controller: &Controller) -> Result<()> {
        let _guard = Guard::new();
        let lease = self.lease.ok_or(Error::Denied)?;
        let memory = self.memory.as_ref().ok_or(Error::Denied)?;
        if self.data_page != DataPage::UntilRead
            || !self.dma_clean()
            || !controller.idle_before_read(memory)
        {
            return Err(Error::Denied);
        }
        // Aucune admission concurrente sous la garde. Une commande reçue par
        // IPC mais pas encore soumise reste privée pendant cette transition.
        self.state = State::Quarantine;
        if !self.bar.master(false) || !controller.idle_before_read(memory) {
            return Err(Error::Quarantine);
        }
        self.data_page = DataPage::Withheld;
        self.engine.remove_nvme_data(lease)?;
        if !controller.idle_before_read(memory) || !self.bar.master(true) {
            return Err(Error::Quarantine);
        }
        self.state = State::Active;
        log(format_args!(
            "NVME avant READ controleur_sans_commandes=true feuilles=4 DATA=absente contexte=confirme IOTLB=drain WAIT=confirme cadres_epingles=5"
        ));
        Ok(())
    }

    pub(crate) fn retire(&mut self, proof: &Drained<'_>) -> Result<()> {
        let _guard = Guard::new();
        let lease = self.lease.ok_or(Error::Denied)?;
        #[cfg(feature = "nvme-registre-lab")]
        if !self.registre_concordant() {
            return Err(Error::Quarantine);
        }
        let memory = self.memory.as_ref().ok_or(Error::Denied)?;
        if !matches!(self.state, State::Active) {
            return Err(Error::Denied);
        }
        let first = self.reuse.as_ref().is_some_and(reuse::Probe::first);
        if let Some(probe) = self.reuse.as_mut().filter(|_| first) {
            probe.capture(&self.engine, lease, memory)?;
        }
        self.state = State::Quarantine;
        self.engine.close(lease)?;
        if !proof.confirmed(memory) || !self.bar.master(false) {
            return Err(Error::Quarantine);
        }
        self.engine
            .retire_nvme(lease, proof, memory, self.retirement, || self.bar.fenced())?;
        if !self.engine.parked() {
            return Err(Error::Quarantine);
        }
        #[cfg(feature = "nvme-registre-lab")]
        if !self.retirer_registre(lease) {
            return Err(Error::Quarantine);
        }
        self.fin_stockage(lease)?;
        self.lease = None;
        self.memory = None;
        self.state = State::Parked;
        log(format_args!(
            "NVME retrait epoque={} controleur=confirme BME=0 contexte=0 IOTLB=drain WAIT=confirme pages_restituees={}",
            lease.epoch(),
            self.layout().pages()
        ));
        if let Some(probe) = self.reuse.as_mut().filter(|_| first) {
            probe.reallocate()?;
            self.source = None; // La seconde incarnation utilise le profil RECOVER.
        }
        Ok(())
    }
    /// Issue terminale : garde les propriétaires et interdit toute réouverture.
    pub(crate) fn quarantine(&mut self) {
        if matches!(self.state, State::Finished) {
            return;
        }
        if let Some(stockage) = self.stockage.as_mut() {
            stockage.conserver();
        }
        if let Some(lease) = self.lease {
            let _ = self.engine.close(lease);
        }
        self.state = State::Quarantine;
        #[cfg(feature = "nvme-registre-lab")]
        {
            self.conserver_registre();
            if self.bar.alias != EtatAlias::Retenu {
                self.bar.alias = EtatAlias::Retenu;
                log(format_args!(
                    "ALIAS NVME phase=Domaine geste=conserver sid={} index=0 maintien={} incertain={}",
                    self.bar.identity.1,
                    self.bar.mapped,
                    self.bar.incertain()
                ));
            }
        }
        let _guard = Guard::new();
        // Fermer le robinet PCI limite les nouvelles transactions. Même
        // confirmé, cet arrêt ne prouve pas que les transactions en vol sont finies.
        let fenced = self.bar.fenced() || self.bar.master(false);
        log(format_args!(
            "NVME quarantaine cadres={} BME={} fermeture_pci={fenced} readmission=false",
            self.engine.pinned(),
            cfg(4, 2) & 4 != 0
        ));
    }
    pub(crate) fn private_frames(&self) -> Option<[u64; 24]> {
        if !matches!(self.state, State::Prepared) {
            return None;
        }
        let mut frames = self.engine.nvme_frames(self.lease?, self.layout())?;
        if let Some(probe) = &self.reuse {
            probe.deny_cpu(&mut frames)?;
        }
        Some(frames)
    }
    pub(crate) fn refused_data_intact(&self) -> bool {
        !self.data_page.mapped()
            && matches!(self.state, State::Quarantine)
            && self.bar.fenced()
            && self
                .lease
                .is_some_and(|l| self.engine.rejected_nvme_data(l))
    }
    pub(crate) fn refused_write_source(&self, expected: &[u8]) -> bool {
        self.source == Some(false)
            && matches!(self.state, State::Quarantine)
            && self.bar.fenced()
            && self
                .lease
                .is_some_and(|l| self.engine.rejected_write_source(l, expected))
    }

    pub(crate) fn failed_invalidation(&self) -> bool {
        matches!(self.state, State::Quarantine)
            && self.bar.fenced()
            && self
                .lease
                .is_some_and(|l| self.engine.failed_nvme_invalidation(l, self.retirement))
    }

    pub(crate) fn pinned(&self) -> usize {
        self.engine.pinned()
    }
    pub(crate) fn finish(&mut self) -> Result<()> {
        if !matches!(self.state, State::Parked) {
            return Err(Error::Quarantine);
        }
        // Une tentative de fermeture privée exclut tout second retrait
        // depuis Drop, même si la confirmation d'une seule page manque.
        #[cfg(feature = "nvme-registre-lab")]
        {
            self.state = State::Quarantine;
        }
        if !self.engine.parked() || !self.bar.fenced() {
            return Err(Error::Quarantine);
        }
        if let Some(probe) = self.reuse.as_mut() {
            probe.finish()?;
        }
        #[cfg(not(feature = "nvme-registre-lab"))]
        self.bar.unmap()?;
        #[cfg(feature = "nvme-registre-lab")]
        self.bar.unmap(
            self.registre.as_mut().ok_or(Error::Quarantine)?,
            PhaseAlias::Domaine,
            false,
        )?;
        // La fin des deux alias ne restitue pas l'affectation PCI du
        // contrôleur. Le remappeur possède encore ses cadres de service.
        if !self
            .stockage
            .as_ref()
            .is_some_and(|s| s.disponible(&self.bar, s.unite))
        {
            return Err(Error::Quarantine);
        }
        self.state = State::Finished;
        Ok(())
    }
}

/// Les huit cadres de service demeurent publiés dans le remappeur même sans
/// bail. Une sortie du banc conserve le propriétaire des tables et de tous
/// les cadres de quarantaine. CLAIMED ne permet qu'un seul Engine par machine.
#[cfg(not(feature = "nvme-registre-lab"))]
type Retenus = (Engine, Option<reuse::Probe>, Option<Stockage>);
#[cfg(feature = "nvme-registre-lab")]
type Retenus = (
    Engine,
    Option<reuse::Probe>,
    Option<Stockage>,
    Option<lab::Registre>,
    Option<lab::CleAdmission>,
    EtatAlias,
    [Option<(u64, u64)>; 2],
    bool,
);
static RETAINED: crate::sched::sync::Mutex<Option<Retenus>> = crate::sched::sync::Mutex::new(None);
impl Drop for Domain {
    fn drop(&mut self) {
        if !matches!(
            self.state,
            State::Parked | State::Finished | State::Quarantine
        ) {
            self.quarantine();
        }
        if matches!(self.state, State::Parked) {
            let _ = self.finish();
        }
        #[cfg(feature = "nvme-registre-lab")]
        {
            // Un abandon peut précéder la première tentative de retrait.
            self.conserver_registre();
            if self.bar.alias != EtatAlias::Ferme {
                self.bar.alias = EtatAlias::Retenu;
            }
        }
        if let Some(stockage) = self.stockage.as_mut() {
            stockage.conserver();
        }
        let mut retained = RETAINED.lock();
        debug_assert!(retained.is_none());
        // Sûreté : unique déplacement dans Drop, aucun Drop implicite d'Engine.
        *retained = Some((
            unsafe { ManuallyDrop::take(&mut self.engine) },
            self.reuse.take(),
            self.stockage.take(),
            #[cfg(feature = "nvme-registre-lab")]
            self.registre.take(),
            #[cfg(feature = "nvme-registre-lab")]
            self.bar.cle.take(),
            #[cfg(feature = "nvme-registre-lab")]
            self.bar.alias,
            #[cfg(feature = "nvme-registre-lab")]
            self.bar.poses,
            #[cfg(feature = "nvme-registre-lab")]
            self.bar.incertain(),
        ));
    }
}
