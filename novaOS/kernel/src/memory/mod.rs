//! Noyau commun : cadres utilisables, espaces à quatre niveaux et permissions.
pub(crate) mod firmware;
mod frames;
mod probes;
mod tables;
#[cfg(all(target_arch = "x86_64", any(feature = "live-video-6a", feature = "etapes-ecran")))]
pub(crate) use tables::surface_heritee;
pub(crate) mod user;

use crate::{
    boot::MemoryInfo,
    hal::{
        log,
        memory::{Access, PhysicalAddress, VirtualAddress, VirtualMemory},
        paging,
    },
};
pub(crate) use frames::Frames;
use frames::PHYS_MASK;
pub(crate) use frames::mapped;
use limine::memory_map::EntryType;
pub(crate) use tables::AddressSpace;
use tables::{ARENA, check_page};

pub const PAGE: u64 = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Mode,
    Geometry,
    BootTable,
    Exhausted,
    Missing,
    Occupied,
    Reserved,
    Alignment,
    Verification,
}
pub type Result<T> = core::result::Result<T, Error>;

/// Première opération refusée pendant la construction de la racine du BSP.
#[derive(Debug)]
pub struct InitFailure {
    pub stage: &'static str,
    pub address: u64,
    pub error: Error,
}

fn at(stage: &'static str, address: u64) -> impl FnOnce(Error) -> InitFailure {
    move |error| InitFailure { stage, address, error }
}

struct Image {
    start: u64,
    text: u64,
    rodata: u64,
    data: u64,
    /// [début, fin) de .data.ro_after_init, au début de .data.
    scelle: (u64, u64),
    end: u64,
    physical: u64,
}

impl Image {
    fn new(info: &MemoryInfo) -> Result<Self> {
        // Sûreté : symboles d’adresse du script ELF commun, jamais déréférencés ici.
        unsafe extern "C" {
            static __image_start: u8;
            static __text_start: u8;
            static __rodata_start: u8;
            static __data_start: u8;
            static __ro_after_init_debut: u8;
            static __ro_after_init_fin: u8;
            static __image_end: u8;
        }
        let image = Self {
            start: (&raw const __image_start) as u64,
            text: (&raw const __text_start) as u64,
            rodata: (&raw const __rodata_start) as u64,
            data: (&raw const __data_start) as u64,
            scelle: (
                (&raw const __ro_after_init_debut) as u64,
                (&raw const __ro_after_init_fin) as u64,
            ),
            end: (&raw const __image_end) as u64,
            physical: info.physical_base,
        };
        if image.start != info.virtual_base
            || image.physical % PAGE != 0
            || [image.start, image.text, image.rodata, image.data, image.scelle.0, image.scelle.1, image.end]
                .windows(2)
                .any(|w| w[1] < w[0] || (w[0] | w[1]) % PAGE != 0)
            || image
                .physical
                .checked_add(image.end - image.start)
                .is_none()
        {
            return Err(Error::Geometry);
        }
        Ok(image)
    }
    fn access(&self, va: u64) -> Access {
        if (self.text..self.rodata).contains(&va) {
            Access::ReadExecute
        } else if va >= self.data {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        }
    }
    fn pa(&self, va: u64) -> u64 {
        self.physical + (va - self.start)
    }
}

/// Identité opaque de la racine de traduction. La politique des threads ne
/// manipule aucune adresse physique ni registre d’architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpaceId(u64, u64);

impl SpaceId {
    /// Sûreté requise : racine encore possédée, IRQ masquées, pile et code
    /// courants présents dans les branches superviseur de la racine cible.
    pub(crate) unsafe fn activate(self) {
        // Sûreté : le scheduler conserve les deux espaces pendant le transfert.
        unsafe { paging::switch_thread_root(self.0, self.1) };
    }
}

pub struct Memory {
    #[cfg(feature = "materiel-lab")]
    lab_mapping: user::LabMapping,
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    witness_pin: Option<user::WitnessPin>,
    dma_frames: u64,
    staging: user::StagingArena,
    frames: Frames,
    space: AddressSpace,
    cache: u64,
    image: Image,
}

/// Cadre privé du superviseur, accessible uniquement par le mappage direct
/// permanent. Le propriétaire ne peut ni le dupliquer ni le mapper en EL0.
pub(crate) struct KernelFrame {
    physical: u64,
    alias: usize,
}
impl KernelFrame {
    pub(crate) fn alias(&self) -> usize {
        self.alias
    }
}
pub(crate) struct FrameSample {
    pub allocations: u64,
    pub minimum_free: u64,
}
impl Memory {
    pub(crate) fn take_kernel_frame(&mut self) -> Result<KernelFrame> {
        let physical = self.frames.take()?;
        Ok(KernelFrame {
            physical,
            alias: self.frames.direct(physical) as usize,
        })
    }
    pub(crate) fn release_kernel_frame(&mut self, frame: KernelFrame) {
        self.frames.release(frame.physical);
    }
    #[cfg(gestionnaire_dynamique)]
    pub(crate) fn cycle_minimum(&mut self, open:bool)->Option<u64> {
        if open {self.frames.cycle_minimum.replace(self.frames.available)} else {self.frames.cycle_minimum.take()}
    }
    pub(crate) fn begin_frame_sample(&mut self) {
        assert!(self.frames.sample.is_none());
        self.frames.sample = Some(FrameSample {
            allocations: 0,
            minimum_free: self.frames.available,
        });
    }
    pub(crate) fn end_frame_sample(&mut self) -> FrameSample {
        self.frames
            .sample
            .take()
            .expect("échantillon de cadres actif")
    }

    /// # Safety
    /// Une seule prise de contrôle, au démarrage sur le BSP, avant tout autre
    /// usage des cadres USABLE. La carte et le HHDM proviennent du Limine actif.
    pub unsafe fn init(info: MemoryInfo) -> core::result::Result<Self, InitFailure> {
        let inherited = paging::root().map_err(at("racine", 0))?;
        let image = Image::new(&info).map_err(at("image ELF", info.physical_base))?;
        let entries = info.entries;
        let mut frames = Frames::new(info).map_err(at("carte Limine", 0))?;
        let space = AddressSpace::new(&mut frames).map_err(at("cadre racine", 0))?;
        let (_, cache) = frames.inherited(inherited, image.start).map_err(at("texte herite", image.start))?;
        let mut regions = entries.iter().copied().peekable();
        while let Some(e) = regions.next() {
            if !mapped(e.entry_type) || e.length == 0 { continue; }
            // Deux descriptions contiguës du même type peuvent partager une
            // page arrondie. Un trou ou un changement de type reste une frontière.
            let mut limit = e.base + e.length; // validé par Frames::new
            while let Some(next) = regions.next_if(|next| {
                next.entry_type == e.entry_type && next.base == limit
            }) {
                limit += next.length;
            }
            let start = e.base & !(PAGE - 1);
            let end = limit.next_multiple_of(PAGE);
            for pa in (start..end).step_by(PAGE as usize) {
                let va = frames.info.offset.checked_add(pa).ok_or_else(|| at("adresse HHDM", pa)(Error::Geometry))?;
                if !paging::kernel_address(va) || check_page(va).is_ok() {
                    return Err(at("adresse HHDM", pa)(Error::Geometry));
                }
                let (old_pa, attr) = frames.inherited(inherited, va).map_err(at("HHDM herite", va))?;
                if old_pa != pa {
                    return Err(at("alias HHDM", pa)(Error::Geometry));
                }
                let access = if (image.physical..image.pa(image.data)).contains(&pa) {
                    Access::ReadOnly
                } else {
                    Access::ReadWrite
                };
                space.insert(&mut frames, va, paging::leaf(pa, access, attr)).map_err(at("insertion HHDM", pa))?;
            }
        }
        for va in (image.start..image.end).step_by(PAGE as usize) {
            let pa = image.pa(va);
            if !frames.covers(pa, EntryType::EXECUTABLE_AND_MODULES)
                || frames.inherited(inherited, va).map_err(at("ELF herite", va))? != (pa, cache)
            {
                return Err(at("couverture ELF", pa)(Error::Geometry));
            }
            space.insert(&mut frames, va, paging::leaf(pa, image.access(va), cache)).map_err(at("insertion ELF", pa))?;
        }
        paging::map_devices(&space, &mut frames).map_err(at("branche IO", 0))?;
        paging::activate(&space, &mut frames).map_err(at("activation", space.root))?;
        let mem = Self {
            #[cfg(feature = "materiel-lab")]
            lab_mapping: user::LabMapping::default(),
            #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
            witness_pin: None,
            dma_frames: 0,
            staging: user::StagingArena::empty(),
            frames,
            space,
            cache,
            image,
        };
        mem.verify().map_err(at("verification", 0))?;
        let feuilles = mem.space.audit_wx(&mem.frames).map_err(at("W^X", 0))?;
        log(format_args!("W^X : {feuilles} pages superviseur verifiees, aucune page inscriptible et executable."));
        // Meltdown : sans RDCL_NO, Ring 3 ne voit que les portes et les tables
        // du CPU. Le gabarit est construit avant tout processus.
        #[cfg(target_arch = "x86_64")]
        let mut mem = mem;
        #[cfg(target_arch = "x86_64")]
        if paging::kpti_requis() {
            let pages = tables::AddressSpace::kpti_initialiser(&mut mem.frames, &mem.space)
                .map_err(at("KPTI", 0))?;
            log(format_args!("KPTI : racines fantomes actives, {pages} pages superviseur projetees."));
        }
        log(format_args!(
            "MMU : sections et alias verifies, {} pages libres.",
            mem.frames.available
        ));
        Ok(mem)
    }

    /// KPTI : projeter les tables des CPU secondaires allouées après l'amorçage.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn kpti_completer(&mut self) -> Result<()> {
        if paging::kpti_requis() {
            tables::AddressSpace::kpti_gabarit(&mut self.frames, &self.space)?;
        }
        Ok(())
    }

    /// v0.25.2 : retire l'écriture des pages .data.ro_after_init dans l'image,
    /// dans leur alias HHDM et, sous KPTI, dans le gabarit des racines fantômes.
    /// Appel unique sur le BSP, après les décisions de protection des deux
    /// architectures et avant tout AP ou processus.
    pub(crate) fn sceller_ro_after_init(&mut self) -> Result<u64> {
        let (debut, fin) = self.image.scelle;
        for va in (debut..fin).step_by(PAGE as usize) {
            let pa = self.image.pa(va);
            let lecture = paging::leaf(pa, Access::ReadOnly, self.cache);
            for projete in [va, self.frames.info.offset + pa] {
                let avant = self.space.remplacer(&mut self.frames, projete, lecture)?;
                if !paging::matches(avant, paging::leaf(pa, Access::ReadWrite, self.cache)) {
                    return Err(Error::Verification);
                }
            }
            #[cfg(target_arch = "x86_64")]
            if let Some(gabarit) = tables::AddressSpace::gabarit_kpti() {
                if gabarit.descriptor(&self.frames, va).is_ok() {
                    gabarit.remplacer(&mut self.frames, va, lecture)?;
                }
            }
        }
        // Contrôle : plus aucune feuille inscriptible sur la plage scellée.
        for va in (debut..fin).step_by(PAGE as usize) {
            let pa = self.image.pa(va);
            for projete in [va, self.frames.info.offset + pa] {
                let d = self.space.descriptor(&self.frames, projete)?;
                if !paging::matches(d, paging::leaf(pa, Access::ReadOnly, self.cache)) {
                    return Err(Error::Verification);
                }
            }
        }
        Ok((fin - debut) / PAGE)
    }

    fn verify(&self) -> Result<()> {
        if paging::root()? != self.space.root || !paging::lower_empty(&self.space, &self.frames) {
            return Err(Error::Verification);
        }
        for va in (self.image.start..self.image.end).step_by(PAGE as usize) {
            let pa = self.image.pa(va);
            let access = self.image.access(va);
            let alias = if access == Access::ReadWrite {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            };
            for (mapped, perm) in [(va, access), (self.frames.info.offset + pa, alias)] {
                let pte = self.space.descriptor(&self.frames, mapped)?;
                if !paging::matches(pte, paging::leaf(pa, perm, self.cache)) {
                    return Err(Error::Verification);
                }
            }
        }
        Ok(())
    }
}

impl VirtualMemory for Memory {
    type Error = Error;
    const PAGE_BYTES: usize = PAGE as usize;

    unsafe fn map(
        &mut self,
        page: VirtualAddress,
        frame: PhysicalAddress,
        access: Access,
    ) -> Result<()> {
        let va = page.0 as u64;
        check_page(va)?;
        if frame.0 % PAGE != 0 {
            return Err(Error::Alignment);
        }
        if !self.frames.managed(frame.0) {
            return Err(Error::Reserved);
        }
        let alias = self.space.direct_alias(&self.frames, frame.0)?;
        if access != Access::ReadWrite {
            alias.protect(&mut self.frames, Access::ReadOnly);
        }
        if let Err(e) = self.space.insert(
            &mut self.frames,
            va,
            paging::leaf(frame.0, access, alias.cache),
        ) {
            if access != Access::ReadWrite {
                alias.protect(&mut self.frames, Access::ReadWrite);
            }
            return Err(e);
        }
        paging::invalidate(va);
        if access == Access::ReadExecute {
            paging::sync_code(self.frames.info.offset + frame.0, va);
        }
        Ok(())
    }

    unsafe fn unmap(&mut self, page: VirtualAddress) -> Result<PhysicalAddress> {
        let va = page.0 as u64;
        check_page(va)?;
        let frame = self.space.descriptor(&self.frames, va)? & PHYS_MASK;
        let alias = self.space.direct_alias(&self.frames, frame)?;
        let pa = self.space.remove(&mut self.frames, va)?;
        alias.protect(&mut self.frames, Access::ReadWrite);
        Ok(PhysicalAddress(pa))
    }
}

impl Memory {
    pub(crate) fn space_id(&self) -> SpaceId {
        SpaceId(paging::kernel_thread_root(self.space.root), 0)
    }

    /// Nombre de cadres encore disponibles, sans exposer la liste des cadres.
    pub(crate) fn free_pages(&self) -> u64 {
        self.frames.available
    }

    /// Réserve un cadre zéro et installe une page dans la fenêtre du noyau.
    pub fn allocate_page(&mut self, page: VirtualAddress, access: Access) -> Result<()> {
        check_page(page.0 as u64)?;
        let frame = self.frames.take()?;
        // Sûreté : take fournit un cadre exclusif, initialisé et sans alias externe.
        if let Err(e) = unsafe { self.map(page, PhysicalAddress(frame), access) } {
            self.frames.release(frame);
            return Err(e);
        }
        Ok(())
    }

    /// # Safety
    /// Si elle est présente, la page est issue de allocate_page, sans pointeur ni exécution encore en cours.
    pub unsafe fn release_page(&mut self, page: VirtualAddress) -> Result<()> {
        // Sûreté : l’appelant garantit l’exclusivité ; unmap synchronise le TLB.
        let frame = unsafe { self.unmap(page)? };
        self.frames.release(frame.0);
        Ok(())
    }
}

/// Compteurs exclusifs, en pages physiques. Les octets de métadonnées de la
/// table des processus sont déjà inclus dans l’image statique.
#[derive(Default)]
pub(crate) struct Resident {
    pub stacks: usize,
    pub ipc: usize,
    pub user: usize,
    pub user_stacks: usize,
    pub elf_headers: usize,
    pub processes: usize,
    pub process_bytes: usize,
    pub tcb_bytes: usize,
    pub heap: usize,
    pub buddy: usize,
    pub reusable: usize,
}
impl Memory {
    pub(crate) fn report(&self, phase: &str, r: Resident) {
        let pages = |kind| {
            self.frames
                .regions()
                .filter(|e| e.entry_type == kind)
                .map(|e| e.length.div_ceil(PAGE))
                .sum::<u64>()
        };
        // Toutes les pages liées (.bss comprise) ont été vérifiées lors de
        // l’installation de la MMU. Les images v0.7 ne chargent aucun module.
        let image = (self.image.end - self.image.start) / PAGE;
        let exec_extra = pages(EntryType::EXECUTABLE_AND_MODULES)
            .checked_sub(image)
            .expect("image physique");

        let video = pages(EntryType::FRAMEBUFFER);
        let ram_video = if crate::arch::VIDEO_SYSTEM_RAM {
            video
        } else {
            0
        };
        let released = self.frames.reclaimed;
        let loader = pages(EntryType::BOOTLOADER_RECLAIMABLE) - released;
        let used = self.frames.initial - self.frames.available;
        let counted = self.frames.tables
            + self.dma_frames
            + self.staging.resident()
            + (r.ipc + r.stacks + r.user + r.user_stacks + r.elf_headers + r.heap + r.buddy) as u64;
        assert_eq!(used, counted, "cadres sans attribution dans le bilan");
        log(format_args!(
            "RAM phase={phase} image={image} tables={} kpile={} upile={} heap={} buddy={} ipc={} utilisateur={} processus={} meta_octets={} meta_actifs={} tcb_octets={} heap_va={} libres={} cache={} chargeur={loader} restitue={released} extra_elf={exec_extra} video={video} ram_video={ram_video} resident={} retenu={} dma={} elf_preparation={} elf_entetes={}",
            self.frames.tables,
            r.stacks,
            r.user_stacks,
            r.heap,
            r.buddy,
            r.ipc,
            r.user,
            r.processes,
            crate::sched::process::metadata_bytes(),
            r.process_bytes,
            r.tcb_bytes,
            crate::heap::reserved_pages(),
            self.frames.available,
            r.reusable,
            used + image,
            used + image + loader + exec_extra + ram_video,
            self.dma_frames,
            self.staging.resident(), r.elf_headers
        ));
    }
}

/// # Safety
/// Tous les CPU ont abandonné leurs piles et tables Limine. Aucune référence aux réponses
/// (hors carte remplacée ici) ni rappel de firmware ne peut encore être utilisé.
pub(crate) unsafe fn reclaim_loader(video: Option<(usize, usize)>) -> Result<()> {
    let (early, offset) =
        crate::heap::with_pages(|m| Ok((m.frames.info.entries, m.frames.info.offset)))?;
    if let Some((base, bytes)) = video {
        let mut pa = (base as u64).checked_sub(offset).ok_or(Error::Geometry)?;
        let end = pa.checked_add(bytes as u64).ok_or(Error::Geometry)?;
        while pa < end {
            let e = early
                .iter()
                .find(|e| {
                    e.entry_type == EntryType::FRAMEBUFFER
                        && e.base <= pa
                        && pa < e.base.saturating_add(e.length)
                })
                .ok_or(Error::Geometry)?;
            pa = e.base.checked_add(e.length).ok_or(Error::Geometry)?;
        }
    }
    let mut map = alloc::vec::Vec::new();
    map.try_reserve_exact(early.len())
        .map_err(|_| Error::Exhausted)?;
    map.extend(early.iter().map(|e| **e));
    for (i, e) in map
        .iter()
        .enumerate()
        .filter(|(_, e)| e.entry_type == EntryType::BOOTLOADER_RECLAIMABLE)
    {
        let end = e.base.checked_add(e.length).ok_or(Error::Geometry)?;
        if (e.base | end) % PAGE != 0
            || map.iter().enumerate().any(|(j, other)| {
                j != i
                    && other.length != 0
                    && other.base < end
                    && other.base.saturating_add(other.length) > e.base
            })
        {
            return Err(Error::Geometry);
        }
    }
    crate::heap::with_pages(move |m| {
        assert!(m.frames.map.is_empty());
        m.frames.info.entries = &[];
        m.frames.map = map;
        for i in 0..m.frames.map.len() {
            let e = m.frames.map[i];
            if e.entry_type != EntryType::BOOTLOADER_RECLAIMABLE {
                continue;
            }
            for frame in (e.base.max(PAGE)..e.base + e.length).step_by(PAGE as usize) {
                // Le HHDM de ces cadres est RW/NX. La carte possédée conserve le
                // type original : le curseur USABLE ne peut jamais les redistribuer.
                m.frames.release(frame);
                m.frames.reclaimed += 1;
            }
        }
        m.frames.initial += m.frames.reclaimed;
        Ok(())
    })
}

/// L'appelant conserve le cadre hors du Buddy jusqu'au drainage et à la révocation du DMA.
pub(crate) fn pin_dma() -> Result<(u64, usize)> {
    crate::heap::with_pages(|m| {
        let pa = m.frames.take()?;
        m.dma_frames += 1;
        Ok((pa, m.frames.direct(pa) as usize))
    })
}

#[cfg(any(all(target_arch = "x86_64", any(feature = "vtd-lab", feature = "vtd-natif-q35")), all(target_arch = "aarch64", feature = "net-arm-lab")))]
pub(crate) fn pinned_dma_frames() -> u64 {
    crate::heap::with_pages(|m| Ok(m.dma_frames)).expect("compteur de cadres DMA")
}

/// # Safety
/// Le cadre provient de pin_dma et n'a plus aucun utilisateur, y compris le périphérique.
pub(crate) unsafe fn release_dma(pa: u64) {
    crate::heap::with_pages(|m| {
        // Sûreté : l'appelant a acquitté la révocation sur le domaine, alias HHDM privé.
        unsafe {
            m.frames
                .direct(pa)
                .cast::<u8>()
                .write_bytes(0, PAGE as usize)
        };
        m.frames.release(pa);
        m.dma_frames = m
            .dma_frames
            .checked_sub(1)
            .expect("cadre DMA sans propriétaire");
        Ok(())
    })
    .expect("restitution du cadre DMA");
}

pub(crate) const IO_BASE: u64 = 0xffff_c900_0000_0000;

/// Fenêtre superviseur Device/UC dans l'arène dédiée du transport QEMU.
pub(crate) fn map_io(pa: u64, va: u64) -> Result<()> {
    map_io_acces(pa, va, Access::ReadWrite)
}

#[cfg(any(
    all(target_arch = "x86_64", feature = "live-logs-6c-qemu"),
    feature = "input-6d-xhci"
))]
pub(crate) fn observer_io(pa: u64, va: u64) -> Result<()> {
    map_io_acces(pa, va, Access::ReadOnly)
}

/// Vérifier une feuille préexistante du courtier sans créer de mapping.
/// La garde externe interdit son remplacement pendant toute la séquence.
#[cfg(target_arch = "x86_64")]
pub(crate) fn vue_io_exacte(pa: u64, va: usize) -> bool {
    let va = va as u64;
    if (pa | va) % PAGE != 0
        || pa > frames::PHYS_MASK
        || !(IO_BASE..IO_BASE + 0x100_0000).contains(&va)
    {
        return false;
    }
    crate::heap::with_pages(|m| {
        let desc = paging::leaf(pa, Access::ReadWrite, paging::device_cache()?);
        if !paging::matches(m.space.descriptor(&m.frames, va)?, desc) {
            return Err(Error::Occupied);
        }
        Ok(())
    })
    .is_ok()
}

fn map_io_acces(pa: u64, va: u64, acces: Access) -> Result<()> {
    projeter_io::<false>(pa, va, acces)
}

/// Seule une insertion neuve peut être imputée au registre privé NVMe.
/// Le test et l'insertion restent sous le même emprunt des tables.
#[cfg(all(target_arch = "x86_64", feature = "nvme-registre-lab"))]
pub(crate) fn map_io_nvme_exclusif(pa: u64, va: u64) -> Result<()> {
    projeter_io::<true>(pa, va, Access::ReadWrite)
}

fn installer_feuille_io<const EXCLUSIF: bool>(
    actuelle: Result<u64>,
    concorde: impl FnOnce(u64) -> bool,
    inserer: impl FnOnce() -> Result<()>,
) -> Result<()> {
    match actuelle {
        Ok(old) if !EXCLUSIF && concorde(old) => Ok(()),
        Ok(_) => Err(Error::Occupied),
        Err(Error::Missing) => inserer(),
        Err(e) => Err(e),
    }
}

fn projeter_io<const EXCLUSIF: bool>(pa: u64, va: u64, acces: Access) -> Result<()> {
    if (pa | va) % PAGE != 0
        || pa > frames::PHYS_MASK
        || !(IO_BASE..IO_BASE + 0x100_0000).contains(&va)
    {
        return Err(Error::Geometry);
    }
    crate::heap::with_pages(|m| {
        if m.frames
            .regions()
            .any(|e| mapped(e.entry_type) && e.base < pa + PAGE && pa < e.base + e.length)
        {
            return Err(Error::Reserved);
        }
        let desc = paging::leaf(pa, acces, paging::device_cache()?);
        installer_feuille_io::<EXCLUSIF>(
            m.space.descriptor(&m.frames, va),
            |old| paging::matches(old, desc),
            || {
                m.space.insert(&mut m.frames, va, desc)?;
                paging::invalidate(va);
                Ok(())
            },
        )
    })
}

/// Page de registres sous titre unique : feuille neuve, sans alias HHDM.
#[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
pub(crate) fn projeter_page_titree(pa: u64, va: u64) -> Result<()> {
    crate::heap::with_pages(|m| {
        match m.space.descriptor(&m.frames, m.frames.direct(pa) as u64) {
            Err(Error::Missing) => Ok(()),
            _ => Err(Error::Occupied),
        }
    })?;
    projeter_io::<true>(pa, va, Access::ReadWrite)
}

/// Parcourt toute la fenêtre E/S : `n` pages physiques consécutives n'y ont
/// qu'une projection chacune, à l'endroit prévu et avec les droits exacts.
#[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
pub(crate) fn fenetre_titree_seule(pa: u64, va: u64, n: usize) -> Result<()> {
    let fin = pa + n as u64 * PAGE;
    crate::heap::with_pages(|m| {
        let mut vues = 0;
        for slot in 0..4096u64 {
            let ici = IO_BASE + slot * PAGE;
            let Ok(d) = m.space.descriptor(&m.frames, ici) else { continue };
            let cadre = d & frames::PHYS_MASK;
            if d & 1 == 0 || !(pa..fin).contains(&cadre) {
                continue;
            }
            let voulu = paging::leaf(cadre, Access::ReadWrite, paging::device_cache()?);
            if ici != va + (cadre - pa) || !paging::matches(d, voulu) {
                return Err(Error::Verification);
            }
            vues += 1;
        }
        if vues == n { Ok(()) } else { Err(Error::Verification) }
    })
}

/// Vrai si une feuille existe à cette adresse de la fenêtre E/S.
#[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
pub(crate) fn projetee(va: u64) -> bool {
    !matches!(crate::heap::with_pages(|m| m.space.descriptor(&m.frames, va)), Err(Error::Missing))
}

/// Fin du titre. Le cadre appartient au périphérique, jamais à l'allocateur.
#[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
pub(crate) fn retirer_page_titree(pa: u64, va: u64) -> Result<()> {
    crate::heap::with_pages(|m| {
        let voulu = paging::leaf(pa, Access::ReadWrite, paging::device_cache()?);
        if !paging::matches(m.space.descriptor(&m.frames, va)?, voulu)
            || m.space.remove(&mut m.frames, va)? != pa
        {
            return Err(Error::Verification);
        }
        paging::invalidate(va);
        Ok(())
    })
}

/// Retire uniquement une feuille superviseur du banc EDU. Le cadre de MMIO
/// appartient au périphérique ; il ne rentre jamais dans l'allocateur de RAM.
#[cfg(feature = "materiel-lab")]
pub(crate) fn unmap_lab_io(pa: u64, va: u64) -> Result<()> {
    let lab_page = (323..=326).any(|i| va == IO_BASE + i * PAGE)
        || (cfg!(all(target_arch = "x86_64", feature = "vtd-lab"))
            && [328, 329].iter().any(|i| va == IO_BASE + i * PAGE));
    if !lab_page || pa & (PAGE - 1) != 0 {
        return Err(Error::Geometry);
    }
    crate::heap::with_pages(|m| {
        let old = m.space.descriptor(&m.frames, va)?;
        let expected = paging::leaf(pa, Access::ReadWrite, paging::device_cache()?);
        if !paging::matches(old, expected) {
            return Err(Error::Verification);
        }
        if m.space.remove(&mut m.frames, va)? != pa {
            return Err(Error::Verification);
        }
        Ok(())
    })
}
