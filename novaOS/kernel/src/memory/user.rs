//! Propriété des mappings privés. Toutes les copies passent par le HHDM du cadre validé.
use super::*;
mod elf;
mod sealed;
pub(super) use sealed::StagingArena;
pub(crate) use sealed::{ImageStaging, ObjectRevision, SealedImage};
mod threads;
#[cfg(feature = "thread-probe")]
pub(crate) use threads::test_thread_memory;
pub(crate) use threads::{MAX_SECONDARY_THREADS, MAX_THREAD_STACK_PAGES, ThreadMemory};
#[cfg(feature = "materiel-lab")]
mod mmio_lab;
pub(crate) use elf::STACK_TOP as ELF_TOP;
use elf::{Elf, Layout, HEAP};

pub const CODE: u64 = 0x400000;
pub const DATA: u64 = 0x401000;
pub const PRIVATE: u64 = 0x600000;
/// Adresse privée fixe du pilote EDU plat ; jamais utilisable pour un copyin/copyout.
#[cfg(feature = "materiel-lab")]
pub(crate) const LAB_MMIO: u64 = 0x700000;

/// Réservation globale sous le verrou de Memory. Le pointeur de BAR n'appartient
/// pas à l'allocateur de cadres. La génération est conservée après restitution.
#[cfg(feature = "materiel-lab")]
#[derive(Default)]
pub(super) struct LabMapping {
    last_epoch: u64,
    active: Option<LabLeaf>,
}
#[cfg(feature = "materiel-lab")]
#[derive(Clone, Copy)]
struct LabLeaf {
    root: u64,
    descriptor: u64,
}
/// ASLR utilisateur. v0.25.1 : tas, pile principale et piles de threads glissent.
/// v0.25.2 : un exécutable relogeable (ET_DYN) est chargé à une base tirée au
/// hasard ; un ET_EXEC reste à son adresse de liaison (transition).
mod aslr {
    use super::{elf::Elf, PAGE};
    /// 2^40 octets : 28 bits d'entropie à la page pour le tas et la pile.
    pub(super) const HEAP_SPAN: u64 = 1 << 40;
    const STACK_SPAN: u64 = 1 << 40;
    pub(super) const THREAD_SPAN: u64 = 1 << 44;
    /// Bases de code dans [4 Gio, 4 Gio + 1 Tio) : loin de DATA (0x401000),
    /// du tas (2^46) et des piles ; 28 bits d'entropie à la page.
    const CODE_FLOOR: u64 = 1 << 32;
    const CODE_SPAN: u64 = 1 << 40;

    #[cfg(pile_usb)]
    pub(super) const PARTAGE_SPAN: u64 = 1 << 40;

    /// Base d'un ET_DYN, multiple de l'alignement exigé par ses segments.
    pub(super) fn code_base(align: u64) -> u64 {
        let align = align.max(PAGE);
        CODE_FLOOR + (crate::alea::u64() % (CODE_SPAN / align)) * align
    }

    /// Multiple de PAGE uniformément tiré dans [0, span).
    pub(super) fn pages(span: u64) -> u64 {
        (crate::alea::u64() % (span / PAGE)) * PAGE
    }
    /// Glissement vers le bas de la pile principale, sans jamais atteindre
    /// le plus haut segment chargé (une page de garde reste libre).
    pub(super) fn stack_slide(e: Elf<'_>) -> u64 {
        let high = e.segments().map(|s| s.end.next_multiple_of(PAGE)).max().unwrap_or(PAGE);
        let room = e.stack.saturating_sub(2 * PAGE).saturating_sub(high).min(STACK_SPAN);
        if room < PAGE { 0 } else { pages(room) }
    }
}

/// Base de chargement d'une image ELF : aléatoire pour un ET_DYN, 0 sinon.
fn code_base(image: &[u8]) -> u64 {
    if Elf::relogeable(image) { aslr::code_base(Elf::alignement(image)) } else { 0 }
}

/// Pages partagées avec une carte : entre le code et le tas, à l'écart de tout.
#[cfg(pile_usb)]
const PARTAGE: u64 = 1 << 45;

pub const STACK: u64 = 0x800000;
pub const TOP: u64 = STACK + PAGE;

pub(crate) struct UserSpace {
    tables: AddressSpace,
    mapped: [u64; 4],
    len: usize,
    elf: Option<Layout>,
    loaded: usize,
    stack_extra: usize,
    heap_pages: usize,
    /// ASLR utilisateur : base du tas et glissement de la pile principale ELF,
    /// tirés du générateur du noyau à chaque chargement, multiples de PAGE.
    heap_base: u64,
    stack_slide: u64,
    main_stack: bool,
    main_tls: u64,
    thread_stacks: [u64; MAX_SECONDARY_THREADS],
    thread_pages: [u8; MAX_SECONDARY_THREADS],
    /// Pages partagées avec une carte : elles appartiennent au courtier du
    /// contrôleur, jamais à ce processus. Hors de `owns`, donc refusées comme
    /// tampon de tout appel système.
    #[cfg(pile_usb)]
    partagees: (u64, usize),
}

/// Témoin privé du banc. Seule la page RO identifiée d'un processus maintenu
/// en vie peut alimenter la sonde interprocessus. Aucune conversion depuis un
/// entier, aucune adresse transmise à l'espace utilisateur.
#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
pub(crate) struct PrivateWitness(u64);
#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
pub(super) struct WitnessPin {
    frame: u64,
    detached: bool,
}

#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
impl PrivateWitness {
    pub(crate) fn iova(&self) -> u64 {
        self.0
    }
    pub(crate) fn release(self) -> bool {
        crate::heap::with_pages(|m| {
            let pin = m
                .witness_pin
                .as_ref()
                .filter(|p| p.frame == self.0)
                .ok_or(Error::Reserved)?;
            if pin.detached {
                m.frames.release(self.0);
            }
            m.witness_pin = None;
            Ok(())
        })
        .is_ok()
    }
}

impl UserSpace {
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    pub(crate) fn vtd_witness(&self, m: &mut Memory) -> Option<PrivateWitness> {
        let frame = self.frame_for(m, PRIVATE, false)?;
        let descriptor = self.tables.descriptor(&m.frames, PRIVATE).ok()?;
        let ro = paging::user_leaf(frame, Access::ReadOnly, paging::cache(descriptor, 3));
        if self.elf.is_some() || !paging::matches(descriptor, ro) || m.witness_pin.is_some() {
            return None;
        }
        m.witness_pin = Some(WitnessPin {
            frame,
            detached: false,
        });
        Some(PrivateWitness(frame))
    }

    /// Le lanceur a authentifié le pilote et obtenu son bail PCI. La MMU refuse
    /// indépendamment une autre racine, une BAR inconnue ou un epoch périmé.
    #[cfg(feature = "materiel-lab")]
    pub(crate) fn map_lab_mmio(
        &self,
        m: &mut Memory,
        bar: u64,
        size: u64,
        epoch: u64,
    ) -> Result<()> {
        if m.lab_mapping.active.is_some() {
            return Err(Error::Occupied);
        }
        if epoch <= m.lab_mapping.last_epoch || self.elf.is_some() || self.owns(LAB_MMIO) {
            return Err(Error::Reserved);
        }
        if !mmio_lab::valid_bar(bar, size, m.frames.regions().map(|e| (e.base, e.length))) {
            return Err(Error::Geometry);
        }
        for va in [LAB_MMIO - PAGE, LAB_MMIO, LAB_MMIO + PAGE] {
            match self.tables.descriptor(&m.frames, va) {
                Err(Error::Missing) => (),
                Ok(_) => return Err(Error::Occupied),
                Err(e) => return Err(e),
            }
        }
        let descriptor = paging::user_leaf(bar, Access::ReadOnly, paging::device_cache()?);
        self.tables.insert(&mut m.frames, LAB_MMIO, descriptor)?;
        m.lab_mapping.last_epoch = epoch;
        m.lab_mapping.active = Some(LabLeaf {
            root: self.tables.root,
            descriptor,
        });
        paging::publish();
        paging::invalidate(LAB_MMIO);
        if !self
            .tables
            .descriptor(&m.frames, LAB_MMIO)
            .is_ok_and(|leaf| paging::matches(leaf, descriptor))
        {
            // PTE incertaine : maintenir la réservation jusqu'à un retrait prouvé.
            return Err(Error::Verification);
        }
        Ok(())
    }

    /// Le retrait détruit la PTE puis attend l'invalidation distante dans remove().
    /// Les pages de tables seront rendues après l'acquittement ; la BAR ne sera
    /// jamais libérée comme un cadre RAM. Une erreur conserve la réservation.
    #[cfg(feature = "materiel-lab")]
    pub(crate) fn revoke_lab_mmio(&self, m: &mut Memory, epoch: u64) -> Result<()> {
        let lease = m.lab_mapping.active.ok_or(Error::Missing)?;
        if lease.root != self.tables.root || epoch != m.lab_mapping.last_epoch {
            return Err(Error::Reserved);
        }
        let desc = self.tables.descriptor(&m.frames, LAB_MMIO)?;
        if !paging::matches(desc, lease.descriptor) {
            return Err(Error::Verification);
        }
        if self.tables.remove(&mut m.frames, LAB_MMIO)? != lease.descriptor & PHYS_MASK
            || self.tables.descriptor(&m.frames, LAB_MMIO) != Err(Error::Missing)
        {
            return Err(Error::Verification);
        }
        m.lab_mapping.active = None;
        Ok(())
    }

    #[cfg(feature = "ethernet-bail-ram")]
    pub(crate) fn sans_cadre(&self, m: &Memory, cadre: &KernelFrame) -> bool {
        // Le même parcours complet que pour les 24 cadres du témoin VT-d.
        self.audit_driver(m, &[cadre.physical; 24])
    }

    // Même audit complet, par paquets de 24 cadres. Compléter le dernier
    // paquet par répétition de son premier cadre, sans admettre un lot vide.
    #[cfg(feature = "ethernet-net3-ram")]
    pub(crate) fn sans_lot<'a>(
        &self,
        m: &Memory,
        mut cadres: impl Iterator<Item = &'a KernelFrame>,
    ) -> bool {
        let mut vu = false;
        while let Some(c) = cadres.next() {
            vu = true;
            let mut ids = [c.physical; 24];
            for v in &mut ids[1..] {
                let Some(c) = cadres.next() else { break };
                *v = c.physical;
            }
            if !self.audit_driver(m, &ids) {
                return false;
            }
        }
        vu
    }

    pub(crate) fn audit_driver(&self, m: &Memory, dma: &[u64; 24]) -> bool {
        self.tables.audit_driver(
            &m.frames,
            |va| self.owns(va),
            self.page_counts().0 + self.page_counts().1,
            dma,
        )
    }

    #[cfg(pile_usb)]
    pub(crate) fn base_partagee(&self) -> u64 {
        self.partagees.0
    }
    /// Projette la page partagée suivante, inscriptible et non exécutable. Le
    /// cadre vient de `pin_dma`, qui l'a mis à zéro et le garde hors de l'allocateur.
    #[cfg(pile_usb)]
    pub(crate) fn projeter_partagee(&mut self, m: &mut Memory, n: usize, pa: u64) -> Result<()> {
        if n != self.partagees.1 {
            return Err(Error::Geometry);
        }
        let va = self.partagees.0 + n as u64 * PAGE;
        let cache = m.space.direct_alias(&m.frames, pa)?.cache;
        let desc = paging::user_leaf(pa, Access::ReadWrite, cache);
        self.tables.insert(&mut m.frames, va, desc)?;
        self.partagees.1 += 1;
        paging::publish();
        if self.tables.descriptor(&m.frames, va).is_ok_and(|d| paging::matches(d, desc)) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    pub fn id(&self) -> SpaceId {
        SpaceId(self.tables.root, self.tables.ombre)
    }

    fn add(&mut self, m: &mut Memory, va: u64, perm: Access, bytes: &[u8]) -> Result<()> {
        if self.len == self.mapped.len() {
            return Err(Error::Geometry);
        }
        self.map(m, va, perm, 0, bytes)?;
        self.mapped[self.len] = va;
        self.len += 1;
        Ok(())
    }
    fn map(
        &self,
        m: &mut Memory,
        va: u64,
        perm: Access,
        offset: usize,
        bytes: &[u8],
    ) -> Result<()> {
        if bytes.len() > PAGE as usize - offset {
            return Err(Error::Geometry);
        }
        let frame = m.frames.take()?;
        let alias = m
            .space
            .direct_alias(&m.frames, frame)
            .expect("HHDM du cadre privé");
        let dst = m.frames.direct(frame).cast::<u8>();
        // Sûreté : cadre neuf, exclusif et zéro ; la copie bornée précède toute publication.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(offset), bytes.len()) };
        let desc = paging::user_leaf(frame, perm, alias.cache);
        if let Err(e) = self.tables.insert(&mut m.frames, va, desc) {
            m.frames.release(frame);
            return Err(e);
        }
        if perm != Access::ReadWrite {
            alias.protect(&mut m.frames, Access::ReadOnly);
        }
        if perm == Access::ReadExecute {
            paging::sync_user_code(dst as u64);
        }
        if !self
            .tables
            .descriptor(&m.frames, va)
            .is_ok_and(|installed| paging::matches(installed, desc))
        {
            Self::release_page(&self.tables, m, va);
            return Err(Error::Verification);
        }
        Ok(())
    }

    pub fn new(
        m: &mut Memory,
        image: &'static [u8],
        config: &[u8],
        private_ro: Option<&[u8]>,
    ) -> Result<Self> {
        if image.is_empty() {
            return Err(Error::Geometry);
        }
        let elf = if image.starts_with(b"\x7fELF") {
            Some(Elf::parse(image, code_base(image))?)
        } else {
            None
        };
        if elf.is_some() && private_ro.is_some() {
            return Err(Error::Geometry);
        }
        Self::load(m, image, config, private_ro, elf, elf.map(Layout::Embedded))
    }

    /// Profil d'image installée : uniquement ELF64 statique, table et ensemble
    /// des pages en mémoire bornés avant la première allocation.
    pub(crate) fn installed(m: &mut Memory, sealed: &SealedImage, config: &[u8]) -> Result<Self> {
        let image = sealed.bytes();
        const MAX_PAGES: u64 = (sealed::MAX_IMAGE_BYTES as u64) / PAGE;
        if config.len() > PAGE as usize || image.len() > (MAX_PAGES * PAGE) as usize || image.len() < 64 ||
            u16::from_le_bytes([image[56], image[57]]) as usize > PAGE as usize / 56 {
            return Err(Error::Geometry);
        }
        let elf = Elf::parse(image, code_base(image))?;
        let pages = elf.segments().try_fold((ELF_TOP - elf.stack) / PAGE + 1, |count, segment| {
            count.checked_add((segment.end.next_multiple_of(PAGE) - (segment.start & !(PAGE - 1))) / PAGE)
        });
        if pages.is_none_or(|total| total > MAX_PAGES) {
            return Err(Error::Geometry);
        }
        let layout = Layout::installed(m, elf)?;
        Self::load(m, image, config, None, Some(elf), Some(layout))
    }

    fn load(m: &mut Memory, image: &[u8], config: &[u8], private_ro: Option<&[u8]>,
            elf: Option<Elf<'_>>, layout: Option<Layout>) -> Result<Self> {
        let tables = match AddressSpace::user(&mut m.frames, &m.space) {
            Ok(tables) => tables,
            Err(error) => {
                if let Some(layout) = layout { layout.release(m); }
                return Err(error);
            }
        };
        let mut s = Self {
            tables,
            mapped: [0; 4],
            len: 0,
            elf: layout,
            loaded: 0,
            stack_extra: 0,
            heap_pages: 0,
            heap_base: HEAP + aslr::pages(aslr::HEAP_SPAN),
            stack_slide: 0,
            main_stack: false,
            main_tls: 0,
            thread_stacks: [0; MAX_SECONDARY_THREADS],
            thread_pages: [0; MAX_SECONDARY_THREADS],
            #[cfg(pile_usb)]
            partagees: (PARTAGE + aslr::pages(aslr::PARTAGE_SPAN), 0),
        };
        let result = (|| {
            if let Some(e) = elf {
                s.stack_slide = aslr::stack_slide(e);
                for seg in e.segments() {
                    let file_end = seg.start + seg.filesz as u64;
                    for va in seg.pages() {
                        let lo = va.max(seg.start);
                        let size = (va + PAGE).min(file_end).saturating_sub(lo) as usize;
                        let offset = seg.offset + ((lo - seg.start) as usize).min(seg.filesz);
                        s.map(
                            m,
                            va,
                            seg.access,
                            (lo - va) as usize,
                            &image[offset..offset + size],
                        )?;
                        s.loaded += 1;
                    }
                }
                // Relocations RELATIVE (ET_DYN) : écrites dans les pages
                // inscriptibles déjà chargées, avant la première instruction.
                for r in e.relocations(image)? {
                    if !s.copy_to_user(m, r.at, &r.value.to_le_bytes()) {
                        return Err(Error::Verification);
                    }
                }
                for va in (e.stack - s.stack_slide..ELF_TOP - s.stack_slide - PAGE).step_by(PAGE as usize) {
                    s.map(m, va, Access::ReadWrite, 0, &[])?;
                    s.stack_extra += 1;
                }
            } else {
                s.add(m, CODE, Access::ReadExecute, image)?;
            }
            s.add(m, DATA, Access::ReadWrite, config)?;
            s.add(m, s.stack_top() - PAGE, Access::ReadWrite, &[])?;
            s.main_stack = true;
            if let Some(payload) = private_ro {
                s.add(m, PRIVATE, Access::ReadOnly, payload)?;
            }
            for guard in [s.stack_bottom() - PAGE, s.stack_top()] {
                if s.tables.descriptor(&m.frames, guard) != Err(Error::Missing) {
                    return Err(Error::Verification);
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            s.release(m);
            return Err(e);
        }
        Ok(s)
    }

    /// Le port 4D compare la vue CPU privée avant de rendre le processus exécutable.
    #[cfg(gestionnaire_dynamique)]
    pub(crate) fn verifier_image_chargee(&self,m:&mut Memory,objet:&SealedImage)->Result<(usize,usize)> {
        let bytes=objet.bytes();
        // Même base que le chargement : l'image attendue est le fichier relogé.
        let base=self.elf_view().map_or(0,|e|e.base);
        let elf=Elf::parse(bytes,base)?;
        let mut tampon=[0u8;256];
        let mut attendu=[0u8;256];
        let mut fichier=0;
        let mut zeros=0;
        for seg in elf.segments(){
            let mut at=0;
            let taille=(seg.end-seg.start) as usize;
            while at<taille {
                let n=(taille-at).min(tampon.len());
                let src=seg.filesz.saturating_sub(at).min(n);
                let debut=seg.start+at as u64;
                attendu[..src].copy_from_slice(&bytes[seg.offset+at..seg.offset+at+src]);
                attendu[src..n].fill(0);
                for r in elf.relocations(bytes)? {
                    for (i,octet) in r.value.to_le_bytes().into_iter().enumerate() {
                        let va=r.at+i as u64;
                        if (debut..debut+n as u64).contains(&va) {attendu[(va-debut) as usize]=octet;}
                    }
                }
                if !self.copy_from_user(m,debut,&mut tampon[..n]) || tampon[..n]!=attendu[..n]
                    {return Err(Error::Verification)}
                at+=n; fichier+=src; zeros+=n-src;
            }
        }
        Ok((fichier,zeros))
    }

    pub(crate) fn installed_header_frames(&self) -> usize {
        usize::from(matches!(self.elf, Some(Layout::Installed { .. })))
    }
    pub(crate) fn page_counts(&self) -> (usize, usize) {
        let tls_pages =
            usize::from(self.main_tls != 0) + self.thread_pages.iter().filter(|&&n| n != 0).count();
        let secondary_stacks: usize = self.thread_pages.iter().map(|&n| usize::from(n)).sum();
        (
            self.len - usize::from(self.main_stack) + self.loaded + self.heap_pages + tls_pages,
            usize::from(self.main_stack) + self.stack_extra + secondary_stacks,
        )
    }

    fn elf_view(&self) -> Option<Elf<'_>> {
        self.elf.as_ref().map(Layout::view)
    }

    pub fn entry(&self) -> u64 {
        self.elf_view().map_or(CODE, |e| e.entry)
    }
    pub fn stack_top(&self) -> u64 {
        if self.elf.is_some() { ELF_TOP - self.stack_slide } else { TOP }
    }
    pub fn stack_bottom(&self) -> u64 {
        self.elf_view().map_or(STACK, |e| e.stack - self.stack_slide)
    }
    pub fn executable(&self, pc: u64) -> bool {
        if cfg!(target_arch = "aarch64") && pc % 4 != 0 {
            return false;
        }
        self.elf_view().map_or_else(
            || (CODE..CODE + PAGE).contains(&pc),
            |e| {
                e.segments()
                    .any(|s| s.access == Access::ReadExecute && (s.start..s.end).contains(&pc))
            },
        )
    }
    fn owns(&self, page: u64) -> bool {
        self.mapped[..self.len].contains(&page)
            || (self.main_stack && (self.stack_bottom()..self.stack_top() - PAGE).contains(&page))
            || (self.heap_base..self.heap_end()).contains(&page)
            || self.elf_view().is_some_and(|e| {
                e.segments()
                    .any(|s| (s.start & !(PAGE - 1)) <= page && page < s.end)
            })
            || self.owns_thread_page(page)
    }
    fn heap_end(&self) -> u64 {
        self.heap_base + self.heap_pages as u64 * PAGE
    }
    /// Comparaison de l'ancienne borne et déplacement atomique en pages.
    pub fn resize_heap(&mut self, m: &mut Memory, expected: u64, end: u64) -> Result<u64> {
        let old = self.heap_end();
        if expected == 0 && end == 0 {
            return Ok(old);
        }
        if expected != old || !(self.heap_base..=(1 << 47)).contains(&end) || end % PAGE != 0 {
            return Err(Error::Geometry);
        }
        if end > old {
            if (end - old) / PAGE > m.frames.available {
                return Err(Error::Exhausted);
            }
            for va in (old..end).step_by(PAGE as usize) {
                if let Err(e) = self.map(m, va, Access::ReadWrite, 0, &[]) {
                    for mapped in (old..va).step_by(PAGE as usize) {
                        Self::release_page(&self.tables, m, mapped)
                    }
                    return Err(e);
                }
            }
        } else {
            for va in (end..old).step_by(PAGE as usize) {
                Self::release_page(&self.tables, m, va)
            }
        }
        self.heap_pages = ((end - self.heap_base) / PAGE) as usize;
        Ok(end)
    }
    fn frame_for(&self, m: &Memory, va: u64, write: bool) -> Option<u64> {
        let page = va & !(PAGE - 1);
        if !self.owns(page) {
            return None;
        }
        let desc = self.tables.descriptor(&m.frames, page).ok()?;
        let frame = desc & PHYS_MASK;
        if !m.frames.managed(frame) {
            return None;
        }
        let attr = paging::cache(desc, 3);
        let allows = |access| paging::matches(desc, paging::user_leaf(frame, access, attr));
        if allows(Access::ReadWrite)
            || (!write && (allows(Access::ReadOnly) || allows(Access::ReadExecute)))
        {
            Some(frame)
        } else {
            None
        }
    }

    // Résoudre toute la plage AVANT le premier accès. Au plus deux pages,
    // sous le même emprunt exclusif de Memory que la copie. Aucun pointeur
    // traduit ne sort du verrou ; un retrait de mapping ne peut s’intercaler.
    fn segments(
        &self,
        m: &Memory,
        va: u64,
        len: usize,
        write: bool,
    ) -> Option<[(*mut u8, usize); 2]> {
        if len == 0 || len > PAGE as usize || va.checked_add(len as u64)? > (1 << 47) {
            return None;
        }
        let mut parts = [(core::ptr::null_mut(), 0); 2];
        let mut done = 0;
        for part in &mut parts {
            if done == len {
                break;
            }
            let addr = va + done as u64;
            let offset = (addr % PAGE) as usize;
            let count = (PAGE as usize - offset).min(len - done);
            *part = (
                m.frames
                    .direct(self.frame_for(m, addr, write)?)
                    .cast::<u8>()
                    .wrapping_add(offset),
                count,
            );
            done += count;
        }
        Some(parts)
    }

    pub(crate) fn copy_from_user(&self, m: &mut Memory, va: u64, out: &mut [u8]) -> bool {
        let Some(parts) = self.segments(m, va, out.len(), false) else {
            return false;
        };
        let mut offset = 0;
        for (ptr, n) in parts.into_iter().filter(|p| p.1 != 0) {
            // Sûreté : cadre RAM privé validé, alias HHDM lisible, plage
            // destination noyau disjointe et bornée, verrou conservé.
            unsafe { paging::copy_user_bytes(ptr, out.as_mut_ptr().add(offset), n) };
            offset += n;
            #[cfg(feature = "ethernet-2b-course")]
            crate::sched::process::ipc::course::segment(false, va, out.len(), offset);
        }
        true
    }

    pub(crate) fn copy_to_user(&self, m: &mut Memory, va: u64, input: &[u8]) -> bool {
        let Some(parts) = self.segments(m, va, input.len(), true) else {
            return false;
        };
        let mut offset = 0;
        for (ptr, n) in parts.into_iter().filter(|p| p.1 != 0) {
            // Sûreté : mêmes bornes, accès RW vérifié sur chaque feuille avant
            // la première écriture. Les cadres restent possédés jusqu’au retour.
            unsafe { paging::copy_user_bytes(input.as_ptr().add(offset), ptr, n) };
            offset += n;
            #[cfg(feature = "ethernet-2b-course")]
            crate::sched::process::ipc::course::segment(true, va, input.len(), offset);
        }
        true
    }

    pub(crate) fn writable(&self, m: &Memory, va: u64, len: usize) -> bool {
        self.segments(m, va, len, true).is_some()
    }
    // Accès borné par le cadre privé. Aucun pointeur fourni par un programme
    // n’est déréférencé par le noyau.
    fn word(&self, m: &Memory, index: usize) -> *mut u64 {
        assert!(index < PAGE as usize / size_of::<u64>());
        let frame = self
            .tables
            .descriptor(&m.frames, DATA)
            .expect("page privée")
            & PHYS_MASK;
        m.frames.direct(frame).wrapping_add(index)
    }

    pub fn read_data(&self, m: &Memory, index: usize) -> u64 {
        // Mot de la sonde partagé avec les accès 64 bits alignés en assembleur utilisateur.
        unsafe {
            core::sync::atomic::AtomicU64::from_ptr(self.word(m, index))
                .load(core::sync::atomic::Ordering::Acquire)
        }
    }
    pub fn write_data(&self, m: &Memory, index: usize, value: u64) {
        // La racine est retenue pendant la publication du signal de fin à la sonde.
        unsafe {
            core::sync::atomic::AtomicU64::from_ptr(self.word(m, index))
                .store(value, core::sync::atomic::Ordering::Release)
        };
    }

    fn release_page(tables: &AddressSpace, m: &mut Memory, va: u64) {
        let frame = tables.remove(&mut m.frames, va).expect("mapping privé");
        let alias = m
            .space
            .direct_alias(&m.frames, frame)
            .expect("alias du cadre");
        alias.protect(&mut m.frames, Access::ReadWrite);
        #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
        if let Some(pin) = m.witness_pin.as_mut().filter(|p| p.frame == frame) {
            pin.detached = true;
            return;
        }
        m.frames.release(frame);
    }

    pub(crate) fn add_second_data(&mut self, m: &mut Memory) -> Result<()> {
        self.add(m, DATA + PAGE, Access::ReadWrite, &[])
    }
    pub(crate) fn remove_second_data(&mut self, m: &mut Memory) {
        assert_eq!(self.mapped[self.len - 1], DATA + PAGE);
        self.len -= 1;
        Self::release_page(&self.tables, m, DATA + PAGE);
    }

    /// Deux pages RW adjacentes, puis deuxième page retirée. Vérifie les
    /// octets des deux côtés et l’absence d’écriture partielle après retrait.
    pub(crate) fn test_copy(&mut self, m: &mut Memory) {
        let next = DATA + PAGE;
        self.add_second_data(m).unwrap();
        let addr = next - 3;
        let original = [1, 2, 3, 4, 5, 6];
        assert!(self.copy_to_user(m, addr, &original));
        let mut buf = [0u8; 6];
        assert!(self.copy_from_user(m, addr, &mut buf));
        assert_eq!(buf, original);
        self.remove_second_data(m);
        assert!(!self.copy_to_user(m, addr, &[9; 6]));
        assert!(self.copy_from_user(m, addr, &mut buf[..3]));
        assert_eq!(buf, original);
        buf.fill(0);
        assert!(!self.copy_from_user(m, addr, &mut buf));
        assert_eq!(buf, [0; 6]);
    }

    /// Sonde de révocation : le thread est bloqué dans wait. DATA n’est pas
    /// utilisée comme pile ni comme code. Le prochain copyout doit échouer.
    pub(crate) fn revoke_demo_data(&mut self, m: &mut Memory) {
        let index = self.mapped[..self.len]
            .iter()
            .position(|&va| va == DATA)
            .unwrap();
        Self::release_page(&self.tables, m, DATA);
        self.len -= 1;
        self.mapped[index] = self.mapped[self.len];
    }

    pub(crate) fn remap_demo_data(&mut self, m: &mut Memory) {
        self.add(m, DATA, Access::ReadWrite, &[]).unwrap();
    }

    /// Espace inactif, dernier thread commuté. Seules les branches basses sont possédées.
    pub fn release(mut self, m: &mut Memory) {
        #[cfg(feature = "materiel-lab")]
        if m.lab_mapping
            .active
            .is_some_and(|lease| lease.root == self.tables.root)
        {
            let epoch = m.lab_mapping.last_epoch;
            if self.revoke_lab_mmio(m, epoch).is_err() {
                // Aucune racine de remplacement ne doit pouvoir hériter de ce bail.
                // L'espace entier reste en quarantaine avec ses cadres, y compris sa racine.
                log(format_args!(
                    "MMIO quarantaine racine={:#x} epoque={epoch}",
                    self.tables.root
                ));
                return;
            }
        }
        #[cfg(pile_usb)]
        for n in 0..self.partagees.1 {
            // La feuille seule : le courtier rendra le cadre.
            self.tables.remove(&mut m.frames, self.partagees.0 + n as u64 * PAGE).expect("page partagée absente");
        }
        self.release_threads(m);
        if let Some(e) = self.elf_view() {
            for va in e.segments().flat_map(|s| s.pages()).take(self.loaded) {
                Self::release_page(&self.tables, m, va)
            }
            for i in 0..self.stack_extra {
                Self::release_page(&self.tables, m, e.stack - self.stack_slide + i as u64 * PAGE)
            }
        }
        for va in (self.heap_base..self.heap_end()).step_by(PAGE as usize) {
            Self::release_page(&self.tables, m, va)
        }
        for va in self.mapped[..self.len].iter().copied().rev() {
            Self::release_page(&self.tables, m, va);
        }
        assert!(m.frames.empty_prefix(
            self.tables.root,
            if paging::SHARED_UPPER { 256 } else { 512 }
        ));
        m.frames.release_table(self.tables.root);
        if self.tables.ombre != 0 {
            assert!(m.frames.empty_prefix(self.tables.ombre, 256));
            m.frames.release_table(self.tables.ombre);
        }
        if let Some(layout) = self.elf { layout.release(m); }
    }
}

/// Les images mutées restent des octets du banc. Le parseur doit les rejeter avant tout mapping.
/// Un programme relogeable (ET_DYN) est vérifié à une base tirée comme pour un vrai chargement.
pub(crate) fn check_elf_headers(image: &[u8]) {
    let base = code_base(image);
    assert!(Elf::parse(image, base).is_ok());
    // Un type d'image ne passe jamais pour l'autre.
    assert!(Elf::parse(image, if base == 0 { PAGE } else { 0 }).is_err());
    let table = u64::from_le_bytes(image[32..40].try_into().unwrap()) as usize;
    let count = usize::from(u16::from_le_bytes([image[56], image[57]]));
    // PHDR peut précéder les segments chargés : seuls ceux-ci sont mutés.
    let mut loads = (0..count).map(|i| table + i * 56).filter(|&h| image[h..h + 4] == [1, 0, 0, 0]);
    let (ph, second) = (loads.next().unwrap(), loads.next().unwrap());
    let va = u64::from_le_bytes(image[ph + 16..ph + 24].try_into().unwrap());
    let mut trial = image.to_vec();
    for (offset, value) in [
        (32, u64::MAX),
        (24, 0),
        (24, HEAP),
        (ph + 8, u64::MAX),
        (ph + 16, u64::MAX - 1),
        (ph + 16, 0xffff_8000_0000_0000),
        (ph + 16, DATA.wrapping_sub(base)),
        (ph + 32, u64::MAX),
        (ph + 48, 3),
        (second + 16, va),
        (ph + 8, 1),
    ] {
        trial[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        assert!(Elf::parse(&trial, base).is_err(), "en-tête accepté : octet {offset}, valeur {value:#x}");
        trial[offset..offset + 8].copy_from_slice(&image[offset..offset + 8]);
    }
    trial[ph + 4..ph + 8].copy_from_slice(&7u32.to_le_bytes());
    assert!(Elf::parse(&trial, base).is_err());
    assert!(Elf::parse(&image[..63], base).is_err());
    assert!(Elf::parse(&image[..table + count * 56 - 1], base).is_err());
}
