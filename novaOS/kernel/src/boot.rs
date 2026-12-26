use limine::{
    BaseRevision,
    framebuffer::Framebuffer,
    memory_map::Entry,
    paging::Mode,
    request::{
        ExecutableAddressRequest, ExecutableCmdlineRequest, FramebufferRequest, HhdmRequest,
        MemoryMapRequest, PagingModeRequest, RequestsEndMarker, RequestsStartMarker,
    },
};

// Sûreté : le script de liaison place ce marqueur avant toutes les requêtes.
#[unsafe(link_section = ".limine_requests_start")]
#[used]
static START: RequestsStartMarker = RequestsStartMarker::new();

// Sûreté : section alignée et inscriptible pendant le passage de relais par Limine.
#[unsafe(link_section = ".limine_requests")]
#[used]
static BASE: BaseRevision = BaseRevision::with_revision(3);

// Sûreté : cette requête de durée de vie statique réside entre les marqueurs.
#[unsafe(link_section = ".limine_requests")]
#[used]
static FRAMEBUFFER: FramebufferRequest = FramebufferRequest::new();

// Sûreté : le script de liaison place ce marqueur après la dernière requête.
#[unsafe(link_section = ".limine_requests_end")]
#[used]
static END: RequestsEndMarker = RequestsEndMarker::new();

fn framebuffer() -> Result<Framebuffer<'static>, &'static str> {
    if !BASE.is_supported() {
        return Err("Erreur : révision du protocole Limine incompatible.");
    }
    FRAMEBUFFER
        .get_response()
        .and_then(|response| response.framebuffers().next())
        .ok_or("Erreur : aucun framebuffer transmis par Limine.")
}

macro_rules! request {
    ($name:ident: $ty:ty = $value:expr) => {
        // Sûreté : le script de liaison conserve ces requêtes statiques, alignées
        // et inscriptibles par Limine jusqu’au passage de relais au noyau.
        #[unsafe(link_section = ".limine_requests")]
        #[used]
        static $name: $ty = $value;
    };
}

// Limine 10.8.5 désactive les remappeurs x86 avant le saut si cette requête
// manque. La crate 0.5 ne déclare pas encore ce type. Le dernier mot est la
// réponse écrite par le chargeur. Son acquittement ne prouve pas l'isolation.
#[cfg(all(target_arch = "x86_64", any(feature = "live-logs-6c", feature = "input-6d-xhci", feature = "live-admission-a8", feature = "retrait-efi-ram", feature = "dynabook-remise", garde_dma)))]
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".limine_requests")]
static mut NOVA6C_KEEP_IOMMU: [u64; 6] = [
    0xc7b1dd30df4c8b88, 0x0a82e883a194f07b,
    0x8ebaabe51f490179, 0x2aa86a59ffb4ab0f, 0, 0,
];

request!(RSDP: limine::request::RsdpRequest = limine::request::RsdpRequest::new());
#[cfg(target_arch = "aarch64")]
request!(DTB: limine::request::DeviceTreeBlobRequest = limine::request::DeviceTreeBlobRequest::new());

#[cfg(target_arch = "aarch64")]
request!(EFI_TYPE: limine::request::FirmwareTypeRequest = limine::request::FirmwareTypeRequest::new());
#[cfg(target_arch = "aarch64")]
request!(EFI_SYSTEM: limine::request::EfiSystemTableRequest = limine::request::EfiSystemTableRequest::new());
#[cfg(any(
    target_arch = "aarch64",
    all(
        target_arch = "x86_64",
        any(feature = "live-admission-a8", feature = "ethernet-oem-amont-ram")
    )
))]
request!(EFI_MAP: limine::request::EfiMemoryMapRequest = limine::request::EfiMemoryMapRequest::new());

#[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
pub(crate) fn amont_vivant() -> bool {
    !RETIRED.load(core::sync::atomic::Ordering::Acquire)
        && BASE.is_supported()
        && BASE.loaded_revision() == Some(3)
}

// get_response() de limine 0.5.0 crée une référence dès qu'il voit un
// pointeur non nul. L'importeur doit d'abord contrôler les cadres concernés.
#[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
pub(crate) fn adresse_reponse_efi_amont() -> Option<u64> {
    use core::mem::{align_of, offset_of, size_of};
    use limine::{request::EfiMemoryMapRequest, response::EfiMemoryMapResponse};

    // Requête repr(C) verrouillée. Le dernier champ est transparent sur
    // UnsafeCell<Option<NonNull<T>>>. Aucun second objet de requête émis.
    #[repr(C)]
    struct Disposition {
        id: [u64; 4],
        revision: u64,
        reponse: *const EfiMemoryMapResponse,
    }
    const POSITION: usize = offset_of!(Disposition, reponse);
    const _: () = {
        assert!(POSITION == 40);
        assert!(size_of::<Disposition>() == size_of::<EfiMemoryMapRequest>());
        assert!(align_of::<Disposition>() == align_of::<EfiMemoryMapRequest>());
        assert!(size_of::<EfiMemoryMapRequest>() - POSITION == 8);
        assert!(size_of::<Option<core::ptr::NonNull<EfiMemoryMapResponse>>>() == 8);
        assert!(size_of::<EfiMemoryMapResponse>() == 40);
        assert!(align_of::<EfiMemoryMapResponse>() == 8);
    };
    if !amont_vivant() || EFI_MAP.revision() != 0 {
        return None;
    }
    let slot = (&raw const EFI_MAP)
        .cast::<u8>()
        .wrapping_add(POSITION)
        .cast::<*const EfiMemoryMapResponse>();
    if !slot.is_aligned() {
        return None;
    }
    // Sûreté : seul le champ aligné de la requête statique du noyau est
    // lu, avant restitution du chargeur. Aucune lecture à l'adresse reçue.
    let reponse = unsafe { slot.read_volatile() };
    (!reponse.is_null()).then_some(reponse.addr() as u64)
}

#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
pub(crate) fn carte_mmio_a8() -> Result<(alloc::vec::Vec<u8>, usize), &'static str> {
    let info = memory()?;
    let map = EFI_MAP.get_response().ok_or("carte EFI absente")?;
    let size = usize::try_from(map.memmap_size()).map_err(|_| "taille carte EFI")?;
    let stride = usize::try_from(map.desc_size()).map_err(|_| "taille carte EFI")?;
    if BASE.loaded_revision() != Some(3) || map.desc_version() != 1 ||
        !(40..=256).contains(&stride) || !(stride..=64 * 1024).contains(&size)
        || stride % 8 != 0 || size % stride != 0 { return Err("format carte EFI"); }
    let pa = (map.memmap() as u64).checked_sub(info.offset).ok_or("adresse carte EFI")?;
    let mut copy = alloc::vec::Vec::new();
    copy.try_reserve_exact(size).map_err(|_| "taille carte EFI")?;
    copy.resize(size, 0);
    crate::memory::firmware::copier_remise(pa, &mut copy).then_some((copy, stride)).ok_or("provenance carte EFI Limine")
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn efi_tables() -> Option<(u64, &'static limine::response::EfiMemoryMapResponse)> {
    assert!(!RETIRED.load(core::sync::atomic::Ordering::Acquire));
    if BASE.loaded_revision() != Some(3)
        || EFI_TYPE.get_response()?.firmware_type() != limine::firmware_type::FirmwareType::UEFI_64
    {
        return None;
    }
    // Révision 3 : table système physique, copie de la carte EFI dans le HHDM du chargeur.
    Some((
        EFI_SYSTEM.get_response()?.address() as u64,
        EFI_MAP.get_response()?,
    ))
}

pub(crate) fn rsdp_physical() -> Option<u64> {
    assert!(!RETIRED.load(core::sync::atomic::Ordering::Acquire));
    // Limine ne rend une adresse physique pour cette requête qu’en révision de base 3.
    (BASE.loaded_revision() == Some(3))
        .then(|| RSDP.get_response())?
        .map(|r| r.address() as u64)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn device_tree_address() -> Option<usize> {
    assert!(!RETIRED.load(core::sync::atomic::Ordering::Acquire));
    DTB.get_response().map(|r| r.dtb_ptr() as usize)
}

request!(MAP: MemoryMapRequest = MemoryMapRequest::new());
request!(HHDM: HhdmRequest = HhdmRequest::new());
request!(IMAGE: ExecutableAddressRequest = ExecutableAddressRequest::new());
request!(MODE: PagingModeRequest = PagingModeRequest::new().with_max_mode(Mode::FOUR_LEVEL));
#[cfg(all(target_arch = "x86_64", any(feature = "live-smp-6b", feature = "vtd-natif-q35")))]
request!(MP: limine::request::MpRequest = limine::request::MpRequest::new().with_flags(limine::mp::RequestFlags::X2APIC));
#[cfg(not(all(target_arch = "x86_64", any(feature = "live-smp-6b", feature = "vtd-natif-q35"))))]
#[cfg(not(feature = "dynabook-remise"))]
request!(MP: limine::request::MpRequest = limine::request::MpRequest::new());
pub(crate) fn processors() -> Option<&'static limine::response::MpResponse> {
    assert!(!RETIRED.load(core::sync::atomic::Ordering::Acquire));
    #[cfg(not(feature = "dynabook-remise"))]
    { MP.get_response() }
    #[cfg(feature = "dynabook-remise")]
    { None }
}

#[cfg(pile_usb)]
request!(FICHIER: limine::request::ExecutableFileRequest = limine::request::ExecutableFileRequest::new());
/// Identité GPT du disque d'où vient ce noyau, telle qu'inscrite sur le disque.
/// À lire avant de rendre la mémoire du chargeur. Absente d'un CD.
#[cfg(pile_usb)]
pub(crate) fn disque_de_demarrage() -> Option<[u8; 16]> {
    let u = FICHIER.get_response()?.file().gpt_disk_id()?;
    let mut o = [0; 16];
    o[..4].copy_from_slice(&u.a.to_le_bytes());
    o[4..6].copy_from_slice(&u.b.to_le_bytes());
    o[6..8].copy_from_slice(&u.c.to_le_bytes());
    o[8..].copy_from_slice(&u.d);
    Some(o)
}

request!(CMDLINE: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new());

pub struct MemoryInfo {
    pub entries: &'static [&'static Entry],
    pub offset: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

#[cfg(all(target_arch = "x86_64", any(feature = "live-video-6a", feature = "etapes-ecran")))]
pub(crate) fn surface_live(heritee: bool) -> Option<crate::hardware::framebuffer::Screen> {
    use limine::memory_map::EntryType;
    if RETIRED.load(core::sync::atomic::Ordering::Acquire) || BASE.loaded_revision() != Some(3) {
        return None;
    }
    let fb = framebuffer().ok()?;
    let s = crate::hardware::framebuffer::Screen::from_limine(&fb).ok()?;
    let (base, bytes) = s.span();
    let offset = HHDM.get_response()?.offset();
    let pa = (base as u64).checked_sub(offset)?;
    let fin = pa.checked_add(bytes as u64)?;
    let map = MAP.get_response()?.entries();
    if offset < 0xffff800000000000 || base % 4096 != 0
        || (!cfg!(feature="live-admission-a8") && bytes > 128 * 1024 * 1024)
        || map.len() > 4096
    {
        return None;
    }
    let mut couvert = false;
    for e in map {
        let end = e.base.checked_add(e.length)?;
        if e.base < fin && pa < end {
            if couvert || e.entry_type != EntryType::FRAMEBUFFER || e.base > pa || end < fin {
                return None;
            }
            couvert = true;
        }
    }
    if !couvert {
        return None;
    }
    if heritee {
        // Ce parcours lit seulement la carte et le HHDM. L'image peut manquer au relais.
        let info = MemoryInfo { entries: map, offset, physical_base: 0, virtual_base: 0 };
        crate::memory::surface_heritee(info, base as u64, pa, bytes)?;
    }
    Some(s)
}

pub fn memory() -> Result<MemoryInfo, &'static str> {
    if RETIRED.load(core::sync::atomic::Ordering::Acquire) {
        return Err("Chargeur déjà libéré.");
    }
    if !BASE.is_supported()
        || !MODE
            .get_response()
            .is_some_and(|r| r.mode() == Mode::FOUR_LEVEL)
    {
        return Err("Pagination Limine incompatible.");
    }
    let image = IMAGE.get_response().ok_or("Adresse du noyau absente.")?;
    Ok(MemoryInfo {
        entries: MAP
            .get_response()
            .ok_or("Carte mémoire absente.")?
            .entries(),
        offset: HHDM.get_response().ok_or("HHDM absent.")?.offset(),
        physical_base: image.physical_base(),
        virtual_base: image.virtual_base(),
    })
}

fn ligne_amorcage() -> &'static [u8] {
    assert!(!RETIRED.load(core::sync::atomic::Ordering::Acquire));
    CMDLINE
        .get_response()
        .map_or(&[], |r| r.cmdline().to_bytes())
}

#[cfg(all(target_arch = "x86_64", feature = "collecte-pci"))]
pub(crate) fn sans_collecte() -> bool {
    let l = ligne_amorcage();
    l == b"smp-test sans-qr"
        || (cfg!(feature = "releve-i219")
            && (l == b"smp-test sans-qr garde-ecran-exempte" || l == b"smp-test sans-qr garde-apres-sortie"
                || l == b"smp-test sans-qr garde-cartes-coupees"))
}

#[cfg(all(target_arch = "x86_64", feature = "collecte-pci"))]
pub(crate) fn qr_brut() -> bool {
    ligne_amorcage() == b"smp-test qr-brut"
}

pub fn scenario() -> &'static [u8] {
    #[cfg(all(target_arch = "x86_64", feature = "collecte-pci"))]
    if sans_collecte() || qr_brut() {
        return b"smp-test";
    }
    ligne_amorcage()
}

static RETIRED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Dernière lecture des réponses Limine. La géométrie vidéo est possédée par
/// Screen ; seuls les pixels du framebuffer dédié restent utilisés.
pub(crate) fn handoff() -> (
    alloc::vec::Vec<u8>,
    Result<crate::hardware::framebuffer::Screen, &'static str>,
) {
    let args = scenario().to_vec();
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    let screen = surface_live(false).ok_or("Surface Live indisponible.");
    #[cfg(not(all(target_arch = "x86_64", feature = "live-video-6a")))]
    let screen = framebuffer().and_then(|f| crate::hardware::framebuffer::Screen::from_limine(&f));
    RETIRED.store(true, core::sync::atomic::Ordering::Release);
    (args, screen)
}

#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
pub(crate) fn inventaire_a8() -> Option<alloc::vec::Vec<u8>> {
    #[used]
    #[unsafe(link_section = ".limine_requests")]
    static mut REQUETE: [u64; 6] = [
        0xc7b1dd30df4c8b88, 0x0a82e883a194f07b,
        0x5cb79cd754046d65, 0x82744d08107e721b, 0, 0,
    ];
    let info = memory().ok()?;
    // La réponse Limine est une adresse HHDM. Copier via le mappeur RO/NX de la HAL.
    let va = unsafe { core::ptr::read_volatile((&raw const REQUETE).cast::<u64>().add(5)) };
    let pa = va.checked_sub(info.offset)?;
    let mut hdr=[0u8; 84];
    if pa==0 || !crate::memory::firmware::copier_remise(pa,&mut hdr) {return None;}
    let n=if hdr.starts_with(b"NVPCIR02") {
        let n=u32::from_le_bytes(hdr[80..84].try_into().ok()?) as usize;
        (136..=crate::admission_a8::rapport::BUDGET).contains(&n).then_some(n)?
    } else {4096};
    let mut copie=alloc::vec::Vec::new();
    copie.try_reserve_exact(n).ok()?;
    copie.resize(n,0);
    (crate::memory::firmware::copier_remise(pa,&mut copie) && copie[..84]==hdr).then_some(copie)
}


#[cfg(all(target_arch = "x86_64", feature = "collecte-pci"))]
pub(crate) fn collecte_pci() -> Option<alloc::vec::Vec<u8>> {
    #[used]
    #[unsafe(link_section = ".limine_requests")]
    static mut REQUEST: [u64; 6] = [
        0xc7b1dd30df4c8b88, 0x0a82e883a194f07b,
        0x06cdd9c3d026ab7a, 0x9ab44f4174a8f930, 0, 0,
    ];
    let va = unsafe { core::ptr::read_volatile((&raw const REQUEST).cast::<u64>().add(5)) };
    let pa = va.checked_sub(memory().ok()?.offset)?;
    let mut hdr = [0;16];
    if pa==0 || !crate::memory::firmware::copier_remise(pa,&mut hdr) || &hdr[..8]!=b"NVPCID01" {
        return None;
    }
    let n=u32::from_le_bytes(hdr[8..12].try_into().ok()?) as usize;
    if !(16..=(1<<20)+16).contains(&n) { return None; }
    let mut data=alloc::vec::Vec::new();
    data.try_reserve_exact(n).ok()?;
    data.resize(n,0);
    (crate::memory::firmware::copier_remise(pa,&mut data) && data[..16]==hdr).then_some(data)
}


#[cfg(all(target_arch = "x86_64", feature = "novalogs-usb-natif"))]
pub(crate) fn origine_usb() -> Result<crate::admission_a8::usb::Origine, &'static str> {
    use crate::admission_a8::usb::{OCTETS_BAR, Origine, taille_remise};
    #[used]
    #[unsafe(link_section = ".limine_requests")]
    static mut REQUEST: [u64; 6] = [
        0xc7b1dd30df4c8b88, 0x0a82e883a194f07b,
        0x9b54b760e71fa025, 0xb473d20fc5378e69, 1, 0,
    ];
    let va = unsafe { core::ptr::read_volatile((&raw const REQUEST).cast::<u64>().add(5)) };
    let pa = va.checked_sub(memory()?.offset).filter(|p| *p != 0).ok_or("remise USB absente")?;
    let mut hdr = [0; OCTETS_BAR];
    if !crate::memory::firmware::copier_remise(pa,&mut hdr) { return Err("entete USB inaccessible"); }
    let taille = taille_remise(&hdr)?;
    let tampon = || -> Result<_, &'static str> {
        let mut v = alloc::vec::Vec::new();
        v.try_reserve_exact(taille).map_err(|_| "memoire remise USB")?;
        v.resize(taille,0);
        Ok(v)
    };
    let mut copie = tampon()?;
    let mut verification = tampon()?;
    if !crate::memory::firmware::copier_remise(pa, &mut copie)
        || !crate::memory::firmware::copier_remise(pa, &mut verification) || copie != verification || copie[..OCTETS_BAR] != hdr {
        return Err("remise USB instable ou inaccessible");
    }
    Origine::lire(&copie)
}

#[cfg(all(target_arch = "x86_64", any(feature = "retrait-efi-ram", feature = "dynabook-remise", feature = "garde-dma-pmr")))]
pub(crate) fn maintien_demande() -> bool {
    // Réponse Limine lue par le BSP avant restitution des pages du chargeur.
    unsafe { core::ptr::read_volatile(&raw const NOVA6C_KEEP_IOMMU[5]) != 0 }
}

/// Compte rendu du chargeur qui a armé les PMR avant ExitBootServices. Sans
/// réponse, le chargeur ignore la garde et rien ne prouve la protection.
#[cfg(garde_dma)]
pub(crate) fn remise_garde(rapport: &mut [u8]) -> bool {
    #[used]
    #[unsafe(link_section = ".limine_requests")]
    static mut REQUETE: [u64; 6] = [
        0xc7b1dd30df4c8b88, 0x0a82e883a194f07b,
        0x7d1f0c5a9be34e62, 0xd3a86b1475f2c09e,
        // Révision 1 : profil ordinaire, sans repère, sans pause ni refus.
        cfg!(garde_permanente) as u64, 0,
    ];
    let Ok(info) = memory() else { return false };
    // Sûreté : requête statique du noyau, écrite par Limine avant le saut.
    let va = unsafe { core::ptr::read_volatile((&raw const REQUETE).cast::<u64>().add(5)) };
    va.checked_sub(info.offset)
        .is_some_and(|pa| pa != 0 && crate::memory::firmware::copier_remise(pa, rapport))
}

// Le PE ne cède jamais la main. Aucun format de preuve positive n'existe
// dans ce lot. Ce contrôle en profondeur n'accorde aucun droit au BSP.
#[cfg(feature = "dynabook-remise")]
#[unsafe(no_mangle)]
#[inline(never)]
pub(crate) fn nova_dynabook_refus() -> &'static [u8] {
    if BASE.loaded_revision() != Some(3) || scenario() != b"dynabook-remise-v1" {
        b"Selection refusee"
    } else if !maintien_demande() {
        b"Keep IOMMU absent"
    } else {
        b"Transition non justifiee"
    }
}

/// Base de liaison de kernel/linker.ld. Le noyau est un exécutable PIE que
/// Limine reloge à une adresse aléatoire alignée sur 4 Kio dans les 2 Gio hauts.
pub const BASE_LIAISON: u64 = 0xffff_ffff_8000_0000;

/// KASLR obligatoire : refuse une image chargée à sa base de liaison, signe que
/// le chargeur n’a pas tiré de glissement (KASLR désactivé ou image non PIE).
/// Un tirage nul légitime a une probabilité d’environ 2⁻¹⁹ ; un redémarrage suffit.
pub fn exiger_kaslr(info: &MemoryInfo) {
    if info.virtual_base == BASE_LIAISON {
        panic!("KASLR inactif : image chargée à sa base de liaison. NovaOS refuse de démarrer");
    }
    if info.virtual_base < BASE_LIAISON || info.virtual_base % 4096 != 0 {
        panic!("KASLR : adresse de chargement hors de la plage admise");
    }
}
