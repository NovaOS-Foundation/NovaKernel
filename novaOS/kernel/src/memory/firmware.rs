//! Lectures temporaires du BSP avant lancement des AP et du premier processus.
//! L'adresse virtuelle n'est ni conservée ni communiquée à l'appelant.
use super::*;
const SCRATCH: u64 = IO_BASE + 0x0200_0000;

#[path = "firmware_pages.rs"]
mod firmware_pages;

fn page_authorized(m: &Memory, page: u64, accepts: impl Fn(EntryType) -> bool) -> bool {
    firmware_pages::authorized(
        page,
        PAGE,
        m.frames
            .regions()
            .map(|e| (e.base, e.length, accepts(e.entry_type))),
    )
}

fn read_page<T>(m: &mut Memory, page: u64, attr: u64, read: impl FnOnce(usize) -> T) -> Result<T> {
    if page > PHYS_MASK
        || page % PAGE != 0
        || crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire) != 1
    {
        return Err(Error::Geometry);
    }
    let leaf = paging::leaf(page, Access::ReadOnly, attr);
    m.space.insert(&mut m.frames, SCRATCH, leaf)?;
    paging::publish();
    paging::invalidate(SCRATCH);
    let value = read(SCRATCH as usize);
    if m.space.remove(&mut m.frames, SCRATCH)? != page {
        return Err(Error::Verification);
    }
    Ok(value)
}

/// Chaque page doit être couverte exclusivement par des entrées Limine admises.
fn copy_firmware(
    mut address: u64,
    mut out: &mut [u8],
    accepts: impl Fn(EntryType) -> bool,
) -> bool {
    while !out.is_empty() {
        let page = address & !(PAGE - 1);
        let offset = (address - page) as usize;
        let n = out.len().min(PAGE as usize - offset);
        if page > PHYS_MASK
            || crate::heap::with_pages(|m| {
                if !page_authorized(m, page, &accepts) {
                    return Err(Error::Reserved);
                }
                read_page(m, page, m.cache, |va| {
                    // Sûreté : la page firmware entière est autorisée et mappée RO/NX.
                    // La plage de destination privée ne recouvre pas le firmware.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            (va + offset) as *const u8,
                            out.as_mut_ptr(),
                            n,
                        )
                    }
                })
            })
            .is_err()
        {
            return false;
        }
        address += n as u64;
        out = &mut out[n..];
    }
    true
}

#[cfg(all(target_arch = "x86_64", feature = "retrait-efi-ram"))]
pub(crate) fn copier_nvs_banc(address: u64, out: &mut [u8]) -> bool {
    copy_firmware(address, out, |kind| kind == EntryType::ACPI_NVS)
}

pub(crate) fn copy_acpi(address: u64, out: &mut [u8]) -> bool {
    copy_firmware(address, out, |kind| {
        matches!(kind, EntryType::ACPI_RECLAIMABLE | EntryType::ACPI_NVS)
    })
}

/// Le lecteur a déjà vérifié la couverture EfiRuntimeServicesData/WB de la
/// carte EFI. La carte Limine (révision 3) doit aussi réserver ces cadres.
#[cfg(target_arch = "aarch64")]
pub(crate) fn copy_efi_runtime(address: u64, out: &mut [u8]) -> bool {
    copy_firmware(address, out, |kind| kind == EntryType::RESERVED)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn virt_config_dword(address: u64) -> Option<u32> {
    // Fenêtre du profil QEMU virt haut autorisé indépendamment des pointeurs MCFG.
    const ECAM: u64 = 0x0040_1000_0000;
    if !(ECAM..ECAM + (256 << 20)).contains(&address) || address & 3 != 0 {
        return None;
    }
    let page = address & !(PAGE - 1);
    let off = (address - page) as usize;
    crate::heap::with_pages(|m| {
        // Une fenêtre de configuration chevauchant RAM/firmware/framebuffer est refusée.
        for e in m.frames.regions() {
            let end = e.base.checked_add(e.length).ok_or(Error::Geometry)?;
            if e.base < page + PAGE && page < end && e.entry_type != EntryType::RESERVED {
                return Err(Error::Reserved);
            }
        }
        read_page(m, page, paging::device_cache()?, |va| {
            // Sûreté : dword aligné à l'intérieur d'une seule page ECAM Device RO.
            unsafe { ((va + off) as *const u32).read_volatile() }
        })
    })
    .ok()
}

/// Pointeur HHDM rendu par la requête DTB, valable uniquement avant le handoff.
/// Vérifier chaque page avant la copie, y compris si le DTB en couvre plusieurs.
#[cfg(target_arch = "aarch64")]
pub(crate) fn copy_loader_blob(address: usize, out: &mut [u8]) -> Result<()> {
    crate::heap::with_pages(|m| {
        let physical = (address as u64)
            .checked_sub(m.frames.info.offset)
            .ok_or(Error::Geometry)?;
        let end = physical
            .checked_add(out.len() as u64)
            .ok_or(Error::Geometry)?;
        if end > PHYS_MASK + PAGE || address.checked_add(out.len()).is_none() {
            return Err(Error::Geometry);
        }
        for page in ((physical & !(PAGE - 1))..end).step_by(PAGE as usize) {
            if !page_authorized(m, page, |kind| kind == EntryType::BOOTLOADER_RECLAIMABLE) {
                return Err(Error::Reserved);
            }
            m.space.direct_alias(&m.frames, page)?;
        }
        // Sûreté : les alias HHDM ont été vérifiés, les cadres du chargeur sont
        // encore réservés ; le tampon appartient au tas privé du noyau.
        unsafe {
            core::ptr::copy_nonoverlapping(address as *const u8, out.as_mut_ptr(), out.len())
        };
        Ok(())
    })
}

/// Sur le banc fixe uniquement, MCFG et DRHD ont une adresse attestée par la
/// machine. Limine peut aussi décrire cette page entière comme réservée.
#[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
pub(crate) fn page_reservee_q35(page: u64) -> bool {
    crate::heap::with_pages(|m| {
        if page_authorized(m, page, |t| t == EntryType::RESERVED) { Ok(()) }
        else { Err(Error::Reserved) }
    }).is_ok()
}

/// Le laboratoire exige une aperture MMIO hors de toutes les régions de mémoire
/// déclarées par Limine, y compris les entrées RESERVED et les réservations UEFI.
#[cfg(feature = "materiel-lab")]
pub(crate) fn unlisted_extent(base: u64, bytes: u64) -> bool {
    let Some(end) = base.checked_add(bytes) else {
        return false;
    };
    if bytes == 0 || end > PHYS_MASK + PAGE {
        return false;
    }
    crate::heap::with_pages(|m| {
        for region in m.frames.regions() {
            let limit = region
                .base
                .checked_add(region.length)
                .ok_or(Error::Geometry)?;
            if region.length != 0 && base < limit && region.base < end {
                return Err(Error::Reserved);
            }
        }
        Ok(())
    })
    .is_ok()
}

#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
pub(crate) fn copier_remise(pa: u64, out: &mut [u8]) -> bool {
    pa.checked_add(out.len() as u64).is_some()
        && copy_firmware(pa, out, |t| t == EntryType::BOOTLOADER_RECLAIMABLE)
}

#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
#[path="mmio_passif.rs"]
pub(crate) mod mmio;

// Registres VT-d du seul banc TCG, lus via une feuille UC temporaire.
// Refuser un recouvrement RAM. Les adresses de registre sont constantes.
#[cfg(all(target_arch = "x86_64", feature = "garde-efi-vtd"))]
fn lire_unite<T>(lire: impl FnOnce(usize) -> T) -> Option<T> {
    const V: u64 = 0xfed90000;
    crate::heap::with_pages(|m| {
        for e in m.frames.regions() {
            let fin = e.base.checked_add(e.length).ok_or(Error::Geometry)?;
            if e.base < V + PAGE && V < fin && e.entry_type != EntryType::RESERVED {
                return Err(Error::Reserved);
            }
        }
        read_page(m, V, paging::device_cache()?, lire)
    }).ok()
}

#[cfg(all(target_arch = "x86_64", feature = "voisin-pcie"))]
pub(crate) fn origine_voisin() -> Option<(u32,u32,u64,u64,u64)> {
    lire_unite(|va| {
        let r = |n: usize| unsafe { ((va + n) as *const u64).read_volatile() };
        let d = |n: usize| unsafe { ((va + n) as *const u32).read_volatile() };
        (d(0),d(0x1c),r(0x20),r(0xb8),r(8))
    })
}

#[cfg(all(target_arch = "x86_64", feature = "garde-efi-vtd"))]
pub(crate) fn registres_garde() -> Option<(u64, [u64; 7])> {
    lire_unite(|va| {
        let r = |n: usize| unsafe { ((va + n) as *const u64).read_volatile() };
        let d = |n: usize| unsafe { ((va + n) as *const u32).read_volatile() } as u64;
        (
            r(8),
            [
                d(0x1c) & 0x87800000,
                r(0x20),
                r(0x90),
                r(0xb8),
                r(0x80),
                r(0x88),
                d(0x34),
            ],
        )
    })
}

// Seules les pages de files déjà réservées au voisin du Q35 fermé sont
// inscriptibles. Aucune table de traduction ne passe dans cette fenêtre.
// Le domaine conserve ses pages jusqu'à la destruction de cette VM.
#[cfg(all(target_arch = "x86_64", feature = "suite-pcie"))]
pub(crate) fn files_voisin() -> Result<usize> {
    let debut = IO_BASE + 0x00910000;
    crate::heap::with_pages(|m| {
        if crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire) != 1 {
            return Err(Error::Geometry);
        }
        for i in [3u64, 4, 5, 6, 7] {
            if i == 6 && cfg!(feature = "voisin-ahci") {
                continue;
            }
            let pa = 0x06030000 + i * PAGE;
            let va = debut + (i - 3) * PAGE;
            if !page_authorized(m, pa, |k| k == EntryType::ACPI_NVS) {
                return Err(Error::Reserved);
            }
            m.space.insert(
                &mut m.frames,
                va,
                paging::leaf(pa, Access::ReadWrite, m.cache),
            )?;
            paging::publish();
            paging::invalidate(va);
        }
        Ok(debut as usize)
    })
}
