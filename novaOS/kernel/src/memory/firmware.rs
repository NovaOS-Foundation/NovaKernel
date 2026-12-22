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
    #[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
    let read = |adresse| {
        // La visite de la table vérifie aussi les niveaux intermédiaires.
        // Même sur refus, le retrait de SCRATCH reste obligatoire.
        let conforme = || {
            m.space.descriptor(&m.frames, SCRATCH).is_ok_and(|d| {
                remise_oem::lecture_seule(d, leaf, page)
            })
        };
        if !conforme() {
            return Err(Error::Verification);
        }
        let valeur = read(adresse);
        conforme().then_some(valeur).ok_or(Error::Verification)
    };
    let value = read(SCRATCH as usize);
    if m.space.remove(&mut m.frames, SCRATCH)? != page {
        return Err(Error::Verification);
    }
    #[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
    let value = {
        if !matches!(m.space.descriptor(&m.frames, SCRATCH), Err(Error::Missing)) {
            return Err(Error::Verification);
        }
        value?
    };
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

/// Écriture d'un mot de 16 bits de configuration dans l'ECAM du profil virt
/// (v0.25.1 : fermeture du bus mastering hérité). Même fenêtre et mêmes refus
/// que la lecture ; la page est projetée Device RW le temps de l'écriture.
#[cfg(all(target_arch = "aarch64", dma_ferme))]
pub(crate) fn virt_config_word_write(address: u64, value: u16) -> Option<()> {
    const ECAM: u64 = 0x0040_1000_0000;
    if !(ECAM..ECAM + (256 << 20)).contains(&address) || address & 1 != 0 {
        return None;
    }
    let page = address & !(PAGE - 1);
    let off = (address - page) as usize;
    crate::heap::with_pages(|m| {
        for e in m.frames.regions() {
            let end = e.base.checked_add(e.length).ok_or(Error::Geometry)?;
            if e.base < page + PAGE && page < end && e.entry_type != EntryType::RESERVED {
                return Err(Error::Reserved);
            }
        }
        if crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire) != 1 {
            return Err(Error::Geometry);
        }
        let leaf = paging::leaf(page, Access::ReadWrite, paging::device_cache()?);
        m.space.insert(&mut m.frames, SCRATCH, leaf)?;
        paging::publish();
        paging::invalidate(SCRATCH);
        // Sûreté : mot aligné dans une seule page ECAM Device, BSP seul.
        unsafe { ((SCRATCH as usize + off) as *mut u16).write_volatile(value) };
        if m.space.remove(&mut m.frames, SCRATCH)? != page {
            return Err(Error::Verification);
        }
        paging::invalidate(SCRATCH);
        Ok(())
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

#[cfg(all(target_arch = "x86_64", any(feature = "live-admission-a8", feature = "garde-dma-pmr")))]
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

// Remise du seul banc EFI réseau. Les pages de retrait, de stockage et
// d'éducation ne fournissent ni la pièce ni son témoin de sortie.
#[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
pub(crate) mod remise_oem {
    use super::{EntryType, Error, PAGE, PHYS_MASK, SCRATCH, paging};
    use crate::liaison::{BASE, Demande, Import, Plage, TAILLE};
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    // Après la fenêtre du banc PCIe 2 (0x0600_0000..0x0604_0000).
    const PAGES: [u64; 2] = [BASE, BASE + PAGE];
    const FIN: u64 = BASE + 2 * PAGE;
    const _: () = assert!(
        TAILLE as u64 == PAGE && BASE % PAGE == 0 && BASE >= 0x0604_0000 && FIN <= PHYS_MASK + PAGE
    );
    static TENTEE: AtomicBool = AtomicBool::new(false);

    type Vue = [(u64, u64); 2];

    // Le descripteur lu n'autorise ni écriture, ni utilisateur, ni exécution.
    // Les bits A/D gérés par le processeur sont traités par paging::matches.
    pub(super) fn lecture_seule(d: u64, feuille: u64, page: u64) -> bool {
        const NX: u64 = 1 << 63;
        d & (PHYS_MASK | NX | 7) == page | NX | 1 && paging::matches(d, feuille)
    }

    fn couverture(
        page: u64,
        regions: impl Iterator<Item = (u64, u64, bool)>,
    ) -> Option<(u64, u64)> {
        let mut vue = None;
        for (adresse, octets, permis) in regions {
            let fin = adresse.checked_add(octets)?;
            if octets != 0 && adresse < page + PAGE && page < fin {
                if vue.is_some()
                    || !permis
                    || adresse > page
                    || fin < page + PAGE
                    || fin > PHYS_MASK + PAGE
                    || (adresse | octets) % PAGE != 0
                {
                    return None;
                }
                vue = Some((adresse, octets));
            }
        }
        vue
    }

    fn bsp() -> bool {
        crate::boot::amont_vivant()
            && crate::smp::index() == 0
            && crate::smp::ONLINE.load(Ordering::Acquire) == 1
    }

    fn disponible() -> Option<Vue> {
        if !bsp() {
            return None;
        }
        crate::heap::with_pages(|m| {
            let vide = |va| matches!(m.space.descriptor(&m.frames, va), Err(Error::Missing));
            if !m.frames.map.is_empty()
                || m.frames.reclaimed != 0
                || (m.image.physical < FIN && BASE < m.image.pa(m.image.end))
                || !vide(SCRATCH)
            {
                return Err(Error::Reserved);
            }
            let mut vues = [(0, 0); 2];
            for (page, vue) in PAGES.into_iter().zip(&mut vues) {
                let va = m
                    .frames
                    .info
                    .offset
                    .checked_add(page)
                    .ok_or(Error::Geometry)?;
                if !paging::kernel_address(va) || !vide(va) {
                    return Err(Error::Reserved);
                }
                *vue = couverture(
                    page,
                    m.frames
                        .regions()
                        .map(|e| (e.base, e.length, e.entry_type == EntryType::ACPI_NVS)),
                )
                .ok_or(Error::Reserved)?;
            }
            Ok(vues)
        })
        .ok()
    }

    // La réponse Limine est un en-tête C de 40 octets, dont 36 renseignés.
    // Les quatre octets de bourrage de fin ne participent à aucune décision.
    const ENTETE: usize = 36;
    const BUDGET: usize = 512 * 1024; // même borne d'implémentation que le PE
    const NVS: u32 = 10;
    const INTERDITS: u64 = 0x2000 | 0x20000 | (1 << 63); // RP, RO, RUNTIME

    #[derive(Debug, PartialEq, Eq)]
    struct Carte {
        adresse: u64,
        taille: usize,
        pas: usize,
        version: u32,
    }

    fn entier(p: &[u8], i: usize) -> u64 {
        // En-tête fixe ou descripteur entier dont le pas a déjà été vérifié.
        u64::from_le_bytes(p[i..i + 8].try_into().unwrap())
    }

    fn format_valide(taille: usize, pas: usize) -> bool {
        (40..=256).contains(&pas)
            && pas % 8 == 0
            && (pas..=BUDGET).contains(&taille)
            && taille % pas == 0
    }

    fn decoder(entete: &[u8; ENTETE], reponse: u64) -> Option<Carte> {
        let c = Carte {
            adresse: entier(entete, 8),
            taille: usize::try_from(entier(entete, 16)).ok()?,
            pas: usize::try_from(entier(entete, 24)).ok()?,
            version: u32::from_le_bytes(entete[32..36].try_into().ok()?),
        };
        let fin = c.adresse.checked_add(c.taille as u64)?;
        if entier(entete, 0) != 0
            || c.version != 1
            || !format_valide(c.taille, c.pas)
            || c.adresse % 8 != 0
            || c.adresse == 0
            || (c.adresse < reponse.checked_add(40)? && reponse < fin)
        {
            return None;
        }
        Some(c)
    }

    // Aucun pointeur de réponse n'est déréférencé. Le HHDM doit désigner
    // les bons cadres du chargeur, réservés et encore inaccessibles au tas.
    fn localiser(adresse: u64, octets: usize) -> Option<u64> {
        if !bsp() || !paging::kernel_address(adresse) || adresse % 8 != 0 || octets == 0 {
            return None;
        }
        let fin = adresse.checked_add(octets as u64)?;
        crate::heap::with_pages(|m| {
            let origine = m.frames.info.offset;
            let debut = adresse.checked_sub(origine).ok_or(Error::Geometry)?;
            let limite = fin.checked_sub(origine).ok_or(Error::Geometry)?;
            if debut < PAGE
                || limite > PHYS_MASK + PAGE
                || !m.frames.map.is_empty()
                || m.frames.reclaimed != 0
                || (debut < FIN && BASE < limite)
                || (debut < m.image.pa(m.image.end) && m.image.physical < limite)
                || !matches!(m.space.descriptor(&m.frames, SCRATCH), Err(Error::Missing))
            {
                return Err(Error::Reserved);
            }
            for page in ((debut & !(PAGE - 1))..limite).step_by(TAILLE) {
                couverture(
                    page,
                    m.frames.regions().map(|e| {
                        (
                            e.base,
                            e.length,
                            e.entry_type == EntryType::BOOTLOADER_RECLAIMABLE,
                        )
                    }),
                )
                .ok_or(Error::Reserved)?;
                let va = origine.checked_add(page).ok_or(Error::Geometry)?;
                let d = m.space.descriptor(&m.frames, va)?;
                // Cet alias du chargeur dans la nouvelle racine BSP est RW
                // superviseur/NX. La lecture passe uniquement par SCRATCH RO/NX.
                let feuille = paging::leaf(page, super::Access::ReadWrite, paging::cache(d, 3));
                if !paging::matches(d, feuille) {
                    return Err(Error::Verification);
                }
            }
            Ok(debut)
        })
        .ok()
    }

    fn lire_chargeur(adresse: u64, sortie: &mut [u8]) -> bool {
        super::copy_firmware(adresse, sortie, |genre| {
            genre == EntryType::BOOTLOADER_RECLAIMABLE
        })
    }

    // L'adresse et les bornes du descripteur sont conservées même si le
    // chargeur a fusionné ou découpé une ancienne plage. Aucune hypothèse
    // d'identité globale des cartes avant et après démarrage de Limine.
    fn projeter(carte: &[u8], pas: usize) -> Result<[Plage; 2], &'static str> {
        if !format_valide(carte.len(), pas) {
            return Err("format");
        }
        let mut vues = [None; 2];
        for d in carte.chunks_exact(pas) {
            let debut = entier(d, 8);
            let octets = entier(d, 24).checked_mul(PAGE).ok_or("geometrie")?;
            let fin = debut.checked_add(octets).ok_or("geometrie")?;
            if debut % PAGE != 0 || octets == 0 || fin > PHYS_MASK + PAGE {
                return Err("geometrie");
            }
            for (page, vue) in PAGES.into_iter().zip(&mut vues) {
                if debut < page + PAGE && page < fin {
                    if vue.is_some() {
                        return Err("recouvrement");
                    }
                    *vue = Some(Plage {
                        debut,
                        octets,
                        genre: u32::from_le_bytes(d[..4].try_into().unwrap()),
                        attributs: entier(d, 32),
                    });
                }
            }
        }
        Ok([vues[0].ok_or("trou")?, vues[1].ok_or("trou")?])
    }

    fn limine(adresse: u64) -> Result<[Plage; 2], &'static str> {
        let reponse = localiser(adresse, 40).ok_or("reponse")?;
        let mut entete = [0; ENTETE];
        if !lire_chargeur(reponse, &mut entete) {
            return Err("reponse");
        }
        let c = decoder(&entete, adresse).ok_or("format")?;
        let pa = localiser(c.adresse, c.taille).ok_or("provenance")?;

        // Pas de carte sur la pile du BSP, une seule page de relecture.
        let mut tampon = Vec::new();
        tampon
            .try_reserve_exact(c.taille + TAILLE)
            .map_err(|_| "memoire")?;
        tampon.resize(c.taille + TAILLE, 0);
        let (carte, copie) = tampon.split_at_mut(c.taille);
        if !lire_chargeur(pa, carte) {
            return Err("lecture");
        }
        for (i, page) in carte.chunks(TAILLE).enumerate() {
            if !lire_chargeur(pa + (i * TAILLE) as u64, &mut copie[..page.len()])
                || page != &copie[..page.len()]
            {
                return Err("instabilite");
            }
        }
        let mut fin = [0; ENTETE];
        if crate::boot::adresse_reponse_efi_amont() != Some(adresse)
            || localiser(c.adresse, c.taille) != Some(pa)
            || localiser(adresse, 40) != Some(reponse)
            || !lire_chargeur(reponse, &mut fin)
            || entete != fin
        {
            return Err("instabilite");
        }
        let [a, b] = projeter(carte, c.pas)?;
        crate::hal::log(format_args!(
            "NVS limine taille={} pas={} version={} piece={},{},{},{} temoin={},{},{},{} copie=ro-nx",
            c.taille,
            c.pas,
            c.version,
            a.genre,
            a.debut,
            a.octets,
            a.attributs,
            b.genre,
            b.debut,
            b.octets,
            b.attributs
        ));
        Ok([a, b])
    }

    fn rapprocher(amont: [Plage; 2], aval: [Option<Plage>; 2]) -> Result<(), &'static str> {
        for ((page, a), b) in PAGES.into_iter().zip(amont).zip(aval) {
            let b = b.ok_or("trou")?;
            for plage in [a, b] {
                if plage.debut % PAGE != 0
                    || plage.octets % PAGE != 0
                    || plage.debut > page
                    || !plage
                        .debut
                        .checked_add(plage.octets)
                        .is_some_and(|fin| (page + PAGE..=PHYS_MASK + PAGE).contains(&fin))
                {
                    return Err("trou");
                }
                if plage.genre != NVS {
                    return Err("type");
                }
                if plage.attributs & INTERDITS != 0 || plage.attributs != a.attributs {
                    return Err("attribut");
                }
            }
        }
        Ok(())
    }

    fn controler_copie(
        amont: [Plage; 2],
        aval: [Plage; 2],
        variante: u8,
    ) -> Result<(), &'static str> {
        // Une injection ne peut pas corriger une divergence préexistante.
        rapprocher(amont, aval.map(Some))?;
        let [a, mut b] = aval;
        let temoin = match variante {
            13 => {
                b.attributs ^= 0x4000;
                crate::hal::log(format_args!("NVS copie injection=attribut page=temoin"));
                Some(b)
            }
            14 => {
                b.genre = 9; // EfiACPIReclaimMemory
                crate::hal::log(format_args!("NVS copie injection=type page=temoin"));
                Some(b)
            }
            15 => {
                crate::hal::log(format_args!("NVS copie injection=trou page=temoin"));
                None
            }
            _ => return Ok(()),
        };
        rapprocher(amont, [Some(a), temoin])
    }

    // Aucun emprunt de NVS n'est remis au consommateur. Les deux copies
    // ne prouvent pas l'absence d'une mutation intermédiaire non observable.
    fn capturer(
        prise: &AtomicBool,
        verifier: impl Fn() -> Option<Vue>,
        mut lire: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Result<(Vec<u8>, Vue), &'static str> {
        if prise.swap(true, Ordering::AcqRel) {
            return Err("import NVS consomme");
        }
        let vues = verifier().ok_or("emplacement NVS")?;
        // Deux pages conservées et une relecture sur le tas privé du BSP.
        let mut v = Vec::new();
        v.try_reserve_exact(3 * TAILLE).map_err(|_| "memoire NVS")?;
        v.resize(3 * TAILLE, 0);
        let (brut, copie) = v.split_at_mut(2 * TAILLE);
        for (adresse, page) in PAGES.into_iter().zip(brut.chunks_exact_mut(TAILLE)) {
            if !lire(adresse, page) {
                return Err("lecture NVS");
            }
        }
        for (adresse, page) in PAGES.into_iter().zip(brut.chunks_exact(TAILLE)) {
            if !lire(adresse, copie) {
                return Err("relecture NVS");
            }
            if copie != page {
                return Err("instabilite NVS");
            }
        }
        if verifier() != Some(vues) {
            return Err("emplacement NVS");
        }
        v.truncate(2 * TAILLE);
        Ok((v, vues))
    }

    pub(crate) fn importer(attendu: &Demande) -> Result<Import, &'static str> {
        let (pages, vues) = capturer(&TENTEE, disponible, |adresse, out| {
            super::copy_firmware(adresse, out, |k| k == EntryType::ACPI_NVS)
        })?;
        let (piece, temoin) = pages.split_at(TAILLE);
        let recu = crate::liaison::verifier(
            attendu,
            piece.try_into().map_err(|_| "pages NVS")?,
            temoin.try_into().map_err(|_| "pages NVS")?,
        )?;
        drop(pages);
        let [(p, lp), (t, lt)] = vues;
        crate::hal::log(format_args!(
            "NVS bsp piece=nvs,{p},{lp} temoin=nvs,{t},{lt} copie=ro-nx"
        ));

        // Injections du banc sur valeurs locales. L'adresse était bien
        // fournie par Limine avant le retrait de la copie de test.
        let mut adresse = Some(crate::boot::adresse_reponse_efi_amont().ok_or("absente")?);
        if attendu.variante == 12 {
            adresse = None;
            crate::hal::log(format_args!("NVS limine absente injection=oui"));
        }
        let aval = limine(adresse.ok_or("absente")?)?;
        controler_copie(recu.plages(), aval, attendu.variante)?;
        if disponible() != Some(vues) || crate::boot::adresse_reponse_efi_amont() != adresse {
            return Err("instabilite");
        }
        Ok(recu)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn copie_superviseur_ro_nx_sur_la_bonne_page() {
            let bon = (1 << 63) | BASE | 1;
            assert!(lecture_seule(bon, bon, BASE));
            assert!(lecture_seule(bon | 0x20, bon, BASE));
            for autre in [bon - 1, bon | 2, bon | 4, bon ^ (1 << 63), bon + PAGE] {
                assert!(!lecture_seule(autre, bon, BASE));
                assert!(!lecture_seule(autre, autre, BASE));
            }
        }

        #[test]
        fn borner_reponse_et_carte_sans_lire_la_carte() {
            let reponse = 0xffff800000001000;
            let en_tete = |adresse: u64, taille: u64, pas: u64| {
                let mut h = [0; ENTETE];
                h[8..16].copy_from_slice(&adresse.to_le_bytes());
                h[16..24].copy_from_slice(&taille.to_le_bytes());
                h[24..32].copy_from_slice(&pas.to_le_bytes());
                h[32] = 1;
                h
            };
            for (taille, pas) in [(40, 40), (96, 48), (BUDGET as u64, 256)] {
                assert!(decoder(&en_tete(reponse + 40, taille, pas), reponse).is_some());
            }
            for (taille, pas) in [
                (0, 40),
                (39, 40),
                (40, 32),
                (48, 41),
                (80, 48),
                (264, 264),
                (BUDGET as u64 + 256, 256),
                (u64::MAX, 0),
            ] {
                assert!(decoder(&en_tete(reponse + 40, taille, pas), reponse).is_none());
            }
            for adresse in [
                0,
                reponse - 32,
                reponse,
                reponse + 32,
                reponse + 41,
                u64::MAX - 7,
            ] {
                assert!(decoder(&en_tete(adresse, 40, 40), reponse).is_none());
            }
            for i in [0, 32] {
                let mut h = en_tete(reponse + 40, 40, 40);
                h[i] ^= 1;
                assert!(decoder(&h, reponse).is_none());
            }
        }

        #[test]
        fn une_injection_xp_ne_repare_pas_un_attribut_deja_discordant() {
            let amont = [Plage {
                genre: 10,
                debut: BASE,
                octets: 2 * PAGE,
                attributs: 15,
            }; 2];
            let mut aval = amont;
            aval[1].attributs ^= 0x4000;
            assert_eq!(controler_copie(amont, aval, 13), Err("attribut"));
        }

        #[test]
        fn comparer_par_page_meme_si_les_cartes_divergent_ailleurs() {
            let segment = |debut: u64, n: u64| {
                let mut d = [0u8; 48];
                d[0] = 10;
                d[8..16].copy_from_slice(&debut.to_le_bytes());
                d[24..32].copy_from_slice(&n.to_le_bytes());
                d[32] = 15;
                d
            };
            let paire = segment(BASE - PAGE, 3);
            let piece = segment(BASE, 1);
            let temoin = segment(BASE + PAGE, 1);
            let fusion = projeter(&paire, 48).unwrap();
            let coupe = projeter(&[temoin, piece].concat(), 48).unwrap();
            assert!(rapprocher(fusion, coupe.map(Some)).is_ok());
            assert!(rapprocher(coupe, fusion.map(Some)).is_ok());
            for seul in [piece, temoin] {
                assert_eq!(projeter(&seul, 48), Err("trou"));
                assert_eq!(projeter(&[paire, seul].concat(), 48), Err("recouvrement"));
            }
            for faux in [
                segment(BASE, 0),
                segment(BASE + 1, 1),
                segment(0, 1 << 52),
                segment(u64::MAX - 4095, 1),
            ] {
                assert_eq!(projeter(&[paire, faux].concat(), 48), Err("geometrie"));
            }
            for i in 0..2 {
                let mut b = coupe;
                b[i].genre = 9;
                assert_eq!(rapprocher(fusion, b.map(Some)), Err("type"));
                let mut b = coupe;
                b[i].debut = FIN;
                assert_eq!(rapprocher(fusion, b.map(Some)), Err("trou"));
                for bit in [1, 0x2000, 0x4000, 0x20000, 1 << 60, 1 << 63] {
                    let mut b = coupe;
                    b[i].attributs ^= bit;
                    assert_eq!(rapprocher(fusion, b.map(Some)), Err("attribut"));
                    assert_eq!(rapprocher(b, b.map(Some)).is_ok(), bit & INTERDITS == 0);
                }
            }
        }

        #[test]
        fn couverture_unique_des_deux_pages_avant_lecture() {
            fn unique(regions: impl Iterator<Item = (u64, u64, bool)> + Clone) -> bool {
                PAGES
                    .into_iter()
                    .all(|p| couverture(p, regions.clone()).is_some())
            }
            let piece = (BASE, PAGE, true);
            let temoin = (BASE + PAGE, PAGE, true);
            let paires = (BASE, 2 * PAGE, true);
            assert!(unique([piece, temoin].into_iter()));
            assert!(unique([temoin, piece].into_iter()));
            assert!(unique(
                [(BASE - 1, 1, false), paires, (FIN, 1, false)].into_iter()
            ));
            for mauvaise in [
                (0x0600_0000, 2 * PAGE, true),
                (BASE, 2 * PAGE - 1, true),
                (BASE + 1, 2 * PAGE - 1, true),
                (BASE, 2 * PAGE, false),
                (BASE, PHYS_MASK + 2 * PAGE - BASE, true),
                piece,
                temoin,
            ] {
                assert!(!unique([mauvaise].into_iter()));
            }
            for mauvaise in [
                piece,
                temoin,
                (BASE - 1, 2, false),
                (FIN - 1, 1, true),
                (u64::MAX, 1, true),
            ] {
                assert!(!unique([paires, mauvaise].into_iter()));
                assert!(!unique([mauvaise, paires].into_iter()));
            }
        }

        #[test]
        fn une_tentative_meme_sur_refus() {
            for cas in 0..=8 {
                let prise = AtomicBool::new(false);
                let mut n = 0;
                let visites = core::cell::Cell::new(0);
                let resultat = capturer(
                    &prise,
                    || {
                        visites.set(visites.get() + 1);
                        (cas != 1).then_some(
                            [(
                                BASE,
                                if cas == 8 && visites.get() == 2 {
                                    PAGE
                                } else {
                                    2 * PAGE
                                },
                            ); 2],
                        )
                    },
                    |adresse, page| {
                        assert_eq!(adresse, PAGES[n % 2]);
                        assert_eq!(page.len(), TAILLE);
                        page.fill(1 + (n % 2) as u8);
                        n += 1;
                        if (cas == 6 && n == 3) || (cas == 7 && n == 4) {
                            page[TAILLE - 1] ^= 1;
                        }
                        cas != n + 1
                    },
                );
                let (lectures, cause) = match cas {
                    0 => (4, None),
                    1 => (0, Some("emplacement NVS")),
                    2 | 3 => (cas - 1, Some("lecture NVS")),
                    4 | 5 => (cas - 1, Some("relecture NVS")),
                    6 | 7 => (cas - 3, Some("instabilite NVS")),
                    8 => (4, Some("emplacement NVS")),
                    _ => unreachable!(),
                };
                assert_eq!(n, lectures);
                if let Some(erreur) = cause {
                    assert_eq!(resultat.unwrap_err(), erreur);
                } else {
                    let (brut, _) = resultat.unwrap();
                    assert_eq!(brut.len(), 2 * TAILLE);
                    assert!(brut[..TAILLE].iter().all(|b| *b == 1));
                    assert!(brut[TAILLE..].iter().all(|b| *b == 2));
                }
                assert_eq!(
                    capturer(&prise, || panic!(), |_, _| panic!()).unwrap_err(),
                    "import NVS consomme"
                );
            }
        }
    }
}
