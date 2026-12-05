// SPDX-License-Identifier: MIT
//! Observation CPU uniquement. Aucun pointeur de table, droit de DMA ou reçu
//! de purge n'est dérivé des observations. Les adresses programmées restent privées.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Capacites {
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
    pub gsts: u32,
    pub fsts: u32,
    pub racine: bool,
    pub mode_racine: u8,
    pub file: Option<bool>,
    pub interruptions: Option<bool>,
}

#[cfg(test)]
/// Chaque page de l'aperture EFI doit également être une DRHD distincte.
/// Une fenêtre MMIO générique, même UC, ne suffit pas.
pub(crate) fn page_mmio_efi(map: &[u8], stride: usize, page: u64, unites: &[u64])
    -> Result<(), &'static str>
{
    if aperture_efi(map,stride,page,unites)? {Ok(())} else {Err("absent de la carte EFI")}
}

pub(crate) fn aperture_efi(map:&[u8], stride:usize, page:u64, unites:&[u64])
    -> Result<bool,&'static str>
{
    let Some((base,limit,count))=description_efi(map,stride,page)? else {return Ok(false)};
    if count > unites.len() as u64 { return Err("aperture EFI non attribuee"); }
    for p in (base..limit).step_by(4096) {
        if unites.iter().filter(|&&u| u == p).count() != 1 {
            return Err("aperture EFI non attribuee");
        }
    }
    Ok(true)
}

/// Vérifie les exclusions EFI même lorsque le propriétaire vient du chipset.
pub(crate) fn description_efi(map:&[u8], stride:usize, page:u64)
    -> Result<Option<(u64,u64,u64)>, &'static str> {
    description_region(map,stride,page,None)
}
pub(crate) fn description_region(map:&[u8], stride:usize, page:u64, ecam:Option<(u64,u64)>)
    -> Result<Option<(u64,u64,u64)>, &'static str> {
    decrire(map,stride,page,ecam,false,None)
}

/// Réservé à une fenêtre identifiée par décodeur matériel. Aucun droit
/// pour un BAR de périphérique, le témoin Q35 ou un emprunt DMA.
pub(crate) fn description_chipset(map:&[u8], stride:usize, page:u64)
    -> Result<Option<(u64,u64,u64)>, &'static str> {
    decrire(map,stride,page,None,true,None)
}
/// Seulement après rapprochement du décodeur actif, pour une lecture CPU
/// temporaire hors services Runtime. Le refus ordinaire reste la valeur par défaut.
pub(crate) fn description_native(map:&[u8], stride:usize, page:u64, ecam:bool,
    titre:(u64,u64)) -> Result<Option<(u64,u64,u64)>, &'static str> {
    decrire(map,stride,page,ecam.then_some(titre),!ecam,Some(titre))
}
fn decrire(map:&[u8], stride:usize, page:u64, ecam:Option<(u64,u64)>, chipset:bool,
    titre:Option<(u64,u64)>)
    -> Result<Option<(u64,u64,u64)>, &'static str> {
    if map.is_empty() || page == 0 || page & 4095 != 0 || !(40..=256).contains(&stride)
        || stride % 8 != 0 || map.len() % stride != 0 {
        return Err("geometrie EFI/DRHD");
    }
    let end = page.checked_add(4096).ok_or("fin de page")?;
    let mut aperture = None;
    for desc in map.chunks_exact(stride) {
        let word = |n| u64::from_le_bytes(desc[n..n + 8].try_into().unwrap());
        let base = word(8);
        let count = word(24);
        let limit = count.checked_mul(4096).and_then(|n| base.checked_add(n))
            .ok_or("debordement EFI")?;
        if base & 4095 != 0 || count == 0 { return Err("descripteur EFI invalide"); }
        if base < end && page < limit {
            if aperture.replace((base, limit, count, desc)).is_some() {
                return Err("chevauchement EFI");
            }
        }
    }
    let Some((base, limit, count, desc)) = aperture else {return Ok(None)};
    let attr = u64::from_le_bytes(desc[32..40].try_into().unwrap());
    if desc[..4]==0u32.to_le_bytes() && (ecam==Some((base,limit-base)) || chipset) &&
        attr & 0x8000_0000_0000_201e==0 {
        return Ok(Some((base,limit,count)));
    }
    match u32::from_le_bytes(desc[..4].try_into().unwrap()) {
        5 => return Err("code Runtime EFI"),
        6 => return Err("donnees Runtime EFI"),
        11 => (),
        _ => return Err("EFI type autre que MMIO"),
    }
    if attr & (1u64 << 63) != 0 && (titre!=Some((base,limit-base)) ||
        desc[16..24]!=[0;8] || attr & !0x8000_0000_0002_5001 != 0) {
        return Err("ressource runtime EFI");
    }
    if attr & 0x2000 != 0 { return Err("lecture interdite EFI"); }
    if attr & 0x1f != 1 { return Err("cache EFI autre que UC seul"); }
    Ok(Some((base,limit,count)))
}

/// # Safety
/// Page de registres VT-d identifiée, mappée UC et lisible dans sa totalité.
/// Le titulaire du mapping empêche son changement pendant ces lectures alignées.
pub(crate) unsafe fn lire(base: usize) -> Result<Capacites, &'static str> {
    let r32 = |off| unsafe { ((base + off) as *const u32).read_volatile() };
    let r64 = |off| unsafe { ((base + off) as *const u64).read_volatile() };
    observer(r32, r64)
}

pub(crate) fn observer(r32: impl Fn(usize) -> u32, r64: impl Fn(usize) -> u64) -> Result<Capacites, &'static str> {
    lire_commun(r32,r64,false, &mut None)
}

// Intel VT-d D51397-017 §11.4.1, compatibilité ascendante du préfixe.
// Profil descriptif uniquement. Aucune extension du lecteur du courtier actif.
// Deux lectures avant tout autre offset, même en cas de refus. Ne jamais
// attribuer les capacités d'une unité voisine. RsvdZ et révisions inconnues
// hors enveloppe restent bloquants.
pub(crate) fn sonder(r32: impl Fn(usize)->u32, r64: impl Fn(usize)->u64,
    brut: &mut Option<(u32,u32)>) -> Result<Capacites, &'static str> {
    lire_commun(r32,r64,true,brut)
}

fn lire_commun(r32: impl Fn(usize)->u32, r64: impl Fn(usize)->u64,
    passif:bool, brut:&mut Option<(u32,u32)>) -> Result<Capacites, &'static str> {
    let version = r32(0);
    if passif {
        let seconde = r32(0);
        *brut=Some((version,seconde));
        if version != seconde {return Err("VER instable")}
    }
    if !matches!(version>>4,1|2) && !(passif && matches!(version,0x30|0x40|0x50|0x60)) {
        return Err("version VT-d non reconnue");
    }
    let gsts = r32(0x1cusize);
    let cap = r64(8usize);
    let ecap = r64(16usize);
    let fsts = r32(0x34usize); // Lecture seule du statut W1C.
    if fsts == u32::MAX || cap == u64::MAX
        || ecap == u64::MAX
        || gsts == u32::MAX
        || gsts != r32(0x1cusize)
        || fsts != r32(0x34)
        || version != r32(0usize)
        || cap != r64(8usize) || ecap != r64(16usize)
    {
        return Err("registres invalides ou instables");
    }
    // RTADDR, IQA et IRTA sont des registres de configuration lisibles.
    // Les pointeurs restent opaques, leur contenu en RAM n’est jamais consulté.
    let pointeurs = || (r64(0x20), (ecap & 2 != 0).then(|| r64(0x90)),
                         (ecap & 8 != 0).then(|| r64(0xb8)));
    let (rt, iq, ir) = pointeurs();
    if rt == u64::MAX || iq == Some(u64::MAX) || ir == Some(u64::MAX)
        || (rt, iq, ir) != pointeurs() || gsts != r32(0x1c) {return Err("registres invalides ou instables");}
    Ok(Capacites {
        version,
        cap,
        ecap,
        gsts,
        fsts,
        racine: rt & !4095 != 0,
        mode_racine: ((rt >> 10) & 3) as u8,
        file: iq.map(|v| v & !4095 != 0),
        interruptions: ir.map(|v| v & !4095 != 0),
    })
}
