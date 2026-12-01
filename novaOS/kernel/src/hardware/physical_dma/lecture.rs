// SPDX-License-Identifier: MIT
//! Observation CPU uniquement. Aucun pointeur de table, droit de DMA ou reçu
//! de purge n'est dérivé des observations. Les adresses programmées restent privées.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Capacites {
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
    pub gsts: u32,
    pub racine: bool,
    pub file: Option<bool>,
    pub interruptions: Option<bool>,
}

/// Une aperture DRHD déclarée doit aussi correspondre exactement à un unique
/// descripteur EFI MMIO non cacheable d'une page. Un grand trou PCI ne suffit pas.
pub(crate) fn page_mmio_efi(map: &[u8], stride: usize, page: u64) -> bool {
    if page == 0
        || page & 4095 != 0
        || !(40..=256).contains(&stride)
        || stride % 8 != 0
        || map.len() % stride != 0
    {
        return false;
    }
    let Some(end) = page.checked_add(4096) else {
        return false;
    };
    let mut found = false;
    for desc in map.chunks_exact(stride) {
        let word = |n| u64::from_le_bytes(desc[n..n + 8].try_into().unwrap());
        let base = word(8);
        let Some(limit) = word(24).checked_mul(4096).and_then(|n| base.checked_add(n)) else {
            return false;
        };
        if base & 4095 != 0 || base == limit {
            return false;
        }
        if base < end && page < limit {
            let attr = word(32);
            if found
                || base != page
                || end != limit
                || desc[..4] != 11u32.to_le_bytes()
                || attr & 0x201f != 1
            {
                return false;
            }
            found = true;
        }
    }
    found
}

/// # Safety
/// Page de registres VT-d identifiée, mappée UC et lisible dans sa totalité.
/// Le titulaire du mapping empêche son changement pendant ces lectures alignées.
pub(crate) unsafe fn lire(base: usize) -> Option<Capacites> {
    let r32 = |off| unsafe { ((base + off) as *const u32).read_volatile() };
    let r64 = |off| unsafe { ((base + off) as *const u64).read_volatile() };
    let version = r32(0usize);
    if version >> 4 != 1 && version >> 4 != 2 {
        return None;
    }
    let gsts = r32(0x1cusize);
    let cap = r64(8usize);
    let ecap = r64(16usize);
    if cap == u64::MAX
        || ecap == u64::MAX
        || gsts == u32::MAX
        || gsts != r32(0x1cusize)
        || version != r32(0usize)
    {
        return None;
    }
    // RTADDR, IQA et IRTA sont des registres de configuration lisibles.
    // Les pointeurs restent opaques, leur contenu en RAM n’est jamais consulté.
    let pointeurs = || (r64(0x20), (ecap & 2 != 0).then(|| r64(0x90)),
                         (ecap & 8 != 0).then(|| r64(0xb8)));
    let (rt, iq, ir) = pointeurs();
    if rt == u64::MAX || iq == Some(u64::MAX) || ir == Some(u64::MAX)
        || (rt, iq, ir) != pointeurs() || gsts != r32(0x1c) {return None;}
    Some(Capacites {
        version,
        cap,
        ecap,
        gsts,
        racine: rt & !4095 != 0,
        file: iq.map(|v| v & !4095 != 0),
        interruptions: ir.map(|v| v & !4095 != 0),
    })
}
