// SPDX-License-Identifier: MIT
//! Tables ACPI lues en mémoire firmware. Copie bornée, somme contrôlée.
use core::ptr::read_volatile;

fn octet(adr: u64) -> u8 {
    // SAFETY: tables ACPI en mémoire ordinaire identité sous UEFI ; adresses
    // issues du RSDP/XSDT et bornées par leurs longueurs.
    unsafe { read_volatile(adr as usize as *const u8) }
}

fn copier(adr: u64, dst: &mut [u8]) {
    for (i, b) in dst.iter_mut().enumerate() {
        *b = octet(adr + i as u64);
    }
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub fn u64le(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

pub fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

pub struct Table<const N: usize> {
    pub d: [u8; N],
    pub n: usize,
    /// Adresse physique de la table d'origine.
    pub adr: u64,
    pub somme_ok: bool,
    /// Longueur annoncée, éventuellement supérieure à N.
    pub annoncee: u32,
}

impl<const N: usize> Table<N> {
    pub fn octets(&self) -> &[u8] {
        &self.d[..self.n]
    }
}

pub struct Racine {
    pub rsdp: u64,
    pub xsdt: u64,
    pub entrees: u32,
    pub oem: [u8; 6],
}

/// Parcourt le XSDT trouvé depuis le RSDP 2.0.
pub fn racine(rsdp: u64) -> Option<Racine> {
    if rsdp == 0 {
        return None;
    }
    let mut r = [0u8; 36];
    copier(rsdp, &mut r);
    if &r[..8] != b"RSD PTR " || r[15] < 2 {
        return None;
    }
    let xsdt = u64le(&r, 24);
    if xsdt == 0 {
        return None;
    }
    let mut h = [0u8; 36];
    copier(xsdt, &mut h);
    if &h[..4] != b"XSDT" {
        return None;
    }
    let long = u32le(&h, 4);
    if !(36..=36 + 8 * 256).contains(&long) {
        return None;
    }
    let mut oem = [0u8; 6];
    oem.copy_from_slice(&r[9..15]);
    Some(Racine { rsdp, xsdt, entrees: (long - 36) / 8, oem })
}

/// Cherche une table par signature et la copie dans `t`.
pub fn chercher<const N: usize>(rac: &Racine, sig: &[u8; 4], t: &mut Table<N>) -> bool {
    for i in 0..rac.entrees as u64 {
        let mut p = [0u8; 8];
        copier(rac.xsdt + 36 + 8 * i, &mut p);
        let adr = u64::from_le_bytes(p);
        if adr == 0 {
            continue;
        }
        let mut h = [0u8; 8];
        copier(adr, &mut h);
        if &h[..4] != sig {
            continue;
        }
        let long = u32le(&h, 4);
        t.adr = adr;
        t.annoncee = long;
        t.n = (long as usize).min(N);
        copier(adr, &mut t.d[..t.n]);
        t.somme_ok = long as usize <= N
            && long >= 36
            && t.d[..t.n].iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0;
        return true;
    }
    false
}

/// Unité de remappage décrite par la DMAR.
#[derive(Clone, Copy)]
#[allow(dead_code)] // conservés pour la lecture du code et les évolutions L1
pub struct Drhd {
    pub drapeaux: u8,
    pub taille: u8,
    pub segment: u16,
    pub base: u64,
    pub portees: u16,
    /// Position de la structure dans la DMAR copiée.
    pub pos: u16,
    pub long: u16,
}

pub const MAX_DRHD: usize = 8;

pub struct Dmar {
    pub haw: u8,
    pub drapeaux: u8,
    pub drhd: [Drhd; MAX_DRHD],
    pub n_drhd: usize,
    /// Comptes par type 0..=5 et inconnus.
    pub types: [u16; 7],
    pub coherente: bool,
}

pub fn dmar(t: &[u8]) -> Dmar {
    let vide = Drhd { drapeaux: 0, taille: 0, segment: 0, base: 0, portees: 0, pos: 0, long: 0 };
    let mut d = Dmar { haw: 0, drapeaux: 0, drhd: [vide; MAX_DRHD], n_drhd: 0, types: [0; 7], coherente: false };
    if t.len() < 48 {
        return d;
    }
    d.haw = t[36].wrapping_add(1);
    d.drapeaux = t[37];
    let mut o = 48;
    let mut ok = true;
    while o + 4 <= t.len() {
        let ty = u16le(t, o);
        let l = u16le(t, o + 2) as usize;
        if l < 4 || o + l > t.len() {
            ok = false;
            break;
        }
        d.types[(ty as usize).min(6)] += 1;
        if ty == 0 && l >= 16 && d.n_drhd < MAX_DRHD {
            // Portées : type(1) long(1) ...
            let mut n = 0u16;
            let mut p = o + 16;
            while p + 2 <= o + l {
                let pl = t[p + 1] as usize;
                if pl < 6 || p + pl > o + l {
                    ok = false;
                    break;
                }
                n += 1;
                p += pl;
            }
            d.drhd[d.n_drhd] = Drhd {
                drapeaux: t[o + 4],
                taille: t[o + 5],
                segment: u16le(t, o + 6),
                base: u64le(t, o + 8),
                portees: n,
                pos: o as u16,
                long: l as u16,
            };
            d.n_drhd += 1;
        }
        o += l;
    }
    d.coherente = ok && o == t.len();
    d
}

/// Parcourt les structures DMAR : (type, position, longueur).
pub fn structures(t: &[u8], mut f: impl FnMut(u16, usize, usize)) {
    let mut o = 48;
    while o + 4 <= t.len() {
        let ty = u16le(t, o);
        let l = u16le(t, o + 2) as usize;
        if l < 4 || o + l > t.len() {
            return;
        }
        f(ty, o, l);
        o += l;
    }
}

/// Parcourt les portées d'une structure : (type, énumération, bus, chemin).
pub fn portees(t: &[u8], debut: usize, fin: usize, mut f: impl FnMut(u8, u8, u8, &[u8])) {
    let mut p = debut;
    while p + 6 <= fin {
        let pl = t[p + 1] as usize;
        if pl < 6 || p + pl > fin {
            return;
        }
        f(t[p], t[p + 4], t[p + 5], &t[p + 6..p + pl]);
        p += pl;
    }
}

/// Base ECAM du segment 0 et bus de fin, depuis la MCFG.
pub fn ecam(t: &[u8]) -> Option<(u64, u8, u8)> {
    let mut o = 44;
    while o + 16 <= t.len() {
        let base = u64le(t, o);
        let seg = u16le(t, o + 8);
        if seg == 0 && base != 0 {
            return Some((base, t[o + 10], t[o + 11]));
        }
        o += 16;
    }
    None
}
