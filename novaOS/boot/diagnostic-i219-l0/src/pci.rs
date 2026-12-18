// SPDX-License-Identifier: MIT
//! Espace de configuration PCI par ECAM, en lecture 32 bits uniquement.
//! Aucune écriture de configuration, aucun accès BAR, aucun changement de
//! COMMAND (donc ni BME ni décodage modifiés), aucun changement d'état D.
use crate::cpu::lire32;

#[derive(Clone, Copy)]
pub struct Ecam {
    pub base: u64,
    pub debut: u8,
    pub fin: u8,
}

impl Ecam {
    pub fn adr(&self, b: u8, d: u8, f: u8, off: u16) -> Option<u64> {
        if b < self.debut || b > self.fin || d > 31 || f > 7 || off > 0xffc || off & 3 != 0 {
            return None;
        }
        Some(self.base + ((b as u64) << 20 | (d as u64) << 15 | (f as u64) << 12 | off as u64))
    }
    pub fn lire(&self, b: u8, d: u8, f: u8, off: u16) -> u32 {
        match self.adr(b, d, f, off) {
            Some(a) => lire32(a),
            None => 0xffff_ffff,
        }
    }
    pub fn present(&self, b: u8, d: u8, f: u8) -> bool {
        self.lire(b, d, f, 0) & 0xffff != 0xffff
    }
    /// Copie les `n` premiers octets (multiple de 4) de l'espace de config.
    pub fn copier(&self, b: u8, d: u8, f: u8, dst: &mut [u8]) {
        for (i, c) in dst.chunks_exact_mut(4).enumerate() {
            c.copy_from_slice(&self.lire(b, d, f, (i * 4) as u16).to_le_bytes());
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Fonction {
    pub b: u8,
    pub d: u8,
    pub f: u8,
    pub id: u32,
    pub classe: u32,
    pub entete: u8,
    pub sec: u8,
    pub sub: u8,
}

pub const MAX_FN: usize = 96;

pub struct Inventaire {
    pub f: [Fonction; MAX_FN],
    pub n: usize,
    pub tronque: bool,
}

/// Parcours de tous les bus décrits par la MCFG : lecture de l'identifiant,
/// de la classe et de l'en-tête uniquement.
pub fn inventaire(e: &Ecam) -> Inventaire {
    let mut inv = Inventaire { f: [Fonction::default(); MAX_FN], n: 0, tronque: false };
    let mut b = e.debut as u32;
    while b <= e.fin as u32 {
        for d in 0..32u8 {
            let mut nf = 1;
            let mut f = 0u8;
            while f < nf {
                let id = e.lire(b as u8, d, f, 0);
                if id & 0xffff != 0xffff {
                    let hdr = (e.lire(b as u8, d, f, 0x0c) >> 16) as u8;
                    if f == 0 && hdr & 0x80 != 0 {
                        nf = 8;
                    }
                    let mut x = Fonction {
                        b: b as u8,
                        d,
                        f,
                        id,
                        classe: e.lire(b as u8, d, f, 8),
                        entete: hdr,
                        sec: 0,
                        sub: 0,
                    };
                    if hdr & 0x7f == 1 {
                        let bus = e.lire(b as u8, d, f, 0x18);
                        x.sec = (bus >> 8) as u8;
                        x.sub = (bus >> 16) as u8;
                    }
                    if inv.n < MAX_FN {
                        inv.f[inv.n] = x;
                        inv.n += 1;
                    } else {
                        inv.tronque = true;
                    }
                }
                f += 1;
            }
        }
        b += 1;
    }
    inv
}

/// Cherche une capacité PCI standard. Lecture seule de la liste chaînée.
pub fn capacite(cfg: &[u8], id: u8) -> Option<usize> {
    if cfg.len() < 0x40 || cfg[6] & 0x10 == 0 {
        return None;
    }
    let mut p = (cfg[0x34] & 0xfc) as usize;
    let mut garde = 0;
    while p >= 0x40 && p + 2 <= cfg.len() && garde < 48 {
        if cfg[p] == id {
            return Some(p);
        }
        p = (cfg[p + 1] & 0xfc) as usize;
        garde += 1;
    }
    None
}
