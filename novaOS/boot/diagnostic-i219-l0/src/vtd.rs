// SPDX-License-Identifier: MIT
//! Cliché des registres VT-d d'une DRHD. Lectures seules : GCMD, CCMD,
//! IOTLB, PMEN en écriture et les registres d'invalidation ne sont jamais
//! écrits. Les enregistrements de faute sont lus sans être acquittés.
use crate::cpu::{lire32, lire64};

pub const MAX_FRCD: usize = 4;

#[derive(Clone, Copy, Default)]
pub struct Cliche {
    pub base: u64,
    pub ver: u32,
    pub cap: u64,
    pub ecap: u64,
    pub gsts: u32,
    pub rtaddr: u64,
    pub fsts: u32,
    pub fectl: u32,
    pub pmen: u32,
    pub plmbase: u32,
    pub plmlimit: u32,
    pub phmbase: u64,
    pub phmlimit: u64,
    pub iqh: u64,
    pub iqt: u64,
    pub iqa: u64,
    pub irta: u64,
    pub frcd: [[u64; 2]; MAX_FRCD],
    pub n_frcd: u8,
    pub lu: bool,
}

/// Base admise : non nulle, alignée 4 Kio, sous 2^46 (largeur physique
/// raisonnable d'une plateforme client).
pub fn base_admise(b: u64) -> bool {
    b != 0 && b & 0xfff == 0 && b < (1u64 << 46)
}

pub fn lire(base: u64) -> Cliche {
    let mut c = Cliche { base, ..Default::default() };
    if !base_admise(base) {
        return c;
    }
    c.ver = lire32(base);
    c.cap = lire64(base + 0x08);
    c.ecap = lire64(base + 0x10);
    c.gsts = lire32(base + 0x1c);
    c.rtaddr = lire64(base + 0x20);
    c.fsts = lire32(base + 0x34);
    c.fectl = lire32(base + 0x38);
    c.pmen = lire32(base + 0x64);
    c.plmbase = lire32(base + 0x68);
    c.plmlimit = lire32(base + 0x6c);
    c.phmbase = lire64(base + 0x70);
    c.phmlimit = lire64(base + 0x78);
    c.iqh = lire64(base + 0x80);
    c.iqt = lire64(base + 0x88);
    c.iqa = lire64(base + 0x90);
    c.irta = lire64(base + 0xb8);
    // CAP.FRO (bits 33:24) en unités de 16 octets, CAP.NFR (47:40) = n-1.
    let fro = ((c.cap >> 24) & 0x3ff) * 16;
    let nfr = (((c.cap >> 40) & 0xff) + 1) as usize;
    if c.cap != 0 && c.cap != u64::MAX && fro >= 0x100 && fro + 16 * nfr as u64 <= 0x1000 {
        let n = nfr.min(MAX_FRCD);
        for i in 0..n {
            let a = base + fro + 16 * i as u64;
            c.frcd[i] = [lire64(a), lire64(a + 8)];
        }
        c.n_frcd = n as u8;
    }
    c.lu = true;
    c
}
