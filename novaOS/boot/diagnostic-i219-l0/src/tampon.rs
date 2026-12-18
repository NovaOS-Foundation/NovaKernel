// SPDX-License-Identifier: MIT
//! Tampons de taille fixe. Aucun allocateur : le même code sert avant et
//! après ExitBootServices.
use core::fmt;

/// Octets bornés. Un dépassement est noté et tronque, sans panique.
pub struct Octets<const N: usize> {
    pub d: [u8; N],
    pub n: usize,
    pub deborde: bool,
}

impl<const N: usize> Octets<N> {
    pub const fn neuf() -> Self {
        Self { d: [0; N], n: 0, deborde: false }
    }
    pub fn vider(&mut self) {
        self.n = 0;
        self.deborde = false;
    }
    pub fn tout(&self) -> &[u8] {
        &self.d[..self.n]
    }
    pub fn mettre(&mut self, s: &[u8]) -> bool {
        if s.len() > N - self.n {
            self.deborde = true;
            return false;
        }
        self.d[self.n..self.n + s.len()].copy_from_slice(s);
        self.n += s.len();
        true
    }
    pub fn u8(&mut self, v: u8) {
        self.mettre(&[v]);
    }
    pub fn u16(&mut self, v: u16) {
        self.mettre(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.mettre(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.mettre(&v.to_le_bytes());
    }
}

impl<const N: usize> fmt::Write for Octets<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Texte tronqué plutôt qu'erreur : l'écran doit toujours s'afficher.
        let reste = N - self.n;
        if s.len() <= reste {
            self.mettre(s.as_bytes());
        } else {
            let mut k = reste;
            while k > 0 && !s.is_char_boundary(k) {
                k -= 1;
            }
            self.mettre(&s.as_bytes()[..k]);
            self.deborde = true;
        }
        Ok(())
    }
}

/// Texte d'écran : UTF-8, lignes séparées par '\n', pages forcées par '\x0c'.
pub type Texte<const N: usize> = Octets<N>;

impl<const N: usize> Octets<N> {
    pub fn texte(&self) -> &str {
        // Construit uniquement par write_str, coupé aux frontières.
        core::str::from_utf8(self.tout()).unwrap_or("?")
    }
}

/// Encodage Base45 (RFC 9285). Le jeu de caractères appartient au mode
/// alphanumérique QR, ce qui évite les conversions d'octets des lecteurs.
pub const B45: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

pub fn base45<const N: usize>(src: &[u8], out: &mut Octets<N>) {
    let mut i = 0;
    while i + 1 < src.len() {
        let v = src[i] as u32 * 256 + src[i + 1] as u32;
        out.u8(B45[(v % 45) as usize]);
        out.u8(B45[((v / 45) % 45) as usize]);
        out.u8(B45[(v / 2025) as usize]);
        i += 2;
    }
    if i < src.len() {
        let v = src[i] as u32;
        out.u8(B45[(v % 45) as usize]);
        out.u8(B45[(v / 45) as usize]);
    }
}

pub fn hex<const N: usize>(src: &[u8], out: &mut Octets<N>) {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    for &b in src {
        out.u8(H[(b >> 4) as usize]);
        out.u8(H[(b & 15) as usize]);
    }
}
