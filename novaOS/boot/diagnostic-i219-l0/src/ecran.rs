// SPDX-License-Identifier: MIT
//! Écriture directe dans le tampon GOP, dans le mode courant (aucun
//! changement de mode). Utilisable avant et après ExitBootServices.
use core::ptr::write_volatile;
use font8x8::legacy::{BASIC_LEGACY, LATIN_LEGACY};
use qrcodegen_no_heap::QrCode;

#[derive(Clone, Copy)]
pub struct Ecran {
    pub base: u64,
    pub l: u32,
    pub h: u32,
    pub pas: u32,
    /// Décalages des composantes rouge, verte, bleue dans un pixel 32 bits.
    pub dr: u32,
    pub dv: u32,
    pub db: u32,
    /// Échelle de la police (cellule 8x8 multipliée).
    pub ech: u32,
}

#[derive(Clone, Copy)]
pub struct Couleur(pub u8, pub u8, pub u8);
pub const NOIR: Couleur = Couleur(0, 0, 0);
pub const BLANC: Couleur = Couleur(255, 255, 255);
pub const GRIS: Couleur = Couleur(170, 170, 170);
pub const JAUNE: Couleur = Couleur(255, 220, 0);
pub const ROUGE: Couleur = Couleur(255, 80, 80);
pub const VERT: Couleur = Couleur(90, 230, 120);

fn decalage(masque: u32) -> Option<u32> {
    if masque == 0 || masque.count_ones() != 8 {
        return None;
    }
    let d = masque.trailing_zeros();
    (masque >> d == 0xff).then_some(d)
}

impl Ecran {
    /// format : 0 RGB, 1 BGR, 2 masque, 3 Blt seulement (refusé).
    pub fn neuf(base: u64, l: u32, h: u32, pas: u32, format: u32, masques: [u32; 3], taille: u64) -> Option<Self> {
        let (dr, dv, db) = match format {
            0 => (0, 8, 16),
            1 => (16, 8, 0),
            2 => (decalage(masques[0])?, decalage(masques[1])?, decalage(masques[2])?),
            _ => return None,
        };
        if base == 0 || l < 320 || h < 200 || pas < l || (pas as u64) * (h as u64) * 4 > taille {
            return None;
        }
        // Viser au moins 80 colonnes et 40 lignes lisibles.
        let ech = (l / (82 * 8)).min(h / (42 * 8)).clamp(1, 4);
        Some(Self { base, l, h, pas, dr, dv, db, ech })
    }

    fn valeur(&self, c: Couleur) -> u32 {
        (c.0 as u32) << self.dr | (c.1 as u32) << self.dv | (c.2 as u32) << self.db
    }

    pub fn cases(&self) -> (u32, u32) {
        (self.l / (8 * self.ech), self.h / (8 * self.ech))
    }

    pub fn rect(&self, x: u32, y: u32, l: u32, h: u32, c: Couleur) {
        let v = self.valeur(c);
        let x1 = (x + l).min(self.l);
        let y1 = (y + h).min(self.h);
        for yy in y.min(self.h)..y1 {
            let ligne = self.base + (yy as u64) * (self.pas as u64) * 4;
            for xx in x.min(self.l)..x1 {
                // SAFETY: bornes vérifiées contre la géométrie GOP ; tampon
                // de trame décrit par le firmware, identité physique.
                unsafe { write_volatile((ligne + xx as u64 * 4) as usize as *mut u32, v) }
            }
        }
    }

    pub fn effacer(&self) {
        self.rect(0, 0, self.l, self.h, NOIR);
    }

    fn glyphe(c: char) -> [u8; 8] {
        let n = c as u32;
        if n < 128 {
            BASIC_LEGACY[n as usize]
        } else if (0xa0..=0xff).contains(&n) {
            LATIN_LEGACY[(n - 0xa0) as usize]
        } else {
            BASIC_LEGACY[b'?' as usize]
        }
    }

    /// Écrit une ligne en case (col, lig). Retourne le nombre de cases.
    pub fn ecrire(&self, col: u32, lig: u32, s: &str, c: Couleur) -> u32 {
        let e = self.ech;
        let (nc, _) = self.cases();
        let mut x = col;
        for ch in s.chars() {
            if x >= nc {
                break;
            }
            let g = Self::glyphe(ch);
            for (ry, ligne) in g.iter().enumerate() {
                for rx in 0..8u32 {
                    if ligne >> rx & 1 != 0 {
                        self.rect((x * 8 + rx) * e, (lig * 8 + ry as u32) * e, e, e, c);
                    }
                }
            }
            x += 1;
        }
        x - col
    }

    /// Dessine un QR avec sa zone de silence de 4 modules.
    pub fn qr(&self, q: &QrCode, x: u32, y: u32, m: u32) {
        let n = q.size() as u32;
        self.rect(x, y, (n + 8) * m, (n + 8) * m, BLANC);
        for j in 0..n {
            for i in 0..n {
                if q.get_module(i as i32, j as i32) {
                    self.rect(x + (i + 4) * m, y + (j + 4) * m, m, m, NOIR);
                }
            }
        }
    }
}
