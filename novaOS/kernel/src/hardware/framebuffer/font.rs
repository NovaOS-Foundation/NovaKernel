// SPDX-License-Identifier: MIT
//! Trames Spleen sous BSD-2-Clause, voir licenses/Spleen.txt.
//! Même tracé sans allocation avant et après le changement de racine CPU.
use super::Screen;

#[derive(Clone, Copy)]
pub(crate) struct Police {
    largeur: usize,
    facteur: usize,
}

impl Police {
    pub fn automatique(w: usize, h: usize) -> Self {
        // Viser environ 105 colonnes et 36 lignes. Chaque dessin est natif,
        // avec un agrandissement entier identique sur les deux axes.
        let petit = (w / 960).min(h / 680).max(1);
        let grand = (w / 1440).min(h / 960);
        if 12 * grand >= 8 * petit {
            Self {
                largeur: 12,
                facteur: grand,
            }
        } else {
            Self {
                largeur: 8,
                facteur: petit,
            }
        }
    }
    pub fn petite() -> Self {
        Self {
            largeur: 8,
            facteur: 1,
        }
    }
    pub fn colonne(self) -> usize {
        (self.largeur + 1) * self.facteur
    }
    pub fn ligne(self) -> usize {
        (2 * self.largeur + 2) * self.facteur
    }
    pub fn tracer(self, s: &mut Screen, x: usize, y: usize, ch: char, encre: u32) {
        let rang = match ch {
            ' '..='~' => ch as usize - 32,
            '\u{a0}'..='ÿ' => 95 + ch as usize - 160,
            'Œ' => 191,
            'œ' => 192,
            'Ÿ' => 193,
            '€' => 194,
            _ => '?' as usize - 32,
        };
        let z = self.facteur;
        let (donnees, pas): (&[u8], usize) = if self.largeur == 8 {
            (include_bytes!("spleen-8x16.bin"), 1)
        } else {
            (include_bytes!("spleen-12x24.bin"), 2)
        };
        let hauteur = self.largeur * 2;
        if s.width.saturating_sub(x) < self.largeur * z || s.height.saturating_sub(y) < hauteur * z
        {
            return;
        }
        for j in 0..hauteur {
            let debut = (rang * hauteur + j) * pas;
            for i in 0..self.largeur {
                if donnees[debut + i / 8] & (0x80 >> (i % 8)) != 0 {
                    s.fill(x + i * z, y + j * z, z, z, encre);
                }
            }
        }
    }
}

impl Screen {
    pub(crate) fn police(&self) -> Police {
        Police::automatique(self.width, self.height)
    }
}
