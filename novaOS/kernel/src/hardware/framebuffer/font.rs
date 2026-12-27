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
    /// Session du PC : 9×18 en 1920 × 1080, soit 190 colonnes sur 51 lignes dans nsh.
    pub fn session(w: usize, h: usize) -> Self {
        // Choisir la plus grande matrice entière qui laisse environ
        // 160 colonnes et 54 lignes. À égalité préférer le dessin natif
        // le plus détaillé. Le minimum reste le 8×16, sans réduction.
        let mut choix = Self::petite();
        for largeur in [8, 9, 10, 12] {
            let facteur = (w / (160 * (largeur + 1))).min(h / (54 * (2 * largeur + 2)));
            if largeur * facteur >= choix.largeur * choix.facteur {
                choix = Self { largeur, facteur };
            }
        }
        choix
    }
    pub fn automatique(w: usize, h: usize) -> Self {
        let choix = Self::session(w, h);
        // Sur la grille intermédiaire sans zoom, privilégier les 60
        // lignes du dessin natif 8×16 si le 9×18 laisse moins de 60 lignes,
        // pied de page compris. Conserver les grandes matrices et zooms entiers.
        if choix.largeur == 9 && choix.facteur == 1 && h / choix.ligne() < 60 {
            return Self::petite();
        }
        choix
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
    /// Épaisseur du trait le plus fin, aussi large que l'espace entre deux colonnes.
    pub fn trait_fin(self) -> usize {
        self.facteur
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
        } else if self.largeur == 9 {
            (include_bytes!("spleen-9x18.bin"), 2)
        } else if self.largeur == 10 {
            (include_bytes!("spleen-10x20.bin"), 2)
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
