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
    /// 8×16 en 1920 × 1080, soit 211 colonnes sur 57 lignes dans nsh.
    pub fn automatique(w: usize, h: usize) -> Self {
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
        self.trace(s, x, y, ch, encre, false);
    }
    /// Chaque trait gagne un point à droite, sauf là où il fermerait un jour de la lettre. La
    /// colonne libre après la lettre reçoit le dernier.
    #[cfg_attr(not(pile_usb), allow(dead_code))]
    pub fn tracer_gras(self, s: &mut Screen, x: usize, y: usize, ch: char, encre: u32) {
        self.trace(s, x, y, ch, encre, true);
    }
    fn trace(self, s: &mut Screen, x: usize, y: usize, ch: char, encre: u32, gras: bool) {
        if matches!(ch, '–' | '—') {
            // Tiret long : un trait à mi-hauteur, sans dessin dans la police.
            let z = self.facteur;
            if s.width.saturating_sub(x) >= self.colonne() && s.height.saturating_sub(y) >= self.ligne() {
                s.fill(x, y + self.largeur * z, self.largeur * z, z, encre);
            }
            return;
        }
        let rang = match ch {
            ' '..='~' => ch as usize - 32,
            '\u{a0}'..='ÿ' => 95 + ch as usize - 160,
            'Œ' => 191,
            'œ' => 192,
            'Ÿ' => 193,
            '€' => 194,
            '‘' | '’' => '\'' as usize - 32,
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
            // La lettre à partir du bit de poids fort, dans l'ordre de l'écran.
            let mut points = donnees[debut..debut + pas].iter().zip([24, 16]).fold(0, |p, (&o, n)| p | u32::from(o) << n);
            points &= !(u32::MAX >> self.largeur);
            if gras {
                let ajout = points >> 1 & !points;
                points |= ajout & !(points << 1);
            }
            for i in 0..self.largeur + usize::from(gras) {
                if points & (1 << 31 >> i) != 0 {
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
