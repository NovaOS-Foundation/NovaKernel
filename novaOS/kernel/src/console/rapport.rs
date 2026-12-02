// SPDX-License-Identifier: MIT
use super::{Screen, glyph};
use alloc::string::String;

/// Quota de rétention en octets UTF-8. Les lignes vides coûtent un octet.
pub(crate) const BUDGET: usize = 128 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Police {
    Compacte,
    Haute,
}

impl Police {
    fn hauteur(self) -> usize {
        match self {
            Self::Compacte => 8,
            Self::Haute => 16,
        }
    }
}

pub(crate) struct Rapport {
    screen: Screen,
    journal: String,
    police: Police,
    premier: usize,
    lignes: usize,
    plein: bool,
    verdict: Option<bool>,
    papier: u32,
    encre: u32,
}

fn lignes(s: &str, colonnes: usize, mut afficher: impl FnMut(&str)) {
    for logique in s.split_terminator('\n') {
        let mut debut = 0;
        for (i, (offset, _)) in logique.char_indices().enumerate() {
            if i != 0 && i % colonnes == 0 {
                afficher(&logique[debut..offset]);
                debut = offset;
            }
        }
        afficher(&logique[debut..]);
    }
}

fn dessiner(screen: &mut Screen, s: &str, y: usize, h: usize, encre: u32) {
    for (col, ch) in s.chars().take(screen.width / 8).enumerate() {
        for (j, bits) in glyph(ch).into_iter().enumerate() {
            for i in 0..8 {
                if bits & (1 << i) != 0 {
                    screen.fill(8 * col + i, y + j * (h / 8), 1, h / 8, encre);
                }
            }
        }
    }
}

impl Rapport {
    pub(crate) fn new(mut screen: Screen) -> Option<Self> {
        // La ligne d'état doit pouvoir présenter le refus et un numéro de page.
        if screen.width / 8 < 20 || screen.height / 8 < 3 {
            return None;
        }
        let papier = screen.rgb(16, 24, 39);
        let encre = screen.rgb(232, 241, 251);
        screen.fill(0, 0, screen.width, screen.height, papier);
        Some(Self {
            screen,
            journal: String::new(),
            police: Police::Compacte,
            premier: 0,
            lignes: 0,
            plein: false,
            verdict: None,
            papier,
            encre,
        })
    }

    fn geometrie(&self) -> (usize, usize, usize) {
        let h = self.police.hauteur();
        (self.screen.width / 8, self.screen.height / h - 1, h)
    }

    pub(crate) fn surface(&self) -> (usize, usize, usize, usize) {
        let (cols, corps, _) = self.geometrie();
        (self.screen.width, self.screen.height, cols, corps + 1)
    }

    fn pied(&mut self) {
        let (_, corps, h) = self.geometrie();
        let etat = if self.plein {
            "REFUS RAM"
        } else {
            match self.verdict {
                Some(true) => "OK",
                Some(false) => "REFUS",
                None => "Diagnostic",
            }
        };
        let texte = alloc::format!(
            "{etat} | {}/{}",
            self.premier / corps + 1,
            self.lignes.max(1).div_ceil(corps)
        );
        self.screen
            .fill(0, corps * h, self.screen.width, h, self.papier);
        dessiner(&mut self.screen, &texte, corps * h, h, self.encre);
    }

    fn recomposer(&mut self) {
        let (cols, corps, h) = self.geometrie();
        let mut i = 0;
        self.screen
            .fill(0, 0, self.screen.width, self.screen.height, self.papier);
        lignes(&self.journal, cols, |s| {
            if i >= self.premier && i - self.premier < corps {
                dessiner(&mut self.screen, s, (i - self.premier) * h, h, self.encre);
            }
            i += 1;
        });
        self.lignes = i;
        self.pied();
    }

    // L'appelant doit posséder l'entrée de la session. Le diagnostic passif
    // n'acquiert aucune capacité clavier pour parcourir le tampon.
    pub(crate) fn defiler(&mut self, deplacement: isize) {
        let (_, corps, _) = self.geometrie();
        self.premier = self
            .premier
            .saturating_add_signed(deplacement)
            .min(self.lignes.saturating_sub(1) / corps * corps);
        self.recomposer();
    }

    pub(crate) fn page(&mut self, suivante: bool) {
        let (_, corps, _) = self.geometrie();
        self.defiler(if suivante {
            corps as isize
        } else {
            -(corps as isize)
        });
    }

    pub(crate) fn police(&mut self, police: Police) -> bool {
        if self.screen.height / police.hauteur() < 3 {
            return false;
        }
        self.police = police;
        let (_, corps, _) = self.geometrie();
        self.premier = self.lignes.saturating_sub(1) / corps * corps;
        self.recomposer();
        true
    }

    pub(crate) fn place(&mut self, texte: &str) -> bool {
        if self.plein || texte.len() >= BUDGET - self.journal.len() {
            return false;
        }
        let requis = self.journal.len() + texte.len() + 1;
        if requis > self.journal.capacity() {
            let cible = requis.max(256).max(2 * self.journal.capacity()).min(BUDGET);
            return self
                .journal
                .try_reserve_exact(cible - self.journal.len())
                .is_ok();
        }
        true
    }

    pub(crate) fn memoire(&self) -> (usize, usize) {
        (self.journal.len(), self.journal.capacity())
    }

    pub(crate) fn line(&mut self, texte: &str) {
        if !self.place(texte) {
            self.plein = true;
            self.pied();
            return;
        }
        let ancien = self.journal.len();
        self.journal.push_str(texte);
        self.journal.push('\n');
        let (cols, corps, h) = self.geometrie();
        // La saisie d'une nouvelle ligne ramène la vue à la fin du journal.
        if self.lignes > 0 && self.premier != (self.lignes - 1) / corps * corps {
            let mut nouvelles = 0;
            lignes(&self.journal[ancien..], cols, |_| nouvelles += 1);
            self.premier = (self.lignes + nouvelles - 1) / corps * corps;
            self.recomposer();
            return;
        }
        lignes(&self.journal[ancien..], cols, |s| {
            if self.lignes - self.premier == corps {
                self.premier = self.lignes;
                self.screen
                    .fill(0, 0, self.screen.width, corps * h, self.papier);
            }
            dessiner(
                &mut self.screen,
                s,
                (self.lignes - self.premier) * h,
                h,
                self.encre,
            );
            self.lignes += 1;
        });
        self.pied();
    }

    pub(crate) fn terminer(&mut self, ok: bool) {
        self.verdict = Some(ok && !self.plein);
        self.pied();
    }
}
