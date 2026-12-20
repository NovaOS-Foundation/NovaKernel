// SPDX-License-Identifier: MIT
use super::{Screen, Trame};
use alloc::string::String;

/// Quota de rétention en octets UTF-8. Les lignes vides coûtent un octet.
pub(crate) const BUDGET: usize = 128 * 1024;

pub(crate) struct Rapport {
    screen: Screen,
    journal: String,
    police: Trame,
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

fn dessiner(screen:&mut Screen,s:&str,y:usize,police:Trame,encre:u32) {
    for (col,ch) in s.chars().take(screen.width/police.colonne()).enumerate() {
        police.tracer(screen,col*police.colonne(),y,ch,encre);
    }
}

impl Rapport {
    pub(crate) fn new(mut screen: Screen) -> Option<Self> {
        // La ligne d'état doit pouvoir présenter le refus et un numéro de page.
        let police=screen.police();
        if screen.width / police.colonne() < 20 || screen.height / police.ligne() < 3 {
            return None;
        }
        let papier = screen.rgb(5, 12, 22);
        let encre = screen.rgb(255, 255, 255);
        screen.fill(0, 0, screen.width, screen.height, papier);
        Some(Self {
            screen,
            journal: String::new(),
            police,
            premier: 0,
            lignes: 0,
            plein: false,
            verdict: None,
            papier,
            encre,
        })
    }

    fn geometrie(&self) -> (usize, usize, usize) {
        let h = self.police.ligne();
        (self.screen.width / self.police.colonne(), self.screen.height / h - 1, h)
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
        dessiner(&mut self.screen, &texte, corps * h, self.police, self.encre);
    }

    fn recomposer(&mut self) {
        let (cols, corps, h) = self.geometrie();
        let mut i = 0;
        self.screen
            .fill(0, 0, self.screen.width, self.screen.height, self.papier);
        lignes(&self.journal, cols, |s| {
            if i >= self.premier && i - self.premier < corps {
                dessiner(&mut self.screen, s, (i - self.premier) * h, self.police, self.encre);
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

    #[cfg(feature = "novalogs-diagnostic-q35")]
    pub(crate) fn journal_export(&self) -> Option<&str> {
        (!self.plein).then_some(self.journal.as_str())
    }

    /// Texte complet de la console, même saturée (la saturation est signalée à part).
    #[cfg(feature = "novalogs-usb-ecriture")]
    pub(crate) fn journal_brut(&self) -> (&str, bool) {
        (self.journal.as_str(), self.plein)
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
                self.police,
                self.encre,
            );
            self.lignes += 1;
        });
        self.pied();
    }

    #[cfg(feature="photo-decodeurs")]
    pub(crate) fn position_ligne(&self) -> usize { self.lignes }

    #[cfg(feature="photo-decodeurs")]
    pub(crate) fn cadrer(&mut self, debut:usize) {
        self.premier=debut.max(self.lignes.saturating_sub(self.geometrie().1));
        self.recomposer();
    }

    pub(crate) fn terminer(&mut self, ok: bool) {
        self.verdict = Some(ok && !self.plein);
        self.pied();
    }
}

#[cfg(all(feature="collecte-pci",target_arch="x86_64"))]
#[path="optique.rs"]
mod optique;

#[cfg(all(feature="collecte-pci",target_arch="x86_64"))]
impl Rapport {
    /// La planche remplace la synthèse uniquement dans l'entrée optique.
    /// Garder les codes visibles au parcage, sans clavier ni minuterie.
    pub(crate) fn exporter_qr(&mut self, data: &[u8], brut: bool,hz:u64) -> Result<(), &'static str> {
        use alloc::format;
        let (w,h)=(self.screen.width,self.screen.height);
        let hauteur=h.saturating_sub(2*self.police.ligne());
        let pile=crate::sched::check_optical_stack();
        use crate::memory::firmware::mmio::temps::{tic,us};
        let mut bornes=(0,0);
        let plan=optique::Plan::mesurer(data,brut,w,hauteur,||bornes=(bornes.1,tic()))?;
        let noir=self.screen.rgb(0,0,0);
        let blanc=self.screen.rgb(255,255,255);
        let x=(w-plan.colonnes*plan.cote)/2;
        let y=(hauteur-plan.total.div_ceil(plan.colonnes)*plan.cote)/2;
        let debut=tic();
        self.screen.fill(0,0,w,h,blanc);
        if let Err(e)=plan.dessiner(|a,b,p|self.screen.fill(x+a,y+b,p,p,noir)){
            self.recomposer();
            return Err(e);
        }
        let temps=format!("Zstd {} us | rendu {} us",
            us(bornes.1.checked_sub(bornes.0).unwrap_or(u64::MAX),hz),
            us(tic().checked_sub(debut).unwrap_or(u64::MAX),hz));
        crate::hal::log(format_args!("NVCHRONO {temps}"));
        let codec=if plan.compresse(){"Zstd"}else{"brut"};
        let titre=format!("NovaOS QR fixes | {codec} {} -> {} octets | {} codes a photographier",data.len(),plan.flux().len(),plan.total);
        let complet=format!("{titre} | {temps}");
        let court=format!("NovaOS {codec} {} QR | {temps}",plan.total);
        let titre=if complet.len()<=self.surface().2 {complet} else if court.len()<=self.surface().2 {court} else {titre};
        dessiner(&mut self.screen,&titre,hauteur,self.police,noir);
        if crate::sched::check_optical_stack()!=pile {return Err("pile optique modifiee");}
        crate::hal::log(format_args!("NVPILE {pile} temoin intact"));
        crate::hal::log(format_args!("NVPLAN {codec} {} {} {} {}",data.len(),plan.flux().len(),plan.total,plan.pas));
        for i in 1..=plan.total {
            crate::live_smp::page_optique_rendue();
            crate::hal::log(format_args!("NVQR {i}/{}",plan.total));
        }
        Ok(())
    }

    pub(crate) fn verdict_qr(&mut self,texte:&str) {
        let y=self.screen.height-self.police.ligne();
        let noir=self.screen.rgb(0,0,0);
        dessiner(&mut self.screen,texte,y,self.police,noir);
    }
}
