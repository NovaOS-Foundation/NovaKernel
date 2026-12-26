// SPDX-License-Identifier: MIT
//! Domaine DMA d'une seule fonction PCI, sous la garde permanente.
//!
//! La fonction ne voit que les pages posées ici, avec les droits demandés, à
//! des adresses qui ne désignent rien si VT-d est contourné. Les tables sont
//! gardées et réutilisées d'une ouverture à l'autre : rien ne s'accumule.
use super::garde_pmr::{Cadres, ECRITURE, ETENDUE, LECTURE, Refus};

/// Pages posables à la fois, chacune suivie d'une adresse absente.
pub const PAGES_MAX: usize = 1024;
/// Numéro 0 réservé par le matériel, 1 à l'écran, 2 aux essais I219.
pub const PREMIER_NUMERO: u16 = 3;
const MARGE: u64 = 0x1_0000;
const PAS: u64 = 0x2000;

#[derive(Debug, PartialEq, Eq)]
pub struct Domaine {
    rid: u16,
    numero: u16,
    base: u64,
    sommet: u64,
    posees: usize,
}

/// Adresse vue par la carte pour la page `n`.
pub fn adresse(base: u64, n: usize) -> u64 {
    base + MARGE + n as u64 * PAS
}

impl Domaine {
    pub fn nouveau(c: &mut impl Cadres, cap: u64, rid: u16, numero: u16, base: u64) -> Result<Self, Refus> {
        let largeur = (((cap >> 16) & 63) + 1).min(48);
        // Quatre niveaux, aucun tampon d'écriture à vider à part.
        if cap & (1 << 10 | 1 << 4) != 1 << 10
            || numero < PREMIER_NUMERO
            || u32::from(numero) >= 1 << (4 + 2 * (cap & 7)).min(16)
        {
            return Err(Refus::Capacite);
        }
        if base == 0 || base % ETENDUE != 0 || base.checked_add(ETENDUE).is_none_or(|f| f > 1 << largeur) {
            return Err(Refus::Reservation);
        }
        Ok(Self { rid, numero, base, sommet: c.nouveau().ok_or(Refus::Memoire)?, posees: 0 })
    }
    pub fn rid(&self) -> u16 {
        self.rid
    }
    pub fn posees(&self) -> usize {
        self.posees
    }
    pub fn adresse(&self, n: usize) -> u64 {
        adresse(self.base, n)
    }

    /// Dernière table et rang de la page `n`, sans rien créer.
    fn feuille(&self, c: &impl Cadres, n: usize) -> Option<(u64, usize)> {
        let a = self.adresse(n);
        let mut t = self.sommet;
        for niveau in (1..4).rev() {
            let e = c.lire(t, (a >> (12 + 9 * niveau)) as usize & 511);
            if e & 3 == 0 {
                return None;
            }
            t = e & !4095;
        }
        Some((t, (a >> 12) as usize & 511))
    }

    /// Table qui portera l'adresse `a`, créée vide avec ses parentes si besoin.
    /// Une table vide n'accorde aucune page.
    fn descendre(&self, c: &mut impl Cadres, a: u64) -> Result<u64, Refus> {
        let mut t = self.sommet;
        for niveau in (1..4).rev() {
            let i = (a >> (12 + 9 * niveau)) as usize & 511;
            let e = c.lire(t, i);
            t = if e & 3 != 0 { e & !4095 } else {
                let neuf = c.nouveau().ok_or(Refus::Memoire)?;
                c.ecrire(t, i, neuf | 3);
                neuf
            };
        }
        Ok(t)
    }

    /// Construit d'avance les tables des premières pages et celle du bus. Rien
    /// n'est ouvert : aucune page n'est posée et la fonction reste sans contexte.
    pub fn preparer(&self, c: &mut impl Cadres, racine: u64) -> Result<(), Refus> {
        self.descendre(c, self.adresse(0))?;
        self.table_du_bus(c, racine).map(|_| ())
    }

    /// Pose une page. Une place occupée est refusée : il faut la retirer.
    pub fn poser(&mut self, c: &mut impl Cadres, n: usize, page: u64, droits: u64) -> Result<u64, Refus> {
        if n >= PAGES_MAX || page == 0 || page & 4095 != 0 || page >> 52 != 0
            || droits == 0 || droits & !(LECTURE | ECRITURE) != 0
        {
            return Err(Refus::Reservation);
        }
        let a = self.adresse(n);
        let t = self.descendre(c, a)?;
        let i = (a >> 12) as usize & 511;
        if c.lire(t, i) != 0 {
            return Err(Refus::Reservation);
        }
        c.ecrire(t, i, page | droits);
        self.posees += 1;
        Ok(a)
    }

    /// Retire une page. Sans effet si elle est déjà absente. L'appelant vide
    /// ensuite les caches de l'unité, avant tout réemploi du cadre.
    pub fn oter(&mut self, c: &mut impl Cadres, n: usize) {
        if n >= PAGES_MAX {
            return;
        }
        if let Some((t, i)) = self.feuille(c, n) {
            if c.lire(t, i) != 0 {
                c.ecrire(t, i, 0);
                self.posees -= 1;
            }
        }
    }
    pub fn tout_oter(&mut self, c: &mut impl Cadres) {
        (0..PAGES_MAX).for_each(|n| if self.posees != 0 { self.oter(c, n) });
    }

    fn contexte(&self) -> (u64, u64) {
        // Quatre niveaux, requêtes non traduites seulement.
        (self.sommet | 1, u64::from(self.numero) << 8 | 2)
    }

    fn table_du_bus(&self, c: &mut impl Cadres, racine: u64) -> Result<u64, Refus> {
        let bus = usize::from(self.rid >> 8) * 2;
        let e = c.lire(racine, bus);
        if e & 1 != 0 {
            return Ok(e & !4095);
        }
        let t = c.nouveau().ok_or(Refus::Memoire)?;
        c.ecrire(racine, bus, t | 1);
        Ok(t)
    }

    /// Ouvre le domaine à la fonction. Le mot de présence est écrit en dernier.
    pub fn ouvrir(&self, c: &mut impl Cadres, racine: u64) -> Result<(), Refus> {
        let t = self.table_du_bus(c, racine)?;
        let i = usize::from(self.rid & 255) * 2;
        if (c.lire(t, i), c.lire(t, i + 1)) != (0, 0) {
            return Err(Refus::Reservation);
        }
        let (bas, haut) = self.contexte();
        c.ecrire(t, i + 1, haut);
        c.ecrire(t, i, bas);
        Ok(())
    }

    /// La fonction n'a plus aucun accès après le vidage fait par l'appelant.
    /// Un contexte étranger n'est jamais effacé.
    pub fn fermer(&self, c: &mut impl Cadres, racine: u64) -> Result<(), Refus> {
        let (bus, i) = (usize::from(self.rid >> 8) * 2, usize::from(self.rid & 255) * 2);
        let e = c.lire(racine, bus);
        if e & 1 == 0 {
            return Ok(());
        }
        let t = e & !4095;
        match (c.lire(t, i), c.lire(t, i + 1)) {
            (0, 0) => Ok(()),
            x if x == self.contexte() => {
                c.ecrire(t, i, 0);
                c.ecrire(t, i + 1, 0);
                Ok(())
            }
            _ => Err(Refus::Relecture),
        }
    }
    pub fn ouvert(&self, c: &impl Cadres, racine: u64) -> bool {
        let e = c.lire(racine, usize::from(self.rid >> 8) * 2);
        let i = usize::from(self.rid & 255) * 2;
        e & 1 != 0 && (c.lire(e & !4095, i), c.lire(e & !4095, i + 1)) == self.contexte()
    }
}

#[cfg(test)]
#[path = "tests_domaine.rs"]
mod tests;
