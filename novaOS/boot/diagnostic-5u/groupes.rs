// SPDX-License-Identifier: MIT
use super::{Adresse, Inventaire, PontIsole, Refus, Resultat, ajouter};
use alloc::vec::Vec;

impl Inventaire<'_> {
    /// Métadonnées de groupe uniquement. Une remise à froid doit également
    /// prouver la propriété et le drainage de tous les utilisateurs de la DRHD.
    pub fn groupe_dma(&self, source: Adresse, x2apic: bool) -> Resultat<(u64, u8, Vec<u16>)> {
        self.groupe_avec_ponts(source, x2apic, &[])
    }

    pub fn groupe_avec_ponts(
        &self,
        source: Adresse,
        x2apic: bool,
        ponts: &[PontIsole],
    ) -> Resultat<(u64, u8, Vec<u16>)> {
        self.groupe_controle(source, x2apic, |adresse, plage| {
            let mut preuves = ponts
                .iter()
                .filter(|p| p.adresse == adresse && p.buses == plage);
            if preuves.next().is_none() || preuves.next().is_some() {
                return Err(Refus::Portee);
            }
            Ok(())
        })
    }

    pub(crate) fn groupe_controle(
        &self,
        source: Adresse,
        x2apic: bool,
        mut verifier: impl FnMut(Adresse, (u8, u8)) -> Resultat<()>,
    ) -> Resultat<(u64, u8, Vec<u16>)> {
        self.valider_titulaires()?;
        let i = self.index(source)?;
        let unite = self.affectation[i];
        if self.drapeaux & 1 == 0 || (x2apic && self.drapeaux & 2 != 0) {
            return Err(Refus::Unite);
        }
        if self.fonctions[i].titulaire != Some(source) {
            return Err(Refus::Alias);
        }
        let mut sids = Vec::new();
        for (j, f) in self
            .fonctions
            .iter()
            .enumerate()
            .filter(|(_, f)| f.titulaire == Some(source))
        {
            if self
                .sources_irq
                .iter()
                .any(|irq| irq.unite == unite && irq.adresse == f.adresse)
            {
                return Err(Refus::Ambigu);
            }
            if self.reservations.iter().any(|(m, _)| m.contient(j)) {
                return Err(Refus::Reservation);
            }
            if f.pont.is_some() {
                return Err(Refus::Portee);
            }
            let mut bus = f.adresse.pci().bus;
            while bus != 0 {
                // Une fenêtre subordonnée peut contenir plusieurs bus. Seul
                // le bus secondaire prouve une liaison directe avec ce port.
                let mut parents = self
                    .fonctions
                    .iter()
                    .filter(|p| p.adresse.segment == source.segment)
                    .filter_map(|p| p.pont.filter(|&(s, _)| s == bus).map(|plage| (p, plage)));
                let (parent, plage) = parents.next().ok_or(Refus::Portee)?;
                if parents.next().is_some() {
                    return Err(Refus::Ambigu);
                }
                verifier(parent.adresse, plage)?;
                bus = parent.adresse.pci().bus;
            }
            ajouter(&mut sids, f.adresse.rid)?;
        }
        sids.sort_unstable();
        Ok((unite, self.bits, sids))
    }

    pub fn racine_neuve_possible(&self, source: Adresse) -> Resultat<()> {
        let unite = self.unite(source)?;
        for (j, f) in self
            .fonctions
            .iter()
            .enumerate()
            .filter(|(j, _)| self.affectation[*j] == unite)
        {
            if self.reservations.iter().any(|(m, _)| m.contient(j)) {
                return Err(Refus::Reservation);
            }
            if f.pont.is_some() {
                return Err(Refus::Portee);
            }
        }
        Ok(())
    }
}
