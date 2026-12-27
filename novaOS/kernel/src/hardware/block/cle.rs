// SPDX-License-Identifier: MIT
//! Disque de session gardé sur la clé de démarrage. Les pages lues ou écrites restent en
//! mémoire jusqu'à la fin de la session. Une écriture n'atteint la clé qu'au vidage,
//! qui ne réussit qu'une fois tout relu : NovaFS ordonne ses générations par lui.
use super::{Error, PAGE, Result, lease};
use crate::{hardware::usb::fichiers, memory};
use alloc::vec::Vec;

/// Pages lues d'un coup autour de celle qui est demandée.
const LECTURE: usize = 16;

struct Page {
    pa: u64,
    octets: *mut [u8; PAGE],
    /// Différente de celle de la clé.
    modifiee: bool,
}
impl Page {
    fn neuve() -> Result<Self> {
        // Cadre mis à zéro par l'allocateur et tenu hors de la mémoire commune.
        let (pa, base) = memory::pin_dma().map_err(|_| Error::Memory)?;
        Ok(Self { pa, octets: base as *mut _, modifiee: false })
    }
    fn vue(&self) -> &[u8; PAGE] {
        // Sûreté : cadre vivant et aligné, l'emprunt suit celui de la page.
        unsafe { &*self.octets }
    }
    fn vue_mut(&mut self) -> &mut [u8; PAGE] {
        // Sûreté : idem, emprunt exclusif.
        unsafe { &mut *self.octets }
    }
}
impl Drop for Page {
    fn drop(&mut self) {
        // Sûreté : cadre de `pin_dma`, sans autre utilisateur ; effacé avant restitution.
        unsafe { memory::release_dma(self.pa) }
    }
}
// Sûreté : cadre possédé par cette seule page, jamais projeté ailleurs.
unsafe impl Send for Page {}

pub(super) struct Disque {
    ouverture: u64,
    pages: Vec<Option<Page>>,
    modifiees: Vec<u32>,
    /// Secteur reçu par morceaux.
    tampon: Page,
}

impl Disque {
    fn neuf() -> Result<Self> {
        let (ouverture, n) = fichiers::ouverte().ok_or(Error::Absent)?;
        let n = usize::try_from(n).map_err(|_| Error::Geometry)?;
        let (mut pages, mut modifiees) = (Vec::new(), Vec::new());
        pages.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        pages.resize_with(n, || None);
        modifiees.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        Ok(Self { ouverture, pages, modifiees, tampon: Page::neuve()? })
    }
    pub(super) fn secteurs(&self) -> u64 {
        self.pages.len() as u64
    }
    fn rang(&self, n: u64) -> Result<usize> {
        usize::try_from(n).ok().filter(|n| *n < self.pages.len()).ok_or(Error::Geometry)
    }
    /// Fait venir la page de la clé si elle n'est pas déjà là. Peut dormir.
    pub(super) fn amener(&mut self, n: u64) -> Result<()> {
        let n = self.rang(n)?;
        if self.pages[n].is_some() {
            return Ok(());
        }
        let debut = n - n % LECTURE;
        let lot = LECTURE.min(self.pages.len() - debut);
        let mut manque = false;
        let pages = &mut self.pages;
        let lu = fichiers::charger(self.ouverture, debut as u32, lot, |k, octets| {
            // Une page déjà là peut être plus récente que celle de la clé.
            let place = &mut pages[debut + k];
            if place.is_none() {
                match Page::neuve() {
                    Ok(mut p) => {
                        *p.vue_mut() = *octets;
                        *place = Some(p);
                    }
                    Err(_) => manque = true,
                }
            }
        });
        match lu {
            _ if manque => Err(Error::Memory),
            true => Ok(()),
            false => Err(Error::Absent),
        }
    }
    /// Page déjà amenée.
    pub(super) fn page(&self, n: u64) -> Result<&[u8; PAGE]> {
        self.pages[self.rang(n)?].as_ref().map(Page::vue).ok_or(Error::State)
    }
    /// Place pour une page remplacée en entier : l'ancienne n'est pas lue.
    pub(super) fn reserver(&mut self, n: u64) -> Result<()> {
        let n = self.rang(n)?;
        if self.pages[n].is_none() {
            self.pages[n] = Some(Page::neuve()?);
            // Jusqu'à son contenu, elle ne vaut pas celle de la clé.
            self.marquer(n);
        }
        Ok(())
    }
    fn marquer(&mut self, n: usize) {
        if let Some(p) = self.pages[n].as_mut().filter(|p| !p.modifiee) {
            p.modifiee = true;
            // Place réservée à la création, une page au plus une fois.
            self.modifiees.push(n as u32);
        }
    }
    pub(super) fn ecrire(&mut self, n: u64, octets: &[u8; PAGE]) -> Result<()> {
        let n = self.rang(n)?;
        *self.pages[n].as_mut().ok_or(Error::State)?.vue_mut() = *octets;
        self.marquer(n);
        Ok(())
    }
    pub(super) fn deposer(&mut self, a: usize, octets: &[u8]) {
        self.tampon.vue_mut()[a..a + octets.len()].copy_from_slice(octets);
    }
    pub(super) fn valider(&mut self, n: u64) -> Result<()> {
        let tampon = *self.tampon.vue();
        self.ecrire(n, &tampon)
    }
    /// Écrit sur la clé tout ce qui a changé. Peut dormir.
    pub(super) fn vider(&mut self) -> Result<()> {
        self.modifiees.sort_unstable();
        for lot in self.modifiees.chunks(fichiers::LOT) {
            let pages = &self.pages;
            let contenu = lot.iter().map(|&n| (n, pages[n as usize].as_ref().unwrap().vue()));
            if !fichiers::garder(self.ouverture, contenu) {
                return Err(Error::Absent);
            }
        }
        for n in self.modifiees.drain(..) {
            self.pages[n as usize].as_mut().unwrap().modifiee = false;
        }
        // Rien à écrire : la clé doit tout de même être encore là.
        fichiers::ouverte().filter(|(o, _)| *o == self.ouverture).map(|_| ()).ok_or(Error::Absent)
    }
}

/// Bail de la prochaine session sur la partition des fichiers de la clé ouverte.
pub(crate) fn ouvrir() -> Result<u64> {
    // Un échec ici n'a touché aucun matériel : il ne condamne pas les autres disques.
    lease::begin_with(15, || Disque::neuf().map_err(|_| Error::Absent))
}
