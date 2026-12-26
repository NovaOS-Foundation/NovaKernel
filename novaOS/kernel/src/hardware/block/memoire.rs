// SPDX-License-Identifier: MIT
//! Disque de session en mémoire, pour un PC. Aucun périphérique, aucun DMA : les
//! secteurs sont des cadres privés du noyau, perdus à l'arrêt. Il survit à la fin
//! d'une session, la suivante le retrouve.
use super::{Error, PAGE, Result, lease};
use crate::{memory, sched::sync::Mutex};
use alloc::vec::Vec;

/// 8 Mio.
const PAGES: usize = 2048;
static RANGE: Mutex<Option<Disque>> = Mutex::new(None);

pub(super) struct Disque {
    /// Alias noyau de chaque cadre. Le dernier assemble un secteur reçu par morceaux.
    pages: Vec<(u64, *mut [u8; PAGE])>,
}
// Sûreté : cadres possédés par ce seul disque, jamais projetés ailleurs.
unsafe impl Send for Disque {}

impl Disque {
    fn neuf() -> Result<Self> {
        let mut pages = Vec::new();
        pages.try_reserve_exact(PAGES + 1).map_err(|_| Error::Memory)?;
        let mut d = Self { pages };
        for _ in 0..=PAGES {
            // Cadre mis à zéro par l'allocateur et tenu hors de la mémoire commune.
            let (pa, base) = memory::pin_dma().map_err(|_| Error::Memory)?;
            d.pages.push((pa, base as *mut [u8; PAGE]));
        }
        Ok(d)
    }
    pub(super) fn secteurs(&self) -> u64 {
        (self.pages.len() - 1) as u64
    }
    pub(super) fn page(&self, n: u64) -> Result<&[u8; PAGE]> {
        let n = usize::try_from(n).ok().filter(|n| *n < self.pages.len() - 1).ok_or(Error::Geometry)?;
        // Sûreté : cadre vivant et aligné, l'emprunt suit celui du disque.
        Ok(unsafe { &*self.pages[n].1 })
    }
    fn page_mut(&mut self, n: usize) -> &mut [u8; PAGE] {
        // Sûreté : cadre vivant et aligné, emprunt exclusif du disque.
        unsafe { &mut *self.pages[n].1 }
    }
    pub(super) fn ecrire(&mut self, n: u64, octets: &[u8; PAGE]) -> Result<()> {
        self.page(n)?;
        *self.page_mut(n as usize) = *octets;
        Ok(())
    }
    /// Morceau d'un secteur en cours de réception.
    pub(super) fn deposer(&mut self, a: usize, octets: &[u8]) {
        let tampon = self.pages.len() - 1;
        self.page_mut(tampon)[a..a + octets.len()].copy_from_slice(octets);
    }
    /// Le secteur complet remplace l'ancien.
    pub(super) fn valider(&mut self, n: u64) -> Result<()> {
        let tampon = *self.page_mut(self.pages.len() - 1);
        self.ecrire(n, &tampon)
    }
}
impl Drop for Disque {
    fn drop(&mut self) {
        for (pa, _) in self.pages.drain(..) {
            // Sûreté : cadre de `pin_dma`, sans autre utilisateur ; effacé avant restitution.
            unsafe { memory::release_dma(pa) }
        }
    }
}

/// Pose un disque vierge et rend ses cadres à l'ancien. Hors session seulement.
pub(crate) fn renouveler() -> Result<()> {
    drop(RANGE.lock().take());
    let neuf = Disque::neuf()?;
    *RANGE.lock() = Some(neuf);
    Ok(())
}
/// Bail de la prochaine session sur ce disque, au lieu de la carte.
pub(crate) fn ouvrir() -> Result<u64> {
    lease::begin_with(15, || RANGE.lock().take().ok_or(Error::Absent))
}
pub(super) fn ranger(d: Disque) {
    *RANGE.lock() = Some(d);
}
