//! Domaine du disque sous la garde DMA permanente. Mêmes étapes que le banc
//! VT-d (`vtd.rs`), mais les unités appartiennent déjà au noyau : ce module ne
//! fait que poser, router et retirer pour le seul disque.
use super::{
    Device, Error, Pages, Result,
    io::{Region, wait},
};
use crate::hardware::garde_dma::{Refus, permanente::{self, Titre}};

const VECTEUR: u8 = 0x51;

impl From<Refus> for Error {
    fn from(r: Refus) -> Self {
        match r {
            // Pas de garde : le disque reste coupé.
            Refus::Capacite | Refus::Table => Error::Feature,
            Refus::Memoire => Error::Memory,
            Refus::Delai => Error::Timeout,
            Refus::Acces => Error::Fault,
            _ => Error::Quarantine,
        }
    }
}

pub(super) struct Domain {
    titre: Titre,
    apic: Region,
}
impl Domain {
    pub fn preparer(sid: u8) -> Result<Self> {
        let base = permanente::base();
        if base == 0 {
            return Err(Error::Feature);
        }
        // L'attente d'une interruption tardive lit le LAPIC du BSP en xAPIC.
        let apic = Region::map(0xfee0_0000, 321, 4096)?;
        if (apic.r32(0x20) >> 24) as usize != crate::smp::hardware(0) {
            return Err(Error::Route);
        }
        let titre = permanente::prendre(sid.into())?;
        super::IOVA.store(base, core::sync::atomic::Ordering::Release);
        super::LAPIC.store(apic.base() as u64, core::sync::atomic::Ordering::Release);
        Ok(Self { titre, apic })
    }
    /// La carte est encore coupée : `Device::ready` l'autorise en dernier.
    pub fn start(&mut self, _: &Pages) -> Result<()> {
        Ok(self.titre.ouvrir()?)
    }
    /// Droits 1 lecture, 2 écriture. Zéro retire la page.
    pub fn map(&mut self, _: &Pages, n: usize, pa: u64, rights: u32) -> Result<()> {
        if n >= 7 || pa % 4096 != 0 || rights > 3 {
            return Err(Error::Geometry);
        }
        self.titre.oter(n)?;
        if rights != 0 {
            let vue = self.titre.poser(n, pa, rights.into())?;
            assert_eq!(vue, super::addr(n));
        }
        Ok(())
    }
    pub fn retirer_slot(&mut self, _: &Pages, n: usize) -> Result<()> {
        Ok(self.titre.oter(n)?)
    }
    pub fn route(&mut self, _: &Pages, d: Device, on: bool) -> Result<()> {
        let (cap, table, _) = d.msix.ok_or(Error::Route)?;
        let ctrl = d.cfg.get(cap + 2, 2);
        if ctrl & 0x7ff != 1 {
            return Err(Error::Route);
        }
        if !on {
            table.w32(12, 1);
            d.cfg.put(cap + 2, 2, ctrl | 0x4000);
            return Ok(self.titre.derouter()?);
        }
        d.cfg.intx(false);
        d.cfg.put(cap + 2, 2, ctrl | 0xc000);
        d.common.w16(16, 0xffff); // aucune interruption de configuration
        d.common.w16(22, 0);
        d.common.w16(26, 0);
        if d.common.r16(26) != 0 || d.common.r16(16) != 0xffff {
            return Err(Error::Route);
        }
        let m = self.titre.router(VECTEUR)?;
        table.w32(12, 1);
        table.w32(0, m.adresse);
        table.w32(4, 0);
        table.w32(8, m.donnee.into());
        table.w32(16 + 12, 1);
        table.w32(12, 0);
        self.apic.w32(0xf0, (self.apic.r32(0xf0) & !0xff) | 0x1ff);
        d.cfg.put(cap + 2, 2, (ctrl | 0x8000) & !0x4000);
        Ok(())
    }
    pub fn clear_pending(&self, d: Device) -> Result<()> {
        // IRR et ISR appartiennent au LAPIC qui reçoit la route MSI.
        if crate::smp::index() != 0 {
            return Err(Error::Quarantine);
        }
        let (_, _, pba) = d.msix.ok_or(Error::Route)?;
        if pba.r32(0) & 3 != 0 {
            return Err(Error::Quarantine);
        }
        // Les IRQ locales sont permises pendant l'attente, la porte conserve l'ancien propriétaire.
        wait(|| self.apic.r32(0x220) & (1 << 17) == 0 && self.apic.r32(0x120) & (1 << 17) == 0)
    }
    /// Aucune réponse du disque n'est crue si l'une de ses requêtes a été refusée.
    pub fn faults(&self, _: &Pages) -> Result<()> {
        if self.titre.saine() { Ok(()) } else { Err(Error::Fault) }
    }
    pub fn stop(&mut self, _: &Pages) -> Result<()> {
        self.titre.fermer().map(|_| ()).map_err(|_| Error::Quarantine)
    }
    pub fn garer(self) {
        self.titre.rendre();
    }
    pub fn witnesses(&self, out: &mut [u64; 24]) {
        self.titre.tables(&mut out[..9]);
    }
    pub fn hold(&self, d: Device) -> Result<()> {
        let (_, t, _) = d.msix.ok_or(Error::Route)?;
        t.w32(12, 1);
        if t.r32(12) & 1 != 1 {
            return Err(Error::Route);
        }
        Ok(())
    }
    pub fn resume_line(&self, d: Device) -> Result<()> {
        let (_, table, _) = d.msix.ok_or(Error::Route)?;
        table.w32(12, 0);
        Ok(())
    }
    pub fn pending_on_mask(&self, d: Device) -> bool {
        d.msix.is_some_and(|(_, _, p)| p.r32(0) & 1 != 0)
    }
}
