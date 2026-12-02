//! Accès natifs aux seuls registres et tampons décrits par le reçu vérifié.
//! Le contrôleur hérité doit être arrêté, ses endpoints vides et ses IRQ externes inutilisées.
use super::{Refus, bail::Bail};
use crate::memory;
use core::arch::x86_64::_rdtsc;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
struct Page(usize);
impl Page {
    fn mapper(phys: u64, index: u64) -> Result<Self, Refus> {
        let virt = memory::IO_BASE + 0xb00000 + index * 4096;
        memory::map_io(phys & !4095, virt).map_err(|_| Refus::Isolation)?;
        Ok(Self(virt as usize + (phys as usize & 4095)))
    }
    // L'appelant a vérifié l'étendue complète dans la page mappée à l'admission.
    fn lire(self, off: usize) -> u32 {
        unsafe { read_volatile((self.0 + off) as *const u32) }
    }
    fn ecrire(self, off: usize, v: u32) {
        unsafe { write_volatile((self.0 + off) as *mut u32, v) }
    }
}
#[derive(Clone, Copy)]
struct Anneau {
    base: Page,
    iova: u64,
    cycle: u32,
    restant: u32,
}
impl Anneau {
    fn avancer(&mut self) {
        self.base.0 += 16;
        self.iova += 16;
        self.restant -= 1;
    }
}
pub(super) struct Port {
    op: Page,
    sonnette: Page,
    irq: Page,
    portsc: Page,
    sortie: Anneau,
    entree: Anneau,
    evenements: Anneau,
    tx: Page,
    rx: Page,
    tx_bus: u64,
    rx_bus: u64,
    dci_out: u32,
    dci_in: u32,
    slot: u32,
    fin: u64,
    actif: bool,
    incertain: bool,
    unite: Page,
    racine: u64,
    masque: u64,
    tables: [u8; 32],
}
pub(super) fn ticks() -> u64 {
    unsafe { _rdtsc() }
}
fn etendue(p: u64, n: u64, align: u64) -> bool {
    p != 0 && p % align == 0 && n > 0 && (p & 4095) + n <= 4096 && p.checked_add(n).is_some()
}
impl Port {
    pub(super) fn admettre(b: &Bail) -> Result<Self, Refus> {
        let w = &b.mots;
        let bar = w[15];
        let taille = w[16];
        if bar == 0 || bar & 4095 != 0 || !(4096..=16 * 1024 * 1024).contains(&taille) {
            return Err(Refus::Geometrie);
        }
        let adresse = |off: u64, n: u64| -> Result<u64, Refus> {
            if off.checked_add(n).is_none_or(|fin| fin > taille) {
                return Err(Refus::Geometrie);
            }
            let p = bar.checked_add(off).ok_or(Refus::Geometrie)?;
            if !etendue(p, n, 4) {
                return Err(Refus::Geometrie);
            }
            Ok(p)
        };
        if !(32..=256).contains(&w[17])
            || w[18] % 4 != 0
            || w[19] % 32 != 0
            || w[5] == 0
            || w[5] > 255
            || w[7] == 0
            || w[7] > 255
            || !(2..=31).contains(&w[20])
            || !(2..=31).contains(&w[21])
            || w[20] % 2 != 0
            || w[21] % 2 != 1
            || w[24] > 1
            || w[28] > 1
            || w[34] > 1
            || w[25] < 17
            || w[29] < 17
            || w[32] > 4096
            || w[33].checked_add(33).is_none_or(|fin| fin > w[32])
        {
            return Err(Refus::Geometrie);
        }
        let offset = w[33] * 16;
        let evt_bus = w[30].checked_add(offset).ok_or(Refus::Geometrie)?;
        let evt_phys = w[31].checked_add(offset).ok_or(Refus::Geometrie)?;
        for (virt, phys, n) in [
            (w[22], w[23], 17 * 16),
            (w[26], w[27], 17 * 16),
            (evt_bus, evt_phys, 33 * 16),
            (w[35], w[36], 2048),
            (w[37], w[38], 2048),
        ] {
            if !etendue(virt, n, 16) || !etendue(phys, n, 16) || (virt & 4095) != (phys & 4095) {
                return Err(Refus::Geometrie);
            }
        }
        for champs in [[22, 26, 30, 35, 37], [23, 27, 31, 36, 38]] {
            for (i, k) in champs.iter().enumerate() {
                if champs[..i].iter().any(|j| w[*j] >> 12 == w[*k] >> 12) {
                    return Err(Refus::Isolation);
                }
            }
        }
        let (unite, racine, masque) = (w[45], w[46], w[47]);
        if unite == 0
            || racine == 0
            || (unite | racine) & 4095 != 0
            || masque & 1 == 0
            || racine.checked_add(64 * 4096).is_none()
        {
            return Err(Refus::Isolation);
        }
        let map_ro = |p: u64, i: u64| -> Result<Page, Refus> {
            let va = memory::IO_BASE + 0xc00000 + 4096 * i;
            memory::observer_io(p, va).map_err(|_| Refus::Isolation)?;
            Ok(Page(va as usize))
        };
        let regs = map_ro(unite, 64)?;
        for i in 0..64 {
            if masque & (1 << i) != 0 {
                map_ro(racine + 4096 * i, i)?;
            }
        }
        #[cfg(not(feature = "novalogs-diagnostic-q35"))]
        let (sorties, entrees, evenements) = (16, 16, 32);
        #[cfg(feature = "novalogs-diagnostic-q35")]
        let (sorties, entrees, evenements) = {
            // Le mapping CPU couvre une page. Garder un TRB sentinelle et
            // s'arrêter avant un Link TRB ou la fin du segment signé.
            let disponibles = |bus: u64, annonces: u64| -> u32 {
                let dans_page = (4096 - (bus & 4095)) / 16;
                annonces.min(dans_page).saturating_sub(1) as u32
            };
            (disponibles(w[22], w[25]), disponibles(w[26], w[29]),
             disponibles(evt_bus, w[32] - w[33]))
        };
        let p = Self {
            unite: regs,
            racine,
            masque,
            tables: b.tables,
            op: Page::mapper(adresse(w[17], 8)?, 0)?,
            sonnette: Page::mapper(
                adresse(w[18].checked_add(4 * w[7]).ok_or(Refus::Geometrie)?, 4)?,
                1,
            )?,
            irq: Page::mapper(
                adresse(w[19].checked_add(0x20).ok_or(Refus::Geometrie)?, 0x20)?,
                2,
            )?,
            portsc: Page::mapper(adresse(w[17] + 0x400 + 16 * (w[5] - 1), 4)?, 3)?,
            sortie: Anneau {
                base: Page::mapper(w[23], 4)?,
                iova: w[22],
                cycle: w[24] as u32,
                restant: sorties,
            },
            entree: Anneau {
                base: Page::mapper(w[27], 5)?,
                iova: w[26],
                cycle: w[28] as u32,
                restant: entrees,
            },
            evenements: Anneau {
                base: Page::mapper(evt_phys, 6)?,
                iova: evt_bus,
                cycle: w[34] as u32,
                restant: evenements,
            },
            tx: Page::mapper(w[36], 7)?,
            rx: Page::mapper(w[38], 8)?,
            tx_bus: w[35],
            rx_bus: w[37],
            dci_out: w[20] as u32,
            dci_in: w[21] as u32,
            slot: w[7] as u32,
            fin: w[39],
            actif: false,
            incertain: false,
        };
        // Réservation sans bouclage pour les 32 événements de ce format. Vérifier
        // aussi le TRB suivant : aucun descripteur hérité ne doit devenir exécutable.
        for a in [p.sortie, p.entree] {
            for i in 0..=a.restant {
                if a.base.lire(i as usize * 16 + 12) & 1 == a.cycle {
                    return Err(Refus::Isolation);
                }
            }
        }
        if p.op.lire(0) & 1 != 0
            || p.op.lire(4) & 1 == 0
            || p.evenements.base.lire(12) & 1 == p.evenements.cycle
        {
            return Err(Refus::Isolation);
        }
        p.verifier_tables()?;
        Ok(p)
    }
    #[cfg(feature = "novalogs-diagnostic-q35")]
    pub(super) fn budget_depots(&self) -> usize {
        // WRITE(10), SYNCHRONIZE CACHE(10), READ(10) coûtent 4 TRB par
        // direction et 8 événements consommés sans bouclage.
        (self.sortie.restant / 4).min(self.entree.restant / 4)
            .min(self.evenements.restant / 8) as usize
    }
    pub(super) fn verifier(&self) -> Result<(), Refus> {
        // CCS, PED et PLS=U0. Tout changement de connexion invalide le bail.
        let rac = u64::from(self.unite.lire(0x20)) | (u64::from(self.unite.lire(0x24)) << 32);
        if self.unite.lire(0x1c) & (1 << 31) == 0
            || rac != self.racine
            || self.unite.lire(0x34) != 0
        {
            return Err(Refus::Isolation);
        }
        let v = self.portsc.lire(0);
        if self.incertain
            || ticks() >= self.fin
            || v & 3 != 3
            || (v >> 5) & 15 != 0
            || v & (1 << 17) != 0
        {
            return Err(Refus::SansBail);
        }
        if self.op.lire(4) & ((1 << 2) | (1 << 12)) != 0 {
            return Err(Refus::Isolation);
        }
        Ok(())
    }
    pub(super) fn verifier_tables(&self) -> Result<(), Refus> {
        self.verifier()?;
        let mut h = Sha256::new();
        for i in 0..64 {
            if self.masque & (1 << i) != 0 {
                let va = memory::IO_BASE + 0xc00000 + i * 4096;
                // Pages du registre 5Q épinglées, inaccessibles à tous les
                // demandeurs DMA et mappées RO/NX dans l'espace du noyau.
                let octets = unsafe { core::slice::from_raw_parts(va as *const u8, 4096) };
                h.update(octets);
            }
        }
        if h.finalize()[..] != self.tables {
            return Err(Refus::Isolation);
        }
        self.verifier()
    }
    fn demarrer(&mut self) -> Result<(), Refus> {
        self.verifier()?;
        if !self.actif {
            let commande = self.op.lire(0);
            if commande & 3 != 0 {
                return Err(Refus::Isolation);
            }
            // Notre unique consommateur interroge la file. Aucun nouvel IRQ.
            self.op.ecrire(0, (commande & !4) | 1);
            self.actif = true;
            self.attendre(|s| s.op.lire(4) & 1 == 0)?;
        }
        Ok(())
    }
    fn attendre(&self, f: impl Fn(&Self) -> bool) -> Result<(), Refus> {
        for _ in 0..2_000_000 {
            self.verifier()?;
            if f(self) {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(Refus::Quarantaine)
    }
    fn transfert(&mut self, entrant: bool, n: usize) -> Result<(), Refus> {
        if n == 0 || n > 2048 {
            return Err(Refus::Geometrie);
        }
        self.demarrer()?;
        let (ring, buf, ep) = if entrant {
            (self.entree, self.rx_bus, self.dci_in)
        } else {
            (self.sortie, self.tx_bus, self.dci_out)
        };
        let evt = self.evenements;
        if ring.restant == 0 || evt.restant == 0 || ring.base.lire(12) & 1 == ring.cycle {
            return Err(Refus::Sequence);
        }
        ring.base.ecrire(0, buf as u32);
        ring.base.ecrire(4, (buf >> 32) as u32);
        ring.base.ecrire(8, n as u32);
        fence(Ordering::SeqCst);
        ring.base.ecrire(12, (1 << 10) | (1 << 5) | ring.cycle);
        fence(Ordering::SeqCst);
        self.sonnette.ecrire(0, ep);
        self.attendre(|_| evt.base.lire(12) & 1 == evt.cycle)?;
        fence(Ordering::Acquire);
        let ctrl = evt.base.lire(12);
        let ptr = u64::from(evt.base.lire(0)) | (u64::from(evt.base.lire(4)) << 32);
        if (ctrl >> 10) & 63 != 32
            || ctrl >> 24 != self.slot
            || (ctrl >> 16) & 31 != ep
            || ctrl & 4 != 0
            || ptr != ring.iova
            || evt.base.lire(8) != (1 << 24)
        {
            return Err(Refus::Quarantaine);
        }
        self.evenements.avancer();
        let next = self.evenements.iova;
        self.irq.ecrire(0x18, (next as u32) | 8);
        self.irq.ecrire(0x1c, (next >> 32) as u32);
        if entrant {
            self.entree.avancer();
        } else {
            self.sortie.avancer();
        }
        Ok(())
    }
    pub(super) fn envoyer(&mut self, data: &[u8]) -> Result<(), Refus> {
        self.verifier_tables()?;
        if data.is_empty() || data.len() > 2048 {
            return Err(Refus::Geometrie);
        }
        for (i, &b) in data.iter().enumerate() {
            unsafe { write_volatile((self.tx.0 + i) as *mut u8, b) }
        }
        let r = self.transfert(false, data.len());
        if r.is_err() {
            self.incertain = true;
        }
        r
    }
    pub(super) fn recevoir(&mut self, data: &mut [u8]) -> Result<(), Refus> {
        self.verifier_tables()?;
        let r = self.transfert(true, data.len());
        if r.is_err() {
            self.incertain = true;
            return r;
        }
        for (i, b) in data.iter_mut().enumerate() {
            *b = unsafe { read_volatile((self.rx.0 + i) as *const u8) };
        }
        Ok(())
    }
    pub(super) fn arreter(&mut self) -> Result<(), Refus> {
        if self.actif {
            // Après une perte de bail, seul le superviseur peut drainer ce contrôleur.
            self.verifier_tables().map_err(|_| Refus::Quarantaine)?;
            self.op.ecrire(0, self.op.lire(0) & !1);
            for _ in 0..2_000_000 {
                if self.op.lire(4) & 1 != 0 {
                    self.actif = false;
                    return if self.incertain {
                        Err(Refus::Quarantaine)
                    } else {
                        Ok(())
                    };
                }
                core::hint::spin_loop();
            }
            return Err(Refus::Quarantaine);
        }
        Ok(())
    }
}
