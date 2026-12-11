// SPDX-License-Identifier: MIT
//! Courtier du seul 82574L remis à froid par le profil Q35. Il copie les
//! descripteurs du pilote avant validation. Aucun pointeur utilisateur en DMA.
use super::{Error, Result, Token, natif};
use crate::hardware::{
    block::io::{Region, barrier, wait},
    pci_ports,
};
use crate::sched::sync::Mutex;
use core::sync::atomic::{AtomicU64, Ordering};
#[allow(dead_code)]
#[path = "../../../../user/ethernet/ipv4.rs"]
mod ipv4;

#[allow(dead_code)]
#[path = "../../../../user/ethernet/net_wire.rs"]
mod net_wire;

#[allow(dead_code)]
#[path = "../../../../user/ethernet/udp_wire.rs"]
mod udp_wire;

#[allow(dead_code)]
#[path = "../../../../user/ethernet/suite_82574.rs"]
mod suite_82574;
#[allow(dead_code)]
#[path = "../../../../user/ethernet/udp_82574.rs"]
mod udp_82574;

fn trame_admise(frame: &[u8], token: Token, tx: bool) -> bool {
    if super::banc_q35::suite_ip() {
        return suite_82574::admis(frame, tx);
    }
    if frame.len() != 60 {
        return false;
    }
    let boot = &token.demarrage;
    if super::banc_q35::port_ip() {
        let mut correlation = *boot;
        let haut = u64::from_le_bytes(boot[8..].try_into().unwrap()) ^ token.owner;
        correlation[8..].copy_from_slice(&haut.to_le_bytes());
        let (dir, kind) = if tx {
            (ipv4::Direction::Tx, ipv4::Kind::Request)
        } else {
            (ipv4::Direction::Rx, ipv4::Kind::Reply)
        };
        if super::banc_q35::port_udp() {
            return udp_82574::admis(frame, dir, &correlation);
        }
        return ipv4::decode(frame, dir).is_some_and(|m| {
            m.kind == kind && m.id == 0x4e56 && m.seq == 1 && m.data == correlation
        });
    }
    let (src, dst, tag) = if tx {
        (LOCAL, PAIR, b"NVT1")
    } else {
        (PAIR, LOCAL, b"NVR1")
    };
    frame[..6] == dst
        && frame[6..12] == src
        && frame[12..14] == [0x88, 0xb5]
        && &frame[14..18] == tag
        && &frame[18..34] == boot
        && frame[34..] == [0; 26]
}

const LOCAL: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const PAIR: [u8; 6] = [2, 0x4e, 0x56, 0, 0, 1];
static PORT: Mutex<Option<Port>> = Mutex::new(None);
static AUTORISE: AtomicU64 = AtomicU64::new(0);
static PROPRIETAIRE: AtomicU64 = AtomicU64::new(0);
static CLE: AtomicU64 = AtomicU64::new(0);
#[path = "suivi_irq.rs"]
mod suivi_irq;
static IRQ: suivi_irq::Suivi = suivi_irq::Suivi::neuf();

// Modèle 82574L Q35 uniquement. Chaque première cause arme EITR[0].
// QEMU 11.1.4 appelle msix_notify à son échéance, même après IMC.
// Séparer les causes permet de compter chaque rappel sur la même IRTE.
const TXQ0: u32 = 1 << 22;
const RXQ0: u32 = 1 << 20;
const EITR0: usize = 0xe8;
// Espacer les deux livraisons pour limiter leur fusion par le LAPIC.
// Seule leur observation permet de continuer, jamais le délai écoulé.
const INTERVALLE: u32 = 8192;

/// Seul le courtier construit ce reçu : DD de chaque descripteur offert,
/// têtes et queues égales, source masquée, BME fermé, aucune requête pendante.
pub(super) struct Drainage(());
#[derive(Clone, Copy)]
struct Msix {
    cap: usize,
    origine: u16,
    table: Region,
    pba: Region,
    n: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Etat {
    Ferme,
    Actif,
    Termine,
    Retire,
    Incertain,
}
struct Port {
    index_irq: usize,
    token: Token,
    bar: Region,
    rid: u16,
    msi: usize,
    pcie: usize,
    controle: u16,
    commande: u16,
    msix: Option<Msix>,
    etat: Etat,
    negocie: bool,
    borne: u64,
    irq_initial: u64,
    prochain: u32,
    rx: u32,
    offert: bool,
    causes: u32,
    taille_tx: usize,
}
fn exige(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Denied) }
}
fn pci(rid: u16, off: usize, n: usize) -> u32 {
    pci_ports::port(rid, off, n, None)
}
fn cfg(rid: u16, off: usize, n: usize, v: u32) -> Result<()> {
    pci_ports::port(rid, off, n, Some(v));
    exige(pci(rid, off, n) == v)
}
pub(super) fn capacites(rid: u16) -> Result<(usize, usize, usize)> {
    let mut visites = 0u64;
    let mut pos = pci(rid, 0x34, 1) as usize;
    let (mut msi, mut pcie, mut msix) = (None, None, None);
    while pos != 0 {
        exige((64..=252).contains(&pos) && pos % 4 == 0)?;
        let bit = 1u64 << (pos / 4);
        exige(visites & bit == 0)?;
        visites |= bit;
        match pci(rid, pos, 1) {
            5 => {
                exige(msi.replace(pos).is_none() && pos <= 240)?;
            }
            0x10 => {
                exige(pcie.replace(pos).is_none() && pos <= 244)?;
            }
            0x11 => exige(
                msix.replace(pos).is_none() && pos <= 244 && pci(rid, pos + 2, 2) & 0x8000 == 0,
            )?,
            _ => (),
        }
        pos = pci(rid, pos + 1, 1) as usize;
    }
    Ok((
        msi.ok_or(Error::Denied)?,
        pcie.ok_or(Error::Denied)?,
        msix.ok_or(Error::Denied)?,
    ))
}
fn lecture_mdic(r: Region, reg: u8) -> Result<u32> {
    let cmd = (2 << 26) | (1 << 21) | (u32::from(reg) << 16);
    r.w32(0x20, cmd);
    wait(|| r.r32(0x20) & (1 << 28) != 0).map_err(|_| Error::Quarantined)?;
    let v = r.r32(0x20);
    exige(v & 0x0fff0000 == cmd && v & (1 << 30) == 0)?;
    Ok(v)
}

fn phy(r: Region, reg: u8) -> Result<u16> {
    Ok(lecture_mdic(r, reg)? as u16)
}
pub(super) fn sans_droit(t: Token) -> bool {
    PROPRIETAIRE.load(Ordering::Acquire) == t.owner
        && AUTORISE.load(Ordering::Acquire) == 0
}

pub(super) fn titulaire_present() -> bool {
    PROPRIETAIRE.load(Ordering::Acquire) != 0
}

// Seul le port admis fournit cette identité. Les travaux différés ne gardent
// aucune référence à l'anneau ni au port matériel.
#[derive(Clone, Copy)]
pub(crate) struct Source82574 {
    pub(crate) generation: u64,
    pub(crate) sid: u16,
    pub(crate) index: usize,
    pub(crate) msix: bool,
    pub(crate) avant: u64,
}

impl Source82574 {
    pub(crate) fn meme_route(self, autre: Self) -> bool {
        self.generation == autre.generation
            && self.sid == autre.sid
            && self.index == autre.index
            && self.msix == autre.msix
    }
}

pub(crate) fn source_ethernet(pid: u64, cle: u64) -> Option<Source82574> {
    let slot = PORT.lock();
    let p = slot.as_ref()?;
    (titulaire(pid, cle) && p.token.owner == pid && !IRQ.incident()).then_some(Source82574 {
        generation: p.token.incarnation,
        sid: p.rid,
        index: p.index_irq,
        msix: p.msix.is_some(),
        avant: p.borne,
    })
}

// Sous exclusion de l'ordonnanceur, accès atomiques seuls, jamais PORT.
pub(crate) fn compteur_ethernet(pid: u64, cle: u64) -> Option<u64> {
    (titulaire(pid, cle) && IRQ.ouvert() && !IRQ.incident()).then(|| IRQ.nombre())
}

pub(crate) fn signaler(isr: bool) {
    IRQ.signaler(isr && crate::smp::index() == 0);
}
pub(crate) fn titulaire(pid: u64, cle: u64) -> bool {
    pid != 0 && AUTORISE.load(Ordering::Acquire) == pid && CLE.load(Ordering::Acquire) == cle
}
pub(crate) fn reconnait(pid: u64, cle: u64) -> bool {
    pid != 0 && PROPRIETAIRE.load(Ordering::Acquire) == pid && CLE.load(Ordering::Acquire) == cle
}
pub(crate) fn deces(pid: u64) {
    if pid != 0 {
        let _ = AUTORISE.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}
pub(super) fn installer(
    token: Token,
    bar: Region,
    rid: u16,
    aperture_msix: Option<(Region, usize)>,
) -> Result<u64> {
    let mut slot = PORT.lock();
    exige(slot.is_none() && !IRQ.incident() && crate::arch::vecteur_vide())?;
    let (msi, pcie, mx) = capacites(rid)?;
    let msix = if let Some((aperture, indice)) = aperture_msix {
        let t = pci(rid, mx + 4, 4);
        let p = pci(rid, mx + 8, 4);
        let origine = pci(rid, mx + 2, 2) as u16;
        let n = 1 + usize::from(origine & 2047);
        let to = (t & !7) as usize;
        let po = (p & !7) as usize;
        exige(
            (t & 7) as usize == indice
                && (p & 7) as usize == indice
                && origine & 0x8000 == 0
                && (to + n * 16 <= po || po + n.div_ceil(64) * 8 <= to),
        )?;
        let table = aperture.sub(to, n * 16).map_err(|_| Error::Geometry)?;
        let pba = aperture
            .sub(po, n.div_ceil(64) * 8)
            .map_err(|_| Error::Geometry)?;
        for i in 0..n.div_ceil(64) {
            exige(pba.r64(i * 8) == 0)?;
        }
        Some(Msix {
            cap: mx,
            origine,
            table,
            pba,
            n,
        })
    } else {
        None
    };
    let controle = pci(rid, msi + 2, 2) as u16;
    let commande = pci(rid, 4, 2) as u16;
    exige(
        controle & 0x71 == 0
            && commande & 6 == 2
            && pci(rid, pcie + 10, 2) & 32 == 0
            && pci(rid, 0, 4) == 0x10d38086
            && bar.r32(0x5400) == 0x12005452
            && bar.r32(0x5404) == 0x80005634,
    )?;
    for _ in 0..2 {
        exige((u32::from(phy(bar, 2)?) << 16 | u32::from(phy(bar, 3)?)) == 0x01410cb1)?;
    }
    natif::preparer(token, &[3, 3, 1, 2], 0x1000)?;
    let index_irq = natif::router(
        token,
        natif::VECTEUR,
        Some(u32::try_from(crate::smp::hardware(0)).map_err(|_| Error::Geometry)?),
    )?;
    let cle = crate::boot_id::nouveau_handle().ok_or(Error::Denied)?;
    *slot = Some(Port {
        index_irq,
        token,
        bar,
        rid,
        msi,
        pcie,
        controle,
        commande,
        msix,
        etat: Etat::Ferme,
        prochain: 0,
        rx: 0,
        offert: false,
        causes: 0,
        taille_tx: 0,
        negocie: false,
        borne: 0,
        irq_initial: IRQ.nombre(),
    });
    CLE.store(cle, Ordering::Relaxed);
    PROPRIETAIRE.store(token.owner, Ordering::Release);
    AUTORISE.store(token.owner, Ordering::Release);
    Ok(cle)
}
impl Port {
    fn masquer(&self) -> Result<()> {
        self.bar.w32(0xd8, u32::MAX);
        let _ = self.bar.r32(8);
        if let Some(x) = self.msix {
            for i in 0..x.n {
                x.table.w32(i * 16 + 12, 1);
                exige(x.table.r32(i * 16 + 12) & 1 == 1)?;
            }
            cfg(self.rid, x.cap + 2, 2, u32::from(x.origine) | 0x4000)?;
        }
        cfg(self.rid, self.msi + 2, 2, u32::from(self.controle))?;
        exige(self.bar.r32(0xd0) == 0)
    }
    fn couper(&self) -> Result<()> {
        let masque = self.masquer();
        for off in [0x100, 0x400] {
            self.bar.w32(off, self.bar.r32(off) & !2);
        }
        let _ = self.bar.r32(8);
        cfg(self.rid, 4, 2, u32::from(self.commande) | 0x400)?;
        masque?;
        exige(self.bar.r32(0x100) & 2 == 0 && self.bar.r32(0x400) & 2 == 0)
    }
    fn soumettre(&mut self, w: &[u8]) -> Result<()> {
        let tx = &w[8..24];
        let rx = &w[24..40];
        let n = usize::from(u16::from_le_bytes([tx[8], tx[9]]));
        let suite = super::banc_q35::suite_ip();
        let reprise = suite && self.etat == Etat::Termine;
        exige((60..=1514).contains(&n) && w.len() == if suite { 1560 } else { 128 })?;
        let frame = w.get(40..40 + n).ok_or(Error::Denied)?;
        exige(
            (self.etat == Etat::Ferme || reprise)
                && self.negocie
                && w[1..8] == [0; 7]
                && w[40 + n..].iter().all(|&x| x == 0)
                && tx[..8] == 0x3000u64.to_le_bytes()
                && tx[10..] == [0, 11, 0, 0, 0, 0]
                && rx[..8] == 0x4000u64.to_le_bytes()
                && rx[8..] == [0; 8]
                && trame_admise(frame, self.token, true),
        )?;
        let _ = phy(self.bar, 1)?;
        let bmsr = phy(self.bar, 1)?;
        let statut = self.bar.r32(8);
        crate::hal::log(format_args!("VTDM lien BMSR={bmsr:x} STATUS={statut:x}"));
        exige(bmsr & 0x24 == 0x24 && statut & 2 != 0 && !IRQ.incident())?;
        self.etat = Etat::Incertain;
        self.taille_tx = n;
        let index = self.prochain;
        let suivant = (index + 1) % 8; // 128 octets par anneau, 16 par descripteur.
        natif::avec_buffers(self.token, !reprise, |pages, ligne| {
            if reprise {
                // TX a rendu son crédit. Un RX encore offert reste la
                // propriété exclusive du périphérique, même après une perte.
                exige(self.bar.r32(0x3810) == index && self.bar.r32(0x3818) == index)?;
                exige(!IRQ.incident() && IRQ.ouvert())?;
            }
            if !reprise {
                self.irq_initial = IRQ.nombre();
            }
            pages[0].mem.put(index as usize * 16, tx);
            if !self.offert {
                if reprise {
                    self.verifier_rx_libre()?;
                }
                pages[1].mem.put(self.rx as usize * 16, rx);
                natif::publier(pages[1], ligne);
                natif::publier(pages[3], ligne);
            }
            pages[2].mem.put(0, frame);
            natif::publier(pages[0], ligne);
            natif::publier(pages[2], ligne);
            if !reprise {
                cfg(self.rid, 4, 2, u32::from(self.commande) | 0x400)?;
                self.masquer()?;
                let _ = self.bar.r32(0xc0);
                let adr = 0xfee00010 | ((self.index_irq as u32) << 5);
                if let Some(x) = self.msix {
                    cfg(self.rid, x.cap + 2, 2, u32::from(x.origine) | 0xc000)?;
                    for (o, v) in [(0, adr), (4, 0), (8, 0)] {
                        x.table.w32(o, v);
                        exige(x.table.r32(o) == v)?;
                    }
                    self.bar.w32(EITR0, INTERVALLE);
                    exige(self.bar.r32(EITR0) == INTERVALLE)?;
                    self.bar.w32(0xe4, 0x80080808);
                    exige(self.bar.r32(0xe4) == 0x80080808)?;
                } else {
                    cfg(self.rid, self.msi + 4, 4, adr)?;
                    let off = if self.controle & 128 != 0 {
                        cfg(self.rid, self.msi + 8, 4, 0)?;
                        12
                    } else {
                        8
                    };
                    cfg(self.rid, self.msi + off, 2, 0)?;
                }
                for (base, adresse) in [(0x3800, 0x1000), (0x2800, 0x2000)] {
                    for (o, v) in [(0, adresse), (4, 0), (8, 128), (16, 0), (24, 0)] {
                        self.bar.w32(base + o, v);
                        exige(self.bar.r32(base + o) == v)?;
                    }
                }
                // RX étendu, FCS supprimé, filtrage unicast de l'adresse RAL/RAH.
                self.bar.w32(
                    0x5008,
                    self.bar.r32(0x5008) | if self.msix.is_some() { 0x9000 } else { 0x8000 },
                );
                exige(IRQ.ouvrir())?;
                let causes = if let Some(x) = self.msix {
                    x.table.w32(12, 0);
                    exige(x.table.r32(12) & 1 == 0)?;
                    cfg(
                        self.rid,
                        x.cap + 2,
                        2,
                        (u32::from(x.origine) & !0x4000) | 0x8000,
                    )?;
                    TXQ0
                } else {
                    cfg(self.rid, self.msi + 2, 2, u32::from(self.controle) | 1)?;
                    0x81
                };
                self.bar.w32(0xd0, causes);
                exige(self.bar.r32(0xd0) & causes == causes)?;
                natif::ouvrir_bme_ethernet(
                    self.token,
                    self.rid,
                    self.index_irq,
                    self.commande | 0x400,
                    |commande| cfg(self.rid, 4, 2, u32::from(commande)),
                )?;
                self.bar.w32(0x100, 0x04000002);
                // Banc seulement. La porte TX reste fermée avant le premier TDT.
                // Aucun descripteur ni bit DD n'est retouché par le superviseur.
                let attente = crate::boot::scenario() == b"vtd-natif-multi-attente";
                self.bar.w32(0x400, if attente { 0x400f8 } else { 0x400fa });
                if attente {
                    exige(self.bar.r32(0x400) & 2 == 0)?;
                }
                let _ = self.bar.r32(8);
            }
            barrier();
            if !self.offert {
                self.bar.w32(0x2818, (self.rx + 1) % 8);
                self.offert = true;
            }
            exige(IRQ.ouvert())?;
            // Borne juste avant la sonnette. Toute IRQ antérieure est exclue.
            self.borne = IRQ.nombre();
            self.bar.w32(0x3818, suivant);
            Ok(())
        })?;
        if super::banc_q35::multi() {
            crate::hardware::block::temoin_vtd::progression("NIC active")?;
            super::banc_q35::etape_multi(3);
        }
        self.etat = Etat::Actif;
        Ok(())
    }
    fn verifier_rx_libre(&self) -> Result<()> {
        exige(!self.offert && self.bar.r32(0x2810) == self.rx && self.bar.r32(0x2818) == self.rx)
    }

    // ICR acquitte les deux sens à la lecture. Une même MSI peut annoncer
    // les deux DD. Ne consommer que la cause du crédit effectivement rendu.
    fn notifie(&mut self, masque: u32) -> bool {
        let irq = IRQ.nombre();
        if irq > self.irq_initial {
            self.causes |= self.bar.r32(0xc0) & 0x81;
            self.irq_initial = irq;
        }
        self.causes & masque != 0
    }

    fn direction(&mut self, w: &mut [u8], tx: bool) -> Result<()> {
        exige(
            w.len() == 1560
                && self.msix.is_none()
                && !IRQ.incident()
                && IRQ.ouvert()
                && w[1..].iter().all(|x| *x == 0)
                && self.etat == if tx { Etat::Actif } else { Etat::Termine },
        )?;
        self.etat = Etat::Incertain;
        w.fill(0);
        let (index, anneau, reg, masque) = if tx {
            (self.prochain, 0, 0x3800, 1)
        } else {
            (self.rx, 1, 0x2800, 0x80)
        };
        let off = index as usize * 16;
        let suivant = (index + 1) % 8;
        natif::avec_buffers(self.token, false, |pages, ligne| {
            let desc = pages[anneau];
            if !tx && !self.offert {
                self.verifier_rx_libre()?;
                let mut rx = [0; 16];
                rx[..8].copy_from_slice(&0x4000u64.to_le_bytes());
                desc.mem.put(off, &rx);
                natif::publier(desc, ligne);
                natif::publier(pages[3], ligne);
                barrier();
                self.bar.w32(reg + 24, suivant);
                self.offert = true;
            }
            if tx {
                wait(|| self.notifie(masque) || IRQ.incident()).map_err(|_| Error::Quarantined)?;
            } else if !self.notifie(masque) {
                // Aucun crédit rendu. Le pilote pourra réessayer pendant
                // que le transport traite ses échéances et les autres flux.
                return exige(!IRQ.incident());
            }
            natif::publier(desc, ligne);
            barrier();
            exige(
                !IRQ.incident()
                    && self.bar.r32(reg + 16) == suivant
                    && self.bar.r32(reg + 24) == suivant
                    && self.causes & masque != 0,
            )?;
            let n = if tx {
                exige(desc.mem.r8(off + 12) & 15 == 1)?;
                desc.mem.bytes(off, &mut w[8..24]);
                self.prochain = suivant;
                self.taille_tx
            } else {
                exige(desc.mem.r32(off + 8) & 0xff00_0003 == 3)?;
                let n = usize::from(desc.mem.r16(off + 12));
                exige((60..=1514).contains(&n))?;
                natif::publier(pages[3], ligne);
                desc.mem.bytes(off, &mut w[24..40]);
                pages[3].mem.bytes(0, &mut w[40..40 + n]);
                exige(trame_admise(&w[40..40 + n], self.token, false))?;
                self.rx = suivant;
                self.offert = false;
                n
            };
            self.causes &= !masque;
            crate::hal::log(format_args!(
                "VTDM 82574 DD {} octets={n} IRQ={} cause={masque:x} index={index}",
                if tx { "TX" } else { "RX" },
                self.irq_initial
            ));
            Ok(())
        })?;
        self.etat = Etat::Termine;
        Ok(())
    }

    fn nombre_irq(&self) -> Option<u64> {
        IRQ.nombre().checked_sub(self.irq_initial)
    }

    // Une seule paire de descripteurs, une seule cause démasquée à la fois.
    // Une RX précoce reste mémorisée dans ICR. Ne pas l’acquitter avant
    // d’avoir armé RXQ0. Une IRQ perdue, fusionnée ou excédentaire interdit
    // le retrait. Garder le vecteur et le domaine jusqu’au drainage complet.
    fn drainer_msix(&self, x: Msix) -> Result<()> {
        for (cause, total) in [(TXQ0, 2), (RXQ0, 4)] {
            if cause == RXQ0 {
                self.bar.w32(0xd0, RXQ0);
            }
            exige(self.bar.r32(0xd0) == cause)?;
            wait(|| self.nombre_irq().is_none_or(|n| n >= total) || IRQ.incident())
                .map_err(|_| Error::Quarantined)?;
            exige(!IRQ.incident() && self.nombre_irq() == Some(total))?;
            self.bar.w32(0xd8, cause);
            exige(self.bar.r32(0xd0) == 0)?;
            exige((0..x.n.div_ceil(64)).all(|i| x.pba.r64(i * 8) == 0))?;
            crate::hal::log(format_args!(
                "VTDM MSI-X cause={cause:x} IRQ={total} IMS=0 PBA=0"
            ));
        }
        Ok(())
    }

    fn recevoir(&mut self, w: &mut [u8]) -> Result<()> {
        exige(
            self.etat == Etat::Actif
                && w.len()
                    == if super::banc_q35::suite_ip() {
                        1560
                    } else {
                        128
                    },
        )?;
        let off = self.prochain as usize * 16;
        let suivant = (self.prochain + 1) % 8;
        self.etat = Etat::Incertain;
        natif::avec_buffers(self.token, false, |pages, ligne| {
            if let Some(x) = self.msix {
                self.drainer_msix(x)?;
            }
            wait(|| IRQ.nombre() > self.irq_initial || IRQ.incident())
                .map_err(|_| Error::Quarantined)?;
            wait(|| {
                // Les tampons n'ont plus aucune écriture CPU après soumission.
                if ligne != 0 {
                    for i in [0, 1] {
                        unsafe {
                            core::arch::x86_64::_mm_clflush(
                                (pages[i].mem.base() + off) as *const u8,
                            );
                        }
                    }
                    barrier();
                }
                (pages[0].mem.r8(off + 12) & 1) != 0 && (pages[1].mem.r32(off + 8) & 3) == 3
            })
            .map_err(|_| Error::Quarantined)?;
            for f in pages {
                natif::publier(f, ligne);
            }
            exige(
                !IRQ.incident()
                    && self.bar.r32(0x3810) == suivant
                    && self.bar.r32(0x2810) == suivant
                    && pages[1].mem.r32(off + 8) & 0xff00_0000 == 0,
            )?;
            let n = usize::from(pages[1].mem.r16(off + 12));
            exige((60..=1514).contains(&n) && 40 + n <= w.len())?;
            w.fill(0);
            pages[0].mem.bytes(off, &mut w[8..24]);
            pages[1].mem.bytes(off, &mut w[24..40]);
            pages[3].mem.bytes(0, &mut w[40..40 + n]);
            exige(trame_admise(&w[40..40 + n], self.token, false))?;
            let cause = self.bar.r32(0xc0);
            if let Some(x) = self.msix {
                exige((cause & (TXQ0 | RXQ0)) == (TXQ0 | RXQ0) && self.nombre_irq() == Some(4))?;
                exige((0..x.n.div_ceil(64)).all(|i| x.pba.r64(i * 8) == 0))?;
            } else {
                exige(cause & 0x81 != 0)?;
            }
            crate::hal::log(format_args!(
                "VTDM 82574 DD TX/RX=1/1 octets={}/{n} IRQ={} ICR={cause:x} index={}",
                self.taille_tx,
                IRQ.nombre() - self.irq_initial,
                self.prochain
            ));
            Ok(())
        })?;
        self.prochain = suivant;
        self.rx = suivant;
        self.offert = false;
        self.etat = Etat::Termine;
        Ok(())
    }
    fn fermer(&mut self) -> Result<()> {
        exige(self.etat == Etat::Termine && crate::smp::index() == 0)?;
        self.etat = Etat::Incertain;
        // Dès la fermeture, y compris si une borne échoue, aucun autre
        // appel du pilote ne doit pouvoir consommer ses anciens droits.
        AUTORISE.store(0, Ordering::Release);
        exige(IRQ.geler())?;
        if crate::boot::scenario() == b"vtd-natif-multi-pendant-msix" {
            // Les deux rappels EITR ordinaires ont déjà été comptés. Injecter
            // une cause distincte DANS le contrôleur, vecteur 0 masqué.
            let x = self.msix.ok_or(Error::Denied)?;
            exige(self.bar.r32(0xd0) == 0 && x.pba.r64(0) == 0)?;
            x.table.w32(12, 1);
            exige(x.table.r32(12) & 1 == 1)?;
            super::banc_q35::etape_multi(15);
            self.bar.w32(0xd0, TXQ0);
            self.bar.w32(0xc8, TXQ0);
            let pendant = wait(|| x.pba.r64(0) & 1 != 0);
            self.bar.w32(0xd8, TXQ0);
            exige(self.bar.r32(0xd0) == 0)?;
            pendant.map_err(|_| Error::Quarantined)?;
            // Une attente observée interdit la restitution même si le PBA
            // change ensuite pendant la coupure de la fonction.
            IRQ.bloquer();
            super::banc_q35::etape_multi(16);
        }
        self.couper()?;
        self.verifier_rx_libre()?;
        exige(
            self.causes == 0
                && self.bar.r32(0x3810) == self.prochain
                && self.bar.r32(0x3818) == self.prochain,
        )?;
        wait(|| pci(self.rid, self.pcie + 10, 2) & 32 == 0).map_err(|_| Error::Quarantined)?;
        let _ = self.bar.r32(0xc0);
        if let Some(x) = self.msix {
            for i in 0..x.n.div_ceil(64) {
                let en_attente = x.pba.r64(i * 8);
                if en_attente != 0 {
                    crate::hal::log(format_args!("VTDM refus PBA mot={i} valeur={en_attente:x}"));
                    super::banc_q35::etape_multi(17);
                    return Err(Error::Denied);
                }
            }
        }
        let irq = natif::retirer_route_ethernet(self.token)?;
        wait(crate::arch::vecteur_vide).map_err(|_| Error::Quarantined)?;
        if super::banc_q35::multi() {
            crate::hardware::block::temoin_vtd::progression("retrait NIC en cours")?;
            super::banc_q35::etape_multi(4);
        }

        exige(!IRQ.incident())?;
        if let Some(x) = self.msix {
            exige(self.nombre_irq() == Some(4))?;
            exige((0..x.n.div_ceil(64)).all(|i| x.pba.r64(i * 8) == 0))?;
        }
        let fin = natif::confirme_drainage(self.token, Drainage(()), irq, || {
            pci(self.rid, 4, 2) & 4 == 0
                && pci(self.rid, self.pcie + 10, 2) & 32 == 0
                && self
                    .msix
                    .is_none_or(|x| (0..x.n.div_ceil(64)).all(|i| x.pba.r64(i * 8) == 0))
                && crate::arch::vecteur_vide()
                && IRQ.sceller()
                && {
                    // Frontière logique, toujours sous les verrous du port et
                    // du domaine. Les WAIT ont précédé le scellement. Le titre
                    // reste réservé au titulaire jusqu'à sa sortie effective.
                    if crate::boot::scenario() == b"vtd-natif-multi-scelle" {
                        super::banc_q35::etape_multi(13);
                        signaler(true); // notification logicielle, sans MSI
                        super::banc_q35::etape_multi(14);
                    }
                    // Contrôle additionnel, jamais un substitut à la purge
                    // matérielle. Un incident observé interdit la restitution.
                    !IRQ.incident()
                }
        })?;
        self.etat = Etat::Retire;
        if crate::boot::scenario() == b"vtd-natif-multi-neuf" {
            // Le premier appel de fermeture est encore sur la pile du
            // titulaire. Le refus doit précéder toute réservation de PID.
            let mut appele = false;
            let essai = super::banc_q35::admettre(|_| {
                appele = true;
                Err("installation inattendue")
            });
            exige(!appele && essai == Err("titulaire present")
                && PROPRIETAIRE.load(Ordering::Acquire) == self.token.owner
                && AUTORISE.load(Ordering::Acquire) == 0)?;
            crate::hal::log(format_args!(
                "BAIL6 vivant pid={} incarnation={} droit=0 admission=occupee installateur=0",
                self.token.owner, self.token.incarnation
            ));
        }
        let (c, n, d, [iec, avant, apres]) = fin.mesures();
        crate::hal::log(format_args!(
            "VTDM QI terminal incarnation={} epoque={} sid={} did={} alias={} index={} vecteur={} destination={} WAIT={}/{}/{}",
            c.incarnation, c.epoque, c.sid, c.did, n, c.index, c.vecteur, d, iec, avant, apres
        ));
        // Une pénurie du témoin CPU ne peut annuler le retrait matériel achevé.
        if super::banc_q35::qualifier_reemploi(self.token.incarnation) {
            Ok(())
        } else {
            Err(Error::Exhausted)
        }
    }
}
/// Stimulus fixe réservé au banc, avant publication du processus. Les deux
/// moteurs DMA restent arrêtés. Le changement de lien synthétique emprunte
/// la même source MSI et le même remappeur que le trafic normal.
pub(super) fn verifier_irq_hors_session() -> Result<()> {
    let slot = PORT.lock();
    let p = slot.as_ref().ok_or(Error::Denied)?;
    exige(
        p.etat == Etat::Ferme
            && p.msix.is_none()
            && !IRQ.ouvert()
            && !IRQ.incident()
            && p.bar.r32(0x100) & 2 == 0
            && p.bar.r32(0x400) & 2 == 0,
    )?;
    AUTORISE.store(0, Ordering::Release);
    p.masquer()?;
    let _ = p.bar.r32(0xc0);
    let adr = 0xfee00010 | ((p.index_irq as u32) << 5);
    cfg(p.rid, p.msi + 4, 4, adr)?;
    let off = if p.controle & 128 != 0 {
        cfg(p.rid, p.msi + 8, 4, 0)?;
        12
    } else {
        8
    };
    cfg(p.rid, p.msi + off, 2, 0)?;
    cfg(p.rid, p.msi + 2, 2, u32::from(p.controle) | 1)?;
    cfg(p.rid, 4, 2, u32::from(p.commande) | 0x404)?;
    p.bar.w32(0xd0, 4);
    p.bar.w32(0xc8, 4);
    wait(|| IRQ.incident()).map_err(|_| Error::Quarantined)?;
    p.couper()?;
    exige(p.bar.r32(0xc0) & 4 != 0 && IRQ.nombre() == p.irq_initial)?;
    crate::hal::log(format_args!(
        "VTDM IRQ hors session vecteur=56 cause=LSC notifications=0"
    ));
    Ok(())
}
pub(crate) fn commande(pid: u64, cle: u64, w: &mut [u8]) -> Result<()> {
    exige(w.len() == 128 || (super::banc_q35::suite_ip() && w.len() == 1560))?;
    let mut slot = PORT.lock();
    let p = slot.as_mut().ok_or(Error::Denied)?;
    exige(titulaire(pid, cle))?;
    let op = w[0];
    let resultat = match op {
        1 if p.etat == Etat::Ferme => {
            w.fill(0);
            w[1] = pci(p.rid, 8, 1) as u8;
            for (o, v) in [
                (4, pci(p.rid, 0, 4)),
                (8, pci(p.rid, 8, 4) >> 8),
                (12, p.bar.r32(0x5400)),
                (16, p.bar.r32(0x5404)),
            ] {
                w[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
            w[20..26].copy_from_slice(&PAIR);
            for (i, reg) in [0, 4, 9].into_iter().enumerate() {
                w[32 + i * 4..36 + i * 4].copy_from_slice(&lecture_mdic(p.bar, reg)?.to_le_bytes());
            }
            Ok(())
        }
        5 if p.etat == Etat::Ferme && !p.negocie => {
            let bmcr = phy(p.bar, 0)?;
            let cmd = u32::from_le_bytes(w[4..8].try_into().unwrap());
            exige(
                bmcr & 0xecbf == 0
                    && bmcr & 0x1000 != 0
                    && cmd == 0x04200000 | u32::from(bmcr | 0x1200),
            )?;
            p.bar.w32(0x20, cmd);
            wait(|| p.bar.r32(0x20) & (1 << 28) != 0).map_err(|_| Error::Quarantined)?;
            exige(p.bar.r32(0x20) & 0x4fff_ffff == cmd)?;
            wait(|| phy(p.bar, 1).is_ok_and(|v| v & 0x24 == 0x24))
                .map_err(|_| Error::Quarantined)?;
            w.fill(0);
            for off in [4, 8] {
                w[off..off + 4].copy_from_slice(&lecture_mdic(p.bar, 1)?.to_le_bytes());
            }
            w[12..16].copy_from_slice(&p.bar.r32(8).to_le_bytes());
            p.negocie = true;
            Ok(())
        }
        2 => p.soumettre(w),
        3 | 6 if super::banc_q35::suite_ip() => p.direction(w, op == 3),
        3 => p.recevoir(w),
        4 => p.fermer(),
        _ => Err(Error::Denied),
    };
    if op == 6 && resultat.is_ok() && w[32] == 0 && w[33] == 0 {
        return resultat;
    }
    crate::hal::log(format_args!(
        "VTDM port pid={pid} op={op} resultat={resultat:?}"
    ));
    resultat
}
// Après la disparition effective du pilote du profil multi, le droit
// logiciel a disparu même si les deux descripteurs sont encore engagés.
// "offert" décrit le prêt du courtier, sans présumer l'état DD du moteur.
pub(super) fn perte_confirmee(t: Token) -> bool {
    let slot = PORT.lock();
    slot.as_ref().is_some_and(|p| {
        p.token == t
            && p.etat == Etat::Actif
            && p.offert
            && p.taille_tx == 60
            && p.prochain == 0
            && p.rx == 0
            && PROPRIETAIRE.load(Ordering::Acquire) == t.owner
            && AUTORISE.load(Ordering::Acquire) == 0
    })
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_coupure_observable() {
    core::hint::black_box(0x5d06u64);
}

pub(super) fn terminer() -> bool {
    let mut slot = PORT.lock();
    AUTORISE.store(0, Ordering::Release);
    let Some(p) = slot.as_mut() else {
        return false;
    };
    if p.etat == Etat::Retire {
        if IRQ.incident() {
            return false;
        }
        PROPRIETAIRE.store(0, Ordering::Release);
        CLE.store(0, Ordering::Release);
        *slot = None;
        return true;
    }
    let coupe = p.couper().is_ok();
    if matches!(crate::boot::scenario(), b"vtd-natif-multi-piloteperdu" | b"vtd-natif-multi-attente") {
        nova_vtd_coupure_observable();
    }
    IRQ.bloquer();
    natif::quarantaine(p.token);
    let purge = coupe
        && natif::couper_irq_quarantaine(p.token).is_ok()
        && wait(crate::arch::vecteur_vide).is_ok();
    crate::hal::log(format_args!(
        "VTDM quarantaine masque={coupe} IEC={purge} restitution=0"
    ));
    false
}
