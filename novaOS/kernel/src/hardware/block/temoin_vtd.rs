// SPDX-License-Identifier: MIT
//! Client de qualification, exclusivement Q35. Le transport et la file sont
//! ceux de VirtIO-blk. La seule opération autorisée est IN sur le témoin RO.
use super::{
    io::{barrier, wait},
    pci::Device,
    queue::{Queue, Segment},
};
use crate::hardware::physical_dma::{Error, Token, natif};
use crate::sched::sync::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};

type Result<T> = core::result::Result<T, Error>;
pub(in crate::hardware) struct Drainage(());
const BASE: u64 = 0x10000;
// QEMU relit used.idx à la mise en service. Seule sa page de complétion est R/W.
const DROITS: [u8; 6] = [1, 1, 3, 1, 2, 2];
const VECTEUR: u8 = 0x51;
static CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
static PRET: AtomicBool = AtomicBool::new(false);
static ARRET: AtomicBool = AtomicBool::new(false);
static FIN: AtomicBool = AtomicBool::new(false);
static ERREUR: AtomicBool = AtomicBool::new(false);
static LECTURES: AtomicU64 = AtomicU64::new(0);
static DEMARRAGE: Mutex<Option<(Token, u8)>> = Mutex::new(None);
#[track_caller]
fn exige(v: bool) -> Result<()> {
    if !v {
        crate::hal::log(format_args!(
            "VTDM refus temoin controle={}",
            core::panic::Location::caller().line()
        ));
    }
    v.then_some(()).ok_or(Error::Quarantined)
}
#[track_caller]
fn io<T>(r: super::Result<T>) -> Result<T> {
    let ligne = core::panic::Location::caller().line();
    r.map_err(|e| {
        crate::hal::log(format_args!(
            "VTDM transport temoin ligne={ligne} cause={e:?}"
        ));
        Error::Quarantined
    })
}

pub(crate) fn interruption() -> bool {
    if !PRET.load(Acquire) {
        return false;
    }
    if crate::smp::index() != CPU.load(Acquire) || !super::interrupt() {
        ERREUR.store(true, Release);
    }
    true
}

pub(in crate::hardware) fn demarrer(token: Token, sid: u8) -> Result<()> {
    let cpu = crate::smp::count() - 1;
    CPU.store(cpu, Release);
    *DEMARRAGE.lock() = Some((token, sid));
    crate::sched::spawn_on(travail, 1 << cpu).map_err(|_| Error::Exhausted)?;
    progression("demarrage")
}

pub(in crate::hardware) fn progression(etape: &str) -> Result<()> {
    if CPU.load(Acquire) == usize::MAX {
        return Ok(());
    }
    let debut = LECTURES.load(Acquire);
    let date = crate::sched::ticks();
    while LECTURES.load(Acquire).wrapping_sub(debut) < 2 {
        exige(
            !ERREUR.load(Acquire)
                && crate::sched::ticks().wrapping_sub(date) < 5 * u64::from(crate::sched::HZ),
        )?;
        crate::sched::yield_now();
    }
    crate::hal::log(format_args!(
        "VTDM disque {etape} lectures={} avant={debut} CPU={}",
        LECTURES.load(Acquire),
        CPU.load(Acquire)
    ));
    Ok(())
}

pub(in crate::hardware) fn terminer() -> Result<()> {
    ARRET.store(true, Release);
    let date = crate::sched::ticks();
    while !FIN.load(Acquire) {
        exige(
            !ERREUR.load(Acquire)
                && crate::sched::ticks().wrapping_sub(date) < 5 * u64::from(crate::sched::HZ),
        )?;
        crate::sched::yield_now();
    }
    exige(!ERREUR.load(Acquire))
}

fn travail() {
    let (token, sid) = DEMARRAGE
        .lock()
        .take()
        .expect("remise du seul disque témoin");
    if let Err(e) = exercer(token, sid) {
        natif::quarantaine(token);
        ERREUR.store(true, Release);
        crate::hal::log(format_args!(
            "VTDM disque refuse {e:?} lectures={}",
            LECTURES.load(Acquire)
        ));
    }
    FIN.store(true, Release);
}

fn exercer(t: Token, sid: u8) -> Result<()> {
    let cpu = CPU.load(Acquire);
    exige(crate::smp::index() == cpu && crate::arch::vecteur_local_vide(VECTEUR))?;
    let d = io(Device::discover(sid, 0x1042, 700))?;
    exige(d.read_only())?;
    io(d.start((1 << 32) | (1 << 33) | (1 << 5) | (1 << 6)))?;
    exige(io(d.geometry())? == (8192, 512))?;
    let (cap, table, pba) = d.msix.ok_or(Error::Denied)?;
    let ctrl = d.cfg.get(cap + 2, 2);
    let vecteurs = 1 + (ctrl as usize & 2047);
    exige(ctrl & 0x8000 == 0 && pba.r64(0) == 0 && vecteurs <= 64)?;
    crate::hal::log(format_args!(
        "VTDM stockage MSI-X entrees={vecteurs} CPU={cpu}"
    ));
    natif::preparer(t, &DROITS, BASE)?;
    let indice = natif::router(t, VECTEUR, Some(crate::smp::hardware(cpu) as u32))?;
    let mut q = natif::avec_pages(t, true, BASE, DROITS, |p, ligne| {
        // La plateforme Q35 TCG de ce témoin fournit la cohérence du DMA PCI.
        // ECAP.C décrit séparément les lectures des structures du remappeur.
        let q = io(Queue::new(
            d,
            0,
            [p[0], p[1], p[2]],
            [BASE, BASE + 4096, BASE + 8192],
        ))?;
        for f in p {
            natif::publier(f, ligne);
        }
        d.cfg.put(cap + 2, 2, ctrl | 0xc000);
        for i in 0..vecteurs {
            table.w32(i * 16 + 12, 1);
            exige(table.r32(i * 16 + 12) & 1 == 1)?;
        }
        table.w32(0, 0xfee00010 | ((indice as u32) << 5));
        table.w32(4, 0);
        table.w32(8, 0);
        d.common.w16(16, 0xffff);
        d.common.w16(22, 0);
        d.common.w16(26, 0);
        exige(
            d.common.r16(26) == 0
                && d.common.r16(16) == 0xffff
                && table.r32(0) == 0xfee00010 | ((indice as u32) << 5),
        )?;
        super::ISR.store(d.isr.base() as u64, Release);
        super::USED_ADDR.store((p[2].mem.base() + 2) as u64, Release);
        PRET.store(true, Release);
        table.w32(12, 0);
        d.cfg.put(cap + 2, 2, (ctrl | 0x8000) & !0x4000);
        io(d.ready())?;
        Ok(q)
    })?;
    while !ARRET.load(Acquire) {
        let n = LECTURES.load(Acquire);
        let lba = 1 + n % 127;
        natif::avec_pages(t, false, BASE, DROITS, |p, ligne| {
            p[3].mem.w64(0, 0);
            p[3].mem.w64(8, lba);
            p[5].mem.w8(0, 255);
            natif::publier(p[3], ligne);
            natif::publier(p[5], ligne);
            let irq = super::IRQS.load(Acquire);
            let next = q.index.wrapping_add(1);
            // EXPECT=0 est réservé, redémarrer le témoin avant le rebouclage.
            exige(next != 0)?;
            super::EXPECT.store(u64::from(next), Release);
            io(q.submit(&[
                Segment::new(BASE + 3 * 4096, 16, false),
                Segment::new(BASE + 4 * 4096, 512, true),
                Segment::new(BASE + 5 * 4096, 1, true),
            ]))?;
            io(wait(|| {
                super::IRQS.load(Acquire) != irq || ERREUR.load(Acquire)
            }))?;
            for &f in &[p[2], p[4], p[5]] {
                natif::publier(f, ligne);
            }
            exige(
                !ERREUR.load(Acquire)
                    && super::STRAYS.load(Acquire) == 0
                    && io(q.completed())? == 513
                    && p[5].mem.r8(0) == 0
                    && (0..512).all(|i| {
                        p[4].mem.r8(i) == (lba as u8).wrapping_mul(17).wrapping_add(i as u8)
                    }),
            )?;
            Ok(())
        })?;
        LECTURES.fetch_add(1, Release);
        crate::sched::sleep(1);
    }
    table.w32(12, 1);
    d.cfg.put(cap + 2, 2, ctrl | 0x4000);
    exige(
        table.r32(12) & 1 == 1
            && d.cfg.get(cap + 2, 2) & 0xc000 == 0x4000
            && super::EXPECT.load(Acquire) == 0,
    )?;
    io(d.reset())?;
    d.cfg.master(false);
    exige(d.cfg.get(4, 2) & 4 == 0 && d.common.r8(20) == 0 && pba.r64(0) == 0)?;
    natif::router(t, VECTEUR, None)?;
    io(wait(|| crate::arch::vecteur_local_vide(VECTEUR)))?;
    exige(crate::smp::index() == cpu && !ERREUR.load(Acquire) && super::STRAYS.load(Acquire) == 0)?;
    PRET.store(false, Release);
    super::ISR.store(0, Release);
    super::USED_ADDR.store(0, Release);
    barrier();
    natif::drainage_stockage(t, Drainage(()))?;
    natif::retirer_ferme(t)
}
