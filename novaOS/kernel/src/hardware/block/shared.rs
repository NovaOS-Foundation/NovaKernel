//! Q35 6F.1. The lab transfers an empty interrupt table, an idle QI ring
//! and one live HID context before either client is published. Only this
//! supervisor writes the shared tables after handoff. Uncertain state is sticky.
use super::{
    Device, Error, Result, SID, addr,
    io::{PAGE, Region, barrier, wait},
};
use crate::sched::sync::Mutex;
use core::sync::atomic::{AtomicU64, Ordering};

const HID_DID: u64 = 6;
const DISK_DID: u64 = 1;
const HID_RIGHTS: [u64; 10] = [1, 1, 1, 2, 3, 1, 1, 1, 2, 2];
const DISK_RIGHTS: [u32; 7] = [1, 1, 3, 1, 2, 2, 1];
pub(crate) const HID_VECTOR: u8 = 0x54;
const DISK_VECTOR: u8 = 0x51;
const HID_HANDLE: usize = 5;
const DISK_HANDLE: usize = 4;
const ACTIVE_STATUS: u32 = 0xc7000000;
static OWNER: Mutex<Option<Authority>> = Mutex::new(None);
static UNCERTAIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STRAY_HID: AtomicU64 = AtomicU64::new(0);
pub(crate) fn uncertain() -> bool {
    UNCERTAIN.load(Ordering::Acquire)
}
static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn hid_interrupt() {
    if ARMED.load(Ordering::Acquire) {
        IRQ_COUNT.fetch_add(1, Ordering::Release);
    } else {
        STRAY_HID.fetch_add(1, Ordering::Relaxed);
    }
    super::eoi()
}
pub(crate) fn hid_sequence() -> u64 {
    IRQ_COUNT.load(Ordering::Acquire)
}

fn check(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Error::Quarantine)
    }
}

fn interrupt_caps(cfg: super::pci::Config) -> Result<(usize, Option<usize>)> {
    let mut at = cfg.get(0x34, 1) as usize;
    let mut seen = 0u64;
    let mut candidate = None;
    let mut msi = None;
    while at != 0 {
        check((64..=244).contains(&at) && at % 4 == 0 && seen & (1u64 << (at / 4)) == 0)?;
        seen |= 1u64 << (at / 4);
        match cfg.get(at, 1) {
            0x11 => {
                check(candidate.is_none())?;
                candidate = Some(at);
            }
            5 => {
                check(msi.is_none() && cfg.get(at + 2, 2) & 1 == 0)?;
                msi = Some(at);
            }
            _ => (),
        }
        at = cfg.get(at + 1, 1) as usize;
    }
    Ok((candidate.ok_or(Error::Route)?, msi))
}

#[derive(Clone, Copy)]
struct Hid {
    cfg: super::pci::Config,
    msix: usize,
    msi: Option<usize>,
    table: Region,
    pba: Region,
    op: Region,
    iman: Region,
    n: usize,
}
impl Hid {
    fn discover(rid: u16, bar: u64) -> Result<Self> {
        check(rid <= 255 && rid != SID)?;
        let cfg = super::pci::Config::open(rid as u8)?;
        check(
            cfg.get(8, 4) >> 8 == 0x0c0330
                && cfg.get(4, 2) & 7 == 6
                && cfg.get(6, 2) & 16 != 0
                && cfg.get(16, 4) & 15 == 4
                && (u64::from(cfg.get(16, 4) & !15) | (u64::from(cfg.get(20, 4)) << 32)) == bar,
        )?;
        let (msix, msi) = interrupt_caps(cfg)?;
        let ctl = cfg.get(msix + 2, 2);
        let n = (ctl as usize & 0x7ff) + 1;
        let t = cfg.get(msix + 4, 4);
        let p = cfg.get(msix + 8, 4);
        // Qualified xHCI BAR layout; refuse other BIRs, overlapping regions
        // and unrecognised geometry before writing any config register.
        check(ctl & 0x8000 == 0 && t == 0x3000 && p == 0x3800 && n * 16 <= (p - t) as usize)?;
        let mmio = Region::map(bar, 442, 4 * PAGE)?;
        let cap = (mmio.r32(0) & 255) as usize;
        let runtime = (mmio.r32(0x18) & !31) as usize;
        check(
            (32..=256).contains(&cap) && cap % 4 == 0 && runtime >= 0x400 && runtime + 64 <= 0x3000,
        )?;
        check(
            n == ((mmio.r32(4) >> 8) & 0x7ff) as usize
                && runtime + 32 + 32 * n <= 0x3000
                && (1..n).all(|i| mmio.r32(runtime + 32 + i * 32) & 2 == 0),
        )?;
        let h = Self {
            cfg,
            msix,
            msi,
            n,
            table: mmio.sub(t as usize, n * 16)?,
            pba: mmio.sub(p as usize, n.div_ceil(64) * 8)?,
            op: mmio.sub(cap, 64)?,
            iman: mmio.sub(runtime + 32, 32)?,
        };
        check(h.op.r32(0) & 5 == 1 && h.iman.r32(0) & 2 == 0 && h.pending_empty())?;
        Ok(h)
    }
    fn pending_empty(&self) -> bool {
        (0..self.n.div_ceil(64)).all(|i| self.pba.r64(i * 8) == 0)
    }
    fn enable(&self) -> Result<()> {
        self.cfg.intx(false);
        let ctl = self.cfg.get(self.msix + 2, 2);
        self.cfg.put(self.msix + 2, 2, ctl | 0xc000);
        for i in 0..self.n {
            self.table.w32(i * 16 + 12, 1);
        }
        self.table.w32(0, 0xfee0_0010 | (HID_HANDLE as u32) << 5);
        self.table.w32(4, 0);
        self.table.w32(8, 0);
        self.table.w32(12, 0);
        self.cfg.put(self.msix + 2, 2, (ctl | 0x8000) & !0x4000);
        self.op.w32(4, 8); // Clear pre-handoff event status.
        self.iman.w32(0, 3);
        self.op.w32(0, self.op.r32(0) | 4);
        self.verify()
    }
    fn verify(&self) -> Result<()> {
        check(
            self.msi.is_none_or(|at| self.cfg.get(at + 2, 2) & 1 == 0)
                && self.cfg.get(4, 2) & 0x407 == 0x406
                && self.cfg.get(self.msix + 2, 2) & 0xc000 == 0x8000
                && self.table.r32(0) == 0xfee0_0010 | (HID_HANDLE as u32) << 5
                && self.table.r32(4) == 0
                && self.table.r32(8) == 0
                && self.table.r32(12) & 1 == 0
                && (1..self.n).all(|i| self.table.r32(i * 16 + 12) & 1 == 1)
                && self.op.r32(0) & 5 == 5
                && self.iman.r32(0) & 2 != 0,
        )
    }
    fn mask_halted(&self) -> Result<()> {
        check(self.op.r32(0) & 1 == 0 && self.op.r32(4) & 1 == 1)?;
        self.iman.w32(0, 1);
        self.table.w32(12, 1);
        self.cfg
            .put(self.msix + 2, 2, self.cfg.get(self.msix + 2, 2) | 0x4000);
        self.cfg.master(false);
        check(
            self.table.r32(12) & 1 == 1
                && self.cfg.get(self.msix + 2, 2) & 0x4000 != 0
                && self.cfg.get(4, 2) & 4 == 0
                && self.iman.r32(0) & 2 == 0
                && self.pending_empty(),
        )
    }
}

struct Authority {
    base: u64,
    bank: Region,
    regs: Region,
    lapic: Region,
    hid_rid: u16,
    hid: Hid,
    disk_source: Option<Device>,
    fault_record: usize,
    hid_present: bool,
    disk_present: bool,
    hid_irq: bool,
    disk_irq: bool,
    leaves: [u64; 7],
    tail: usize,
    sequence: u32,
    poisoned: bool,
}
impl Authority {
    fn pa(&self, n: usize) -> u64 {
        self.base + n as u64 * 4096
    }
    fn word(&self, page: usize, i: usize) -> u64 {
        self.bank.r64(page * PAGE + 8 * i)
    }
    fn put(&self, page: usize, i: usize, v: u64) {
        self.bank.w64(page * PAGE + 8 * i, v)
    }
    fn check_unit(&self) -> Result<()> {
        check(
            self.regs.r32(0x1c) == ACTIVE_STATUS
                && self.regs.r64(0x20) == self.base
                && self.regs.r64(0x90) == self.pa(6)
                && self.regs.r64(0xb8) == (self.pa(8) | 0x803)
                && self.regs.r32(0x34) == 0
                && self.regs.r64(self.fault_record + 8) & (1 << 63) == 0
                && self.regs.r64(0x80) == self.tail as u64
                && self.regs.r64(0x88) == self.tail as u64,
        )
    }
    fn verify(&self) -> Result<()> {
        self.check_unit()?;
        for i in 0..512 {
            check(self.word(0, i) == if i == 0 { self.pa(1) | 1 } else { 0 })?;
            let ctx = match (i / 2, i % 2) {
                (r, 0) if self.hid_present && r == usize::from(self.hid_rid) => self.pa(2) | 1,
                (r, 1) if self.hid_present && r == usize::from(self.hid_rid) => 0x602,
                (r, 0) if self.disk_present && r == usize::from(SID) => self.pa(9) | 1,
                (r, 1) if self.disk_present && r == usize::from(SID) => 0x102,
                _ => 0,
            };
            check(self.word(1, i) == ctx)?;
            for level in 2..=4 {
                check(self.word(level, i) == if i == 0 { self.pa(level + 1) | 3 } else { 0 })?;
            }
            let hid_leaf = if self.hid_present && (1..=10).contains(&i) {
                self.pa(16 + i) | HID_RIGHTS[i - 1]
            } else {
                0
            };
            check(self.word(5, i) == hid_leaf)?;
            for (level, shift) in [(9, 39), (10, 30), (11, 21)] {
                check(
                    self.word(level, i)
                        == if self.disk_present && i == ((addr(0) >> shift) & 511) as usize {
                            self.pa(level + 1) | 3
                        } else {
                            0
                        },
                )?;
            }
            let disk_index = (addr(0) >> 12) as usize & 511;
            let entry = i
                .checked_sub(disk_index)
                .and_then(|n| self.leaves.get(n))
                .copied()
                .unwrap_or(0);
            check(self.word(12, i) == entry)?;
            let irq = match (i / 2, i % 2) {
                (HID_HANDLE, 0) if self.hid_irq => (u64::from(HID_VECTOR) << 16) | 1,
                (HID_HANDLE, 1) if self.hid_irq => (1 << 18) | u64::from(self.hid_rid),
                (DISK_HANDLE, 0) if self.disk_irq => (u64::from(DISK_VECTOR) << 16) | 1,
                (DISK_HANDLE, 1) if self.disk_irq => (1 << 18) | u64::from(SID),
                _ => 0,
            };
            check(self.word(8, i) == irq)?;
        }
        Ok(())
    }
    fn invalidate(&mut self, descs: &[u64]) -> Result<()> {
        self.check_unit()?;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Quarantine)?;
        self.put(7, 0, 0);
        let completion = ((u64::from(self.sequence) << 32) | 0x25, self.pa(7));
        for (low, high) in descs
            .iter()
            .map(|x| (*x, 0u64))
            .chain(core::iter::once(completion))
        {
            self.put(6, self.tail / 8, low);
            self.put(6, self.tail / 8 + 1, high);
            self.tail = (self.tail + 16) % PAGE;
        }
        barrier();
        self.regs.w64(0x88, self.tail as u64);
        wait(|| self.regs.r32(0x34) != 0 || self.word(7, 0) == u64::from(self.sequence))?;
        self.check_unit()?;
        check(self.word(7, 0) == u64::from(self.sequence))
    }
    fn route(&mut self, handle: usize, rid: u16, vector: u8, on: bool) -> Result<()> {
        let i = handle * 2;
        if on {
            self.put(8, i + 1, (1 << 18) | u64::from(rid));
            barrier();
            self.put(8, i, (u64::from(vector) << 16) | 1);
        } else {
            self.put(8, i, 0);
            barrier();
            self.put(8, i + 1, 0);
        }
        self.invalidate(&[(handle as u64) << 32 | 0x14])
    }
    fn contexts(&mut self, rid: u16, did: u64) -> Result<()> {
        self.invalidate(&[
            (u64::from(rid) << 32) | (did << 16) | 0x31,
            (did << 16) | 0xe2,
        ])
    }
    fn purge(&self, vector: u8) -> Result<()> {
        check(crate::smp::index() == 0)?;
        let off = usize::from(vector / 32) * 16;
        let bit = 1u32 << (vector % 32);
        wait(|| self.lapic.r32(0x100 + off) & bit == 0 && self.lapic.r32(0x200 + off) & bit == 0)
    }
}
fn access<T>(run: impl FnOnce(&mut Authority) -> Result<T>) -> Result<T> {
    let mut owner = OWNER.lock();
    let a = owner.as_mut().ok_or(Error::State)?;
    check(!a.poisoned)?;
    let result = run(a);
    if result.is_err() {
        a.poisoned = true;
        UNCERTAIN.store(true, Ordering::Release);
    }
    result
}
pub(crate) fn claimed() -> bool {
    OWNER.lock().is_some()
}
pub(crate) fn claim(base: u64, unit: u64, rid: u16, bar: u64) -> Result<()> {
    let mut owner = OWNER.lock();
    check(
        owner.is_none()
            && unit == 0xfed90000
            && base >= 1 << 32
            && base % (2 << 20) == 0
            && base.checked_add(2 << 20).is_some()
            && crate::smp::index() == 0,
    )?;
    let regs = Region::map(unit, 320, PAGE)?;
    check(
        regs.r32(0) >> 4 == 1
            && regs.r64(8) & (1 << 10) != 0
            && regs.r64(8) >> 54 & 3 == 3
            && regs.r64(16) & 0x1e == 0x1a // QI, IR, EIM; device IOTLB disabled.
            && regs.r64(8) & 128 == 0,
    )?;
    let (lo, hi): (u32, u32);
    // SAFETY: CPL0 read-only xAPIC capability check, on this profile's BSP.
    unsafe { core::arch::asm!("rdmsr",in("ecx")0x1bu32,out("eax")lo,out("edx")hi,options(nostack)) }
    check(lo & 0xfffffc00 == 0xfee00800 && hi == 0)?;
    let lapic = Region::map(0xfee00000, 321, PAGE)?;
    check(lapic.r32(0x20) >> 24 == 0)?;
    let fault_record = ((regs.r64(8) >> 24) & 0x3ff) as usize * 16;
    regs.sub(fault_record, 16)?;
    let hid = Hid::discover(rid, bar)?;
    let a = Authority {
        base,
        bank: Region::map(base, 420, 13 * PAGE)?,
        regs,
        lapic,
        hid_rid: rid,
        hid,
        disk_source: None,
        fault_record,
        hid_present: true,
        disk_present: false,
        hid_irq: false,
        disk_irq: false,
        leaves: [0; 7],
        tail: 0,
        sequence: 0,
        poisoned: false,
    };
    a.verify()?;
    check((0..512).all(|i| a.word(6, i) == 0 && a.word(7, i) == 0))?;
    super::LAPIC.store(lapic.base() as u64, Ordering::Release);
    *owner = Some(a);
    Ok(())
}
pub(crate) fn start_hid() -> Result<()> {
    access(|a| {
        a.verify()?;
        check(a.hid_present && !a.hid_irq)?;
        a.route(HID_HANDLE, a.hid_rid, HID_VECTOR, true)?;
        a.hid_irq = true;
        a.lapic.w32(0xf0, (a.lapic.r32(0xf0) & !255) | 0x1ff);
        ARMED.store(true, Ordering::Release);
        a.hid.enable()?;
        a.verify()
    })
}
pub(crate) fn verify_hid(removed: bool) -> Result<()> {
    access(|a| {
        check(a.hid_present != removed)?;
        a.verify()?;
        if a.hid_irq {
            a.hid.verify()?;
        }
        Ok(())
    })
}
pub(crate) fn revoke_hid() -> Result<()> {
    access(|a| {
        a.verify()?;
        check(a.hid_present && a.hid_irq)?;
        a.hid.mask_halted()?;
        a.route(HID_HANDLE, a.hid_rid, HID_VECTOR, false)?;
        a.hid_irq = false;
        a.purge(HID_VECTOR)?;
        ARMED.store(false, Ordering::Release);
        let ctx = 2 * usize::from(a.hid_rid);
        a.put(1, ctx, 0);
        barrier();
        a.put(1, ctx + 1, 0);
        for i in 1..=10 {
            a.put(5, i, 0);
        }
        a.contexts(a.hid_rid, HID_DID)?;
        a.hid_present = false;
        a.verify()?;
        crate::hal::log(format_args!(
            "NOVA6F1 HID retired irq={} wait={} stray={}",
            hid_sequence(),
            a.sequence,
            STRAY_HID.load(Ordering::Acquire)
        ));
        Ok(())
    })
}
pub(super) fn resources() -> Result<(Region, Region, usize)> {
    access(|a| {
        a.verify()?;
        a.hid.verify()?;
        check(!a.disk_present && a.hid_irq)?;
        Ok((a.regs, a.lapic, a.fault_record))
    })
}
pub(super) fn start_disk() -> Result<()> {
    access(|a| {
        a.verify()?;
        check(!a.disk_present && a.hid_present && a.hid_irq)?;
        for (level, shift) in [(9, 39), (10, 30), (11, 21)] {
            a.put(
                level,
                ((addr(0) >> shift) & 511) as usize,
                a.pa(level + 1) | 3,
            );
        }
        let ctx = 2 * usize::from(SID);
        a.put(1, ctx + 1, 0x102);
        barrier();
        a.put(1, ctx, a.pa(9) | 1);
        a.contexts(SID, DISK_DID)?;
        a.disk_present = true;
        a.verify()
    })
}
pub(super) fn disk_page(n: usize, pa: u64, rights: u32, owned: u64) -> Result<()> {
    access(|a| {
        a.verify()?;
        check(
            a.disk_present
                && n < 7
                && if rights == 0 {
                    pa == 0
                } else {
                    rights == DISK_RIGHTS[n]
                        && pa != 0
                        && pa == owned
                        && pa % 4096 == 0
                        && pa < a.base
                        && !a.leaves.iter().any(|v| *v != 0 && v & !4095 == pa)
                },
        )?;
        let val = pa | u64::from(rights);
        a.put(12, ((addr(n) >> 12) & 511) as usize, val);
        a.invalidate(&[(DISK_DID << 16) | 0xe2])?;
        a.leaves[n] = val;
        a.verify()
    })
}
fn disk_source_ok(d: Device) -> Result<()> {
    let (cap, table, _) = d.msix.ok_or(Error::Route)?;
    check(
        d.cfg.get(4, 2) & 0x400 != 0
            && d.cfg.get(cap + 2, 2) & 0xc7ff == 0x8001
            && table.r32(0) == (0xfee0_0010 | (DISK_HANDLE as u32) << 5)
            && table.r32(4) == 0
            && table.r32(8) == 0
            && table.r32(12) & 1 == 0
            && table.r32(28) & 1 != 0
            && d.common.r16(16) == 0xffff
            && d.common.r16(26) == 0,
    )
}
pub(super) fn bind_disk_irq(d: Device) -> Result<()> {
    access(|a| {
        check(a.disk_irq && a.disk_source.is_none())?;
        let (msix, msi) = interrupt_caps(d.cfg)?;
        check(msi.is_none() && d.msix.is_some_and(|(at, _, _)| at == msix))?;
        disk_source_ok(d)?;
        a.disk_source = Some(d);
        Ok(())
    })
}
pub(super) fn disk_health() -> Result<()> {
    access(|a| {
        check(a.disk_present && a.disk_irq)?;
        a.verify()?;
        let d = a.disk_source.ok_or(Error::Route)?;
        check(d.cfg.get(4, 2) & 7 == 6)?;
        disk_source_ok(d)
    })
}
pub(super) fn disk_route(on: bool) -> Result<()> {
    access(|a| {
        a.verify()?;
        check(a.disk_present && (on != a.disk_irq || !on))?;
        a.route(DISK_HANDLE, SID, DISK_VECTOR, on)?;
        a.disk_irq = on;
        if !on {
            a.disk_source = None;
        }
        a.verify()
    })
}
pub(super) fn stop_disk() -> Result<()> {
    access(|a| {
        a.verify()?;
        check(a.disk_present && !a.disk_irq && a.leaves == [0; 7])?;
        let ctx = 2 * usize::from(SID);
        a.put(1, ctx, 0);
        barrier();
        a.put(1, ctx + 1, 0);
        a.contexts(SID, DISK_DID)?;
        for (level, shift) in [(9, 39), (10, 30), (11, 21)] {
            a.put(level, ((addr(0) >> shift) & 511) as usize, 0);
        }
        a.disk_present = false;
        a.verify()?;
        crate::hal::log(format_args!(
            "NOVA6F1 disk retired irq={} wait={}",
            super::IRQS.load(Ordering::Acquire),
            a.sequence
        ));
        Ok(())
    })
}
