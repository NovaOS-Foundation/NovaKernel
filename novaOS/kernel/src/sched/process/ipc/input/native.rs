//! Laboratory broker for one Boot Keyboard or Boot Mouse interrupt IN endpoint.
//! Enumeration, the IOMMU domain and final invalidation belong to the external
//! supervisor on Q35 or ArmVirt. Only the kernel and that authority can write the handoff. Neither the UART nor a user address supplies a mapping.
use crate::{abi::*, memory, sched};
use core::sync::atomic::{AtomicU64, Ordering, fence};

#[cfg(target_arch = "x86_64")]
#[path = "native/vtd.rs"]
mod isolation;
#[cfg(target_arch = "aarch64")]
#[path = "native/smmu.rs"]
mod isolation;
use isolation::Isolation;

fn device_barrier() {
    #[cfg(target_arch = "aarch64")]
    // The QEMU bus is coherent. Complete device and shared-memory writes before notification.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags))
    }
    #[cfg(target_arch = "x86_64")]
    fence(Ordering::SeqCst);
}

type Result<T> = core::result::Result<T, u64>;
const REQUEST: u64 = 1;
const GRANTED: u64 = 2;
const ACTIVE: u64 = 3;
const WITHDRAW: u64 = 4;
const DRAINED: u64 = 5;
const INVALIDATED: u64 = 6;
const QUARANTINE: u64 = 7;
const CONSUMED: u64 = 8;
const PAGE: u64 = 4096;
/// Every IN requests the eight-byte report page. A Boot Mouse may end it early.
const REPORT: u32 = 8;
const MOUSE_MIN: u32 = 3;

#[repr(C, align(4096))]
pub struct Mailbox([AtomicU64; 64]);
#[used]
#[unsafe(no_mangle)]
pub static NOVA6D_HID_HANDOFF: Mailbox = Mailbox([const { AtomicU64::new(0) }; 64]);
fn word(i: usize) -> u64 {
    NOVA6D_HID_HANDOFF.0[i].load(Ordering::Acquire)
}
fn put(i: usize, v: u64) {
    NOVA6D_HID_HANDOFF.0[i].store(v, Ordering::Release)
}
fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(REFUSED) }
}
fn until(expected: u64) -> Result<()> {
    let start = sched::ticks();
    while word(0) != expected {
        if word(0) == QUARANTINE {
            return Err(REVOKED);
        }
        if sched::ticks().saturating_sub(start) > 15 * u64::from(sched::HZ) {
            return Err(TIMED_OUT);
        }
        sched::sleep(1)
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Window(usize);
impl Window {
    fn new(phys: u64, index: usize, write: bool) -> Result<Self> {
        let va = memory::IO_BASE + 0xc00000 + index as u64 * PAGE;
        require(phys != 0 && phys % PAGE == 0)?;
        if write {
            memory::map_io(phys, va)
        } else {
            memory::observer_io(phys, va)
        }
        .map_err(|_| REFUSED)?;
        Ok(Self(va as usize))
    }
    fn r(self, off: usize) -> u32 {
        // All callers use aligned dwords bounded by the page or checked register offsets.
        debug_assert!(off <= 4092 && off % 4 == 0);
        unsafe { core::ptr::read_volatile((self.0 + off) as *const u32) }
    }
    fn q(self, off: usize) -> u64 {
        u64::from(self.r(off)) | u64::from(self.r(off + 4)) << 32
    }
    fn w(self, off: usize, val: u32) {
        debug_assert!(off <= 4092 && off % 4 == 0);
        unsafe { core::ptr::write_volatile((self.0 + off) as *mut u32, val) }
    }
}

pub(super) struct Native {
    isolation: Isolation,
    cap: Window,
    op: usize,
    port: usize,
    door: Window,
    door_off: usize,
    ir: Window,
    ir_off: usize,
    event: Window,
    ring: Window,
    report: Window,
    #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
    shared_irq: Option<u64>,
    submitted: u64,
    events: u64,
    pending: Option<u64>,
    slot: u32,
    dci: u32,
    attach: [u8; 128],
    attach_len: usize,
    mouse: bool,
    announced: bool,
    stopped: bool,
    withdrawing: Option<u64>,
}
impl Native {
    pub(super) fn open(shared: bool) -> Result<Self> {
        let epoch = crate::boot_id::current().ok_or(REFUSED)?;
        require(word(0) == 0)?;
        for i in 0..2 {
            put(
                1 + i,
                u64::from_le_bytes(epoch[8 * i..8 * i + 8].try_into().unwrap()),
            )
        }
        put(0, REQUEST);
        crate::hal::log(format_args!("INPUT6D native request"));
        let result = until(GRANTED).and_then(|()| {
            let expected=if shared {u64::from_le_bytes(*b"N6F1Q35A")} else {0};
            require(word(37)==expected)?;
            Self::claim(shared)
        });
        if result.is_err() {
            put(0, QUARANTINE)
        }
        result
    }
    fn claim(shared:bool) -> Result<Self> {
        require(
            word(34) == u64::from_le_bytes(*b"N6DHID01")
                && word(3) == 1
                && word(1) == word(4)
                && word(2) == word(5)
                && word(35) == isolation::KIND,
        )?;
        let (root, unit, bar, rid, port, slot, dci) = (
            word(6),
            word(7),
            word(8),
            word(9),
            word(10),
            word(11),
            word(12),
        );
        require(
            root >= 1 << 32
                && root % PAGE == 0
                && root.checked_add(0x200000).is_some()
                && bar != 0
                && bar % PAGE == 0
                && bar.checked_add(0x10000).is_some()
                && rid <= u16::MAX as u64
                && (1..=255).contains(&port)
                && (1..=255).contains(&slot)
                && (3..=31).contains(&dci)
                && dci % 2 == 1
                && word(14) == 0
                && word(15) == (0x80 | (dci / 2))
                && word(16) <= 255
                && word(13) < 256,
        )?;
        let descriptor_len = usize::try_from(word(17)).map_err(|_| LIMIT)?;
        require((9..=122).contains(&descriptor_len))?;
        let mut attach = [0u8; 128];
        attach[..6].copy_from_slice(&[1, 1, 0, 0, 0, word(16) as u8]);
        for i in 0..descriptor_len {
            attach[6 + i] = (word(18 + i / 8) >> (8 * (i % 8))) as u8
        }
        let (kind, endpoint) =
            super::hid_contract::identify(&attach[6..6 + descriptor_len], word(16) as u8)
                .map_err(|_| REFUSED)?;
        require(u64::from(endpoint) == word(15))?;
        let mouse = kind == super::hid_contract::Kind::Mouse;
        let isolation = Isolation::open(root, unit, rid as u16, bar, shared)?;
        let cap = Window::new(bar, 0, false)?;
        let op = (cap.r(0) & 255) as usize;
        let po = op + 0x400 + 16 * (port as usize - 1);
        require(op >= 32 && op % 4 == 0 && po <= 4092 && port <= u64::from(cap.r(4) >> 24))?;
        let db = u64::from(cap.r(0x14) & !3) + 4 * slot;
        let ir = u64::from(cap.r(0x18) & !31) + 32;
        require(db < 0x10000 && ir < 0xffd0 && ir % PAGE <= PAGE - 32)?;
        let reg = |offset: u64, index| Window::new(bar + (offset & !4095), index, true);
        let page = |index: u64, n, write| Window::new(root + 0x10000 + index * PAGE, n, write);
        let p = Self {
            isolation,
            cap,
            op,
            port: po,
            door: reg(db, 1)?,
            door_off: (db % PAGE) as usize,
            ir: reg(ir, 2)?,
            ir_off: (ir % PAGE) as usize,
            event: page(4, 3, false)?,
            ring: page(8, 4, true)?,
            report: page(10, 5, false)?,
            #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
            shared_irq: shared.then_some(0),
            submitted: 0,
            events: word(13),
            pending: None,
            slot: slot as u32,
            dci: dci as u32,
            attach,
            attach_len: descriptor_len + 6,
            mouse,
            announced: false,
            stopped: false,
            withdrawing: None,
        };
        p.isolation.verify(false)?;
        p.isolation.verify_scope(false)?;
        p.verify_port()?;
        let dcbaa = page(1, 16, false)?;
        let erst = page(3, 17, false)?;
        let out = page(5, 18, false)?;
        let stride = if cap.r(0x10) & 4 != 0 { 64 } else { 32 };
        let ep = dci as usize * stride;
        require(
            cap.q(op + 0x30) == 0x1000
                && (0..256).all(|n| dcbaa.q(n * 8) == if n == slot as usize { 0x5000 } else { 0 })
                && (out.r(4) >> 16) & 255 == port as u32
                && out.r(0) >> 27 == dci as u32
                && (2..32).all(|n| n == dci as usize || out.r(n * stride) & 7 == 0)
                && erst.q(0) == 0x4000
                && erst.r(8) == 256
                && p.ir.r(p.ir_off + 8) == 1
                && p.ir.q(p.ir_off + 16) == 0x3000
                && (p.ir.q(p.ir_off + 24) & !15) == 0x4000 + 16 * word(13)
                && out.r(ep) & 7 == 1
                && (out.r(ep + 4) >> 3) & 7 == 7
                && out.q(ep + 8) == 0x8001
                && (0..512).all(|i| p.ring.q(i * 8) == 0),
        )?;
        #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
        if p.shared_irq.is_some(){crate::hardware::block::shared::start_hid().map_err(|_| REVOKED)?;}
        put(0, ACTIVE);
        Ok(p)
    }
    fn verify_port(&self) -> Result<()> {
        let ps = self.cap.r(self.port);
        require(
            ps & 3 == 3
                && ps & 0xfe0000 == 0
                && self.cap.r(self.op) & 1 != 0
                && self.cap.r(self.op + 4) & 0x1005 == 0
                && self.cap.r(self.op + 0x38) & 255 >= self.slot,
        )
    }
    fn submit(&mut self) -> Result<()> {
        self.isolation.verify(false)?;
        self.verify_port()?;
        let i = (self.submitted % 255) as usize;
        let cycle = 1 ^ (self.submitted / 255) as u32 & 1;
        // Publish the Link with the last data TRB of this lap. The controller
        // can fetch that Link on the next doorbell, after slot zero is reused.
        if i == 254 {
            self.ring.w(4080, 0x8000);
            self.ring.w(4084, 0);
            self.ring.w(4088, 0);
            fence(Ordering::Release);
            self.ring.w(4092, 6 << 10 | 2 | cycle);
        }
        require(self.ring.r(i * 16 + 12) & 1 != cycle)?;
        self.ring.w(i * 16, 0xa000);
        self.ring.w(i * 16 + 4, 0);
        self.ring.w(i * 16 + 8, REPORT);
        fence(Ordering::Release);
        self.ring.w(i * 16 + 12, 1 << 10 | 1 << 5 | cycle);
        self.pending = Some(0x8000 + i as u64 * 16);
        self.submitted = self.submitted.checked_add(1).ok_or(LIMIT)?;
        device_barrier();
        #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
        if let Some(baseline)=&mut self.shared_irq {*baseline=crate::hardware::block::shared::hid_sequence();}
        self.door.w(self.door_off, self.dci);
        Ok(())
    }
    fn completed(&mut self, dst: &mut [u8; 128]) -> Result<Option<usize>> {
        #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
        if let Some(baseline)=self.shared_irq {
            let count=crate::hardware::block::shared::hid_sequence();
            if count==baseline { return Ok(None); }
            require(baseline.checked_add(1)==Some(count))?;
        }
        let off = (self.events % 256) as usize * 16;
        let c = self.event.r(off + 12);
        if c & 1 != (1 ^ ((self.events / 256) as u32 & 1)) {
            return Ok(None);
        }
        fence(Ordering::Acquire);
        device_barrier();
        // Success, or for a mouse only, Short Packet (13) with the residual length.
        let status = self.event.r(off + 8);
        let residual = status & 0xff_ffff;
        let size = match status >> 24 {
            1 if residual == 0 => REPORT,
            13 if self.mouse && residual <= REPORT - MOUSE_MIN => REPORT - residual,
            _ => 0,
        };
        require(
            c >> 10 & 63 == 32
                && c >> 24 == self.slot
                && (c >> 16) & 31 == self.dci
                && c & 4 == 0
                && Some(self.event.q(off)) == self.pending
                && size != 0,
        )?;
        let size = size as usize;
        dst[..5].copy_from_slice(&[2, 1, 0, 0, 0]);
        dst[5..5 + size].copy_from_slice(&self.report.q(0).to_le_bytes()[..size]);
        self.pending = None;
        self.events = self.events.checked_add(1).ok_or(LIMIT)?;
        self.ir.w(
            self.ir_off + 24,
            (0x4000 + 16 * (self.events % 256)) as u32 | 8,
        );
        self.ir.w(self.ir_off + 28, 0);
        put(40, self.events);
        put(41, self.submitted);
        Ok(Some(5 + size))
    }
    pub(super) fn retired(&self) -> bool {
        self.stopped
    }

    /// Focus exited before the owner withdrew its lease. Stop issuing INs immediately.
    /// The owner still performs the established 6D invalidation; discard the one
    /// possible completion and never forward it to another session.
    #[cfg(feature = "nsh-hid-6e")]
    pub(super) fn finish_without_input(&mut self) -> Result<()> {
        let since = sched::ticks();
        while word(0) == ACTIVE {
            self.isolation.verify(false)?;
            self.verify_port()?;
            require(sched::ticks().saturating_sub(since) < 5 * u64::from(sched::HZ))?;
            sched::sleep(1);
        }
        require(word(0) == WITHDRAW)?;
        let mut discarded = [0; 128];
        while !self.stopped {
            self.poll(&mut discarded)?;
            if !self.stopped { sched::sleep(1); }
        }
        Ok(())
    }

    pub(super) fn poll(&mut self, dst: &mut [u8; 128]) -> Result<Option<usize>> {
        if !self.announced {
            self.announced = true;
            dst[..self.attach_len].copy_from_slice(&self.attach[..self.attach_len]);
            return Ok(Some(self.attach_len));
        }
        if self.stopped {
            return Ok(None);
        }
        let state = word(0);
        require(matches!(state, ACTIVE | WITHDRAW))?;
        self.verify_port()?;
        if state == WITHDRAW {
            let since = *self.withdrawing.get_or_insert_with(sched::ticks);
            require(sched::ticks().saturating_sub(since) < 5 * u64::from(sched::HZ))?;
        }
        if self.pending.is_some() {
            // A held key may leave IN pending indefinitely. Observe isolation even
            // when no completion arrives. No timeout ever frees a DMA buffer.
            self.isolation.verify(false)?;
            return self.completed(dst);
        }
        if state == WITHDRAW {
            put(40, self.events);
            put(41, self.submitted);
            put(0, DRAINED);
            #[cfg(all(target_arch = "x86_64", feature = "nsh-novafs-6f1"))]
            if self.shared_irq.is_some() {
                // 9 is the supervisor's controller-halt notice. The guest owns QI
                // and independently verifies halt, purges the route and unmaps.
                until(9)?;
                crate::hardware::block::shared::revoke_hid().map_err(|_| REVOKED)?;
            } else { until(INVALIDATED)?; }
            #[cfg(not(all(target_arch="x86_64", feature="nsh-novafs-6f1")))]
            until(INVALIDATED)?;
            self.isolation.verify(true)?;
            self.isolation.verify_scope(true)?;
            self.isolation.receipt()?;
            require(self.cap.r(self.op + 4) & 1 != 0)?;
            self.stopped = true;
            put(0, CONSUMED);
            dst[0] = 4;
            return Ok(Some(1));
        }
        self.submit()?;
        Ok(None)
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        if !self.stopped {
            put(0, QUARANTINE)
        }
    }
}
