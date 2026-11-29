//! Private boot-scoped storage lease for the QEMU 6F profile.
use super::*;

const TYPE: u64 = u64::from_le_bytes(*b"N6FDATA1");
const REQUEST: u64 = 1;
const OFFER: u64 = 2;
const ACTIVE: u64 = 3;
const WITHDRAW: u64 = 4;
const QUARANTINE: u64 = 7;
const RETIRED: u64 = 8;

#[repr(C, align(4096))]
pub struct Grant([AtomicU64; 32]);
#[used]
#[unsafe(no_mangle)]
pub static NOVA6F_VOLUME: Grant = Grant([const { AtomicU64::new(0) }; 32]);

// These values are kernel-private and never taken from the QMP handoff.
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CLOSING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static LOST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn word(i: usize) -> u64 {
    NOVA6F_VOLUME.0[i].load(Ordering::Acquire)
}
fn put(i: usize, v: u64) {
    NOVA6F_VOLUME.0[i].store(v, Ordering::Release)
}

/// Every protected block submission, including the last check before the kick, uses this gate.
pub(super) fn permits(key: u64) -> bool {
    if key == 0 || GENERATION.load(Ordering::Acquire) != key {
        return true;
    }
    #[cfg(all(target_arch="x86_64",feature="nsh-novafs-6f1"))]
    if super::shared::uncertain(){ LOST.store(true,Ordering::Release); }
    match word(0) {
        ACTIVE => (),
        WITHDRAW => CLOSING.store(true, Ordering::Release),
        _ => LOST.store(true, Ordering::Release),
    }
    !CLOSING.load(Ordering::Acquire) && !LOST.load(Ordering::Acquire)
}

pub(super) fn pinned() -> bool {
    GENERATION.load(Ordering::Acquire) != 0 && LOST.load(Ordering::Acquire)
}

pub(crate) fn close_focus() -> Result<()> {
    let generation = GENERATION.load(Ordering::Acquire);
    if generation == 0 {
        return Err(Error::State);
    }
    permits(generation);
    CLOSING.store(true, Ordering::Release);
    if pinned()
        && let Ok(frames) = lease::private_frames()
    {
        hal::log(format_args!(
            "NOVA6F quarantaine cadres={}",
            frames.iter().filter(|pa| **pa != 0).count()
        ));
    }
    let result = lease::retire();
    if result.is_ok() {
        GENERATION.store(0, Ordering::Release);
        put(0, RETIRED);
    } else {
        LOST.store(true, Ordering::Release);
        put(0, QUARANTINE);
    }
    result
}

pub(crate) fn open_focus(native_keyboard: bool) -> Result<u64> {
    let epoch = crate::boot_id::current().ok_or(Error::State)?;
    if word(0) != 0 {
        return Err(Error::State);
    }
    let epoch = [
        u64::from_le_bytes(epoch[..8].try_into().unwrap()),
        u64::from_le_bytes(epoch[8..].try_into().unwrap()),
    ];
    put(1, epoch[0]);
    put(2, epoch[1]);
    put(0, REQUEST);
    hal::log(format_args!("NOVA6F demande volume"));
    let start = crate::sched::ticks();
    while word(0) == REQUEST
        && crate::sched::ticks().saturating_sub(start) < 15 * u64::from(crate::sched::HZ)
    {
        crate::sched::sleep(1);
    }
    // One immutable snapshot published while the guest was stopped.
    let offer = core::array::from_fn::<_, 9, _>(|i| word(3 + i));
    let result = admit(native_keyboard, epoch, offer);
    match result {
        Ok(generation) => {
            GENERATION.store(generation, Ordering::Release);
            put(0, ACTIVE);
        }
        Err(_) => put(0, QUARANTINE),
    }
    result
}

fn admit(native_keyboard: bool, epoch: [u64; 2], offer: [u64; 9]) -> Result<u64> {
    let [lo, hi, kind, rid, sectors, size, a, b, c] = offer;
    if word(0) != OFFER
        || [lo, hi] != epoch
        || kind != TYPE
        || rid != u64::from(SID)
        || !matches!(size, 512 | 4096)
        || sectors == 0
        || sectors.checked_mul(size).is_none()
        || c >> 32 != 0
        || (a | b | c) == 0
    {
        return Err(Error::Geometry);
    }
    // A native Q35 keyboard normally owns the entire root. Only the explicitly
    // named two-domain profile can admit a disk before probing its identity.
    if cfg!(target_arch = "x86_64") && native_keyboard {
        #[cfg(not(feature="nsh-novafs-6f1"))]
        return Err(Error::Route);
        #[cfg(all(target_arch="x86_64",feature="nsh-novafs-6f1"))]
        {if !super::shared::claimed() {return Err(Error::Route);} super::shared::resources()?;}
    }
    lease::begin_with(15, || {
        let mut transport = Transport::open()?;
        if transport.size as u64 != size || transport.count != sectors || transport.ro {
            return Err(Error::Geometry);
        }
        transport.begin_input(0, 8, 20)?;
        transport.finish(21)?;
        let mut id = [0; 20];
        transport.p.0[20].mem.bytes(0, &mut id);
        if id[..8] != a.to_le_bytes()
            || id[8..16] != b.to_le_bytes()
            || id[16..] != (c as u32).to_le_bytes()
        {
            return Err(Error::Device);
        }
        hal::log(format_args!(
            "NOVA6F identite disque confirmee secteurs={sectors} octets={size}"
        ));
        Ok(transport)
    })
}
