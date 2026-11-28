use super::ports::Port;
use crate::sched;

pub fn start(hz: u32) {
    let divisor = (1_193_182u32 + hz / 2) / hz;
    assert!((1..=65535).contains(&divisor));
    Port::PitMode.write(0x34); // Canal 0, octet bas puis haut, générateur périodique.
    Port::Pit0.write(divisor as u8);
    Port::Pit0.write((divisor >> 8) as u8);
    #[cfg(feature = "live-apic-6b1-pannes")]
    if crate::live_smp::injection(13) {
        Port::PicMask.write(Port::PicMask.read() | 1);
        return;
    }
    Port::PicMask.write(Port::PicMask.read() & !1);
}
pub(super) extern "C" fn tick(cs: usize) {
    Port::PicCommand.write(0x20);
    #[cfg(feature = "live-apic-6b1")]
    if super::lapic::bsp_local() { return; }
    sched::tick(cs & 3 == 3);
}

/// Sonde matérielle appelée IRQ locales masquées.
pub fn pending() -> bool {
    Port::PicCommand.write(0x0a); // OCW3 : lire IRR (requêtes en attente).
    Port::PicCommand.read() & 1 != 0
}

pub fn counter() -> u64 {
    let (lo, hi): (u32, u32);
    // Sûreté : LFENCE/RDTSC en anneau zéro, compteur local du processeur.
    unsafe {
        core::arch::asm!("lfence","rdtsc","lfence",out("eax")lo,out("edx")hi,options(nostack))
    };
    (u64::from(hi) << 32) | u64::from(lo)
}
pub fn counter_hz() -> u64 {
    #[cfg(feature = "live-apic-6b1")]
    if let Some(hz) = super::lapic::measured_tsc() { return hz; }
    let start = crate::sched::ticks();
    while crate::sched::ticks() == start {
        #[cfg(feature = "live-smp-6b")]
        crate::live_smp::check_time();
        core::hint::spin_loop();
    }
    let first = crate::sched::ticks();
    let a = counter();
    while crate::sched::ticks() - first < 64 {
        #[cfg(feature = "live-smp-6b")]
        crate::live_smp::check_time();
        core::hint::spin_loop();
    }
    (counter() - a) * u64::from(crate::sched::HZ) / (crate::sched::ticks() - first)
}

pub fn start_secondary() {
    super::lapic::start();
}
