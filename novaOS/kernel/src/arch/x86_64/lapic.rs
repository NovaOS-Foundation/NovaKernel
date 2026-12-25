//! LAPIC du CPU. En xAPIC la fenêtre UC reste celle de la route disque VT-d.
use crate::{sched, smp};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const BASE: usize = crate::memory::IO_BASE as usize + 321 * 4096;
static PERIOD: AtomicU32 = AtomicU32::new(0);
static TIMEOUT_CYCLES: AtomicU64 = AtomicU64::new(0);
static INVALIDATE: AtomicU64 = AtomicU64::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static ACK: [AtomicU64; smp::MAX_CPUS] = [const { AtomicU64::new(0) }; smp::MAX_CPUS];

static X2: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn read_msr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // Sûreté : ce module utilise uniquement IA32_APIC_BASE et les registres LAPIC admis.
    unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nostack)); }
    (u64::from(hi) << 32) | u64::from(lo)
}
fn write_msr(msr: u32, value: u64) {
    // Sûreté : uniquement en x2APIC actif, pour les mêmes opérations locales de timer et d'IPI.
    unsafe { core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack)); }
}

fn read(off: usize) -> u32 {
    if X2.load(Ordering::Acquire) { return read_msr(0x800 + (off >> 4) as u32) as u32; }
    unsafe { ((BASE + off) as *const u32).read_volatile() }
}
fn write(off: usize, value: u32) {
    if X2.load(Ordering::Acquire) { write_msr(0x800 + (off >> 4) as u32, u64::from(value)); return; }
    unsafe { ((BASE + off) as *mut u32).write_volatile(value) }
}

#[cfg(horloge_apic)]
mod calibrage;
#[cfg(horloge_apic)]
pub use calibrage::prepare;
#[cfg(any(feature = "live-logs-6c-qemu", feature = "live-admission-a8"))]
pub(crate) use calibrage::releve_journal;
#[cfg(horloge_apic)]
pub(super) use calibrage::{bsp_local, measured_tsc};
#[cfg(feature = "etapes-ecran")]
pub(crate) use calibrage::resume_horloge;

#[cfg(not(horloge_apic))]
pub fn prepare() {
    let base = read_msr(0x1b);
    assert_ne!(base & (1 << 11), 0, "LAPIC inactif");
    let x2 = base & (1 << 10) != 0;
    #[cfg(any(feature = "live-smp-6b",feature="vtd-natif-q35"))]
    assert_eq!(x2, crate::boot::processors().unwrap().flags().contains(limine::mp::ResponseFlags::X2APIC), "mode APIC incohérent");
    #[cfg(not(any(feature = "live-smp-6b",feature="vtd-natif-q35")))]
    assert!(!x2, "xAPIC attendu");
    X2.store(x2, Ordering::Release);
    if !x2 {
        assert!((0..smp::count()).all(|cpu| smp::hardware(cpu) < 255), "destination xAPIC hors portée");
        crate::memory::map_io(base & !0xfff, BASE as u64).expect("fenêtre xAPIC UC");
    }
    crate::hal::log(format_args!("SMP LAPIC {}", if x2 { "x2APIC" } else { "xAPIC" }));
    write(0xf0, read(0xf0) | 0x1ff);
    publier();
    write(0x3e0, 3);
    write(0x320, (1 << 16) | 0xe0);
    write(0x380, u32::MAX);
    let tsc = super::timer::counter();
    let start = sched::ticks();
    while sched::ticks() - start < 8 {
        #[cfg(feature = "live-smp-6b")]
        crate::live_smp::check_time();
        core::hint::spin_loop();
    }
    let elapsed = sched::ticks() - start;
    TIMEOUT_CYCLES.store(
        (super::timer::counter() - tsc) / elapsed * u64::from(sched::HZ) * 5,
        Ordering::Release,
    );
    let period = u64::from(u32::MAX - read(0x390)) / elapsed;
    assert!(period > 0);
    PERIOD.store(period as u32, Ordering::Release);
}

/// Fenêtre du LAPIC utilisable par la porte des interruptions sans titulaire.
static PRET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn en_service() -> bool {
    (0..8).any(|i| read(0x100 + i * 16) != 0)
}

/// Acquitte une interruption sans titulaire. Sans EOI, elle resterait en
/// service et bloquerait tous les vecteurs de priorité inférieure ou égale.
/// Rend faux tant que la fenêtre du LAPIC n'est pas prête.
pub(super) fn acquitter_orpheline() -> bool {
    let pret = PRET.load(Ordering::Acquire);
    if pret && en_service() {
        write(0xb0, 0);
    }
    pret
}

/// Tic local demandé mais pas encore livré (vecteur 0xe0).
#[cfg(horloge_apic)]
pub(super) fn tic_en_attente() -> bool {
    read(0x270) & 1 != 0
}

/// Publie la fenêtre puis solde ce qui est arrivé avant elle. Appelée sur le
/// BSP hors de tout gestionnaire : rien d'encore en service n'a de titulaire.
pub(super) fn publier() {
    let _garde = crate::hal::interrupts::Guard::new();
    let mut soldees = 0;
    while en_service() {
        assert!(soldees < 256, "interruption locale impossible à acquitter");
        write(0xb0, 0);
        soldees += 1;
    }
    PRET.store(true, Ordering::Release);
    if soldees != 0 {
        crate::hal::log(format_args!("IRQ orphelines soldees={soldees}"));
    }
}

/// Un seul CPU : le tick reste au PIC, mais une interruption sans titulaire
/// passe quand même par le LAPIC et doit pouvoir être acquittée.
#[cfg(not(horloge_apic))]
pub fn ouvrir() {
    let base = read_msr(0x1b);
    if base & (1 << 11) == 0 {
        return;
    }
    let x2 = base & (1 << 10) != 0;
    if !x2 && crate::memory::map_io(base & !0xfff, BASE as u64).is_err() {
        crate::hal::log(format_args!("IRQ orphelines : fenetre LAPIC refusee"));
        return;
    }
    X2.store(x2, Ordering::Release);
    publier();
}

/// Sonde `irq-orpheline` : des vecteurs sans titulaire, du plus au moins
/// prioritaire. Chacun doit être livré malgré les précédents.
pub(crate) fn sonder_orphelines() -> bool {
    let mut ok = PRET.load(Ordering::Acquire);
    // 0x51 est la porte du disque : sans disque actif, elle est aussi orpheline.
    for vecteur in [0xf0u32, 0x60, 0x51, 0x30] {
        let (mot, bit) = ((vecteur / 32 * 16) as usize, 1 << (vecteur % 32));
        wait_delivery(super::timer::counter());
        if X2.load(Ordering::Acquire) {
            write_msr(0x830, 0x4_4000 | u64::from(vecteur));
        } else {
            write(0x300, 0x4_4000 | vecteur);
        }
        for _ in 0..1_000_000 {
            core::hint::spin_loop();
        }
        let (attente, service) = (read(0x200 + mot) & bit != 0, read(0x100 + mot) & bit != 0);
        crate::hal::log(format_args!("IRQ orpheline vecteur={vecteur:#x} en_attente={attente} en_service={service}"));
        ok &= !attente && !service;
    }
    ok
}

pub fn start() {
    let x2 = X2.load(Ordering::Acquire);
    assert_eq!(read_msr(0x1b) & 0xc00, if x2 { 0xc00 } else { 0x800 }, "mode LAPIC secondaire");
    let raw = read(0x20);
    assert_eq!(if x2 { raw } else { raw >> 24 }, crate::arch::cpu_id() as u32);
    write(0xf0, read(0xf0) | 0x1ff);
    write(0x3e0, 3);
    write(0x320, (1 << 17) | 0xe0);
    write(0x380, PERIOD.load(Ordering::Acquire));
}
pub extern "C" fn tick(cs: usize) {
    write(0xb0, 0);
    #[cfg(horloge_apic)]
    if smp::index() == 0 {
        calibrage::interrupt();
        super::keyboard::relever();
    }
    sched::tick(cs & 3 == 3);
}
pub extern "C" fn ipi() {
    poll_translation();
    write(0xb0, 0);
}
pub fn poll_translation() {
    let seq = GENERATION.load(Ordering::Acquire);
    if seq == 0 {
        return;
    }
    let ack = &ACK[smp::index()];
    if ack.load(Ordering::Relaxed) != seq {
        super::paging::invalidate_local(INVALIDATE.load(Ordering::Relaxed));
        ack.store(seq, Ordering::Release);
    }
}

// L'allocateur de tables sérialise les publications. Les CPU qui attendent
// son verrou (ou celui du scheduler) traitent aussi la boîte IRQ masquées.
pub fn shootdown(va: u64) {
    let mask = smp::ONLINE.load(Ordering::Acquire);
    if mask == 1 {
        return;
    }
    crate::sched::profile::tlb();
    INVALIDATE.store(va, Ordering::Relaxed);
    let seq = GENERATION.fetch_add(1, Ordering::Release) + 1;
    let me = smp::index();
    ACK[me].store(seq, Ordering::Release);
    let start = super::timer::counter();
    for cpu in 0..smp::count() {
        if cpu == me || mask & (1 << cpu) == 0 {
            continue;
        }
        wait_delivery(start);
        send(smp::hardware(cpu) as u32, 0xe1);
        while ACK[cpu].load(Ordering::Acquire) != seq {
            assert!(
                super::timer::counter().wrapping_sub(start)
                    < TIMEOUT_CYCLES.load(Ordering::Relaxed),
                "invalidation TLB sans acquittement"
            );
            core::hint::spin_loop();
        }
    }
}

fn wait_delivery(start: u64) {
    while !X2.load(Ordering::Acquire) && read(0x300) & (1 << 12) != 0 {
        assert!(
            super::timer::counter().wrapping_sub(start) < TIMEOUT_CYCLES.load(Ordering::Relaxed),
            "IPI non livrée"
        );
        core::hint::spin_loop();
    }
}

// ICR x2APIC : destination et commande dans une seule écriture de 64 bits.
fn send(destination: u32, command: u32) {
    if X2.load(Ordering::Acquire) {
        write_msr(0x830, (u64::from(destination) << 32) | u64::from(command));
    } else {
        write(0x310, destination << 24);
        write(0x300, command);
    }
}

pub fn kick() {
    wait_delivery(super::timer::counter());
    send(0, 0xc0000 | 0xe2);
}
pub fn kick_one(cpu: usize) {
    wait_delivery(super::timer::counter());
    send(smp::hardware(cpu) as u32, 0xe2);
}
pub extern "C" fn wake() {
    write(0xb0, 0);
    sched::reschedule_idle();
}

// Pas d'attente ICR dans le chemin fatal. Le timer local relaie aussi la demande.
pub fn stop_ipi() {
    if X2.load(Ordering::Acquire) || read(0x300) & (1 << 12) == 0 {
        send(0, 0xc0000 | 0xe2);
    }
}
pub fn stop_budget() -> u64 {
    (TIMEOUT_CYCLES.load(Ordering::Acquire) / 5).max(1)
}

#[cfg(any(feature="vtd-natif-q35", garde_irq))]
pub(crate) fn mode_irq_ethernet() -> Option<bool> {
    if crate::smp::index()!=0 || core::arch::x86_64::__cpuid(1).edx&(1<<9)==0 {return None;}
    let base=read_msr(0x1b);
    crate::hal::log(format_args!("VTDM APIC base={base:x} attendu={}",smp::hardware(0)));
    if base&0x900!=0x900 || base&!0xfff!=0xfee00000 {return None;}
    let x2=base & (1<<10)!=0;
    if x2 && core::arch::x86_64::__cpuid(1).ecx & (1<<21)==0 {return None;}
    if !x2 {crate::memory::map_io(base&!0xfff,BASE as u64).ok()?;}
    X2.store(x2,Ordering::Release);
    let id=read(0x20);
    if (if x2 {id} else {id>>24}) as usize!=smp::hardware(0) {return None;}
    let svr=read(0xf0);
    crate::hal::log(format_args!("VTDM APIC id={id:x} SVR={svr:x}"));
    // L'IDT du noyau a déjà installé sa porte parasite à 0xff.
    let voulu=svr|0x1ff;
    if svr!=voulu {write(0xf0,voulu);}
    (read(0xf0)==voulu).then_some(x2)
}
#[cfg(feature="vtd-natif-q35")]
pub(crate) fn vecteur_vide() -> bool {
    vecteur_local_vide(crate::hardware::physical_dma::VECTEUR_ETHERNET)
}
#[cfg(any(feature="vtd-natif-q35", feature="admission-i219"))]
pub(crate) fn vecteur_local_vide(v:u8) -> bool {
    let v=u32::from(v);
    let o=(v as usize/32)*16;
    (read(0x100+o)|read(0x200+o)) & (1<<(v%32)) == 0
}
#[cfg(feature="vtd-natif-q35")]
pub(super) extern "C" fn ethernet() {
    let v=u32::from(crate::hardware::physical_dma::VECTEUR_ETHERNET);
    let isr=read(0x100+(v as usize/32)*16);
    crate::hardware::physical_dma::signaler_ethernet(isr & (1<<(v%32))!=0);
    write(0xb0,0);
}

#[cfg(feature="vtd-natif-q35")]
pub(crate) fn eoi_stockage_natif() { write(0xb0,0); }

/// Vecteurs en attente : `None` si l'un d'eux porte un numéro d'exception.
#[cfg(garde_irq)]
pub(super) fn en_attente() -> Option<bool> {
    (read(0x200) == 0).then(|| (1..8).any(|i| read(0x200 + i * 16) != 0))
}

/// Vecteur de l'I219, routé pour cette seule fonction par la garde.
#[cfg(feature = "admission-i219")]
pub(super) extern "C" fn carte() {
    let v = usize::from(crate::hardware::i219::VECTEUR);
    crate::hardware::i219::signaler(read(0x100 + v / 32 * 16) & 1 << (v % 32) != 0);
    write(0xb0, 0);
}

/// Interruption d'un contrôleur USB, routée pour lui seul par la garde.
#[cfg(feature = "pile-usb")]
pub(super) extern "C" fn usb() {
    crate::hardware::usb::signaler();
    write(0xb0, 0);
}
