//! Calibrage du BSP avant la publication des AP. Aucun échantillon ne dépend
//! du scheduler, des IRQ du 8259 ou d'une fréquence CPU nominale.
use super::super::{ports::Port, rtc, timer};
use super::{PERIOD, TIMEOUT_CYCLES, X2, read, read_msr, write};
use crate::{hal, sched, smp};
#[cfg(feature = "live-apic-6b1")]
use crate::live_video;
use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const DIVISOR: u64 = 16;
const PIT_HZ: u64 = 1_193_182;
// Bornes de travail avant mesure du TSC. Elles ne servent à aucune conversion.
const MAX_POLLS: usize = 8_000_000;
const RAW_BUDGET: u64 = 1 << 33;
/// Paires de mesures tentées par source. Une interruption du firmware ou un hôte
/// chargé peut fausser une mesure de 20 ms : le noyau ordinaire la refait. Les
/// clés de diagnostic s'arrêtent au premier écart et le montrent.
const ESSAIS: usize = if cfg!(feature = "live-apic-6b1") { 1 } else { 5 };
const SOURCE: [&str; 4] = ["aucune", "TSC.15", "PIT0", "RTC"];
const STEP: [&str; 6] = [
    "Config",
    "Reference",
    "Mesure 1",
    "Mesure 2",
    "IRQ locale",
    "Verifie",
];
const ERROR: [&str; 8] = [
    "OK",
    "source absente",
    "reference immobile",
    "APIC immobile",
    "frequence incoherente",
    "IRQ non recue",
    "delai expire",
    "config incompatible",
];

#[unsafe(no_mangle)]
static NOVA6B1_CAL: [AtomicU64; 18] = [const { AtomicU64::new(0) }; 18];
#[unsafe(no_mangle)]
static NOVA6B1_IRQ: AtomicU64 = AtomicU64::new(0);
static LOCAL: AtomicBool = AtomicBool::new(false);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);

#[cfg(any(feature = "live-logs-6c-qemu", feature = "live-admission-a8"))]
pub(crate) fn releve_journal() -> [u64; 18] {
    core::array::from_fn(|i| NOVA6B1_CAL[i].load(Ordering::Acquire))
}

/// Horloge retenue, pour le bilan à l'écran.
#[cfg(feature = "etapes-ecran")]
pub(crate) fn resume_horloge() -> (&'static str, &'static str, u64) {
    let v = |i: usize| NOVA6B1_CAL[i].load(Ordering::Acquire);
    (["?", "xAPIC", "x2APIC"][v(0) as usize % 3], SOURCE[v(2) as usize % 4], v(12))
}

pub(super) fn interrupt() {
    NOVA6B1_IRQ.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn bsp_local() -> bool {
    LOCAL.load(Ordering::Acquire)
}
pub(crate) fn measured_tsc() -> Option<u64> {
    let hz = TSC_HZ.load(Ordering::Acquire);
    (hz != 0).then_some(hz)
}

fn fault(_n: u8) -> bool {
    #[cfg(feature = "live-apic-6b1-pannes")]
    {
        return crate::live_smp::injection(_n);
    }
    #[cfg(not(feature = "live-apic-6b1-pannes"))]
    false
}

#[derive(Default)]
struct Report {
    mode: usize,
    caps: u32,
    source: usize,
    step: usize,
    error: usize,
    ref_hz: u64,
    first: u32,
    last: u32,
    ref0: u64,
    ref1: u64,
    tsc_delta: u64,
    tsc_hz: u64,
    lapic_hz: u64,
    us: u64,
    previous_error: usize,
    wait_start: u64,
    wait_cycles: u64,
    wait_us: u64,
}
impl Report {
    fn show(&self) {
        let mode = ["?", "xAPIC", "x2APIC"][self.mode];
        let irq = NOVA6B1_IRQ.load(Ordering::Acquire);
        let values = [
            self.mode as u64,
            self.caps.into(),
            self.source as u64,
            self.step as u64,
            self.error as u64,
            self.ref_hz,
            self.first.into(),
            self.last.into(),
            self.ref0,
            self.ref1,
            self.tsc_delta,
            self.tsc_hz,
            self.lapic_hz,
            self.us,
            self.previous_error as u64,
            irq,
            self.wait_cycles,
            self.wait_us,
        ];
        for (dst, value) in NOVA6B1_CAL.iter().zip(values) {
            dst.store(value, Ordering::Release);
        }
        #[cfg(feature = "live-apic-6b1")]
        live_video::calibration(&[
            format_args!("{} caps {:03x} div 16", mode, self.caps),
            format_args!(
                "{} {} Hz {}",
                SOURCE[self.source], self.ref_hz, STEP[self.step]
            ),
            format_args!("APIC {:08x} -> {:08x}", self.first, self.last),
            format_args!("Ref A {:016x}", self.ref0),
            format_args!("Ref B {:016x}", self.ref1),
            format_args!("LAPIC Hz {}", self.lapic_hz),
            format_args!("TSC Hz {}", self.tsc_hz),
            format_args!("Duree {} us IRQ {}", self.us, irq.min(9999)),
            format_args!("A{:02} {}", self.error, ERROR[self.error]),
            format_args!("Attente TSC {:016x}", self.wait_cycles),
            format_args!(
                "Attente {} us repli A{:02}",
                self.wait_us, self.previous_error
            ),
        ]);
    }
    fn finish_wait(&mut self) {
        if self.wait_start != 0 {
            self.wait_cycles = timer::counter().wrapping_sub(self.wait_start);
            // Zéro si aucun étalonnage validé. Les cycles bruts restent visibles.
            self.wait_us = measured_tsc()
                .and_then(|hz| rate(self.wait_cycles, 1_000_000, hz).ok())
                .unwrap_or(0);
        }
    }
    fn fail(&mut self, error: usize) -> ! {
        self.finish_wait();
        self.error = error;
        self.show();
        #[cfg(feature = "live-apic-6b1")]
        live_video::refus(5);
        smp::shutdown(
            "calibrage APIC",
            format_args!(
                "APIC A{error:02} {} etape {}",
                ERROR[error], STEP[self.step]
            ),
        )
    }
}

fn pit_count() -> u64 {
    Port::PitMode.write(0); // Latch canal 0, lecture atomique LSB/MSB avant AP.
    let lo = Port::Pit0.read();
    u16::from_le_bytes([lo, Port::Pit0.read()]).into()
}
fn pit_status() -> u8 {
    Port::PitMode.write(0xe2); // 8254 read-back : statut seul, canal 0.
    Port::Pit0.read()
}
fn rtc_edge(after: Option<u8>, since: u64) -> Result<u8, usize> {
    let mut previous = after;
    for _ in 0..MAX_POLLS {
        if let Some(now) = rtc::calibration_second() {
            if let Some(old) = previous {
                if now == (old + 1) % 60 {
                    return Ok(now);
                }
                if now != old {
                    return Err(4);
                }
            } else {
                previous = Some(now);
            }
        }
        if timer::counter().wrapping_sub(since) >= RAW_BUDGET {
            break;
        }
        core::hint::spin_loop();
    }
    Err(if previous.is_none() { 1 } else { 2 })
}

mod mesure;
use mesure::{consistent, crystal_hz, rate};

fn sample(r: &mut Report) -> Result<(), usize> {
    let begin = timer::counter();
    r.wait_start = begin;
    r.ref0 = 0;
    r.ref1 = 0;
    r.tsc_delta = 0;
    r.us = 0;
    if r.source == 2 {
        // Mode 0, un seul front à 65535. OUT haut invalide tout échantillon
        // susceptible d'avoir bouclé, même si le vCPU a été désordonnancé.
        Port::PitMode.write(0x30);
        Port::Pit0.write(0xff);
        Port::Pit0.write(0xff);
        let mut ready = false;
        for _ in 0..100_000 {
            if pit_status() & 0xc0 == 0 {
                ready = true;
                break;
            }
            if timer::counter().wrapping_sub(begin) >= RAW_BUDGET {
                break;
            }
        }
        if !ready {
            return Err(1);
        }
    }
    r.ref0 = match r.source {
        1 => timer::counter(),
        2 => pit_count(),
        3 => rtc_edge(None, begin)?.into(),
        _ => return Err(1),
    };
    if fault(8) && r.step == 3 {
        write(0x3e0, 8);
    } // Diviseur matériel 32 au deuxième échantillon.
    write(0x380, if fault(7) { 0 } else { u32::MAX });
    r.first = read(0x390);
    let t0 = timer::counter();
    let target = (r.ref_hz / 50).max(1);
    let mut delta = 0;
    // Le témoin de délai utilise la même sortie bornée avec un budget de scrutation réduit.
    let polls = if fault(10) { 32 } else { MAX_POLLS };
    for _ in 0..polls {
        r.ref1 = match r.source {
            1 => timer::counter(),
            2 => pit_count(),
            3 => rtc_edge(Some(r.ref0 as u8), t0)?.into(),
            _ => return Err(1),
        };
        if fault(6) || (fault(12) && r.source == 2) {
            r.ref1 = r.ref0;
        }
        delta = match r.source {
            2 => r.ref0.checked_sub(r.ref1).ok_or(4usize)?,
            3 => (60 + r.ref1 - r.ref0) % 60,
            _ => r.ref1.checked_sub(r.ref0).ok_or(4usize)?,
        };
        if delta >= target {
            break;
        }
        if timer::counter().wrapping_sub(t0) >= RAW_BUDGET {
            break;
        }
        if r.source == 2 && pit_status() & 0x80 != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    r.last = read(0x390);
    r.tsc_delta = timer::counter().wrapping_sub(t0);
    if delta == 0 {
        return Err(2);
    }
    if delta < target {
        return Err(6);
    }
    if r.source == 2 && pit_status() & 0x80 != 0 {
        return Err(4);
    }
    let ticks = r.first.checked_sub(r.last).ok_or(4usize)?;
    if ticks == 0 {
        return Err(3);
    }
    if r.last == 0 {
        return Err(4);
    }
    r.us = rate(delta, 1_000_000, r.ref_hz)?;
    r.tsc_hz = rate(r.tsc_delta, r.ref_hz, delta)?;
    r.lapic_hz = rate(u64::from(ticks) * DIVISOR, r.ref_hz, delta)?;
    Ok(())
}

pub fn prepare() {
    let mut r = Report::default();
    let max = __cpuid(0).eax;
    let f = __cpuid(1);
    let ext = __cpuid(0x80000000).eax;
    let invariant = ext >= 0x80000007 && __cpuid(0x80000007).edx & (1 << 8) != 0;
    let ratio = (max >= 0x15).then(|| __cpuid(0x15));
    let crystal = ratio.and_then(|x| crystal_hz(x.eax, x.ebx, x.ecx));
    let nominal = max >= 0x16 && __cpuid(0x16).eax & 0xffff != 0;
    // bits 0..7 : APIC, x2APIC, MSR, TSC, invariant, deadline, ratio/cristal, base MHz.
    for (i, yes) in [
        f.edx & 512 != 0,
        f.ecx & (1 << 21) != 0,
        f.edx & 32 != 0,
        f.edx & 16 != 0,
        invariant,
        f.ecx & (1 << 24) != 0,
        crystal.is_some(),
        nominal,
    ]
    .iter()
    .enumerate()
    {
        r.caps |= u32::from(*yes) << i;
    }
    r.show();
    if r.caps & 0xd != 0xd {
        r.fail(7);
    }
    let base = read_msr(0x1b);
    let x2 = base & 0x400 != 0;
    r.mode = if x2 { 2 } else { 1 };
    if fault(11)
        || base & 0x800 == 0
        || x2 && r.caps & 2 == 0
        || crate::boot::processors()
            .is_some_and(|mp| mp.flags().contains(limine::mp::ResponseFlags::X2APIC) != x2)
    {
        r.fail(7);
    }
    X2.store(x2, Ordering::Release);
    if !x2
        && ((0..smp::count()).any(|c| smp::hardware(c) >= 255)
            || crate::memory::map_io(base & !0xfff, super::BASE as u64).is_err())
    {
        r.fail(7);
    }
    let id = read(0x20);
    if (if x2 { id } else { id >> 24 }) as usize != smp::hardware(0) {
        r.fail(7);
    }
    hal::log(format_args!(
        "SMP LAPIC {}",
        if x2 { "x2APIC" } else { "xAPIC" }
    ));
    // Le BSP est le seul utilisateur admis du canal PIT0. Éviter un double tick
    // même si une interruption PIC était déjà en attente lors de la transition.
    Port::PicMask.write(Port::PicMask.read() | 1);
    LOCAL.store(true, Ordering::Release);
    write(0xf0, read(0xf0) | 0x1ff);
    super::publier();
    write(0x3e0, 3);
    write(0x320, (1 << 16) | 0xe0);
    if read(0x3e0) & 0xb != 3 || read(0x80) & 0xf0 >= 0xe0 {
        r.fail(7);
    }
    r.step = 1;
    r.show();
    if fault(5) {
        r.fail(1);
    }
    let mut valid = false;
    // L'accès au sélecteur CMOS inclut le contrôle NMI du port 70h.
    // Son état hérité n'est pas démontré sur un PC générique. Seul le banc
    // exerçant explicitement ce contrôleur peut employer le compteur RTC.
    let last_source = if fault(12) { 3 } else { 2 };
    for source in 1..=last_source {
        if source == 1 && (!invariant || crystal.is_none() || fault(6) || fault(12)) {
            continue;
        }
        r.source = source;
        r.ref_hz = match source {
            1 => crystal.unwrap(),
            2 => PIT_HZ,
            _ => 1,
        };
        let mut essai = 1;
        'paire: loop {
            let mut previous = None;
            for step in 2..=3 {
                r.step = step;
                r.show();
                if let Err(reason) = sample(&mut r) {
                    if (reason == 1 || reason == 2) && source < last_source && !fault(6) {
                        r.previous_error = reason;
                        break;
                    }
                    if essai < ESSAIS {
                        essai = refaire(essai, reason);
                        continue 'paire;
                    }
                    r.fail(reason);
                }
                if let Some((tsc, apic)) = previous {
                    if !consistent(tsc, r.tsc_hz) || !consistent(apic, r.lapic_hz) {
                        if essai < ESSAIS {
                            essai = refaire(essai, 4);
                            continue 'paire;
                        }
                        r.fail(4);
                    }
                    valid = true;
                }
                previous = Some((r.tsc_hz, r.lapic_hz));
            }
            break;
        }
        if valid {
            break;
        }
    }
    if !valid {
        r.fail(1);
    }
    let period = r.lapic_hz / DIVISOR / u64::from(sched::HZ);
    let Ok(count) = u32::try_from(period) else {
        r.fail(4);
    };
    if count == 0 {
        r.fail(4);
    }
    PERIOD.store(count, Ordering::Release);
    TSC_HZ.store(r.tsc_hz, Ordering::Release);
    TIMEOUT_CYCLES.store(r.tsc_hz.saturating_mul(5), Ordering::Release);
    #[cfg(feature = "live-apic-6b1")]
    crate::live_smp::arm(r.tsc_hz);
    r.step = 4;
    r.show();
    let irq_before = NOVA6B1_IRQ.load(Ordering::Acquire);
    write(0x320, (1 << 17) | (u32::from(fault(9)) << 16) | 0xe0);
    write(0x380, count);
    let start = timer::counter();
    r.wait_start = start;
    let mut seen = false;
    for _ in 0..MAX_POLLS {
        if NOVA6B1_IRQ.load(Ordering::Acquire).wrapping_sub(irq_before) >= 2 {
            seen = true;
            break;
        }
        if timer::counter().wrapping_sub(start) >= r.tsc_hz / 2 {
            break;
        }
        core::hint::spin_loop();
    }
    if !seen {
        r.fail(5);
    }
    r.step = 5;
    r.finish_wait();
    r.show();
}

/// Numéro de la paire suivante. L'essai à l'écran montre chaque reprise.
fn refaire(essai: usize, _raison: usize) -> usize {
    #[cfg(feature = "etapes-ecran")]
    crate::etapes::pose(false, format_args!("Mesure de l'horloge refaite, essai {} (erreur {_raison})", essai + 1));
    essai + 1
}
