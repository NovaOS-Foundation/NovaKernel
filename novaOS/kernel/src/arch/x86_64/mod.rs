pub(crate) mod cfi;
pub(crate) mod context;
mod interrupts;
pub(crate) mod keyboard;
mod lapic;
#[cfg(any(feature="vtd-natif-q35", garde_irq))]
pub(crate) use lapic::mode_irq_ethernet;
#[cfg(any(feature="vtd-natif-q35", feature="admission-i219"))]
pub(crate) use lapic::vecteur_local_vide;
#[cfg(garde_irq)]
pub(crate) use interrupts::solder_interruptions;
#[cfg(feature="vtd-natif-q35")]
pub(crate) use lapic::vecteur_vide;
#[cfg(any(feature = "live-logs-6c-qemu", feature = "live-admission-a8"))]
pub(crate) use lapic::releve_journal;
#[cfg(horloge_apic)]
pub(crate) use lapic::prepare as prepare_boot_timer;
#[cfg(feature = "etapes-ecran")]
pub(crate) use lapic::resume_horloge;
pub(crate) mod paging;
mod speculation;
mod ports;
#[cfg(pile_usb)]
pub(crate) mod arret;
pub(crate) mod rtc;
pub(crate) mod serial;
pub(crate) mod timer;

use core::{arch::asm, fmt};

/// La VGA standard de Q35 possède sa propre mémoire vidéo.
pub(crate) const VIDEO_SYSTEM_RAM: bool = false;

/// Protections obligatoires vérifiées au démarrage (journal série).
pub(crate) const PROTECTIONS: &str = "KASLR, SMEP, SMAP, NX, W^X";

/// Journal des atténuations de spéculation actives (avant la bannière).
pub(crate) fn journal_speculation() {
    let (ibrs, stibp, ssbd, ibpb) = speculation::resume();
    crate::hal::log(format_args!(
        "Speculation : IBRS={ibrs} STIBP={} SSBD={} IBPB={} RSB=rempli",
        stibp as u8, ssbd as u8, ibpb as u8
    ));
}

/// Meltdown : Ring 3 ne voit plus les pages superviseur ordinaires.
pub(crate) fn kpti_actif() -> bool {
    interrupts::kpti_actif()
}

pub(crate) const DIAGNOSTIC: Option<fn(fmt::Arguments<'_>)> = Some(serial::line);
pub(crate) fn init() {
    serial::init();
    interrupts::install();
}

#[cfg(not(pile_usb))]
pub(crate) fn keyboard() -> Result<Option<impl FnMut() -> char>, &'static str> {
    let mut keyboard = keyboard::Keyboard::init()?;
    crate::hal::log(format_args!("Clavier PS/2 prêt (AZERTY)."));
    Ok(Some(move || keyboard.next_char()))
}

pub(crate) fn mask_interrupts() {
    // Sûreté : le noyau est en anneau 0 sur le processeur courant.
    unsafe { asm!("cli", options(nostack)) };
}

pub(crate) fn wait() {
    // Sûreté : hlt est appelé en anneau 0. L’appelant gère le masque des IRQ.
    unsafe { asm!("hlt", options(nostack)) };
}

pub(crate) fn save_and_mask_interrupts() -> usize {
    let flags: usize;
    // Sûreté : CPL0, pile noyau valide ; pushfq/pop sont appariés.
    unsafe { asm!("pushfq", "pop {}", "cli", out(reg) flags) };
    flags
}

pub(crate) fn restore_interrupts(flags: usize) {
    if flags & (1 << 9) != 0 {
        // Sûreté : le verrou est libéré et IF était actif avant la section.
        unsafe { asm!("sti", options(nostack)) };
    }
}

/// Identifiant APIC initial sur la machine Q35 configurée par NovaOS.
pub(crate) fn cpu_id() -> usize {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    use core::sync::atomic::{AtomicU32, Ordering};
    static LEAF: AtomicU32 = AtomicU32::new(0);
    let mut leaf = LEAF.load(Ordering::Relaxed);
    if leaf == 0 {
        let max = __cpuid(0).eax;
        leaf = [0x1f, 0xb]
            .into_iter()
            .find(|&v| v <= max && __cpuid_count(v, 0).ebx & 0xffff != 0)
            .unwrap_or(1);
        LEAF.store(leaf, Ordering::Relaxed);
    }
    let info = __cpuid_count(leaf, 0);
    if leaf == 1 {
        (info.ebx >> 24) as usize
    } else {
        info.edx as usize
    }
}

pub(crate) fn init_secondary(cpu: usize) {
    interrupts::secondary(cpu);
    context::prepare();
}

pub(crate) fn prepare_secondaries() {
    interrupts::prepare_secondaries();
    // KPTI : les tables des AP doivent exister dans les racines fantômes avant
    // leur premier passage en Ring 3.
    crate::heap::with_pages(|m| m.kpti_completer()).expect("KPTI : tables des CPU secondaires");
    lapic::prepare();
}
pub(crate) use lapic::{kick, kick_one, poll_translation, sonder_orphelines, stop_budget, stop_ipi};
#[cfg(not(horloge_apic))]
pub(crate) use lapic::ouvrir as ouvrir_lapic;

#[cfg(feature = "user-fpu")]
pub(crate) mod fpu;
