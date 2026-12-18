//! Descripteurs IA-32e de 4 Kio, contrôle de CR3 et invalidation locale.
use crate::{
    hal::memory::Access,
    memory::{Error, Result},
};
use core::arch::asm;
const NX: u64 = 1 << 63;

/// Feuille présente, inscriptible (R/W) et exécutable (NX absent).
pub fn ecriture_et_execution(desc: u64) -> bool {
    desc & 2 != 0 && desc & NX == 0
}
pub fn kernel_address(va: u64) -> bool {
    va >= 0xffff_8000_0000_0000
}
pub fn table(frame: u64) -> u64 {
    frame | 3
}
#[path="feuille.rs"]
mod feuille;
pub use feuille::{cache,is_leaf};
pub fn leaf(frame: u64, access: Access, cache: u64) -> u64 {
    frame
        | 1
        | cache
        | match access {
            Access::ReadOnly => NX,
            Access::ReadWrite => NX | 2,
            Access::ReadExecute => 0,
        }
}
#[cfg(feature="live-admission-a8")]
pub fn racine_lecture_seule() -> u64 {
    let cr3:u64;
    // Sûreté : lecture de la racine courante du BSP en mode long.
    unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)); }
    cr3 & !4095
}
pub fn root() -> Result<u64> {
    let (cr3, cr4, mut cr0): (u64, u64, u64);
    let efer: u32;
    // Sûreté : le BSP est en mode long, anneau 0. EFER existe en mode long.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nostack));
        asm!("mov {}, cr4", out(reg) cr4, options(nostack));
        asm!("mov {}, cr0", out(reg) cr0, options(nostack));
        asm!("rdmsr", in("ecx") 0xc0000080u32, out("eax") efer, out("edx") _, options(nostack));
    }
    if cr4 & ((1 << 12) | (1 << 17)) != 0 || efer & (1 << 11) == 0 {
        return Err(Error::Mode);
    }
    cr0 |= 1 << 16;
    // Sûreté : préserve le mode courant et impose WP pour les écritures superviseur.
    unsafe { asm!("mov cr0, {}", in(reg) cr0, options(nostack)) };
    Ok(cr3 & !0xfff)
}
pub fn invalidate(va: u64) {
    invalidate_local(va);
    super::lapic::shootdown(va);
}
pub(super) fn invalidate_local(va: u64) {
    // Sûreté : adresse canonique sur le processeur courant, instruction de niveau 0.
    unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

static KERNEL_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn secondary() {
    root().expect("protection des pages du secondaire");
    load_kernel_root(KERNEL_ROOT.load(core::sync::atomic::Ordering::Acquire));
}

pub fn activate(space: &crate::memory::AddressSpace, _: &mut crate::memory::Frames) -> Result<()> {
    KERNEL_ROOT.store(space.root, core::sync::atomic::Ordering::Release);
    load_kernel_root(space.root);
    Ok(())
}

fn load_kernel_root(root: u64) {
    let cr4: u64;
    // Sûreté : la nouvelle racine couvre le code, la pile, la GDT et l’IDT.
    // La désactivation temporaire de PGE évacue aussi les traductions globales.
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nostack));
        asm!("mov cr4, {}", "mov cr3, {}", "mov cr4, {}", in(reg) cr4 & !(1<<7), in(reg) root, in(reg) cr4, options(nostack));
    }
    // Après la bascule : sur un AP, les tables locales (tas NovaOS) n'existent
    // pas dans la racine du chargeur.
    super::interrupts::racines(root, root);
}
pub fn map_devices(
    space: &crate::memory::AddressSpace,
    frames: &mut crate::memory::Frames,
) -> Result<()> {
    space.reserve_io_branch(frames)
}

pub fn matches(actual: u64, wanted: u64) -> bool {
    actual & !0x60 == wanted
} // A/D matériels
pub fn publish() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
}

// ENDBR64 en tête : cible d'appel indirect valide sous IBT (v0.25.2).
pub const RETURN_42: [u8; 12] = [0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 42, 0, 0, 0, 0xc3, 0, 0];
pub fn sync_code(_: u64, _: u64) {
    // Sérialise le flot d’instructions après publication de code sur ce BSP.
    core::arch::x86_64::__cpuid(0);
}
pub unsafe fn probe(address: u64, op: crate::hal::memory::Probe) {
    use crate::hal::memory::Probe::*;
    // Sûreté : scénario destructif isolé ; la sonde d’écriture réécrit le même
    // octet, et la cible d’appel contient une routine de test qui peut retourner.
    unsafe {
        match op {
            Write => {
                asm!("mov al, [{}]", "mov [{}], al", in(reg) address, in(reg) address, out("al") _)
            }
            Read => asm!("mov al, [{}]", in(reg) address, out("al") _),
            Execute => asm!("call {}", in(reg) address, clobber_abi("C")),
        }
    }
}

pub fn lower_empty(space: &crate::memory::AddressSpace, frames: &crate::memory::Frames) -> bool {
    frames.empty_prefix(space.root, 256)
}

pub const SHARED_UPPER: bool = true;
pub fn kernel_thread_root(kernel: u64) -> u64 {
    kernel
}
pub fn user_table(frame: u64) -> u64 {
    table(frame) | 4
}
pub fn user_leaf(frame: u64, access: Access, cache: u64) -> u64 {
    leaf(frame, access, cache) | 4
}
pub unsafe fn switch_thread_root(root: u64, ombre: u64) {
    // Spectre v2 : aucune prédiction d’un espace ne guide l’espace suivant.
    super::speculation::changement_espace();
    // KPTI : les portes rechargent `root` à l'entrée et `ombre` vers Ring 3.
    super::interrupts::racines(root, if ombre != 0 { ombre } else { root });
    // Sûreté : racine validée par le gestionnaire ; PCID désactivé, aucune
    // feuille NovaOS globale. CR3 invalide toutes les traductions non globales.
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
}

/// KPTI requis sur ce matériel (pas de RDCL_NO).
pub fn kpti_requis() -> bool {
    super::speculation::kpti()
}
/// Plages superviseur présentes dans chaque racine fantôme.
pub fn plages_kpti(f: impl FnMut(u64, u64)) {
    super::interrupts::plages_kpti(f)
}
pub fn activer_kpti(racine_noyau: u64) {
    super::interrupts::activer_kpti(racine_noyau)
}
pub fn sync_user_code(alias: u64) {
    sync_code(alias, alias);
}

pub fn device_cache() -> Result<u64> {
    let (lo, hi): (u32, u32);
    // Sûreté : lecture de IA32_PAT à CPL0. Chercher le type UC effectif du firmware.
    unsafe { asm!("rdmsr",in("ecx") 0x277u32,out("eax") lo,out("edx") hi,options(nostack)) };
    let pat = u64::from(lo) | u64::from(hi) << 32;
    let i = (0..8u64)
        .find(|i| (pat >> (8 * i)) & 255 == 0)
        .ok_or(Error::Mode)?;
    Ok(((i & 3) << 3) | ((i & 4) << 5))
}

/// Les deux plages HHDM/noyau sont validées, disjointes et restent mappées.
/// Le contenu utilisateur peut changer sur un autre CPU pendant la copie.
/// Aucune référence Rust n'est formée sur ces octets concurrents.
pub(crate) unsafe fn copy_user_bytes(src: *const u8, dst: *mut u8, len: usize) {
    // DF est nul dans l'ABI noyau, y compris à l'entrée IRQ/syscall depuis CPL3.
    unsafe {
        asm!("rep movsb", inout("rsi") src => _, inout("rdi") dst => _,
             inout("rcx") len => _, options(nostack, preserves_flags));
    }
}
