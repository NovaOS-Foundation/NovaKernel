// SPDX-License-Identifier: MIT
//! Lectures processeur et MMIO. Aucune écriture : pas de WRMSR, pas d'OUT,
//! pas d'écriture MMIO. Les MSR ne sont lus que si CPUID les annonce.
use core::arch::x86_64::{__cpuid, __cpuid_count, _rdtsc};
use core::ptr::read_volatile;

pub fn cpuid(feuille: u32, sous: u32) -> [u32; 4] {
    let r = __cpuid_count(feuille, sous);
    [r.eax, r.ebx, r.ecx, r.edx]
}

pub fn max_feuille() -> u32 {
    __cpuid(0).eax
}

pub fn tsc() -> u64 {
    // SAFETY: RDTSC est disponible sur x86_64 en mode noyau.
    unsafe { _rdtsc() }
}

unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: l'appelant a vérifié l'existence du MSR par CPUID.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi,
                         options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | lo as u64
}

/// MSR utiles à D4, lus seulement s'ils sont architecturalement annoncés.
/// Absent = None : aucune tentative.
pub struct Msr {
    pub feature_control: Option<u64>,
    pub mtrrcap: Option<u64>,
    pub smrr_base: Option<u64>,
    pub smrr_mask: Option<u64>,
}

pub fn msr() -> Msr {
    let un = cpuid(1, 0);
    let intel = {
        let v = cpuid(0, 0);
        [v[1], v[3], v[2]] == [0x756e_6547, 0x4965_6e69, 0x6c65_746e]
    };
    let vmx_smx = un[2] & (1 << 5 | 1 << 6) != 0;
    let mtrr = un[3] & (1 << 12) != 0;
    let mut m = Msr { feature_control: None, mtrrcap: None, smrr_base: None, smrr_mask: None };
    if intel && vmx_smx {
        // SAFETY: IA32_FEATURE_CONTROL existe si VMX ou SMX est annoncé.
        m.feature_control = Some(unsafe { rdmsr(0x3a) });
    }
    if mtrr {
        // SAFETY: IA32_MTRRCAP existe si CPUID.1:EDX.MTRR.
        let cap = unsafe { rdmsr(0xfe) };
        m.mtrrcap = Some(cap);
        if intel && cap & (1 << 11) != 0 {
            // SAFETY: SMRR annoncé par MTRRCAP bit 11.
            m.smrr_base = Some(unsafe { rdmsr(0x1f2) });
            m.smrr_mask = Some(unsafe { rdmsr(0x1f3) });
        }
    }
    m
}

/// Lecture MMIO 32 bits alignée.
pub fn lire32(adr: u64) -> u32 {
    // SAFETY: l'appelant borne l'adresse à une page de registres décrite par
    // une table ACPI du firmware. Identité physique sous UEFI.
    unsafe { read_volatile(adr as usize as *const u32) }
}

pub fn lire64(adr: u64) -> u64 {
    // SAFETY: idem, alignement 8 vérifié par l'appelant.
    unsafe { read_volatile(adr as usize as *const u64) }
}
