//! v0.25.2 — CFI matériel : IBT (Indirect Branch Tracking, CET). Chaque cible
//! de branchement indirect commence par ENDBR64 (-Z cf-protection=branch et
//! pastilles des portes assembleur). Armé quand le processeur le permet ;
//! l'instruction ENDBR64 est un NOP sur un processeur sans CET.
use core::arch::asm;
use core::arch::x86_64::__cpuid_count;

const S_CET: u32 = 0x6a2;
const ENDBR_EN: u64 = 1 << 2;
// NO_TRACK_EN (bit 4) reste nul : les tables de sauts sont désactivées à la
// compilation (-C jump-tables=no), car LLVM les émet ici sans préfixe NOTRACK
// ni ENDBR64, ce qui provoquerait #CP. Aucun saut indirect n'échappe au contrôle.
const CR4_CET: u64 = 1 << 23;

pub fn ibt() -> bool {
    __cpuid_count(0, 0).eax >= 7 && __cpuid_count(7, 0).edx & (1 << 20) != 0
}

/// Arme IBT superviseur sur le CPU courant (CR0.WP déjà posé par le noyau).
#[inline(always)]
pub(crate) fn activer() {
    if !ibt() {
        return;
    }
    // Sûreté : MSR IA32_S_CET documenté quand CPUID annonce CET_IBT ; CR4.CET
    // ensuite. Toutes les cibles indirectes du noyau portent ENDBR64.
    unsafe {
        let v = ENDBR_EN;
        asm!("wrmsr", in("ecx") S_CET, in("eax") v as u32, in("edx") (v >> 32) as u32,
             options(nomem, nostack, preserves_flags));
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        asm!("mov cr4, {}", in(reg) cr4 | CR4_CET, options(nomem, nostack, preserves_flags));
    }
}

pub fn etat() -> &'static str {
    let cr4: u64;
    // Sûreté : lecture de CR4 en anneau 0.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    if cr4 & CR4_CET != 0 { "actif" } else if ibt() { "PRET" } else { "indisponible" }
}
