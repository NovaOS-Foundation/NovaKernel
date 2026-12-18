use core::arch::{asm, naked_asm};

pub const fn irq_enabled(flags: usize) -> bool {
    flags & 0x200 != 0
}
pub fn enable() {
    // Sûreté : IDT, PML4 et contrôleurs en place avant le premier thread.
    unsafe { asm!("sti", options(nostack)) };
}
const CR4_SMEP: usize = 1 << 20;
const CR4_SMAP: usize = 1 << 21;

/// Refuse le démarrage sur un processeur sans SMEP, SMAP ou NX.
/// Appelé sur le BSP avant toute construction de table et sur chaque AP.
pub fn exiger_protections() {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    let max = __cpuid(0).eax;
    let leaf7 = if max >= 7 { __cpuid_count(7, 0).ebx } else { 0 };
    let ext = if __cpuid(0x8000_0000).eax >= 0x8000_0001 { __cpuid(0x8000_0001).edx } else { 0 };
    for (nom, present) in [
        ("SMEP", leaf7 & (1 << 7) != 0),
        ("SMAP", leaf7 & (1 << 20) != 0),
        ("NX", ext & (1 << 20) != 0),
    ] {
        if !present {
            panic!("Protection {nom} absente du processeur : NovaOS refuse de démarrer");
        }
    }
    super::speculation::preparer();
}

pub fn prepare() {
    exiger_protections();
    let cr0: usize;
    let cr4: usize;
    let features = core::arch::x86_64::__cpuid_count(7, 0);
    // Sûreté : anneau 0. TS interdit x87/MMX/SSE aux threads soft-float (#NM).
    unsafe {
        asm!("mov {}, cr0",out(reg) cr0);
        asm!("mov cr0, {}",in(reg) cr0 | 8);
        asm!("wrmsr", in("ecx") 0x174u32, in("eax") 0u32, in("edx") 0u32);
        asm!("mov {},cr4",out(reg) cr4);
        let mut flags = cr4 & !((1 << 16) | (1 << 22) | (1 << 8)); // FSGSBASE, PKE, PCE
        // SMEP et SMAP sont obligatoires : exiger_protections() a refusé le
        // démarrage d’un processeur qui ne les fournit pas.
        flags |= CR4_SMEP | CR4_SMAP;
        if features.ecx & 4 != 0 {
            flags |= 1 << 11;
        } // UMIP
        asm!("mov cr4,{}",in(reg) flags);
        let actif: usize;
        asm!("mov {},cr4",out(reg) actif);
        assert!(
            actif & (CR4_SMEP | CR4_SMAP) == CR4_SMEP | CR4_SMAP,
            "SMEP/SMAP refusés par le processeur : démarrage interrompu"
        );
    }
    #[cfg(feature = "user-fpu")]
    super::fpu::prepare();
    super::interrupts::enable_syscall();
}
pub fn sp() -> usize {
    let value;
    // Sûreté : lecture du pointeur de pile local, sans le modifier.
    unsafe { asm!("mov {}, rsp",out(reg) value,options(nomem,nostack,preserves_flags)) };
    value
}
pub unsafe fn initial(top: usize, entry: extern "C" fn() -> !) -> usize {
    let base = top - 64;
    // Sûreté : tranche privée de 64 Kio, alignée et initialement nulle.
    // Six registres, adresse de retour puis emplacement factice : RSP%16=8 à l’entrée.
    unsafe {
        ((top - 16) as *mut usize).write(entry as usize);
    }
    base
}
// Sûreté : ABI SysV, IRQ masquées. Les registres volatils du code interrompu
// sont déjà dans le cadre IRQ. Le slot de sortie est stable jusqu’au changement de RSP.
#[unsafe(naked)]
pub unsafe extern "C" fn switch(
    _: *mut usize,
    _: usize,
    _: *const core::sync::atomic::AtomicUsize,
) {
    naked_asm!(
        "endbr64",
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi],rsp",
        "mov rsp,rsi",
        "test rdx,rdx",
        "jz 2f",
        "mov qword ptr [rdx],0",
        "2:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret"
    );
}

// Sûreté : fonctions de test ABI C, pile et registres non volatils restaurés.
core::arch::global_asm!(include_str!("register_probe.S"));

pub unsafe fn overflow(low: usize) -> ! {
    // Sûreté : sonde terminale d’une VM dédiée ; #PF dispose de sa propre IST.
    unsafe {
        asm!("mov rsp,{}","push rax","ud2",in(reg) low,options(noreturn));
    }
}
pub unsafe fn forbidden_fp() {
    // Sûreté : sonde terminale destinée à déclencher #NM avec CR0.TS=1.
    unsafe {
        asm!("fld1", options(nostack));
    }
}

pub fn idle_wait() {
    // Sûreté : IRQ masquées et file vide. L’ombre de STI rend le contrôle
    // du prédicat et la veille atomiques face à une IRQ déjà pendante.
    unsafe {
        asm!("sti", "hlt", "cli", options(nostack));
    }
}

pub fn kernel_stack(top: usize) {
    super::interrupts::set_rsp0(top);
}

// Sûreté : entrée sans retour sous masque IRQ. Le TSS désigne cette même pile
// superviseur. Le cadre iretq fixe CPL3, IF=1 et IOPL=0. Aucun GPR
// du noyau n’est transmis. RDI reçoit le seul argument du lanceur.
#[unsafe(naked)]
pub unsafe extern "C" fn enter_user(_: usize, _: usize, _: usize, _: usize) -> ! {
    naked_asm!(
        "endbr64",
        "mov rsp,rdi",
        "mov rdi,rcx",
        "push 0x4b",
        "push rdx",
        "push 0x202",
        "push 0x53",
        "push rsi",
        "mov ax,0x4b",
        "mov ds,ax",
        "mov es,ax",
        "mov fs,ax",
        "mov gs,ax",
        ".irp r,rax,rbx,rcx,rdx,rsi,rbp,r8,r9,r10,r11,r12,r13,r14,r15",
        "xor \\r,\\r",
        ".endr",
        // Sortie commune : pile trampoline et racine fantôme KPTI.
        "jmp {sortie}",
        sortie = sym super::interrupts::nova_kpti_iret,
    );
}

pub fn report_syscalls() {
    let (fast, full) = super::interrupts::syscall_paths();
    assert!(fast > 0 && full > 0);
    let cr4: u64;
    // Sûreté : lecture d’état CR4 à CPL0 pour le diagnostic.
    unsafe { asm!("mov {},cr4",out(reg) cr4,options(nostack)) };
    crate::hal::log(format_args!(
        "ABI SYSRET={fast} IRETQ={full} SMAP={}",
        (cr4 >> 21) & 1
    ));
}
