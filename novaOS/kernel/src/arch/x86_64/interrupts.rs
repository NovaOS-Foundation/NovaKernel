use super::ports::Port;
use crate::hal;
use core::{
    arch::{asm, naked_asm},
    mem::size_of,
};

/// Chemins terminaux (noyau, NMI, #DF, #MC) : imposer la racine noyau, quelle
/// que soit la racine active. RAX est perdu ; ces chemins ne retournent pas.
macro_rules! kpti_racine_noyau {
    () => {
        "cmp qword ptr [rip+{kpti}],0\n je 77f\n mov rax,[rip+{kpti}+8]\n mov cr3,rax\n 77:\n"
    };
}
/// Entrée depuis CPL3 (cadre sans code d'erreur sur la pile trampoline) :
/// racine du processus si KPTI, puis copie du cadre IRET sur la pile du thread.
macro_rules! kpti_entree_irq {
    () => {
        concat!(
            "test byte ptr [rsp+8],3\n jz 79f\n swapgs\n",
            "mov gs:[8],rax\n mov gs:[48],rbx\n",
            "cmp qword ptr [rip+{kpti}],0\n je 78f\n mov rax,gs:[16]\n mov cr3,rax\n 78:\n",
            "mov rax,gs:[0]\n",
            "mov rbx,[rsp+32]\n mov [rax-8],rbx\n",
            "mov rbx,[rsp+24]\n mov [rax-16],rbx\n",
            "mov rbx,[rsp+16]\n mov [rax-24],rbx\n",
            "mov rbx,[rsp+8]\n mov [rax-32],rbx\n",
            "mov rbx,[rsp]\n mov [rax-40],rbx\n",
            "lea rsp,[rax-40]\n",
            "mov rbx,gs:[48]\n mov rax,gs:[8]\n swapgs\n 79:\n"
        )
    };
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Gate {
    low: u16,
    cs: u16,
    ist: u8,
    attributes: u8,
    middle: u16,
    high: u32,
    reserved: u32,
}

impl Gate {
    const fn new(address: usize, cs: u16) -> Self {
        Self {
            low: address as u16,
            cs,
            ist: 0,
            attributes: 0x8e,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}

// Page dédiée : l'IDT est projetée dans les tables fantômes KPTI.
#[repr(C, align(4096))]
struct Idt([Gate; 256]);

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    address: usize,
}

#[unsafe(link_section = ".data.ro_after_init")]
static mut IDT: Idt = Idt([Gate::new(0, 0); 256]);

extern "C" fn acknowledge_master() {
    Port::PicCommand.write(0x20);
}
extern "C" fn ignore_spurious() {}

// Sûreté : cette porte fatale ne retourne jamais. Elle peut donc abandonner
// le cadre matériel (avec ou sans code d’erreur), aligner la pile et appeler Rust.
#[unsafe(naked)]
#[unsafe(link_section = ".text.kpti")]
extern "C" fn fault_entry() {
    naked_asm!(concat!("endbr64\n", kpti_racine_noyau!(), "cld\n", "and rsp, -16\n", "call {f}"),
        f = sym fatal, kpti = sym NOVA_KPTI);
}

/// KPTI (Meltdown) : page de données lue par les portes avant le changement
/// de CR3. Mot 0 : isolation active ; mot 1 : racine noyau des chemins terminaux.
#[repr(C, align(4096))]
pub(super) struct DonneesKpti([u64; 512]);
pub(super) static mut NOVA_KPTI: DonneesKpti = DonneesKpti([0; 512]);

extern "C" fn fatal() -> ! {
    crate::smp::shutdown(
        "exception",
        format_args!("Erreur : interruption inattendue, arrêt du noyau."),
    )
}

#[repr(align(16))]
struct EmergencyStack([u8; 16384]);
#[repr(align(16))]
struct EntryStack([u8; 4096]);
// Les premiers mots sont lus par les portes (GS) : 0 pile du thread, 8 et 48
// sauvegardes, 16 racine du processus, 24 racine fantôme Ring 3, 32 sommet de
// la pile trampoline. Zone alignée sur la page : projetée dans les tables KPTI.
#[repr(C, align(4096))]
struct CpuTables {
    rsp0: usize,
    scratch: usize,
    cr3_noyau: u64,
    cr3_utilisateur: u64,
    entree_haut: usize,
    reserve: usize,
    scratch2: usize,
    reserve2: usize,
    tss: [u8; 104],
    gdt: [u64; 11],
    entree: EntryStack,
    page: EmergencyStack,
    double: EmergencyStack,
}
const _: () = assert!(
    core::mem::offset_of!(CpuTables, cr3_noyau) == 16
        && core::mem::offset_of!(CpuTables, cr3_utilisateur) == 24
        && core::mem::offset_of!(CpuTables, entree_haut) == 32
        && core::mem::offset_of!(CpuTables, scratch2) == 48
);
const TABLES: CpuTables = CpuTables {
    rsp0: 0,
    scratch: 0,
    cr3_noyau: 0,
    cr3_utilisateur: 0,
    entree_haut: 0,
    reserve: 0,
    scratch2: 0,
    reserve2: 0,
    tss: [0; 104],
    gdt: [0; 11],
    entree: EntryStack([0; 4096]),
    page: EmergencyStack([0; 16384]),
    double: EmergencyStack([0; 16384]),
};
static mut BOOT_TABLES: CpuTables = TABLES;
static TABLE_PTRS: [core::sync::atomic::AtomicPtr<CpuTables>; crate::smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()) }; crate::smp::MAX_CPUS];

fn install_emergency_stacks(cpu: usize, local: *mut CpuTables) {
    TABLE_PTRS[cpu].store(local, core::sync::atomic::Ordering::Release);
    let mut old = Descriptor {
        limit: 0,
        address: 0,
    };
    // Sûreté : IRQ masquées au démarrage, l’ancienne GDT Limine est encore mappée.
    unsafe {
        asm!("sgdt [{}]",in(reg) &mut old, options(nostack,preserves_flags));
    }
    assert!(old.limit >= 55, "GDT Limine trop courte");
    let tss = unsafe { (&raw mut (*local).tss).cast::<u8>() };
    let base = tss as u64;
    let gdt = unsafe { (&raw mut (*local).gdt).cast::<u64>() };
    let descriptor = Descriptor {
        limit: 87,
        address: gdt as usize,
    };
    // Sûreté : installation unique sur le BSP. On conserve les sept descripteurs
    // Limine dont CS/SS ; le TSS permanent porte deux IST distinctes pour #PF/#DF.
    unsafe {
        let source = if cpu == 0 {
            old.address as *const u8
        } else {
            (&raw const BOOT_TABLES.gdt).cast()
        };
        source.copy_to_nonoverlapping(gdt.cast(), 56);
        for i in 1..7 {
            let segment = gdt.add(i).read();
            assert_eq!((segment >> 44) & 7, 1, "segment Limine non superviseur");
        }
        gdt.add(7)
            .write(103 | ((base & 0xffffff) << 16) | (0x89 << 40) | ((base & 0xff000000) << 32));
        gdt.add(8).write(base >> 32);
        gdt.add(10).write(0x00af_fb00_0000_ffff); // code 64 bits CPL3
        gdt.add(9).write(0x00cf_f300_0000_ffff); // données CPL3

        tss.add(36)
            .cast::<usize>()
            .write_unaligned((&raw const (*local).page.0) as usize + 16384);
        tss.add(44)
            .cast::<usize>()
            .write_unaligned((&raw const (*local).double.0) as usize + 16384);
        tss.add(102).cast::<u16>().write_unaligned(104);
        // RSP0 désigne en permanence la pile trampoline du CPU : les portes
        // recopient le cadre sur la pile du thread (gs:[0]) après CR3.
        let haut = (&raw const (*local).entree.0) as usize + 4096;
        (*local).entree_haut = haut;
        tss.add(4).cast::<usize>().write_unaligned(haut);
        let cr3: u64;
        asm!("mov {}, cr3", out(reg) cr3, options(nostack));
        (*local).cr3_noyau = cr3 & !0xfff;
        (*local).cr3_utilisateur = cr3 & !0xfff;
        // Le stub échange GS seulement pendant la lecture des deux mots locaux.
        asm!("wrmsr", in("ecx") 0xc0000102u32, in("eax") local as usize as u32,
             in("edx") (local as usize >> 32) as u32, options(nostack));
        asm!("lgdt [{}]","ltr ax","xor eax,eax","lldt ax",in(reg) &descriptor,inout("ax") 0x38u16 => _,options(nostack));
    }
}
pub(super) fn set_rsp0(top: usize) {
    // Sûreté : CPU courant sous masque IRQ. Le TSS garde la pile trampoline ;
    // seule la pile du thread, lue par les portes via GS, change.
    unsafe {
        let local = TABLE_PTRS[crate::smp::index()].load(core::sync::atomic::Ordering::Acquire);
        (*local).rsp0 = top;
    };
}

/// Racines du thread courant pour les portes : CR3 noyau du processus et CR3
/// Ring 3 (fantôme KPTI, ou la même racine sans isolation).
pub(super) fn racines(noyau: u64, utilisateur: u64) {
    let local = TABLE_PTRS[crate::smp::index()].load(core::sync::atomic::Ordering::Acquire);
    if local.is_null() {
        return;
    }
    // Sûreté : zone permanente du CPU courant, IRQ masquées par l'appelant.
    unsafe {
        (*local).cr3_noyau = noyau;
        (*local).cr3_utilisateur = utilisateur;
    }
}

/// Activation globale de KPTI : appelée une fois, sous le verrou mémoire, quand
/// le gabarit des tables fantômes est construit.
pub(super) fn activer_kpti(racine_noyau: u64) {
    // Sûreté : écritures alignées de mots lus par les portes ; publication
    // ordonnée avant la première racine fantôme.
    unsafe {
        let d = &raw mut NOVA_KPTI;
        (&raw mut (*d).0[1]).write_volatile(racine_noyau);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        (&raw mut (*d).0[0]).write_volatile(1);
    }
}

/// Isolation KPTI en vigueur (gabarit publié).
pub(crate) fn kpti_actif() -> bool {
    // Sûreté : lecture alignée d'un mot publié une fois par activer_kpti.
    unsafe { (&raw const NOVA_KPTI.0[0]).read_volatile() != 0 }
}

/// Plages superviseur à projeter dans les racines fantômes KPTI.
pub(super) fn plages_kpti(mut f: impl FnMut(u64, u64)) {
    unsafe extern "C" {
        static __kpti_debut: u8;
        static __kpti_fin: u8;
    }
    f((&raw const __kpti_debut) as u64, (&raw const __kpti_fin) as u64);
    f((&raw const IDT) as u64, (&raw const IDT) as u64 + size_of::<Idt>() as u64);
    f((&raw const NOVA_KPTI) as u64, (&raw const NOVA_KPTI) as u64 + 4096);
    for ptr in &TABLE_PTRS {
        let t = ptr.load(core::sync::atomic::Ordering::Acquire);
        if !t.is_null() {
            f(t as u64, t as u64 + size_of::<CpuTables>() as u64);
        }
    }
}
pub(super) fn install() {
    let cs: u16;
    hal::interrupts::mask();
    // Sûreté : seul le processeur d’amorçage exécute l’initialisation. La GDT
    // du noyau reprend le sélecteur de code chargé par Limine.
    unsafe { asm!("mov {cs:x}, cs", cs = out(reg) cs, options(nostack, preserves_flags)) };
    install_emergency_stacks(0, &raw mut BOOT_TABLES);
    let mut table = Idt([Gate::new(fault_entry as *const () as usize, cs); 256]);
    let master_eoi = Gate::new(spurious_slave as *const () as usize, cs);
    table.0[14] = Gate::new(page_fault_entry as *const () as usize, cs);
    // Sûreté : liste fixe de 32 pointeurs émis par exceptions.S.
    unsafe extern "C" {
        static nova_exception_entries: [usize; 32];
    }
    for vector in [0, 1, 3, 4, 5, 6, 7, 10, 11, 12, 13, 16, 17, 19, 20, 21] {
        // Sûreté : vecteur constant borné ; code et table sont permanents.
        table.0[vector] = Gate::new(unsafe { nova_exception_entries[vector] }, cs);
    }
    table.0[3].attributes |= 0x60; // INT3 utilisateur
    table.0[14].ist = 1;
    table.0[8].ist = 2;
    // NMI et #MC restent terminales, y compris dans la fenêtre de changement de RSP.
    table.0[2].ist = 2;
    table.0[18].ist = 2;
    table.0[0x20] = Gate::new(timer_entry as *const () as usize, cs);
    table.0[0x21] = Gate::new(keyboard_entry as *const () as usize, cs);
    // Vecteurs externes non attribués : aucune livraison aux processus.
    table.0[0x30..0xff].fill(Gate::new(orphan_entry as *const () as usize, cs));
    table.0[0xe0] = Gate::new(local_tick_entry as *const () as usize, cs);
    table.0[0xe2] = Gate::new(wake_entry as *const () as usize, cs);
    table.0[0xe1] = Gate::new(local_ipi_entry as *const () as usize, cs);
    #[cfg(feature = "materiel-lab")]
    {
        table.0[0x52] = Gate::new(edu_entry as *const () as usize, cs);
    }
    #[cfg(feature = "vtd-lab")]
    {
        table.0[0x53] = Gate::new(vtd_fault_entry as *const () as usize, cs);
    }
    #[cfg(feature = "nsh-novafs-6f1")]
    {table.0[crate::hardware::block::shared::HID_VECTOR as usize]=Gate::new(shared_hid_entry as *const () as usize, cs);}
    #[cfg(feature="vtd-natif-q35")]
    { table.0[crate::hardware::physical_dma::VECTEUR_ETHERNET as usize]=Gate::new(ethernet_native_entry as *const () as usize,cs); }
    #[cfg(feature = "admission-i219")]
    {
        table.0[usize::from(crate::hardware::i219::VECTEUR)] = Gate::new(carte_entry as *const () as usize, cs);
    }
    #[cfg(feature = "pile-usb")]
    { table.0[usize::from(crate::hardware::usb::VECTEUR)] = Gate::new(usb_entry as *const () as usize, cs); }
    #[cfg(feature = "suite-pcie")]
    { table.0[227] = Gate::new(relais_entry as *const () as usize, cs); }
    table.0[0x51] = Gate::new(disk_entry as *const () as usize, cs);
    table.0[0xff] = Gate::new(spurious_master as *const () as usize, cs);
    table.0[0x27] = Gate::new(spurious_master as *const () as usize, cs);
    table.0[0x2f] = master_eoi;
    let descriptor = Descriptor {
        limit: (size_of::<Idt>() - 1) as u16,
        address: (&raw const IDT) as usize,
    };
    // Sûreté : unique installation sur le BSP, IRQ masquées. Les 256 portes
    // sont écrites avant lidt. La table reste allouée et immuable ensuite.
    unsafe {
        (&raw mut IDT).write(table);
        asm!("lidt [{}]", in(reg) &descriptor, options(readonly, nostack, preserves_flags));
    }

    // ICW1..4 : deux PIC en cascade, vecteurs 0x20 et 0x28, mode 8086.
    use Port::*;
    PicCommand.write(0x11);
    SlaveCommand.write(0x11);
    PicMask.write(0x20);
    SlaveMask.write(0x28);
    PicMask.write(1 << 2);
    SlaveMask.write(2);
    PicMask.write(1);
    SlaveMask.write(1);
    PicMask.write(0xff);
    SlaveMask.write(0xff);
}

pub(super) fn allow_keyboard() {
    Port::PicMask.write(Port::PicMask.read() & !(1 << 1));
}

// Sûreté : la porte 14 fournit un code d’erreur, RIP et CS sur la pile.
// Un défaut CPL3 quitte l’IST pour RSP0 avant de terminer le thread ;
// un défaut du noyau garde la pile d’urgence. Aucun de ces chemins ne retourne.
#[unsafe(naked)]
#[unsafe(link_section = ".text.kpti")]
extern "C" fn page_fault_entry() {
    naked_asm!("endbr64", "mov rdi, cr2", "mov rsi, [rsp]", "mov rdx, [rsp+8]", "mov rcx, [rsp+16]",
        "test cl,3","jz 2f","swapgs",
        "cmp qword ptr [rip+{kpti}],0","je 3f","mov rax,gs:[16]","mov cr3,rax","3:",
        "mov rsp,gs:[0]","swapgs","jmp 4f",
        "2:", kpti_racine_noyau!(), "4:",
        "cld", "and rsp, -16", "call {pf}", pf=sym page_fault, kpti=sym NOVA_KPTI);
}

extern "C" fn page_fault(address: u64, error: u64, pc: u64, cs: u64) -> ! {
    let access = if error & 16 != 0 {
        "execution"
    } else if error & 2 != 0 {
        "ecriture"
    } else {
        "lecture"
    };
    let cause = if error & 8 != 0 {
        "reserve"
    } else if error & 1 == 0 {
        "absente"
    } else {
        "protection"
    };
    if cs & 3 == 3 && error & 4 != 0 && error & 8 == 0 {
        crate::sched::process::finish(
            Outcome::Fault(Fault {
                trap: "#PF",
                access,
                cause,
                address,
                syndrome: error,
            }),
            pc,
            "Ring3",
        );
    }
    #[cfg(feature = "live-admission-a8")]
    crate::live_video::origine_inventaire(format_args!("#PF PC {pc:016x}"));
    crate::smp::shutdown(
        "exception",
        format_args!(
            "#PF adresse={address:#x} pc={pc:#x} code={error:#x} cs={cs:#x} acces={access} cause={cause} utilisateur={}",
            error & 4 != 0
        ),
    )
}

// Sûreté : portes d’interruption DPL0, sans code d’erreur. Préserve tous les
// GPR avant Rust, même en plein calcul ; iretq restitue notamment RIP, RSP et
// RFLAGS. r12 garde l’adresse du cadre pendant l’alignement SysV et la commutation.
macro_rules! irq_entry {
    ($name:ident, $handler:path) => {
        #[unsafe(naked)]
        #[unsafe(link_section = ".text.kpti")]
        extern "C" fn $name() {
            naked_asm!("endbr64", kpti_entree_irq!(), "push rax","push rbx","push rcx","push rdx","push rsi","push rdi",
                "push rbp","push r8","push r9","push r10","push r11","push r12","push r13","push r14","push r15",
                "mov rdi,[rsp+128]", // CS matériel après 15 GPR et RIP
                "mov ax,ds","push rax","mov ax,es","push rax","mov ax,fs","push rax","mov ax,gs","push rax",
                "mov r12,rsp","and rsp,-16","cld","pushfq","and qword ptr [rsp],-262145","popfq","call {irq}","mov rsp,r12",
                "pop rax","mov gs,ax","pop rax","mov fs,ax","pop rax","mov es,ax","pop rax","mov ds,ax",
                "test byte ptr [rsp+128],3","jz 2f",
                "mov rax,[rsp+144]","shl rax,16","sar rax,16","cmp rax,[rsp+144]","je 2f",
                "mov rdi,[rsp+120]","mov rsi,[rsp+144]","and rsp,-16","call {bad_sp}","2:",
                "pop r15","pop r14","pop r13","pop r12","pop r11","pop r10","pop r9","pop r8",
                "pop rbp","pop rdi","pop rsi","pop rdx","pop rcx","pop rbx","pop rax","jmp {sortie}",irq=sym $handler,bad_sp=sym invalid_stack,
                kpti=sym NOVA_KPTI, sortie=sym nova_kpti_iret);
        }
    };
}
extern "C" fn disk_irq() {
    #[cfg(feature="vtd-natif-q35")]
    if crate::hardware::block::temoin_vtd::interruption() {
        super::lapic::eoi_stockage_natif();
        return;
    }
    crate::hardware::block::interrupt();
    acquitter();
}
#[cfg(feature = "materiel-lab")]
extern "C" fn edu_irq() {
    if !crate::hardware::lab_irq::x86_entry() {
        orphan_irq();
    }
}
#[cfg(feature = "materiel-lab")]
irq_entry!(edu_entry, edu_irq);
extern "C" fn orphan_irq() {
    crate::hardware::block::stray();
    acquitter();
}
/// EOI indépendant du disque : sa route ne publie le LAPIC que s'il est actif.
fn acquitter() {
    if !super::lapic::acquitter_orpheline() {
        crate::hardware::block::eoi();
    }
}
irq_entry!(orphan_entry, orphan_irq);
irq_entry!(disk_entry, disk_irq);
#[cfg(feature = "suite-pcie")]
irq_entry!(relais_entry, crate::hardware::relais::interruption);
#[cfg(feature = "nsh-novafs-6f1")]
irq_entry!(shared_hid_entry, crate::hardware::block::shared::hid_interrupt);
#[cfg(feature = "vtd-lab")]
irq_entry!(vtd_fault_entry, crate::hardware::vtd_lab::fault_irq);
irq_entry!(timer_entry, super::timer::tick);
irq_entry!(keyboard_entry, super::keyboard::irq);
irq_entry!(spurious_master, ignore_spurious);
irq_entry!(spurious_slave, acknowledge_master);

use crate::sched::process::{Fault, Outcome, finish};

// Sûreté : stubs IDT terminales ; normalisent le code d’erreur puis utilisent
// uniquement les arguments du cadre matériel, avec pile SysV alignée.
core::arch::global_asm!(include_str!("exceptions.S"), handler=sym exception, kpti=sym NOVA_KPTI);

extern "C" fn exception(vector: u64, code: u64, pc: u64, cs: u64) -> ! {
    if cs & 3 == 3 {
        let (trap, cause) = match vector {
            13 => ("#GP", "privilege"),
            7 => ("#NM", "fpu"),
            6 => ("#UD", "invalide"),
            _ => ("exception", "exception"),
        };
        hal::log(format_args!("EXCEPTION vecteur={vector} cs={cs:#x}"));
        finish(
            Outcome::Fault(Fault {
                trap,
                cause,
                access: "instruction",
                address: 0,
                syndrome: code,
            }),
            pc,
            "Ring3",
        );
    }
    #[cfg(feature = "live-admission-a8")]
    crate::live_video::origine_inventaire(format_args!("Vect {vector} PC {pc:016x}"));
    if vector == 7 {
        crate::smp::shutdown("exception", format_args!("FPU/SIMD interdit : #NM"));
    } else {
        crate::smp::shutdown(
            "exception",
            format_args!("Exception noyau vecteur={vector} pc={pc:#x} code={code:#x}"),
        );
    }
}

extern "C" fn invalid_stack(pc: u64, sp: u64) -> ! {
    finish(
        Outcome::Fault(Fault {
            trap: "#SS",
            cause: "pile",
            access: "retour",
            address: sp,
            syndrome: 0,
        }),
        pc,
        "Ring3",
    );
}

// Sûreté : la porte assembleur lit RSP0 dans le TSS avant toute utilisation
// de la pile. Le scratch est privé au processeur et n’est vivant que sous masque IRQ.
core::arch::global_asm!(include_str!("syscall.S"), dispatch=sym syscall_dispatch, kpti=sym NOVA_KPTI);
unsafe extern "C" {
    /// Sortie commune vers un cadre IRET (syscall.S) : copie sur la pile
    /// trampoline et racine fantôme si le cadre revient en Ring 3.
    pub(super) fn nova_kpti_iret();
}

#[repr(C)]
struct CallFrame {
    ax: u64,
    bx: u64,
    cx: u64,
    dx: u64,
    si: u64,
    di: u64,
    bp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    pc: u64,
    cs: u64,
    flags: u64,
    sp: u64,
    ss: u64,
}

const _: () = assert!(
    size_of::<CallFrame>() == 160
        && core::mem::offset_of!(CallFrame, pc) == 120
        && core::mem::offset_of!(CallFrame, sp) == 144
);

extern "C" fn syscall_dispatch(f: &mut CallFrame) {
    // IF est imposé. IOPL, NT, VM, RF et les bits réservés ne sont pas importés.
    f.flags = (f.flags & 0x240dd5) | 0x202;
    f.cx = f.pc;
    f.r11 = f.flags;
    let r = crate::sched::process::syscall::call(f.ax, [f.di, f.si, f.dx], f.pc, f.sp, "Ring3");
    f.ax = r.status;
    f.dx = r.value;
}

pub(super) fn enable_syscall() {
    // Sûreté : adresse d’entrée définie par syscall.S, dans .text superviseur RX.
    unsafe extern "C" {
        fn nova_syscall();
    }
    fn write_msr(msr: u32, value: u64) {
        // Sûreté : MSR SYSCALL documentés, initialisation à CPL0 sur le BSP.
        unsafe {
            asm!("wrmsr",in("ecx") msr,in("eax") value as u32,in("edx") (value>>32) as u32,options(nostack))
        };
    }
    let cs: u16;
    let ss: u16;
    // Sûreté : lecture des sélecteurs actifs avant installation de STAR.
    unsafe { asm!("mov {0:x},cs","mov {1:x},ss",out(reg) cs,out(reg) ss,options(nostack)) };
    assert_eq!((cs, ss), (0x28, 0x30));
    write_msr(0xc0000081, (0x40u64 << 48) | (0x28u64 << 32));
    write_msr(0xc0000082, nova_syscall as *const () as u64);
    write_msr(0xc0000084, 0x47700);
    // Sûreté : EFER.SCE est activé en dernier, avec une porte et une GDT valides.
    unsafe {
        asm!("rdmsr","or eax,1","wrmsr",in("ecx") 0xc0000080u32,out("eax") _,out("edx") _,options(nostack))
    };
}

pub(super) fn syscall_paths() -> (u64, u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    unsafe extern "C" {
        static nova_fast: AtomicU64;
        static nova_iret: AtomicU64;
    }
    // Les deux symboles alignés sont incrémentés avec LOCK INC par SYSCALL.
    unsafe {
        (
            nova_fast.load(Ordering::Relaxed),
            nova_iret.load(Ordering::Relaxed),
        )
    }
}

pub(super) fn prepare_secondaries() {
    for cpu in 1..crate::smp::count() {
        // 40 Kio alignés sur la page : allocation directe à zéro (état initial
        // valide de CpuTables), sans transiter par la pile du thread courant.
        let layout = core::alloc::Layout::new::<CpuTables>();
        // Sûreté : taille non nulle ; une zone nulle est un CpuTables valide.
        let area = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<CpuTables>();
        assert!(!area.is_null(), "tables du CPU secondaire");
        TABLE_PTRS[cpu].store(area, core::sync::atomic::Ordering::Release);
    }
}

pub(super) fn secondary(cpu: usize) {
    // Les tables dynamiques sont dans la racine NovaOS ; la GDT du chargeur
    // doit être copiée avant le changement de racine. Les sept entrées de base
    // ont déjà été copiées sur le BSP.
    super::paging::secondary();
    let local = TABLE_PTRS[cpu].load(core::sync::atomic::Ordering::Acquire);
    install_emergency_stacks(cpu, local);
    let idt = Descriptor {
        limit: (size_of::<Idt>() - 1) as u16,
        address: (&raw const IDT) as usize,
    };
    unsafe {
        asm!("lidt [{}]",in(reg) &idt, options(nostack, readonly));
    }
}

irq_entry!(local_tick_entry, super::lapic::tick);
irq_entry!(local_ipi_entry, super::lapic::ipi);

irq_entry!(wake_entry, super::lapic::wake);
#[cfg(feature = "admission-i219")]
irq_entry!(carte_entry, super::lapic::carte);
#[cfg(feature = "pile-usb")]
irq_entry!(usb_entry, super::lapic::usb);

#[cfg(garde_irq)]
static JETEES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(garde_irq)]
extern "C" fn jeter() {
    JETEES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    super::lapic::acquitter_orpheline();
}
#[cfg(garde_irq)]
irq_entry!(jeter_entry, jeter);

/// Sert une seule fois, avant l'ordonnanceur : tout message reçu avant la
/// fermeture passe par une table provisoire qui le jette. Les portes du noyau
/// n'en voient aucun. Un vecteur d'exception forgé est un refus.
#[cfg(garde_irq)]
pub(crate) fn solder_interruptions() -> Option<u32> {
    let _garde = hal::interrupts::Guard::new();
    super::lapic::publier();
    super::lapic::en_attente()?;
    // Sûreté : lecture de la table installée et scellée, sans écrivain.
    let mut table = alloc::boxed::Box::new(unsafe { (&raw const IDT).read() });
    let cs = table.0[0x51].cs;
    for porte in &mut table.0[32..] {
        *porte = Gate::new(jeter_entry as *const () as usize, cs);
    }
    let charger = |adresse: usize| {
        let d = Descriptor { limit: (size_of::<Idt>() - 1) as u16, address: adresse };
        // Sûreté : table complète, vivante jusqu'au rechargement de l'originale.
        unsafe { asm!("lidt [{}]", in(reg) &d, options(readonly, nostack, preserves_flags)) }
    };
    use Port::{PicMask, SlaveMask};
    let masques = (PicMask.read(), SlaveMask.read());
    PicMask.write(0xff);
    SlaveMask.write(0xff);
    charger(&raw const *table as usize);
    let mut calme = false;
    for _ in 0..1000 {
        // Sûreté : seules les portes provisoires peuvent être prises, pile valide.
        unsafe { asm!("sti", "nop", "nop", "cli") }
        match super::lapic::en_attente() {
            Some(true) => {}
            Some(false) => { calme = true; break }
            None => break,
        }
    }
    charger((&raw const IDT) as usize);
    PicMask.write(masques.0);
    SlaveMask.write(masques.1);
    calme.then(|| JETEES.load(core::sync::atomic::Ordering::Relaxed))
}

#[cfg(feature="vtd-natif-q35")]
irq_entry!(ethernet_native_entry, super::lapic::ethernet);
