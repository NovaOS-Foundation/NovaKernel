// SPDX-License-Identifier: MIT
//! Invalidation individuelle du cache d'entrées de remappage d'interruptions.
//! Profil legacy, registres UC, mémoire cohérente, file QI 4 Kio à descripteurs
//! 128 bits. Le fournisseur possède la file, l'IRTA et le mot WAIT épinglés.
//! La complétion d'IEC ne retire ni les traductions DMA ni les IRQ du LAPIC.
pub(crate) struct File {
    pub registres: usize,
    pub queue_va: usize,
    pub queue_pa: u64,
    /// Pointeur et mode entiers de la table d'interruptions possédée.
    pub irta: u64,
    pub wait_va: usize,
    pub wait_pa: u64,
}

/// # Safety
/// Le courtier série les producteurs et garde les pages identifiées épinglées.
/// Les VA sont des mappings UC ou matériellement cohérents correspondant aux PA indiquées pendant
/// tout l'appel. L'index appartient au titulaire. Le mot WAIT est exclusif et
/// le numéro non réutilisé. L'appelant a publié la modification de l'IRTE.
/// Tout échec conserve la file et le vecteur en quarantaine.
pub(crate) unsafe fn invalider(
    file: &File,
    index: u16,
    sequence: u32,
    expire: impl Fn() -> bool,
) -> bool {
    use core::sync::atomic::{Ordering, fence};
    let cadre_irq = file.irta & !4095;
    let octets_irq = (2u64 << (file.irta & 15)) * 16;
    let Some(fin_irq) = cadre_irq.checked_add(octets_irq) else {
        return false;
    };
    if sequence == 0
        || file.queue_pa == 0
        || file.wait_pa == 0
        || file.registres == 0
        || file.queue_va == 0
        || file.wait_va == 0
        || (cadre_irq..fin_irq).contains(&file.queue_pa)
        || (cadre_irq..fin_irq).contains(&file.wait_pa)
        || file.queue_pa & 4095 != 0
        || file.wait_pa & 3 != 0
        || file.queue_pa == file.wait_pa & !4095
        || file.registres & 4095 != 0
        || file.queue_va & 4095 != 0
        || file.wait_va & 3 != 0
        || file.irta & !4095 == 0
        || file.irta & 0x7f0 != 0
        || u32::from(index) >= (2u32 << (file.irta & 15))
    {
        return false;
    }
    let r64 = |n| unsafe { ((file.registres + n) as *const u64).read_volatile() };
    let r32 = |n| unsafe { ((file.registres + n) as *const u32).read_volatile() };
    let stable = || {
        r32(0x1cusize) & 0x07800000 == 0x07000000
            && r32(0x34usize) == 0
            && r64(0x90usize) == file.queue_pa
            && r64(0xb8usize) == file.irta
    };
    if !stable() {
        return false;
    }
    let tete = r64(0x80usize);
    if tete != r64(0x88usize) || tete > 4080 || tete & 15 != 0 {
        return false;
    }
    let suivant = (tete + 16) & 4095;
    let fin = (suivant + 16) & 4095;
    let status = file.wait_va as *mut u32;
    let ecrire = |off: u64, a: u64, b: u64| unsafe {
        let desc = (file.queue_va + off as usize) as *mut u64;
        desc.write_volatile(a);
        desc.add(1).write_volatile(b);
    };
    unsafe { status.write_volatile(0) };
    ecrire(tete, (u64::from(index) << 32) | 0x14, 0);
    ecrire(suivant, (u64::from(sequence) << 32) | 0x25, file.wait_pa);
    fence(Ordering::SeqCst);
    unsafe { ((file.registres + 0x88) as *mut u64).write_volatile(fin) };
    loop {
        if !stable() || r64(0x88usize) != fin {
            return false;
        }
        if unsafe { status.read_volatile() } == sequence && r64(0x80usize) == fin {
            fence(Ordering::Acquire);
            return true;
        }
        if expire() {
            return false;
        }
        core::hint::spin_loop();
    }
}
