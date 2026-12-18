// SPDX-License-Identifier: MIT
//! Relevé passif L0 · Dynabook TECRA A50-J · I219-V13 (00:1f.6).
//!
//! Application UEFI autonome. Elle lit, sans rien écrire au matériel :
//! la DMAR, les registres VT-d de chaque DRHD, l'espace de configuration
//! de quelques fonctions PCH et l'inventaire PCI (ECAM, lecture seule),
//! CPUID et trois MSR annoncés. Aucun pilote, aucun accès BAR, aucun
//! changement de COMMAND ou d'état D, aucune écriture de variable ni de
//! support. Sortie : écran GOP et QR.
//!
//! Phases : E à l'entrée, S juste avant ExitBootServices, X juste après.
//! La phase X n'a lieu que sur demande explicite au clavier.
#![no_std]
#![no_main]

mod acpi;
mod cpu;
mod ecran;
mod pci;
mod rapport;
mod sha256;
mod tampon;
mod vtd;

use core::ffi::c_void;
use core::ptr::{null_mut, write_bytes};
use ecran::Ecran;
use r_efi::efi::{self, Guid, Status, SystemTable};
use r_efi::protocols::{graphics_output, simple_text_input};
use rapport::Etat;

pub const VERSION: &str = "NovaOS diagnostic I219 L0 v1";

static mut RT: *mut efi::RuntimeServices = null_mut();

pub fn eteindre() -> ! {
    // SAFETY: services Runtime valides avant comme après la sortie EFI
    // (aucun SetVirtualAddressMap).
    unsafe {
        let rt = RT;
        if !rt.is_null() {
            ((*rt).reset_system)(efi::RESET_SHUTDOWN, Status::SUCCESS, 0, null_mut());
        }
    }
    loop {
        core::hint::spin_loop()
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    eteindre()
}

const GLOBAL: Guid = Guid::from_fields(0x8be4df61, 0x93ca, 0x11d2, 0xaa, 0x0d, &[0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);

unsafe fn variable_octet(rt: *mut efi::RuntimeServices, nom: &str) -> u8 {
    let mut n = [0u16; 24];
    for (i, c) in nom.encode_utf16().take(23).enumerate() {
        n[i] = c;
    }
    let mut g = GLOBAL;
    let mut attr = 0u32;
    let mut v = [0u8; 8];
    let mut taille = v.len();
    // SAFETY: lecture seule d'une variable ; tampon et taille cohérents.
    let s = unsafe { ((*rt).get_variable)(n.as_mut_ptr(), &mut g, &mut attr, &mut taille, v.as_mut_ptr().cast()) };
    if s == Status::SUCCESS && taille >= 1 { v[0] } else { 0xff }
}

/// Touche : 1 suivante, 2 précédente, 3 Échap, 4 Entrée (validation), 0 autre.
unsafe fn touche(bs: &efi::BootServices, ci: *mut simple_text_input::Protocol) -> u8 {
    loop {
        let mut ev = unsafe { (*ci).wait_for_key };
        let mut idx = 0usize;
        // SAFETY: événement de ConIn, services de démarrage actifs.
        unsafe { (bs.wait_for_event)(1, &mut ev, &mut idx) };
        let mut k = simple_text_input::InputKey { scan_code: 0, unicode_char: 0 };
        if unsafe { ((*ci).read_key_stroke)(ci, &mut k) } != Status::SUCCESS {
            continue;
        }
        return match (k.scan_code, k.unicode_char) {
            (0x17, _) => 3,
            (_, 0x0d) => 4,
            (2 | 3 | 0x0a, _) | (_, 0x20) => 1,
            (1 | 4 | 0x09, _) | (_, 0x08) => 2,
            _ => 0,
        };
    }
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: efi::Handle, st: *mut SystemTable) -> Status {
    // SAFETY: table système fournie par le firmware à l'entrée.
    unsafe { principal(image, st) }
}

unsafe fn principal(image: efi::Handle, st: *mut SystemTable) -> Status {
    let t0 = cpu::tsc();
    let st_ = unsafe { &*st };
    let bs = unsafe { &*st_.boot_services };
    unsafe { RT = st_.runtime_services };
    // Pas de chien de garde : l'opérateur photographie à son rythme.
    unsafe { (bs.set_watchdog_timer)(0, 0, 0, null_mut()) };
    let co = st_.con_out;
    if !co.is_null() {
        unsafe {
            ((*co).enable_cursor)(co, efi::Boolean::FALSE);
            ((*co).clear_screen)(co);
        }
    }

    // État complet dans un seul pool LOADER_DATA, conservé après la sortie.
    let mut p: *mut c_void = null_mut();
    let taille = core::mem::size_of::<Etat>();
    if unsafe { (bs.allocate_pool)(efi::LOADER_DATA, taille, &mut p) } != Status::SUCCESS || p.is_null() {
        return Status::OUT_OF_RESOURCES;
    }
    unsafe { write_bytes(p.cast::<u8>(), 0, taille) };
    let e: &mut Etat = unsafe { &mut *p.cast::<Etat>() };
    e.t_entree = t0;

    // GOP : mode courant, aucun SetMode.
    let mut gop: *mut graphics_output::Protocol = null_mut();
    let mut g = graphics_output::PROTOCOL_GUID;
    let ecran = if unsafe { (bs.locate_protocol)(&mut g, null_mut(), (&mut gop as *mut *mut graphics_output::Protocol).cast()) }
        == Status::SUCCESS
        && !gop.is_null()
    {
        unsafe {
            let m = &*(*gop).mode;
            let i = &*m.info;
            e.gop = [i.horizontal_resolution, i.vertical_resolution, i.pixels_per_scan_line, i.pixel_format];
            Ecran::neuf(
                m.frame_buffer_base,
                i.horizontal_resolution,
                i.vertical_resolution,
                i.pixels_per_scan_line,
                i.pixel_format,
                [i.pixel_information.red_mask, i.pixel_information.green_mask, i.pixel_information.blue_mask],
                m.frame_buffer_size as u64,
            )
        }
    } else {
        None
    };

    // Firmware et variables Secure Boot (lecture).
    unsafe {
        let mut v = st_.firmware_vendor;
        let mut k = 0;
        while !v.is_null() && *v != 0 && k < e.fw_vendeur.len() {
            let c = *v;
            e.fw_vendeur[k] = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
            k += 1;
            v = v.add(1);
        }
        e.fw_rev = st_.firmware_revision;
        e.uefi_rev = st_.hdr.revision;
        let rt = st_.runtime_services;
        e.sb = [
            variable_octet(rt, "SecureBoot"),
            variable_octet(rt, "SetupMode"),
            variable_octet(rt, "AuditMode"),
            variable_octet(rt, "DeployedMode"),
        ];
    }

    // Tables de configuration : ACPI 2.0 et SMBIOS.
    let mut rsdp = 0u64;
    let mut smb = (0u64, 0u64);
    unsafe {
        let ct = st_.configuration_table;
        for i in 0..st_.number_of_table_entries.min(256) {
            let c = &*ct.add(i);
            if c.vendor_guid == efi::ACPI_20_TABLE_GUID {
                rsdp = c.vendor_table as u64;
            } else if c.vendor_guid == efi::SMBIOS3_TABLE_GUID {
                smb.1 = c.vendor_table as u64;
            } else if c.vendor_guid == efi::SMBIOS_TABLE_GUID {
                smb.0 = c.vendor_table as u64;
            }
        }
    }
    rapport::smbios(e, smb.0, smb.1);
    rapport::releve_entree(e, rsdp);

    // Calibrage du TSC pour la phase X (aucune minuterie firmware ensuite).
    let a = cpu::tsc();
    unsafe { (bs.stall)(250_000) };
    e.tsc_hz = (cpu::tsc() - a) * 4;

    rapport::construire_entree(e);

    let Some(ec) = ecran else {
        // Sans tampon GOP exploitable : message texte puis attente clavier.
        rapport::console(co, "NovaOS L0 : aucun tampon GOP exploitable. Echap pour eteindre.\r\n");
        let ci = st_.con_in;
        while unsafe { touche(bs, ci) } != 3 {}
        eteindre();
    };

    // Navigation sous les services de démarrage.
    let total = rapport::pages_entree(e, &ec);
    let mut page = 0usize;
    loop {
        rapport::afficher_entree(e, &ec, page, total);
        let k = unsafe { touche(bs, st_.con_in) };
        match k {
            1 => page = (page + 1).min(total - 1),
            2 => page = page.saturating_sub(1),
            3 => eteindre(),
            4 if page == total - 1 => break,
            4 => page = (page + 1).min(total - 1),
            _ => {}
        }
    }

    // Phase S puis sortie EFI puis phase X. Aucune allocation ici.
    rapport::ecran_attente(&ec);
    let mut cle = 0usize;
    let mut essais = 0;
    loop {
        let mut taille_carte = e.carte.len();
        let mut tdesc = 0usize;
        let mut ver = 0u32;
        let s = unsafe {
            (bs.get_memory_map)(&mut taille_carte, e.carte.as_mut_ptr().cast(), &mut cle, &mut tdesc, &mut ver)
        };
        if s != Status::SUCCESS {
            e.ebs = 2;
            break;
        }
        rapport::releve_vtd(e, 1);
        e.t_sortie = cpu::tsc();
        let s = unsafe { (bs.exit_boot_services)(image, cle) };
        if s == Status::SUCCESS {
            e.ebs = 1;
            break;
        }
        essais += 1;
        if essais >= 3 {
            e.ebs = 3;
            break;
        }
    }
    if e.ebs == 1 {
        rapport::releve_vtd(e, 2);
    }
    e.t_x = cpu::tsc();
    rapport::construire_sortie(e);
    rapport::boucle_sortie(e, &ec);
    eteindre()
}
