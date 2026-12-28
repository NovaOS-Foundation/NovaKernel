//! Fin de NovaOS depuis l'écran de connexion : extinction ACPI S5 et redémarrage du PC.
use crate::{
    hal::log,
    hardware::acpi::arret::{self, Arret},
    memory::firmware,
    sched::{Guard, HZ, sleep, sync::Mutex},
};
use core::arch::asm;

static ARRET: Mutex<Option<Arret>> = Mutex::new(None);

/// À appeler sur le BSP seul, tant que les tables du firmware peuvent être lues.
pub(crate) fn preparer() {
    match crate::boot::rsdp_physical().ok_or(crate::hardware::acpi::Error::Address).and_then(|r| arret::preparer(r, firmware::copy_acpi)) {
        Ok(a) => {
            log(format_args!("ARRET {a:x?}"));
            *ARRET.lock() = Some(a);
        }
        Err(e) => log(format_args!("ARRET automatique indisponible : {e:?}")),
    }
}

/// Mode ACPI actif, posé par le firmware.
const SCI_EN: u16 = 1;
const SLP_TYP: u16 = 7 << 10;
const SLP_EN: u16 = 1 << 13;

/// # Safety
/// `port` est un registre PM1_CNT donné par une FADT validée.
unsafe fn lire(port: u16) -> u16 {
    let v: u16;
    // Sûreté : lecture sans effet d'un registre de deux octets, en anneau zéro.
    unsafe { asm!("in ax, dx", in("dx") port, out("ax") v, options(nostack, preserves_flags)) };
    v
}
/// # Safety
/// Même contrat que [`lire`].
unsafe fn ecrire(port: u16, v: u16) {
    // Sûreté : seuls les bits de sommeil changent, l'appelant a rendu tous les volumes.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") v, options(nostack, preserves_flags)) };
}

/// Éteint le PC. Rend la main si le firmware ne s'y prête pas. Tout doit être écrit avant.
pub(crate) fn eteindre() {
    let Some(a) = *ARRET.lock() else { return };
    log(format_args!("ARRET extinction"));
    // Sûreté : ports de la FADT, plus aucun volume ni programme de session ouvert.
    unsafe {
        if let Some((port, v)) = a.activation
            && lire(a.a.0) & SCI_EN == 0
        {
            asm!("out dx, al", in("dx") port, in("al") v, options(nostack, preserves_flags));
            for _ in 0..HZ {
                if lire(a.a.0) & SCI_EN != 0 {
                    break;
                }
                sleep(1);
            }
        }
        let registres = [Some(a.a), a.b];
        let garde = Guard::new();
        asm!("wbinvd", options(nostack, preserves_flags));
        // Le type d'abord, l'ordre ensuite, sur les deux blocs.
        for bits in [0, SLP_EN] {
            for (port, typ) in registres.into_iter().flatten() {
                ecrire(port, lire(port) & !(SLP_TYP | SLP_EN) | u16::from(typ) << 10 | bits);
            }
        }
        drop(garde);
    }
    sleep(u64::from(HZ) * 3);
}

/// Redémarre le PC par le registre de réinitialisation du chipset, sinon par le contrôleur
/// de clavier. Rend la main si rien n'a marché.
pub(crate) fn redemarrer() {
    log(format_args!("ARRET redemarrage"));
    // Sûreté : deux ordres de réinitialisation, plus aucun volume ouvert.
    unsafe {
        asm!("wbinvd", options(nostack, preserves_flags));
        asm!("out dx, al", in("dx") 0xcf9u16, in("al") 2u8, options(nostack, preserves_flags));
        asm!("out dx, al", in("dx") 0xcf9u16, in("al") 6u8, options(nostack, preserves_flags));
    }
    sleep(u64::from(HZ));
    super::ports::Port::Controller.write(0xfe);
    sleep(u64::from(HZ) * 2);
}
