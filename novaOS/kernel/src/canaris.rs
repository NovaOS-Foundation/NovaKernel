//! v0.25.2 — canaris de pile (-Z stack-protector=strong).
//!
//! Les fonctions qui exposent un tableau ou l'adresse d'une variable locale
//! placent `__stack_chk_guard` entre leurs variables et l'adresse de retour,
//! puis le vérifient avant de rendre la main. Le secret est tiré de l'aléa
//! noyau dans `nova_start` (qui ne retourne jamais, donc aucune trame vivante
//! ne contrôle l'ancienne valeur), puis scellé en lecture seule.
use core::sync::atomic::{AtomicUsize, Ordering};

#[unsafe(no_mangle)]
#[unsafe(link_section = ".data.ro_after_init")]
static __stack_chk_guard: AtomicUsize = AtomicUsize::new(0x595e_9fbd_94fd_a766);

#[unsafe(no_mangle)]
extern "C" fn __stack_chk_fail() -> ! {
    panic!("Canari de pile corrompu : débordement de pile noyau, arrêt immédiat");
}

/// Unique appel, depuis `nova_start`, après `alea::init` et avant tout AP.
/// L'octet bas nul arrête les copies de chaînes C à la frontière du canari.
pub(crate) fn graine() {
    let secret = (crate::alea::u64() as usize) & !0xff;
    __stack_chk_guard.store(secret, Ordering::Relaxed);
}

/// Sonde `mem-canari` : déborde volontairement un tampon local. Le contrôle
/// du canari au retour doit arrêter le noyau avant l'usage de l'adresse de retour.
#[inline(never)]
pub(crate) fn sonde() {
    let mut tampon = [0u8; 16];
    let p = tampon.as_mut_ptr();
    for i in 0..64 {
        // Sûreté : débordement voulu de la trame courante, scénario d'arrêt.
        unsafe { core::ptr::write_volatile(p.add(core::hint::black_box(i)), 0x41) };
    }
    core::hint::black_box(&tampon);
}
