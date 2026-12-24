//! Générateur d’aléa cryptographique du noyau (v0.25.1).
//!
//! ChaCha20 avec effacement rapide de clé : chaque demande produit le flux de
//! sortie puis remplace la clé par un bloc frais, si bien qu’une clé volée ne
//! permet pas de retrouver les sorties passées. La graine est le SHA-256 de
//! toutes les sources disponibles au démarrage : générateur matériel (RDSEED,
//! RDRAND ou RNDR), identifiant de démarrage, glissements KASLR et HHDM tirés par Limine et
//! gigue des compteurs de cycles. Le générateur matériel, s’il existe, est
//! remélangé à chaque demande. Lui seul autorise les tirages des programmes :
//! l’identifiant de démarrage est public.
use core::sync::atomic::{AtomicBool, Ordering};
use sha2::{Digest, Sha256};

struct Etat {
    cle: [u32; 8],
    compteur: u64,
    sources: u32,
}

struct Verrou {
    pris: AtomicBool,
    etat: core::cell::UnsafeCell<Option<Etat>>,
}
// Sûreté : accès à etat sous `pris`, IRQ masquées sur le CPU détenteur.
unsafe impl Sync for Verrou {}

static ALEA: Verrou = Verrou { pris: AtomicBool::new(false), etat: core::cell::UnsafeCell::new(None) };

fn avec<R>(f: impl FnOnce(&mut Option<Etat>) -> R) -> R {
    let flags = crate::arch::save_and_mask_interrupts();
    while ALEA.pris.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // Sûreté : verrou exclusif acquis, IRQ masquées ; aucune référence ne survit.
    let r = f(unsafe { &mut *ALEA.etat.get() });
    ALEA.pris.store(false, Ordering::Release);
    crate::arch::restore_interrupts(flags);
    r
}

fn quart(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]); x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]); x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]); x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]); x[b] = (x[b] ^ x[c]).rotate_left(7);
}

/// Bloc ChaCha20 (RFC 8439), nonce nul, compteur de bloc sur 64 bits.
fn bloc(cle: &[u32; 8], compteur: u64) -> [u8; 64] {
    let mut etat = [0u32; 16];
    etat[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    etat[4..12].copy_from_slice(cle);
    etat[12] = compteur as u32;
    etat[13] = (compteur >> 32) as u32;
    let mut x = etat;
    for _ in 0..10 {
        quart(&mut x, 0, 4, 8, 12); quart(&mut x, 1, 5, 9, 13);
        quart(&mut x, 2, 6, 10, 14); quart(&mut x, 3, 7, 11, 15);
        quart(&mut x, 0, 5, 10, 15); quart(&mut x, 1, 6, 11, 12);
        quart(&mut x, 2, 7, 8, 13); quart(&mut x, 3, 4, 9, 14);
    }
    let mut sortie = [0u8; 64];
    for i in 0..16 {
        sortie[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(etat[i]).to_le_bytes());
    }
    sortie
}

fn cle_depuis(octets: &[u8]) -> [u32; 8] {
    let mut cle = [0u32; 8];
    for (i, mot) in cle.iter_mut().enumerate() {
        *mot = u32::from_le_bytes(octets[4 * i..4 * i + 4].try_into().unwrap());
    }
    cle
}

#[cfg(target_arch = "x86_64")]
fn materiel() -> Option<u64> {
    use core::arch::x86_64::{__cpuid, __cpuid_count, _rdrand64_step, _rdseed64_step};
    let mut v = 0u64;
    if __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0 {
        // Sûreté : CPUID.07H:EBX.RDSEED vérifié.
        if (0..10).any(|_| unsafe { _rdseed64_step(&mut v) } == 1) {
            return Some(v);
        }
    }
    if __cpuid(1).ecx & (1 << 30) != 0 {
        // Sûreté : CPUID.01H:ECX.RDRAND vérifié.
        if (0..10).any(|_| unsafe { _rdrand64_step(&mut v) } == 1) {
            return Some(v);
        }
    }
    None
}

#[cfg(target_arch = "aarch64")]
fn materiel() -> Option<u64> {
    let isar0: u64;
    // Sûreté : registre d’identification lisible à EL1.
    unsafe { core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags)) };
    if isar0 >> 60 == 0 {
        return None;
    }
    for _ in 0..10 {
        let (v, ok): (u64, u64);
        // Sûreté : FEAT_RNG vérifiée ; RNDR met Z à 1 en cas d’échec.
        unsafe { core::arch::asm!("mrs {v}, S3_3_C2_C4_0", "cset {ok}, ne", v = out(reg) v, ok = out(reg) ok, options(nomem, nostack)) };
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

fn cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // Sûreté : RDTSC est permis à CPL0.
    return unsafe { core::arch::x86_64::_rdtsc() };
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        // Sûreté : compteur virtuel lisible à EL1.
        unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)) };
        v
    }
}

/// Amorçage sur le BSP, après la mémoire et avant le premier programme EL0/Ring 3.
pub(crate) fn init(info: &crate::boot::MemoryInfo) {
    let glissements = [info.virtual_base, info.physical_base, info.offset];
    let mut h = Sha256::new();
    let mut sources = 0u32;
    h.update(b"NovaOS alea v1");
    // Un générateur bloqué, même entre deux valeurs, ne compte pas comme source.
    let tirages: [Option<u64>; 8] = core::array::from_fn(|_| materiel());
    for v in tirages.iter().flatten() {
        h.update(v.to_le_bytes());
    }
    if sain(&tirages) {
        sources |= 1;
    }
    // Glissements KASLR et HHDM tirés par Limine : quelques bits chacun.
    for g in glissements {
        h.update(g.to_le_bytes());
    }
    // Gigue : écarts entre lectures successives du compteur de cycles.
    let mut precedent = cycles();
    for i in 0..4096u32 {
        let t = cycles();
        h.update((t.wrapping_sub(precedent) as u32 ^ i).to_le_bytes());
        precedent = t;
    }
    sources |= 4;
    let graine = h.finalize();
    avec(|e| *e = Some(Etat { cle: cle_depuis(&graine), compteur: 0, sources }));
}

/// Mélange une graine supplémentaire (identifiant de démarrage, public).
pub(crate) fn melanger(graine: &[u8], source: u32) {
    avec(|e| {
        let e = e.as_mut().expect("aléa noyau non amorcé");
        let mut h = Sha256::new();
        h.update(b"NovaOS alea melange");
        for mot in e.cle {
            h.update(mot.to_le_bytes());
        }
        h.update(graine);
        e.cle = cle_depuis(&h.finalize());
        e.sources |= source;
    });
}

/// Au moins deux tirages, tous différents.
fn sain(tirages: &[Option<u64>]) -> bool {
    let n = tirages.iter().flatten().count();
    n >= 2 && tirages.iter().enumerate().all(|(i, v)| v.is_none() || !tirages[..i].contains(v))
}

/// Un générateur bloqué, même par alternance, doit être écarté. Appelé par la
/// sonde ABI : le noyau n'a pas d'essais hôtes.
pub(crate) fn verifier_sain() {
    assert!(sain(&[Some(1), None, Some(2), Some(3)]));
    for t in [&[None, None][..], &[Some(1), None], &[Some(7); 8], &[Some(1), Some(2), Some(1), Some(2)]] {
        assert!(!sain(t), "générateur bloqué accepté");
    }
}

/// Sources ayant contribué à la graine : 1 matériel, 2 identifiant de
/// démarrage (public), 4 gigue.
pub(crate) fn sources() -> u32 {
    avec(|e| e.as_ref().map_or(0, |e| e.sources))
}

/// Vrai si un générateur matériel sain a contribué. L'identifiant de démarrage
/// ne compte pas : tout programme peut le lire. Avec la gigue et les glissements
/// il suffit aux défenses du noyau, pas à des clés.
pub(crate) fn fiable() -> bool {
    sources() & 1 != 0
}

/// Remplit `sortie` d’octets imprévisibles. Panique si le générateur n’est pas amorcé.
pub(crate) fn remplir(sortie: &mut [u8]) {
    let frais = materiel();
    avec(|e| {
        let e = e.as_mut().expect("aléa noyau non amorcé");
        if let Some(v) = frais {
            e.cle[0] ^= v as u32;
            e.cle[1] ^= (v >> 32) as u32;
        }
        for morceau in sortie.chunks_mut(64) {
            let b = bloc(&e.cle, e.compteur);
            e.compteur = e.compteur.wrapping_add(1);
            morceau.copy_from_slice(&b[..morceau.len()]);
        }
        // Effacement rapide : la clé suivante provient d’un bloc jamais publié.
        let suivante = bloc(&e.cle, e.compteur);
        e.compteur = e.compteur.wrapping_add(1);
        e.cle = cle_depuis(&suivante[..32]);
    });
}

pub(crate) fn u64() -> u64 {
    let mut b = [0u8; 8];
    remplir(&mut b);
    u64::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc8439_bloc() {
        // RFC 8439 §2.3.2 avec un nonce non nul n’est pas reproductible ici ; on
        // vérifie le vecteur à clé et nonce nuls (bloc 0) de la RFC 7539 annexe A.1.
        let b = super::bloc(&[0; 8], 0);
        assert_eq!(&b[..8], &[0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90]);
    }
}
