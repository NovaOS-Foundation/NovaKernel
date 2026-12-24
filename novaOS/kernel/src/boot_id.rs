//! Époque opaque de ce démarrage. Publication unique par le BSP avant les AP.
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(any(test, target_arch = "aarch64"))]
#[path = "boot_id/efi.rs"]
mod efi;

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;
const UNAVAILABLE: u8 = 3;

struct BootEpoch {
    state: AtomicU8,
    words: [AtomicU64; 2],
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    emission: AtomicU8,
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    longue: [AtomicU64; 4],
}

impl BootEpoch {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(EMPTY),
            words: [const { AtomicU64::new(0) }; 2],
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            emission: AtomicU8::new(EMPTY),
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            longue: [const { AtomicU64::new(0) }; 4],
        }
    }

    #[cfg(any(test, not(feature = "ethernet-oem-ferme-ram")))]
    fn publish(&self, sample: Option<[u64; 2]>) -> bool {
        self.initialiser(
            sample,
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            Err(EMPTY),
        )
    }

    fn initialiser(
        &self,
        sample: Option<[u64; 2]>,
        #[cfg(feature = "ethernet-oem-ferme-ram")] supplement: Result<[u64; 2], u8>,
    ) -> bool {
        if self
            .state
            .compare_exchange(EMPTY, WRITING, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        if let Some([lo, hi]) = sample {
            self.words[0].store(lo, Ordering::Relaxed);
            self.words[1].store(hi, Ordering::Relaxed);
            // Les deux désignations sont préparées à partir de la même émission
            // du BSP, avant l'unique publication de l'époque. Jamais de reprise
            // depuis un jeton ni depuis les mots relus de l'époque courte.
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            match supplement {
                Ok([a, b]) if a != b && [a, b] != [lo, hi] => {
                    for (dst, mot) in self.longue.iter().zip([lo, hi, a, b]) {
                        dst.store(mot, Ordering::Relaxed);
                    }
                    self.emission.store(READY, Ordering::Relaxed);
                }
                Err(EMPTY) => (),
                _ => self.emission.store(UNAVAILABLE, Ordering::Relaxed),
            }
            self.state.store(READY, Ordering::Release);
        } else {
            self.state.store(UNAVAILABLE, Ordering::Release);
        }
        true
    }

    #[cfg(feature = "ethernet-oem-ferme-ram")]
    fn retirer(&self) -> Result<[u8; 32], &'static str> {
        if self.state.load(Ordering::Acquire) != READY {
            return Err("emission absente");
        }
        self.emission
            .compare_exchange(READY, PRISE, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|e| match e {
                EMPTY => "emission absente",
                UNAVAILABLE => "emission incomplete",
                _ => "emission consommee",
            })?;
        let mut id = [0; 32];
        for (dst, mot) in id.chunks_exact_mut(8).zip(&self.longue) {
            dst.copy_from_slice(&mot.load(Ordering::Relaxed).to_le_bytes());
        }
        Ok(id)
    }

    fn get(&self) -> Option<[u8; 16]> {
        if self.state.load(Ordering::Acquire) != READY {
            return None;
        }
        let mut id = [0; 16];
        id[..8].copy_from_slice(&self.words[0].load(Ordering::Relaxed).to_le_bytes());
        id[8..].copy_from_slice(&self.words[1].load(Ordering::Relaxed).to_le_bytes());
        Some(id)
    }
}

static EPOCH: BootEpoch = BootEpoch::new();

#[cfg(feature = "ethernet-oem-ferme-ram")]
const PRISE: u8 = 4;

#[cfg(all(feature = "ethernet-oem-ferme-ram", not(test)))]
pub(crate) fn retirer_origine_ram() -> Result<[u8; 32], &'static str> {
    EPOCH.retirer()
}

#[cfg(feature = "ethernet-oem-ferme-ram")]
fn complement(cas: &[u8], tirer: impl FnOnce() -> Option<[u64; 2]>) -> Result<[u64; 2], u8> {
    if cas.starts_with(b"ethernet-oem-ram-ferme-emission-") {
        return Err(EMPTY);
    }
    if cas.starts_with(b"ethernet-oem-ram-ferme-incomplete-") {
        // Injection du banc : un seul mot puis dix lectures indisponibles.
        let mut unique = Some(tirer().ok_or(UNAVAILABLE)?[0]);
        return read_pair(|| unique.take()).ok_or(UNAVAILABLE);
    }
    tirer().ok_or(UNAVAILABLE)
}

pub(crate) fn current() -> Option<[u8; 16]> {
    EPOCH.get()
}

#[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
pub(crate) fn nouveau_handle() -> Option<u64> {
    let ([handle, _], _) = source()?;
    (handle != 0).then_some(handle)
}

#[cfg(not(test))]
pub(crate) fn init() {
    let sample = source();
    #[cfg(not(feature = "ethernet-oem-ferme-ram"))]
    assert!(EPOCH.publish(sample.map(|(words, _)| words)));
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    {
        let suite = complement(crate::boot::scenario(), || source().map(|(m, _)| m));
        assert!(EPOCH.initialiser(sample.map(|(words, _)| words), suite));
    }
    // La graine de démarrage (RDRAND, RNDR ou relais UEFI) enrichit aussi l’aléa noyau.
    // Elle est publique : elle ne rend pas la source fiable (alea::fiable).
    if let Some(([lo, hi], _)) = sample {
        let mut graine = [0u8; 16];
        graine[..8].copy_from_slice(&lo.to_le_bytes());
        graine[8..].copy_from_slice(&hi.to_le_bytes());
        crate::alea::melanger(&graine, 2);
    }
    if crate::boot::scenario().starts_with(b"instances-") {
        let name = sample.map_or("indisponible", |(_, name)| name);
        crate::hal::log(format_args!("BOOTID source={name}"));
    }
}

fn read_pair(mut read: impl FnMut() -> Option<u64>) -> Option<[u64; 2]> {
    let mut words = [0; 2];
    for word in &mut words {
        *word = (0..10).find_map(|_| read())?;
    }
    // Rejeter également les pannes évidentes de générateur bloqué.
    (words[0] != words[1]).then_some(words)
}

#[cfg(target_arch = "x86_64")]
fn source() -> Option<([u64; 2], &'static str)> {
    use core::arch::x86_64::{__cpuid, _rdrand64_step};
    if __cpuid(1).ecx & (1 << 30) == 0 {
        return None;
    }
    let words = read_pair(|| {
        let mut word = 0;
        // Sûreté : CPUID.01H:ECX.RDRAND a été vérifié sur le BSP.
        (unsafe { _rdrand64_step(&mut word) } == 1).then_some(word)
    })?;
    Some((words, "RDRAND"))
}

#[cfg(all(target_arch = "aarch64", not(test)))]
fn source() -> Option<([u64; 2], &'static str)> {
    let features: u64;
    // Sûreté : lecture d'un registre architectural accessible en EL1.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) features, options(nomem, nostack, preserves_flags));
    }
    if features >> 60 == 1 {
        let words = read_pair(|| {
            let value: u64;
            let ok: u64;
            // RNDR : Z vaut 0 en cas de succès. L'encodage nommé par numéro
            // permet de conserver la cible minimale ARMv8 du reste du noyau.
            unsafe {
                core::arch::asm!("mrs {v}, S3_3_C2_C4_0", "cset {ok}, ne",
                    v = out(reg) value, ok = out(reg) ok, options(nomem, nostack));
            }
            (ok != 0).then_some(value)
        });
        if let Some(words) = words {
            return Some((words, "RNDR"));
        }
    }
    efi::read().map(|words| (words, "UEFI-QEMU-RNG-SEED"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "ethernet-oem-ferme-ram")]
    #[test]
    fn origine_fermee_une_seule_fois() {
        let e = BootEpoch::new();
        assert_eq!(e.retirer(), Err("emission absente"));
        assert!(e.initialiser(Some([8, 9]), Ok([10, 11])));
        let court = e.get().unwrap();
        assert!(!e.initialiser(Some([8, 9]), Ok([12, 13])));
        let long = e.retirer().unwrap();
        assert_eq!(long[..16], court);
        assert_eq!(long[16..24], 10_u64.to_le_bytes());
        assert_eq!(long[24..], 11_u64.to_le_bytes());
        assert_eq!(e.retirer(), Err("emission consommee"));
        assert_eq!(e.get(), Some(court));
        for err in [
            complement(b"ethernet-oem-ram-ferme-emission-tgp", || panic!()),
            complement(b"ethernet-oem-ram-ferme-incomplete-alx", || Some([1, 2])),
            complement(b"", || None),
            Ok([8, 9]),
            Ok([9, 9]),
        ] {
            let f = BootEpoch::new();
            assert!(f.initialiser(Some([8, 9]), err));
            assert!(f.retirer().is_err());
            assert!(!f.initialiser(Some([8, 9]), Ok([12, 13])));
            assert_eq!(f.get(), Some(court));
        }
        let g = BootEpoch::new();
        assert!(g.initialiser(None, Ok([1, 2])));
        assert!(g.get().is_none() && g.retirer().is_err());
    }

    #[test]
    fn panne_transitoire_et_panne_bornee() {
        let mut attempts = 0;
        assert_eq!(
            read_pair(|| {
                attempts += 1;
                None
            }),
            None
        );
        assert_eq!(attempts, 10);
        let mut draws = [None, Some(4), None, Some(8)].into_iter();
        assert_eq!(read_pair(|| draws.next().unwrap()), Some([4, 8]));
        let mut first = Some(1);
        assert_eq!(read_pair(|| first.take()), None);
        assert_eq!(read_pair(|| Some(u64::MAX)), None);
    }

    #[test]
    fn publication_entiere_et_unique() {
        let epoch = BootEpoch::new();
        assert_eq!(epoch.get(), None);
        let value = 0x1234567890abcdef_1122334455667788u128;
        assert!(epoch.publish(Some([value as u64, (value >> 64) as u64])));
        assert_eq!(epoch.get(), Some(value.to_le_bytes()));
        assert!(!epoch.publish(None));
        assert!(!epoch.publish(Some([10, 20])));
        assert_eq!(epoch.get(), Some(value.to_le_bytes()));
    }

    #[test]
    fn absence_definitive_pendant_ce_demarrage() {
        let epoch = BootEpoch::new();
        assert!(epoch.publish(None));
        assert!(!epoch.publish(Some([1, 2])));
        assert!(epoch.get().is_none());
    }
}
