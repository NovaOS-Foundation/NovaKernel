//! Courtier du banc QEMU. Sans reçu frais, seul le journal RAM est disponible.
mod bail;
#[cfg(feature = "novalogs-diagnostic-q35")]
#[path = "../../boot/novalogs/depot.rs"]
mod depot;
#[cfg(feature = "novalogs-diagnostic-q35")]
mod diagnostic;
#[cfg(feature = "novalogs-diagnostic-q35")]
pub(crate) mod inventaire;
#[path = "../../boot/live-6c/bulk.rs"]
mod bulk;
#[path = "../../boot/live-6c/courtier.rs"]
mod courtier;
mod port;
mod rapport;
use bail::Bail;
use bulk::{BulkOnly, Pipes};
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};
use courtier::{Courtier, Origine, Plage, Role};
pub(crate) use courtier::Refus;
use port::Port;
use sha2::{Digest, Sha256};

#[repr(C)]
struct Boite {
    defi: [u8; 32],
    debut: u64,
    reponse: [u8; bail::OCTETS],
}
struct Externe(UnsafeCell<Boite>);
// Le BSP est le seul lecteur invité. Le banc n'écrit que la réponse lorsque
// l'invité est suspendu sur le point de remise désigné.
unsafe impl Sync for Externe {}
#[unsafe(no_mangle)]
static NOVA6C_BOITE: Externe = Externe(UnsafeCell::new(Boite {
    defi: [0; 32],
    debut: 0,
    reponse: [0; bail::OCTETS],
}));

#[inline(never)]
#[unsafe(no_mangle)]
extern "C" fn nova6c_attendre_recu() {
    core::hint::black_box(NOVA6C_BOITE.0.get());
}

struct Session {
    port: Port,
    bail: Bail,
    reserve: bool,
}
impl Pipes for Session {
    fn origine(&self) -> Result<Origine, Refus> {
        self.port.verifier()?;
        Ok(self.bail.origine)
    }
    fn domaine(&self, o: &Origine) -> Result<(), Refus> {
        if *o != self.bail.origine {
            return Err(Refus::SansBail);
        }
        self.port.verifier()
    }
    fn reserver(&mut self) -> Result<(Plage, [Plage; 3]), Refus> {
        if self.reserve {
            return Err(Refus::Occupe);
        }
        self.reserve = true;
        Ok(self.bail.zones())
    }
    fn sortie(&mut self, o: &Origine, b: &[u8]) -> Result<(), Refus> {
        self.domaine(o)?;
        self.port.envoyer(b)
    }
    fn entree(&mut self, o: &Origine, b: &mut [u8]) -> Result<(), Refus> {
        self.domaine(o)?;
        self.port.recevoir(b)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let etat = self.port.arreter();
        crate::hal::log(format_args!("NOVA6C xHCI arret={etat:?} cadres reserves"));
    }
}
struct Depot {
    courtier: Courtier<BulkOnly<Session>>,
    prefixe: [u8; 512],
    boot: [u8; 16],
    image: [u8; 32],
    pci: [u64; 5],
}
struct Cellule(UnsafeCell<Option<Depot>>);
unsafe impl Sync for Cellule {}
static CELLULE: Cellule = Cellule(UnsafeCell::new(None));
static OCCUPE: AtomicBool = AtomicBool::new(false);
static DEBUT: AtomicBool = AtomicBool::new(false);

fn defi() -> Result<[u8; 32], Refus> {
    use core::arch::x86_64::{__cpuid, _rdrand64_step};
    if __cpuid(1).ecx & (1 << 30) == 0 {
        return Err(Refus::SansBail);
    }
    let mut octets = [0; 32];
    for bloc in octets.chunks_exact_mut(8) {
        let mut v = 0u64;
        if !(0..10).any(|_| unsafe { _rdrand64_step(&mut v) } == 1) {
            return Err(Refus::SansBail);
        }
        bloc.copy_from_slice(&v.to_le_bytes());
    }
    if octets == [0; 32] {
        return Err(Refus::SansBail);
    }
    Ok(octets)
}

fn obtenir() -> Result<(Bail, Port), Refus> {
    let challenge = defi()?;
    let debut = port::ticks();
    let ptr = NOVA6C_BOITE.0.get();
    // L'adresse du symbole dans l'ELF vérifié est la seule boîte de réception.
    unsafe {
        (*ptr).defi = challenge;
        (*ptr).debut = debut;
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    nova6c_attendre_recu();
    let blob = unsafe { core::ptr::read_volatile(&raw const (*ptr).reponse) };
    let bail = Bail::prendre(&blob, &challenge, debut)?;
    let port = Port::admettre(&bail)?;
    Ok((bail, port))
}

fn ouvrir() -> Result<Depot, Refus> {
    let (bail, port) = obtenir()?;
    let (boot, image, origine, tag) = (bail.boot, bail.image, bail.origine, bail.mots[40] as u32);
    let pci = bail.mots[48..53].try_into().map_err(|_| Refus::Geometrie)?;
    let mut courtier = Courtier::ouvrir(
        BulkOnly::nouveau(
            Session {
                port,
                bail,
                reserve: false,
            },
            tag,
        )?,
        origine,
    )?;
    let prefixe = rapport::texte(&boot, &image, None)?;
    courtier.deposer(Role::Prefixe, &prefixe)?;
    Ok(Depot {
        courtier,
        prefixe,
        boot,
        image,
        pci,
    })
}

pub(super) fn initialiser() {
    if DEBUT.swap(true, Ordering::AcqRel) || OCCUPE.swap(true, Ordering::AcqRel) {
        return;
    }
    match ouvrir() {
        Ok(d) => {
            unsafe { *CELLULE.0.get() = Some(d) };
            crate::live_video::persistance(b"USB : prefixe verifie");
            crate::hal::log(format_args!("NOVA6C prefixe persistant verifie"));
        }
        Err(e) => crate::hal::log(format_args!("NOVA6C prefixe RAM refus={e:?}")),
    }
    OCCUPE.store(false, Ordering::Release);
}

impl Depot {
    fn finir(&mut self, fin: u64) -> Result<(), Refus> {
        let texte = rapport::texte(&self.boot, &self.image, Some(fin))?;
        self.courtier.deposer(Role::Terminal, &texte)?;
        let json = rapport::json(&self.boot, &self.image, fin, self.pci)?;
        self.courtier.deposer(Role::Rapport, &json)?;
        let mut h = Sha256::new();
        h.update(self.prefixe);
        h.update(texte);
        let sceau = rapport::sceau(&Sha256::digest(json).into(), &h.finalize().into())?;
        self.courtier.deposer(Role::Sceau, &sceau)
    }
}
pub(super) fn terminer(fin: u64) {
    if OCCUPE.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(mut d) = unsafe { (*CELLULE.0.get()).take() } {
        let r = d.finir(fin);
        crate::live_video::persistance(if r.is_ok() {
            b"USB : journal verifie"
        } else {
            b"USB : incomplet | RAM"
        });
        crate::hal::log(format_args!("NOVA6C terminal persistance={r:?}"));
    }
    OCCUPE.store(false, Ordering::Release);
}

#[cfg(feature = "novalogs-diagnostic-q35")]
pub(super) use diagnostic::exporter;
