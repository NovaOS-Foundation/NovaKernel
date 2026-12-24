//! Diagnostic local du profil Live. Le journal reste lisible même sans surface.
use crate::{boot, hardware::framebuffer::Screen};
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use crate::hardware::framebuffer::Police;

pub const ENTREE: u64 = 1;
pub const MEMOIRE: u64 = 2;
pub const ORDONNANCEUR: u64 = 4;
pub const SMP: u64 = 8;
const TERMINE: u64 = 16;
const SANS_ECRAN: u64 = 256;
const LARGEUR: usize = 256;
const HAUTEUR: usize = if cfg!(feature = "dynabook-remise") { 8 * 13 } else if cfg!(feature = "live-logs-6c") { 379 } else if cfg!(feature = "live-apic-6b1") { 366 } else if cfg!(feature = "live-smp-6b") { 232 } else { 88 };

// Bits 0..4 : jalons, bit 8 : sans vidéo, bits 16..23 : premier refus.
#[unsafe(no_mangle)]
static NOVA6A_JOURNAL: AtomicU64 = AtomicU64::new(0);
// Historique borné append-only. Un enregistrement reste disponible après l'arrêt.
#[unsafe(no_mangle)]
static NOVA6A_EVENEMENTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
fn consigner(code: u64) {
    #[cfg(feature = "live-logs-6c")]
    crate::live_logs::event(crate::live_logs::JALON, [code, 0, 0, 0]);
    for cellule in &NOVA6A_EVENEMENTS {
        if cellule
            .compare_exchange(0, code, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            break;
        }
    }
}

struct Affichage(UnsafeCell<Option<Screen>>);
// Sûreté : chaque accès à la surface est exclusif, y compris en cas de panique.
unsafe impl Sync for Affichage {}
static ECRAN: Affichage = Affichage(UnsafeCell::new(None));
static OCCUPE: AtomicBool = AtomicBool::new(false);

fn surface(f: impl FnOnce(&mut Option<Screen>)) {
    let _irq = crate::hal::interrupts::Guard::new();
    if OCCUPE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        // Sûreté : le verrou est détenu et aucun callback ne conserve cette référence.
        f(unsafe { &mut *ECRAN.0.get() });
        OCCUPE.store(false, Ordering::Release);
    }
}

fn ligne(ecran: &mut Screen, index: usize, texte: &[u8]) {
    let mut police = ecran.police();
    let lignes = HAUTEUR.div_ceil(13).max(6);
    if lignes * police.ligne() > ecran.height || 32 * police.colonne() > ecran.width {
        police = Police::petite();
    }
    let fond = ecran.rgb(5, 12, 22);
    let encre = ecran.rgb(255, 255, 255);
    if index == 0 {
        ecran.fill(0, 0, ecran.width, ecran.height, fond);
    }
    let pas = police.ligne().min(ecran.height / lignes);
    let y = pas * index;
    if pas < 16 || ecran.width < 32 * police.colonne() {
        // Secours compact sur une surface trop basse pour la matrice 8x16.
        if index * 13 + 8 > ecran.height {
            return;
        }
        ecran.fill(0, index * 13, ecran.width, 8, fond);
        for (i, &ch) in texte.iter().take(ecran.width / 8).enumerate() {
            for (j, &bits) in font8x8::legacy::BASIC_LEGACY[usize::from(ch.min(127))]
                .iter()
                .enumerate()
            {
                for x in 0..8 {
                    if bits & (1 << x) != 0 {
                        ecran.fill(i * 8 + x, index * 13 + j, 1, 1, encre);
                    }
                }
            }
        }
        return;
    }
    if y + pas > ecran.height {
        return;
    }
    ecran.fill(0, y, ecran.width, pas, fond);
    for (i, &ch) in texte.iter().enumerate() {
        police.tracer(ecran, (i + 1) * police.colonne(), y, char::from(ch), encre);
    }
}

#[cfg(feature = "live-smp-6b")]
fn format_ligne(s: &mut Screen, index: usize, args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    struct Texte { octets: [u8; 31], n: usize }
    impl Write for Texte {
        fn write_str(&mut self, txt: &str) -> core::fmt::Result {
            let fin = self.n + txt.len();
            let dst = self.octets.get_mut(self.n..fin).ok_or(core::fmt::Error)?;
            dst.copy_from_slice(txt.as_bytes());
            self.n = fin;
            Ok(())
        }
    }
    let mut t = Texte { octets: [0; 31], n: 0 };
    if t.write_fmt(args).is_ok() { ligne(s, index, &t.octets[..t.n]); }
}

#[cfg(feature = "live-smp-6b")]
pub(crate) fn ids_apic() {
    surface(|slot| {
        if let Some(s) = slot {
            for cpu in (0..crate::smp::count()).step_by(2) {
                let id = crate::smp::hardware(cpu);
                if cpu + 1 < crate::smp::count() {
                    format_ligne(s, 9 + cpu / 2, format_args!("APIC {cpu:02}: {id:08x} {:08x}", crate::smp::hardware(cpu + 1)));
                } else {
                    format_ligne(s, 9 + cpu / 2, format_args!("APIC {cpu:02}: {id:08x}"));
                }
            }
        }
    });
}

#[cfg(feature = "live-smp-6b")]
pub(crate) fn details(stage: &str, started: u64, scheduled: u64, arrived: u64, done: u64) {
    surface(|slot| {
        if let Some(s) = slot {
            format_ligne(s, 6, format_args!("CPU {:02} partis {:02} sched {:02}", crate::smp::count(), started.count_ones(), scheduled.count_ones()));
            format_ligne(s, 7, format_args!("RDV {arrived:04x} finis {done:04x}"));
            format_ligne(s, 8, format_args!("Etape {stage}"));
        }
    });
}

/// Étapes de la pose de la protection DMA, écrites avant chaque opération : si
/// la machine se fige, la ligne au plus grand numéro la nomme. Sous la liste des
/// processeurs, une ligne réécrite sur place, puis au plus 24 lignes tournantes.
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
pub(crate) fn pose(sur_place: bool, args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    static NUMERO: AtomicU64 = AtomicU64::new(0);
    struct Texte([u8; 60], usize);
    impl Write for Texte {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for c in s.bytes().take(self.0.len() - self.1) {
                self.0[self.1] = if c.is_ascii() { c } else { b'?' };
                self.1 += 1;
            }
            Ok(())
        }
    }
    let base = 9 + crate::smp::count().div_ceil(2);
    let mut t = Texte([0; 60], 0);
    if POSE_FINIE.load(Ordering::Relaxed) {
        return;
    }
    let n = if sur_place {
        let _ = t.write_str("-- ");
        0
    } else {
        let n = NUMERO.fetch_add(1, Ordering::Relaxed) as usize;
        let _ = write!(t, "{:02} ", n + 1);
        n
    };
    let _ = t.write_fmt(args);
    surface(|slot| {
        if let Some(s) = slot {
            if sur_place {
                return ligne(s, base, &t.0[..t.1]);
            }
            let lignes = lignes_pose(s, base);
            // Une lecture terminée ne doit pas passer pour l'étape en cours.
            ligne(s, base, b"");
            ligne(s, base + 1 + n % lignes, &t.0[..t.1]);
            // La ligne vide qui suit sépare la plus récente de la plus ancienne.
            if lignes > 1 {
                ligne(s, base + 1 + (n + 1) % lignes, b"");
            }
        }
    });
    // Si l'opération annoncée éteint l'image, la ligne aura été affichée.
    if !sur_place {
        pause_pose(150_000_000);
    }
}
/// Cycles, environ 50 ms pour 150 millions. Bornée par le seul compteur du processeur.
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
pub(crate) fn pause_pose(cycles: u64) {
    let debut = crate::hal::timer::counter();
    while crate::hal::timer::counter().wrapping_sub(debut) < cycles {
        core::hint::spin_loop();
    }
}
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
static POSE_FINIE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Arrêt pendant la pose : sa cause suit la dernière étape, en cinq lignes au plus.
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
pub(crate) fn cause_pose(args: core::fmt::Arguments<'_>) {
    struct Suite([u8; 57], usize, usize);
    impl Suite {
        fn vider(&mut self) {
            if self.1 != 0 && self.2 < 5 {
                pose(false, format_args!("{}", core::str::from_utf8(&self.0[..self.1]).unwrap_or("?")));
                self.2 += 1;
            }
            self.1 = 0;
        }
    }
    impl core::fmt::Write for Suite {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for c in s.chars() {
                self.0[self.1] = match c {
                    'é' | 'è' | 'ê' => b'e',
                    'à' => b'a',
                    ' '..='~' => c as u8,
                    _ => b' ',
                };
                self.1 += 1;
                if self.1 == self.0.len() {
                    self.vider();
                }
            }
            Ok(())
        }
    }
    let mut t = Suite([0; 57], 0, 0);
    let _ = core::fmt::write(&mut t, args);
    t.vider();
}
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
fn lignes_pose(s: &mut Screen, base: usize) -> usize {
    let pas = s.police().ligne().max(13);
    (s.height / pas).saturating_sub(base + 1).clamp(1, 24)
}
/// Pose finie : la place revient aux étapes suivantes.
#[cfg(all(garde_permanente, feature = "live-smp-6b"))]
pub(crate) fn fin_pose() {
    let base = 9 + crate::smp::count().div_ceil(2);
    POSE_FINIE.store(true, Ordering::Relaxed);
    surface(|slot| {
        if let Some(s) = slot {
            (base..=base + lignes_pose(s, base)).for_each(|i| ligne(s, i, b""));
        }
    });
}

#[cfg(feature = "live-apic-6b1")]
pub(crate) fn calibration(lignes: &[core::fmt::Arguments<'_>]) {
    surface(|slot| {
        if let Some(s) = slot {
            for (i, &args) in lignes.iter().enumerate() { format_ligne(s, 17 + i, args); }
        }
    });
}

pub fn debut() {
    let video = boot::surface_live(true).filter(|s| s.width >= LARGEUR && s.height >= HAUTEUR);
    if video.is_none() {
        consigner(SANS_ECRAN);
        NOVA6A_JOURNAL.fetch_or(SANS_ECRAN, Ordering::Release);
    }
    surface(|slot| {
        *slot = video;
        if let Some(s) = slot {
            ligne(s, 0, b"NovaOS - Diagnostic noyau");
            #[cfg(feature = "live-logs-6c")]
            ligne(s, 28, b"Journal RAM - USB sans bail");
        }
    });
    jalon(ENTREE);
}

#[cfg(feature = "live-logs-6c-qemu")]
pub(crate) fn persistance(texte:&[u8]) {
    surface(|slot| if let Some(s)=slot {ligne(s,28,texte);});
}

pub fn jalon(bit: u64) {
    let mut smp = *b"4  SMP verifie - 00 CPU";
    let mut evenement = bit;
    let (i, texte): (_, &[u8]) = match bit {
        ENTREE => (1, b"1  Entree noyau"),
        MEMOIRE => (2, b"2  Memoire initialisee"),
        ORDONNANCEUR => (3, b"3  Ordonnanceur actif"),
        SMP => {
            let n = crate::smp::count() as u8;
            let p = b"4  SMP verifie - ".len();
            smp[p] = b'0' + n / 10;
            smp[p + 1] = b'0' + n % 10;
            evenement |= u64::from(n) << 16;
            (4, &smp)
        }
        _ => return,
    };
    consigner(evenement);
    NOVA6A_JOURNAL.fetch_or(bit, Ordering::Release);
    surface(|slot| {
        if let Some(s) = slot {
            ligne(s, i, texte);
        }
    });
}

#[cfg(feature = "live-smp-6b")]
pub(crate) fn detail_memoire(e: &crate::memory::InitFailure) {
    surface(|slot| {
        if let Some(s) = slot {
            format_ligne(s, 1, format_args!("R02 {}", e.stage));
            format_ligne(s, 2, format_args!("{:?} {:016x}", e.error, e.address));
        }
    });
}

pub fn refus(code: u8) {
    let premier = NOVA6A_JOURNAL.fetch_update(Ordering::AcqRel, Ordering::Acquire, |etat| {
        (etat >> 16 == 0).then_some(etat | (u64::from(code) << 16))
    });
    if premier.is_ok() {
        consigner(0x200 | u64::from(code));
    }
    let code = (NOVA6A_JOURNAL.load(Ordering::Acquire) >> 16) as u8;
    let motif: &[u8] = match code {
        1 => b"REFUS R01 - relais memoire",
        2 => b"REFUS R02 - memoire noyau",
        3 => b"REFUS R03 - profil de boot",
        4 => b"REFUS R04 - avant ordonnanceur",
        5 => b"REFUS R05 - execution ou SMP",
        _ => b"REFUS R06 - ecran indisponible",
    };
    surface(|slot| {
        if let Some(s) = slot {
            ligne(s, 5, motif);
        }
    });
}

#[cfg(feature = "live-admission-a8")]
pub(crate) fn cause_inventaire(motif: &str, retrait: u64, cycles: u64) {
    // Lignes du calibrage, encore libres avant le lancement des AP.
    surface(|slot| {
        if let Some(s) = slot {
            format_ligne(s, 17, format_args!("Cause {motif}"));
            format_ligne(s, 18, format_args!("Retrait {retrait}"));
            format_ligne(s, 19, format_args!("Cycles BSP {cycles}"));
        }
    });
}

#[cfg(feature = "live-admission-a8")]
pub(crate) fn origine_inventaire(args: core::fmt::Arguments<'_>) {
    if crate::live_smp::inventaire::en_cours() {
        surface(|slot| {
            if let Some(s) = slot {
                format_ligne(s, 20, args);
            }
        });
    }
}

/// Message d'arrêt lisible sur une photo : quatre lignes de 31 caractères.
#[cfg(feature = "garde-dma-pmr")]
pub(crate) fn cause_arret(args: core::fmt::Arguments<'_>) {
    struct Texte([u8; 124], usize);
    impl core::fmt::Write for Texte {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for c in s.chars().take(self.0.len() - self.1) {
                self.0[self.1] = match c { 'é' | 'è' => b'e', 'à' => b'a', c if c.is_ascii() => c as u8, _ => b'?' };
                self.1 += 1;
            }
            Ok(())
        }
    }
    let mut t = Texte([0; 124], 0);
    let _ = core::fmt::write(&mut t, args);
    surface(|slot| {
        if let Some(s) = slot {
            for (i, l) in t.0[..t.1].chunks(31).enumerate() {
                ligne(s, 22 + i, l);
            }
        }
    });
}

/// Repère d'une étape, laissé le temps demandé : si l'image se perd, la
/// dernière ligne lue situe l'étape.
#[cfg(feature = "releve-i219")]
pub(crate) fn etape_dma(texte: &[u8], secondes: u64) {
    surface(|slot| {
        if let Some(s) = slot {
            ligne(s, 7, &[b' '; 31]);
            ligne(s, 7, texte);
        }
    });
    crate::hal::timer::patienter(secondes);
}

pub fn panique() {
    let etat = NOVA6A_JOURNAL.load(Ordering::Acquire);
    if etat >> 16 == 0 {
        refus(if etat & ORDONNANCEUR == 0 { 4 } else { 5 });
    }
}

pub fn terminer(normal: bool) {
    let j = NOVA6A_JOURNAL.load(Ordering::Acquire);
    if j >> 16 == 0 {
        if !normal || j & 15 != 15 {
            refus(if j & ORDONNANCEUR == 0 { 4 } else { 5 });
        } else if j & SANS_ECRAN != 0 {
            refus(6);
        } else {
            surface(|slot| {
                if let Some(s) = slot {
                    ligne(s, 5, b"VERDICT OK - arret local");
                }
            });
        }
    }
    consigner(TERMINE);
    let fin = NOVA6A_JOURNAL.fetch_or(TERMINE, Ordering::AcqRel) | TERMINE;
    #[cfg(feature = "live-logs-6c-qemu")]
    #[cfg(not(feature = "novalogs-diagnostic-q35"))]
    crate::live_usb::terminer(fin);
    if let Some(ecrire) = crate::arch::DIAGNOSTIC {
        ecrire(format_args!(
            "NOVA6A journal={fin:#x} refus=R{:02}",
            fin >> 16
        ));
    }
}

#[cfg(feature = "live-admission-a8")]
pub(crate) fn prendre_surface() -> Option<Screen> {
    let mut sortie = None;
    surface(|slot| sortie = slot.take());
    sortie
}

#[cfg(feature = "dynabook-remise")]
pub(crate) fn refus_dynabook(motif: &'static [u8]) {
    surface(|slot| {
        if let Some(s) = slot {
            ligne(s, 0, b"DYNABOOK - BSP INATTENDU");
            ligne(s, 1, motif);
            ligne(s, 2, b"PE prive sans remise");
            ligne(s, 3, b"DMA et IRQ inconnus");
            ligne(s, 4, b"NVMe et maitres non verifies");
            ligne(s, 5, b"Exclusivite BAR non prouvee");
            ligne(s, 6, b"Repos MAC PHY inconnu");
            ligne(s, 7, b"ARRET - aucune prise I219");
        }
    });
}
