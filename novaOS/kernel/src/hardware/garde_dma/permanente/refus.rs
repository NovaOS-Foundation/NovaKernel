//! Détail des accès refusés par VT-d, pour l'écran et le journal d'essai.
//!
//! Une unité peut n'avoir qu'une place pour noter un refus : elle est relue et
//! vidée sans cesse, dès la première opération sur une unité. Un refus arrivé
//! place pleine ne laisse qu'un débordement, compté à part.
use super::*;
use alloc::{format, string::String};
use irq_carte::{Faute, Genre};

/// Refus distincts gardés : même unité, même carte, même cause, même genre.
const PLACES: usize = 32;
/// Dernières lignes montrées si un refus s'ajoute après l'écriture de la clé.
const SUITE: usize = 12;
/// Un refus sans fin ne doit pas retenir le processeur.
const TOURS: usize = 16;

/// Unité éventuelle et opération commencée la dernière.
type Moment = (Option<usize>, &'static str);
struct Note {
    unite: usize,
    f: Faute,
    derniere: u64,
    nombre: usize,
    cycles: u64,
    moment: Moment,
}
struct Journal {
    regs: Vec<Region>,
    notes: Vec<Note>,
    autres: usize,
    debordements: [usize; UNITES_MAX],
    debut: u64,
    moment: Moment,
    montres: (usize, usize),
}
static JOURNAL: Reserve<Journal> = Reserve::new(Journal {
    regs: Vec::new(),
    notes: Vec::new(),
    autres: 0,
    debordements: [0; UNITES_MAX],
    debut: 0,
    moment: (None, "avant la pose (reste du firmware possible)"),
    montres: (0, 0),
});
/// Pose en cours, sur le seul premier processeur.
static POSE: AtomicBool = AtomicBool::new(false);
/// Étape affichée par un fil qui ne tient aucun verrou de la garde.
static PENDANT: AtomicBool = AtomicBool::new(false);
/// Une unité n'a pas pu être relue : la liste peut être incomplète.
static ILLISIBLE: AtomicBool = AtomicBool::new(false);

impl Journal {
    fn total(&self) -> usize {
        self.notes.iter().map(|n| n.nombre).sum::<usize>() + self.autres
    }
    /// Refus notés et débordements : change dès que quelque chose est relevé.
    fn etat(&self) -> (usize, usize) {
        (self.total(), self.debordements.iter().sum())
    }
    fn noter(&mut self, unite: usize, bas: u64, haut: u64) {
        let f = irq_carte::decoder(bas, haut);
        let meme = |n: &&mut Note| n.unite == unite && (n.f.rid, n.f.cause, n.f.genre) == (f.rid, f.cause, f.genre);
        if let Some(n) = self.notes.iter_mut().find(meme) {
            n.nombre += 1;
            n.derniere = f.adresse;
            return;
        }
        // Places réservées avant la pose : jamais d'allocation ici.
        if self.notes.len() == self.notes.capacity().min(PLACES) {
            self.autres += 1;
            return;
        }
        let cycles = crate::hal::timer::counter().wrapping_sub(self.debut);
        self.notes.push(Note { unite, f, derniere: f.adresse, nombre: 1, cycles, moment: self.moment });
        log(format_args!(
            "GARDE DMA refus unite={unite} carte={:04x} cause={:02x} {:?} adresse={:x} moment={:?}",
            f.rid, f.cause, f.genre, f.adresse, self.moment
        ));
    }
    /// Toutes les unités, avant que la garde soit déclarée.
    fn relever_pose(&mut self, regs: &[Region]) {
        for unite in 0..regs.len().min(UNITES_MAX) {
            for _ in 0..TOURS {
                let avant = self.etat();
                let perdus = irq_carte::recolter_pose(&mut Unites(regs), unite, |r, o, haut| {
                    self.noter(unite, r.lire64(unite, o), haut)
                });
                self.debordements[unite] += usize::from(perdus);
                if self.etat() == avant {
                    break;
                }
            }
        }
    }
}

/// Juste avant la première écriture dans une unité.
pub(super) fn ouvrir(regs: &[Region]) {
    JOURNAL.avec(|j| {
        j.notes.reserve_exact(PLACES);
        j.regs = regs.to_vec();
        j.debut = crate::hal::timer::counter();
    });
    POSE.store(true, Ordering::Release);
}

/// Affichage d'une étape, avec relevé continu pendant sa pause.
pub(crate) fn pendant(f: impl FnOnce()) {
    PENDANT.store(true, Ordering::Release);
    f();
    PENDANT.store(false, Ordering::Release);
}

/// Arrêt du noyau : plus aucun relevé, et les premiers refus à montrer. Aucune
/// allocation ni attente ; rien si l'arrêt a interrompu ce journal lui-même.
pub(crate) fn arret(mut ligne: impl FnMut(core::fmt::Arguments<'_>)) {
    POSE.store(false, Ordering::Release);
    PENDANT.store(false, Ordering::Release);
    if JOURNAL.0.load(Ordering::Acquire) {
        return;
    }
    JOURNAL.avec(|j| for n in j.notes.iter().take(3) {
        ligne(format_args!("Refus {:04x} cause {:02x} {:?} {:x} x{}", n.f.rid, n.f.cause, n.f.genre, n.f.adresse, n.nombre));
    });
}

/// Nouvelle opération de la pose. Ce qui est relevé ici revient à la précédente.
pub(in crate::hardware::garde_dma) fn moment_pose(unite: usize, quoi: &'static str) {
    veiller_pose();
    if POSE.load(Ordering::Acquire) {
        JOURNAL.avec(|j| j.moment = (Some(unite), quoi));
    }
}

/// Relevé continu pendant les pauses d'affichage.
pub(crate) fn veiller_pause() {
    veiller_pose();
    if PENDANT.load(Ordering::Acquire) {
        veiller(None);
    }
}
fn veiller_pose() {
    if POSE.load(Ordering::Acquire) {
        JOURNAL.avec(|j| {
            let regs = core::mem::take(&mut j.regs);
            j.relever_pose(&regs);
            j.regs = regs;
        });
    }
}

/// La garde prend la suite. Rend le nombre de refus déjà lus.
pub(super) fn fin_pose() -> u64 {
    veiller_pose();
    POSE.store(false, Ordering::Release);
    JOURNAL.avec(|j| {
        j.moment = (None, "protection posee");
        j.total() as u64
    })
}

pub(super) fn noter(unite: usize, bas: u64, haut: u64) {
    JOURNAL.avec(|j| j.noter(unite, bas, haut));
}
pub(super) fn deborder(unite: usize) {
    JOURNAL.avec(|j| {
        if let Some(n) = j.debordements.get_mut(unite) {
            *n += 1;
        }
    });
}

/// Relève toutes les unités une fois la garde posée, puis nomme la suite. Sans
/// effet sans garde, ou interruptions masquées.
pub(crate) fn veiller(suite: Option<&'static str>) {
    if !crate::hal::interrupts::Guard::new().was_enabled() {
        return;
    }
    let _v = VERROU.lock();
    INSTALLEES.avec(|v| ETAT.avec(|e| {
        let Some(e) = e else { return };
        for (n, i) in v.iter().enumerate() {
            for _ in 0..TOURS {
                let avant = JOURNAL.avec(|j| j.etat());
                if e.recolter(i, n).is_none() {
                    ILLISIBLE.store(true, Ordering::Release);
                    break;
                }
                if JOURNAL.avec(|j| j.etat()) == avant {
                    break;
                }
            }
        }
    }));
    if let Some(m) = suite {
        JOURNAL.avec(|j| j.moment = (None, m));
    }
}

fn cause(c: u8) -> &'static str {
    match c {
        0x01 | 0x02 => "carte sans aucun droit",
        0x04 => "adresse hors limites",
        0x05 => "ecriture non accordee",
        0x06 => "lecture non accordee",
        0x21 | 0x22 => "interruption non accordee",
        0x25 => "interruption a l'ancien format",
        0x26 => "interruption au nom d'une autre carte",
        _ => "voir le code",
    }
}

fn composer(j: &Journal, hz_ms: u64, nom: &impl Fn(u16) -> String) -> Vec<String> {
    let mut v = Vec::new();
    if j.regs.is_empty() {
        v.push("Refus VT-d : non releves, protection absente".into());
    } else if ILLISIBLE.load(Ordering::Acquire) {
        v.push("Refus VT-d : releve incomplet, une unite ne repond plus comme prevu".into());
    } else if j.etat() == (0, 0) {
        v.push("Refus VT-d : aucun".into());
    }
    for (i, n) in j.notes.iter().enumerate() {
        let r = n.f.rid;
        let acces = match n.f.genre {
            Genre::Lecture => format!("lecture a {:x}", n.f.adresse),
            Genre::Ecriture => format!("ecriture a {:x}", n.f.adresse),
            Genre::Atomique => format!("acces atomique a {:x}", n.f.adresse),
            Genre::Page => format!("demande de page a {:x}", n.f.adresse),
            Genre::Interruption if n.f.cause == 0x25 => "interruption".into(),
            Genre::Interruption => format!("interruption, entree {:x}", n.f.adresse),
        };
        let suite = if n.derniere == n.f.adresse || n.f.cause == 0x25 { String::new() } else { format!(", derniere {:x}", n.derniere) };
        let unite = n.moment.0.map_or(String::new(), |u| format!("VT-d {u} "));
        v.push(format!("Refus {} : carte {:02x}:{:02x}.{} {} | VT-d {}", i + 1, r >> 8, r >> 3 & 31, r & 7, nom(r), n.unite));
        v.push(format!(
            "  {acces}{suite} | cause {:02x} {} | au moins {} fois | {} ms apres le debut de la pose, pendant : {unite}{}",
            n.f.cause, cause(n.f.cause), n.nombre, n.cycles / hz_ms, n.moment.1
        ));
    }
    if j.autres != 0 {
        v.push(format!("Refus non detailles, liste pleine : {}", j.autres));
    }
    for (u, n) in j.debordements.iter().enumerate().filter(|x| *x.1 != 0) {
        v.push(format!("VT-d {u} : au moins {n} refus sans detail, place deja prise"));
    }
    v
}

/// Tout le détail, pour l'écran et la clé.
pub(crate) fn lignes(nom: impl Fn(u16) -> String) -> Vec<String> {
    let hz_ms = (crate::hal::timer::counter_hz() / 1000).max(1);
    veiller(None);
    let _v = VERROU.lock();
    JOURNAL.avec(|j| {
        j.montres = j.etat();
        composer(j, hz_ms, &nom)
    })
}

/// Rien si aucun refus ne s'est ajouté depuis `lignes`.
pub(crate) fn nouvelles(nom: impl Fn(u16) -> String) -> Vec<String> {
    let hz_ms = (crate::hal::timer::counter_hz() / 1000).max(1);
    veiller(None);
    let _v = VERROU.lock();
    JOURNAL.avec(|j| {
        let mut v = Vec::new();
        if j.montres != j.etat() {
            let mut l = composer(j, hz_ms, &nom);
            let coupe = l.len().saturating_sub(SUITE);
            v.push(format!("Refus de plus depuis l'ecriture du journal, {} :", if coupe == 0 { "liste a jour" } else { "fin de la liste a jour" }));
            v.extend(l.drain(coupe..));
        }
        v
    })
}
