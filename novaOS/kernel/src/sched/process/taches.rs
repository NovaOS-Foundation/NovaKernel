// SPDX-License-Identifier: MIT
//! Tâches planifiées d'un PC : le service cron dit quand, le noyau dit pour qui.
//!
//! Les tables viennent du service des comptes, avec l'identité et les groupes du moment. Le
//! service cron, isolé, choisit les minutes. Pour chaque commande, le noyau vérifie encore le
//! compte, puis lance un nsh sans écran ni clavier, que le service de fichiers sert avec les
//! seuls droits de ce compte. Une tâche n'est jamais administratrice et n'ouvre rien de
//! surprotégé ; elle n'a la clé d'un dossier chiffré que si son propriétaire est connecté.
use super::*;
use crate::{
    abi::{BAD_ARGUMENT, CLOSED, DEBUG_MAX, DENIED, REFUSED, WOULD_BLOCK},
    hardware::usb::comptes as support,
    sched::sync::Mutex,
};
use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use comptes::{fil as comptes_fil, livrer, recevoir};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "../../../../user/novaauth/service-cron/fil.rs"]
mod fil;

const SERVICE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cron.elf"));
const NSH: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nsh.elf"));
/// Le service qui tombe est relancé après ces secondes : il relit les tables en vigueur.
const RELANCE: u64 = 30;
/// Commandes en attente par compte : au-delà, la nouvelle est refusée et notée.
const FILE_COMPTE: usize = 64;
const FILE_OCTETS: usize = 256 * 1024;
/// Sortie d'une tâche gardée pour le journal, et ajouts au journal qui attendent la clé.
const SORTIE_MAX: usize = 16 * 1024;
const JOURNAL_OCTETS: usize = 256 * 1024;
/// Secondes laissées à la tâche en cours quand la session se ferme.
const GRACE: u64 = 10;
/// Secondes au bout desquelles une tâche laisse sa place à celles des autres comptes qui
/// attendent : une commande sans fin ne bloque que son propriétaire.
const PARTAGE: u64 = 600;
/// Personne ne tape depuis ces secondes : l'invite sans compte peut laisser sa place.
const CALME: u64 = 2;
/// Secondes de retard à partir desquelles le journal donne l'échéance.
const RETARD: u64 = 60;

type Compte = [u8; 16];

struct Planning {
    ouverture: u64,
    numero: u64,
    comptes: Vec<Vec<u8>>,
    preparation: Vec<Vec<u8>>,
}
impl Planning {
    /// La clé d'où il vient est toujours ouverte.
    fn valable(&self) -> bool {
        self.numero != 0 && self.ouverture != 0 && self.ouverture == support::ouverture()
    }
    /// Identité du moment d'un compte qui a une table, et s'il est suspendu.
    fn identite(&self, compte: &Compte) -> Option<(&[u8], bool)> {
        self.comptes.iter().filter(|_| self.valable()).find_map(|b| {
            let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
            let identite = &b[fil::COMPTE_TETE..fil::COMPTE_TETE + n];
            (identite[8..24] == compte[..]).then_some((identite, b[4] != 0))
        })
    }
}
static PLANNING: Mutex<Planning> = Mutex::new(Planning { ouverture: 0, numero: 0, comptes: Vec::new(), preparation: Vec::new() });

struct Tache {
    compte: Compte,
    /// Secondes depuis 1970, sauf pour `@reboot`.
    echeance: Option<u64>,
    muette: bool,
    commande: Vec<u8>,
    entree: Vec<u8>,
    environnement: Vec<u8>,
}
impl Tache {
    fn lire(b: &[u8]) -> Option<Self> {
        let (tete, reste) = b.split_at_checked(fil::TETE)?;
        let nombre = |i: usize| u32::from_le_bytes(tete[i..i + 4].try_into().unwrap());
        let (commande, reste) = reste.split_at_checked(nombre(28) as usize)?;
        let (entree, environnement) = reste.split_at_checked(nombre(32) as usize)?;
        let signes = nombre(24);
        (environnement.len() == nombre(36) as usize && signes & !(fil::MUETTE | fil::AU_DEMARRAGE) == 0).then(|| Self {
            compte: tete[..16].try_into().unwrap(),
            echeance: (signes & fil::AU_DEMARRAGE == 0).then(|| u64::from_le_bytes(tete[16..24].try_into().unwrap())),
            muette: signes & fil::MUETTE != 0,
            commande: commande.to_vec(),
            entree: entree.to_vec(),
            environnement: environnement.to_vec(),
        })
    }
    fn octets(&self) -> usize {
        self.commande.len() + self.entree.len() + self.environnement.len()
    }
}
/// Commandes dues, dans l'ordre, et le dernier compte servi : aucun n'attend tous les autres.
struct Attente {
    file: VecDeque<Tache>,
    dernier: Compte,
}
static ATTENTE: Mutex<Attente> = Mutex::new(Attente { file: VecDeque::new(), dernier: [0; 16] });

/// Tâche en cours, vue par ses programmes et par le service de fichiers.
struct EnCours {
    compte: Compte,
    identite: Vec<u8>,
    description: Vec<u8>,
    entree: Vec<u8>,
    lus: usize,
    sortie: Vec<u8>,
    perdus: bool,
}
static EN_COURS: Mutex<Option<EnCours>> = Mutex::new(None);

/// Session dont les fichiers sont sur la clé.
#[derive(Clone, Copy)]
struct Session {
    client: Pid,
    fichiers: Pid,
    /// Compte connecté, zéro pour une session ouverte pour les tâches seules.
    compte: u128,
    ferme: bool,
    /// Une tâche est lancée ou va l'être.
    occupee: bool,
}
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

/// Ajouts au journal de chaque compte : sa personne attestée, puis du texte.
struct Journal {
    ajouts: VecDeque<Vec<u8>>,
    /// Le service de fichiers écrit le premier : il ne change plus.
    montre: bool,
    numero: u64,
}
static JOURNAL: Mutex<Journal> = Mutex::new(Journal { ajouts: VecDeque::new(), montre: false, numero: 0 });

static TITULAIRE: AtomicU64 = AtomicU64::new(0);
static CLE: AtomicU64 = AtomicU64::new(0);
static DEMARREE: AtomicBool = AtomicBool::new(false);
/// L'invite sans compte s'est retirée pour laisser passer des tâches.
static RETRAIT: AtomicBool = AtomicBool::new(false);
static DERNIERE_FRAPPE: AtomicU64 = AtomicU64::new(0);

fn heure() -> u64 {
    crate::arch::rtc::seconds().unwrap_or(0)
}

// --- Planning, donné par le service des comptes ---------------------------------------

pub(super) fn planifier(pid: Pid, detail: usize, adresse: u64) -> Result<u64, u64> {
    if detail == 0 {
        let mut p = PLANNING.lock();
        p.comptes = core::mem::take(&mut p.preparation);
        (p.ouverture, p.numero) = (adresse, p.numero + 1);
        return Ok(0);
    }
    if detail > fil::COMPTE_MAX {
        return Err(BAD_ARGUMENT);
    }
    let b = copie(pid, detail, adresse)?;
    let n = u32::from_le_bytes(b.get(..4).ok_or(BAD_ARGUMENT)?.try_into().unwrap()) as usize;
    let identite = b.get(fil::COMPTE_TETE..).and_then(|b| b.get(..n)).ok_or(BAD_ARGUMENT)?;
    if comptes::nom_atteste(identite).is_none_or(|nom| nom.is_empty()) || b[4..8] != [b[4] & 1, 0, 0, 0] {
        return Err(BAD_ARGUMENT);
    }
    let mut p = PLANNING.lock();
    p.preparation.try_reserve(1).map_err(|_| REFUSED)?;
    p.preparation.push(b);
    Ok(0)
}
fn copie(pid: Pid, n: usize, adresse: u64) -> Result<Vec<u8>, u64> {
    let mut b = Vec::new();
    b.try_reserve_exact(n).map_err(|_| REFUSED)?;
    b.resize(n, 0);
    recevoir(pid, adresse, &mut b)?;
    Ok(b)
}

// --- Service cron ----------------------------------------------------------------------

pub(crate) fn lancer() -> Result<(), &'static str> {
    spawn(superviser).and_then(|_| spawn(executer)).map(|_| ()).map_err(|_| "Service cron non lancé.")
}
fn superviser() {
    loop {
        let cle = crate::alea::u64() | 1;
        let mut config = [0u8; 16];
        for (mot, v) in config.chunks_exact_mut(8).zip([fil::MAGIE, cle]) {
            mot.copy_from_slice(&v.to_le_bytes());
        }
        let enfant = {
            let _garde = Guard::new();
            create_image(SERVICE, &config, None, None).inspect(|c| {
                CLE.store(cle, Ordering::Relaxed);
                TITULAIRE.store(c.0.number, Ordering::Release);
            })
        };
        match enfant {
            Ok(enfant) => {
                hal::log(format_args!("CRON service pid={}", enfant.0.number));
                let issue = enfant.join();
                TITULAIRE.store(0, Ordering::Release);
                hal::log(format_args!("CRON service fini : {issue:?}"));
            }
            Err(e) => hal::log(format_args!("CRON service non lance : {e:?}")),
        }
        sleep(RELANCE * u64::from(HZ));
    }
}
pub(super) fn titulaire(pid: u64, cle: u64) -> bool {
    pid != 0 && cle != 0 && TITULAIRE.load(Ordering::Acquire) == pid && CLE.load(Ordering::Relaxed) == cle
}
/// Appel du service cron sur son portail.
pub(super) fn appel(pid: Pid, demande: u64, adresse: u64) -> Result<u64, u64> {
    let detail = demande as u32 as usize;
    match ((demande >> 32) as u32, detail) {
        (fil::ATTENDRE, 1..=65) if adresse == 0 => {
            let fin = ticks() + detail as u64 * u64::from(HZ);
            while ticks() < fin {
                with(|s| threads::status(s))?;
                sleep((fin - ticks().min(fin)).clamp(1, u64::from(HZ)));
            }
            Ok(0)
        }
        (fil::VERSION, 0) if adresse == 0 => {
            let p = PLANNING.lock();
            Ok(if p.numero == 0 { 0 } else { p.numero * 2 + u64::from(p.valable()) })
        }
        (fil::COMPTE, rang) => {
            let p = PLANNING.lock();
            let b = p.comptes.get(rang).filter(|_| p.valable()).cloned().unwrap_or_default();
            drop(p);
            if !b.is_empty() {
                livrer(pid, adresse, &b)?;
            }
            Ok(b.len() as u64)
        }
        (fil::LANCER, n) if n <= fil::LANCEMENT_MAX => {
            let t = Tache::lire(&copie(pid, n, adresse)?).ok_or(BAD_ARGUMENT)?;
            admettre(t, pid.number);
            Ok(0)
        }
        (fil::DEMARRAGE, 0) if adresse == 0 => Ok((!DEMARREE.swap(true, Ordering::AcqRel)).into()),
        _ => Err(BAD_ARGUMENT),
    }
}

/// À l'échéance, sans attendre qu'une session puisse la lancer : un compte suspendu ou retiré
/// est refusé tout de suite.
fn admettre(t: Tache, cron: u64) {
    let Some(personne) = verifier(&t, cron) else { return };
    let mut a = ATTENTE.lock();
    let (n, octets) = a.file.iter().filter(|x| x.compte == t.compte).fold((0, 0), |(n, o), x| (n + 1, o + x.octets()));
    let place = n < FILE_COMPTE && octets + t.octets() <= FILE_OCTETS && a.file.try_reserve(1).is_ok();
    if place {
        a.file.push_back(t);
    }
    drop(a);
    if !place {
        noter(&personne, cron, &["FAILED to run (too many jobs are waiting)"]);
    }
}
/// Personne du compte s'il peut lancer une tâche maintenant. Sinon, le refus est noté.
fn verifier(t: &Tache, pid: u64) -> Option<Vec<u8>> {
    let (personne, suspendu) = {
        let p = PLANNING.lock();
        let (identite, suspendu) = p.identite(&t.compte)?;
        (identite[8..8 + comptes_fil::PERSONNE].to_vec(), suspendu)
    };
    if suspendu {
        noter(&personne, pid, &["FAILED to authorize user (account is suspended)", &format!("NOT RUN ({})", lisible(&t.commande))]);
        return None;
    }
    Some(personne)
}

// --- Exécution -------------------------------------------------------------------------

/// Une tâche de cette clé attend, ou un ajout au journal.
pub(super) fn a_faire() -> bool {
    valable() && (en_attente() || a_ecrire())
}
// Une garde à la fois : aucun ordre à respecter entre elles.
fn valable() -> bool {
    PLANNING.lock().valable()
}
fn en_attente() -> bool {
    !ATTENTE.lock().file.is_empty()
}
fn a_ecrire() -> bool {
    !JOURNAL.lock().ajouts.is_empty()
}
/// Personne à qui ouvrir une session réservée aux tâches. Sans clé ni droit d'administrateur,
/// elle ne sert qu'à monter le volume : chaque tâche y a sa propre identité.
pub(super) fn identite_de_veille() -> Option<Vec<u8>> {
    let file = ATTENTE.lock().file.front().map(|t| t.compte);
    let personne = match file.and_then(|c| PLANNING.lock().identite(&c).map(|(i, _)| i[8..8 + comptes_fil::PERSONNE].to_vec())) {
        Some(p) => p,
        None => JOURNAL.lock().ajouts.front()?[..comptes_fil::PERSONNE].to_vec(),
    };
    let mut b = alloc::vec![0; 8];
    b.extend(personne);
    Some(b)
}
/// La clé ne s'ouvre pas pour les tâches : ce qui attendait est perdu.
pub(super) fn abandonner() {
    ATTENTE.lock().file.clear();
    let mut j = JOURNAL.lock();
    j.ajouts.clear();
    j.montre = false;
}
/// À appeler hors de toute section critique, dès que les deux processus existent.
pub(super) fn session_ouverte(client: Pid, fichiers: Pid) {
    let (qui, veille) = session_pc::identite();
    if qui.is_empty() {
        return;
    }
    let compte = if veille { 0 } else { comptes::compte(&qui) };
    *SESSION.lock() = Some(Session { client, fichiers, compte, ferme: false, occupee: false });
    let numero = JOURNAL.lock().numero;
    signaler(fichiers, numero);
}
/// Dit au service de fichiers que le journal attend.
fn signaler(fichiers: Pid, numero: u64) {
    with(|s| {
        if s.processes.slots[fichiers.slot].as_ref().is_some_and(|p| p.pid == fichiers && p.space.is_some()) {
            ipc::service::config(s, fichiers, comptes_fil::C_JOURNAL, &[numero]);
        }
    });
}
/// N'en laisse plus commencer, attend la tâche en cours `grace` secondes, puis l'arrête.
fn fermer(grace: u64) {
    if let Some(s) = SESSION.lock().as_mut() {
        s.ferme = true;
    }
    let fin = ticks() + grace * u64::from(HZ);
    while SESSION.lock().is_some_and(|s| s.occupee) {
        if ticks() >= fin {
            arreter();
        }
        sleep(1);
    }
}
/// La session est finie, quelle qu'en soit la raison.
pub(super) fn session_finie() {
    fermer(0);
    *SESSION.lock() = None;
}
/// Arrête la tâche en cours et les programmes qu'elle a lancés.
fn arreter() {
    let _garde = Guard::new();
    with(|s| {
        for i in 0..MAX {
            if let Some(p) = s.processes.slots[i].as_ref().filter(|p| p.tache && p.outcome.is_none()) {
                let pid = p.pid;
                stop_process(s, pid, Outcome::Exit(143), hal::timer::counter());
            }
        }
    });
}

fn executer() {
    loop {
        let prete = tmp::ready_shell() && valable() && en_attente();
        let session = {
            let mut s = SESSION.lock();
            s.as_mut().filter(|s| prete && !s.ferme).map(|s| {
                s.occupee = true;
                *s
            })
        };
        let Some(session) = session else {
            sleep(u64::from(HZ) / 10);
            continue;
        };
        if let Some(t) = prendre() {
            passer(&session, t);
        }
        if let Some(s) = SESSION.lock().as_mut() {
            s.occupee = false;
        }
    }
}
/// La plus ancienne d'un autre compte que le dernier servi, sinon la plus ancienne.
fn prendre() -> Option<Tache> {
    let mut a = ATTENTE.lock();
    let i = a.file.iter().position(|t| t.compte != a.dernier).unwrap_or(0);
    let t = a.file.remove(i)?;
    a.dernier = t.compte;
    Some(t)
}

fn passer(session: &Session, t: Tache) {
    let cron = TITULAIRE.load(Ordering::Acquire);
    // Droits du moment, pas ceux de l'échéance : la tâche a pu attendre.
    let Some(personne) = verifier(&t, cron) else { return };
    let identite = PLANNING.lock().identite(&t.compte).map(|(i, _)| i.to_vec());
    let Some(mut identite) = identite else { return };
    identite[0] = 0;
    *EN_COURS.lock() = Some(EnCours {
        compte: t.compte,
        description: decrire(&identite, &t),
        identite,
        entree: t.entree,
        lus: 0,
        sortie: Vec::new(),
        perdus: false,
    });
    let commande = lisible(&t.commande);
    match demarrer(session) {
        Ok(enfant) => {
            let pid = enfant.0.number;
            let mut avant = Vec::new();
            let maintenant = heure();
            if let Some(e) = t.echeance.filter(|e| maintenant >= e + RETARD) {
                avant.push(format!("LATE (due {})", date(e)));
            }
            if !t.muette {
                avant.push(format!("CMD ({commande})"));
            }
            noter(&personne, pid, &avant.iter().map(String::as_str).collect::<Vec<_>>());
            let debut = ticks();
            let mut trop_longue = false;
            while enfant.try_result().is_none() {
                if !trop_longue && ticks() - debut >= PARTAGE * u64::from(HZ) && ATTENTE.lock().file.iter().any(|x| x.compte != t.compte) {
                    trop_longue = true;
                    arreter();
                }
                sleep(1);
            }
            let issue = enfant.join();
            // Rien de cette tâche ne reste après elle.
            arreter();
            while with(|s| s.processes.slots.iter().flatten().any(|p| p.tache)) {
                reap();
                sleep(1);
            }
            let fini = EN_COURS.lock().take();
            let mut apres = Vec::new();
            if let Some(c) = &fini {
                for ligne in c.sortie.split_inclusive(|&o| o == b'\n') {
                    let ligne: Vec<u8> = ligne.iter().copied().filter(|o| !matches!(o, b'\n' | b'\r')).collect();
                    apres.extend(ligne.chunks(1023).map(|l| format!("CMDOUT ({})", lisible(l))));
                    if ligne.is_empty() {
                        apres.push("CMDOUT ()".into());
                    }
                }
                if c.perdus {
                    apres.push("CMDOUT (... output truncated)".into());
                }
            }
            match issue {
                Outcome::Exit(0) => (),
                Outcome::Exit(crate::terminal::TASK_NO_HOME) => apres.push("ERROR chdir failed".into()),
                Outcome::Exit(143) if trop_longue => apres.push("STOPPED (other jobs are waiting)".into()),
                Outcome::Exit(143) => apres.push("STOPPED (session closed)".into()),
                Outcome::Exit(n) => apres.push(format!("STATUS ({n})")),
                Outcome::Fault(_) => apres.push("STATUS (crashed)".into()),
            }
            if !t.muette {
                apres.push(format!("CMDEND ({commande})"));
            }
            noter(&personne, pid, &apres.iter().map(String::as_str).collect::<Vec<_>>());
            hal::log(format_args!("TACHE pid={pid} fin {issue:?}"));
        }
        Err(e) => {
            *EN_COURS.lock() = None;
            hal::log(format_args!("TACHE non lancee : {e}"));
            noter(&personne, cron, &[&format!("FAILED to run ({commande})")]);
        }
    }
    // Les ports ne valent plus rien, et le service de fichiers oublie cette identité.
    annoncer(session, [0, 0]);
}

/// `TASK_BYTES` de l'ABI : qui, environnement, commande.
fn decrire(identite: &[u8], t: &Tache) -> Vec<u8> {
    let nom = |p: &[u8]| String::from_utf8_lossy(p[16..].split(|&o| o == 0).next().unwrap()).into_owned();
    let mut personnes = identite[8..].chunks_exact(comptes_fil::PERSONNE);
    let qui = format!("{}\t0\t{}\n", nom(personnes.next().unwrap()), personnes.map(nom).collect::<Vec<_>>().join(","));
    let mut b = Vec::new();
    for n in [qui.len(), t.environnement.len(), t.commande.len()] {
        b.extend((n as u32).to_le_bytes());
    }
    b.extend(qui.as_bytes());
    b.extend(&t.environnement);
    b.extend(&t.commande);
    b
}

fn annoncer(session: &Session, ports: [u64; 2]) {
    static NUMERO: AtomicU64 = AtomicU64::new(0);
    let numero = NUMERO.fetch_add(1, Ordering::AcqRel) + 1;
    with(|s| {
        let vivant = s.processes.slots[session.fichiers.slot].as_ref().is_some_and(|p| p.pid == session.fichiers && p.space.is_some());
        if vivant {
            ipc::service::config(s, session.fichiers, comptes_fil::C_TACHE + 1, &ports);
            ipc::service::config(s, session.fichiers, comptes_fil::C_TACHE, &[numero]);
        }
    });
}
fn demarrer(session: &Session) -> Result<Child, u64> {
    use crate::terminal::{ERROR, INPUT, LAUNCH, ON_SCHEDULE, OUTPUT, PC_SCREEN};
    reap();
    let space = heap::with_pages(|m| UserSpace::new(m, NSH, &[], None)).map_err(|_| crate::abi::NO_MEMORY)?;
    let _garde = Guard::new();
    let enfant = publish_image(space, None, iw::SYSTEM, None).map_err(|_| REFUSED)?;
    let pret = with(|s| {
        let ports = ipc::service::ouvrir_tache(s, enfant.0, session.fichiers)?;
        ipc::service::config(s, enfant.0, PC_SCREEN, &[ON_SCHEDULE]);
        let p = s.processes.get_mut(enfant.0);
        p.terminal = INPUT | OUTPUT | ERROR | LAUNCH;
        p.tache = true;
        tmp::new_lease(s, enfant.0)?;
        Ok(ports)
    });
    match pret {
        Ok(ports) => {
            annoncer(session, ports);
            Ok(enfant)
        }
        Err(e) => {
            ipc::retire_unpublished(enfant);
            Err(e)
        }
    }
}

// --- Ce que voit une tâche, et ce que demande une session -------------------------------

/// Terminal d'une tâche : son entrée vient de la table, sa sortie va au journal.
pub(super) fn console(pid: Pid, port: u64, adresse: u64, n: u64) -> Result<u64, u64> {
    use crate::terminal::*;
    if port & !0xff == STYLE {
        return ecrire(pid, adresse, n);
    }
    match u8::try_from(port).map_err(|_| BAD_ARGUMENT)? {
        OUTPUT | ERROR | DIRECTORY_COLOR => ecrire(pid, adresse, n),
        INPUT if adresse <= INPUT_IDLE && n == 0 => {
            let mut c = EN_COURS.lock();
            let c = c.as_mut().ok_or(CLOSED)?;
            let o = *c.entree.get(c.lus).ok_or(CLOSED)?;
            c.lus += 1;
            Ok(o.into())
        }
        SCREEN if n == 0 && matches!(adresse, FRESH_LINE | CLEAR_SCREEN | ERASE_EOL) => Ok(0),
        TASK if n == TASK_BYTES as u64 => {
            let b = EN_COURS.lock().as_ref().map(|c| c.description.clone()).filter(|b| b.len() <= TASK_BYTES).ok_or(CLOSED)?;
            livrer(pid, adresse, &b)?;
            Ok(b.len() as u64)
        }
        _ => Err(DENIED),
    }
}
fn ecrire(pid: Pid, adresse: u64, n: u64) -> Result<u64, u64> {
    let mut b = [0; DEBUG_MAX];
    let b = usize::try_from(n).ok().and_then(|n| b.get_mut(..n)).filter(|b| !b.is_empty()).ok_or(BAD_ARGUMENT)?;
    recevoir(pid, adresse, b)?;
    if let Some(c) = EN_COURS.lock().as_mut() {
        let place = (SORTIE_MAX - c.sortie.len()).min(b.len());
        c.sortie.extend_from_slice(&b[..place]);
        c.perdus |= place < b.len();
    }
    Ok(n)
}
/// Port TASK d'une session ordinaire.
pub(super) fn demander(pid: Pid, adresse: u64, n: u64) -> Result<u64, u64> {
    use crate::terminal::{TASK_FINISH, TASK_WATCH};
    // Le veilleur peut demander avant que son lanceur ait enregistré la session.
    let fin = ticks() + 5 * u64::from(HZ);
    let session = loop {
        let s = *SESSION.lock();
        match s {
            Some(s) if s.client == pid => break s,
            None if adresse == TASK_WATCH && ticks() < fin => sleep(1),
            _ => return Err(DENIED),
        }
        with(|s| threads::status(s))?;
    };
    match (adresse, n) {
        (TASK_FINISH, 0) => {
            fermer(GRACE);
            Ok(0)
        }
        (TASK_WATCH, 0) if session.compte == 0 => {
            loop {
                with(|s| threads::status(s))?;
                // Quelqu'un veut l'écran : une tâche sans fin ne lui ferme pas le PC.
                if crate::terminal_pc::attendue() {
                    fermer(GRACE);
                    return Ok(0);
                }
                if !SESSION.lock().is_some_and(|s| s.occupee) && (!en_attente() || !valable()) {
                    return Ok(0);
                }
                sleep(1);
            }
        }
        _ => Err(BAD_ARGUMENT),
    }
}
/// Une frappe vient d'être lue par la session.
pub(super) fn frappe() {
    DERNIERE_FRAPPE.store(ticks(), Ordering::Relaxed);
}
/// L'invite vide d'une session sans compte peut laisser passer les tâches qui attendent.
pub(super) fn interrompre() -> Result<(), u64> {
    let calme = ticks().saturating_sub(DERNIERE_FRAPPE.load(Ordering::Relaxed)) >= CALME * u64::from(HZ);
    if !calme || SESSION.lock().is_some() || !comptes::identite().is_empty() || !a_faire() {
        return Ok(());
    }
    RETRAIT.store(true, Ordering::Release);
    Err(WOULD_BLOCK)
}
pub(super) fn retrait() -> bool {
    RETRAIT.swap(false, Ordering::AcqRel)
}

// --- Service de fichiers ----------------------------------------------------------------

/// Identité de la tâche en cours, et si sa clé est celle de la session.
pub(super) fn donner(pid: Pid, adresse: u64) -> Result<u64, u64> {
    let (identite, compte) = EN_COURS.lock().as_ref().map(|c| (c.identite.clone(), c.compte)).ok_or(CLOSED)?;
    livrer(pid, adresse, &identite)?;
    let connecte = SESSION.lock().is_some_and(|s| s.compte == u128::from_le_bytes(compte));
    Ok(identite.len() as u64 | if connecte { comptes_fil::TACHE_CLE } else { 0 })
}
pub(super) fn donner_journal(pid: Pid, adresse: u64) -> Result<u64, u64> {
    let mut j = JOURNAL.lock();
    let Some(b) = j.ajouts.front().cloned() else { return Ok(0) };
    j.montre = true;
    drop(j);
    livrer(pid, adresse, &b)?;
    Ok(b.len() as u64)
}
pub(super) fn journal_ecrit() {
    let mut j = JOURNAL.lock();
    if core::mem::take(&mut j.montre) {
        j.ajouts.pop_front();
    }
}
/// Ajoute des lignes au journal d'un compte, datées de maintenant.
fn noter(personne: &[u8], pid: u64, lignes: &[&str]) {
    if lignes.is_empty() {
        return;
    }
    let nom = String::from_utf8_lossy(personne[16..].split(|&o| o == 0).next().unwrap()).into_owned();
    let quand = date(heure());
    let mut j = JOURNAL.lock();
    for ligne in lignes {
        let texte = format!("{quand} novaos CROND[{pid}]: ({nom}) {ligne}\n");
        let montre = j.montre;
        let n = j.ajouts.len();
        if let Some(b) = j.ajouts.back_mut().filter(|b| (n > 1 || !montre) && b[..comptes_fil::PERSONNE] == *personne)
            && b.len() + texte.len() <= comptes_fil::JOURNAL_MAX
        {
            b.extend(texte.as_bytes());
            continue;
        }
        if j.ajouts.iter().map(Vec::len).sum::<usize>() + texte.len() > JOURNAL_OCTETS {
            hal::log(format_args!("CRON journal plein, ajout perdu"));
            break;
        }
        let mut b = personne.to_vec();
        b.extend(texte.as_bytes());
        j.ajouts.push_back(b);
    }
    j.numero += 1;
    let numero = j.numero;
    drop(j);
    let session = *SESSION.lock();
    if let Some(s) = session {
        signaler(s.fichiers, numero);
    }
}

/// Texte d'une ligne de journal, sans rien qui puisse en imiter une autre. Une ligne tient
/// toujours dans un ajout.
fn lisible(b: &[u8]) -> String {
    let mut t: String = String::from_utf8_lossy(b).chars().map(|c| if c == '\t' || crate::terminal::printable(c) { c } else { '?' }).collect();
    if t.len() > 3000 {
        let mut n = 3000;
        while !t.is_char_boundary(n) {
            n -= 1;
        }
        t.truncate(n);
        t.push_str("...");
    }
    t
}
/// « Dec 27 19:00:01 », comme syslog.
fn date(secondes: u64) -> String {
    const MOIS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (jours, s) = (secondes / 86_400, secondes % 86_400);
    // Calendrier grégorien à partir du 1er mars de l'an 0.
    let z = jours + 719_468;
    let ere = z % 146_097;
    let an = (ere - ere / 1_460 + ere / 36_524 - ere / 146_096) / 365;
    let jour = ere - (365 * an + an / 4 - an / 100);
    let m = (5 * jour + 2) / 153;
    format!("{} {:2} {:02}:{:02}:{:02}", MOIS[(m as usize + 2) % 12], jour - (153 * m + 2) / 5 + 1, s / 3600, s / 60 % 60, s % 60)
}
