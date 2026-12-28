// SPDX-License-Identifier: MIT
//! Service des comptes : son processus, la saisie des mots de passe et le verrou
//! de session.
//!
//! Le noyau ne juge aucun mot de passe. Il garantit d'où vient une demande, qui
//! reçoit les frappes d'un secret, et que l'écran reste masqué tant que le
//! service n'a pas rendu la main.
use super::*;
use crate::{
    abi::{BAD_ADDRESS, BAD_ARGUMENT, CANCELLED, DENIED, REFUSED, REVOKED},
    hardware::usb::{self, comptes as support},
    sched::sync::Mutex,
};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "../../../../user/novaauth/service-comptes/fil.rs"]
pub(super) mod fil;
pub(crate) use fil::QR_MAX;

/// Écriture que le compilateur ne peut pas retirer.
pub(crate) fn effacer(octets: &mut [u8]) {
    // Sûreté : chaque référence est exclusive et valide.
    octets.iter_mut().for_each(|o| unsafe { core::ptr::write_volatile(o, 0) });
}

const SERVICE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/comptes.elf"));
/// Un service qui tombe est relancé. Il relit tout, et personne n'est connecté.
const RELANCES: usize = 3;
const _: () = assert!(fil::ECHANGE == crate::terminal::ACCOUNT_BYTES && fil::PAGE == 4096);
const _: () = assert!(support::EMPLACEMENT % fil::PAGE == 0);

/// Processus et clé du service en marche. Zéro : aucun.
static TITULAIRE: AtomicU64 = AtomicU64::new(0);
static CLE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq)]
enum Tour {
    Libre,
    Posee,
    Prise,
    Repondue,
    /// Le demandeur est parti : la réponse sera jetée.
    Abandonnee,
}
struct Echange {
    tour: Tour,
    n: usize,
    octets: [u8; fil::ECHANGE],
}
static ECHANGE: Mutex<Echange> = Mutex::new(Echange { tour: Tour::Libre, n: 0, octets: [0; fil::ECHANGE] });
/// La session nsh est finie, à dire au service avant toute autre demande.
static FIN: AtomicBool = AtomicBool::new(false);
/// Dernière ouverture de la clé annoncée au service.
static CLE_VUE: AtomicU64 = AtomicU64::new(0);
/// Le service attend une demande.
static REPOS: AtomicBool = AtomicBool::new(false);
/// Dernière frappe, en tics.
static ACTIVITE: AtomicU64 = AtomicU64::new(0);
/// Sans une frappe pendant ce temps, l'écran se verrouille.
const INACTIVITE: u64 = 15 * 60 * HZ as u64;

#[derive(Clone, Copy, PartialEq)]
enum Saisie {
    /// Rien à saisir pour le service.
    Repos,
    Ouverte,
    Validee,
    /// Clé de sécurité attendue, ou à toucher. Vrai si Entrée vaut une réponse.
    Cle(bool),
    Annulee,
    /// Secret remis, réponse attendue : les frappes sont perdues, pour qu'un mot
    /// de passe tapé trop tôt ne s'affiche pas dans nsh.
    Examen,
}
struct Garde {
    saisie: Saisie,
    question: String,
    /// La réponse n'est pas secrète : elle s'affiche.
    visible: bool,
    secret: [u8; fil::SECRET],
    n: usize,
    /// Adresse d'un secret à montrer en QR code. Vide : rien.
    qr: Vec<u8>,
    /// Remise du secret, en tics.
    remis: u64,
    /// Écran masqué. Seul le service le lève.
    verrou: bool,
    /// Le service n'a pas encore pris en charge ce verrou.
    a_traiter: bool,
    /// Les nouveaux appareils USB étaient déjà interdits avant le verrou.
    usb: bool,
    /// Compte connecté, vide sinon.
    nom: String,
    /// Le même, tel que le service l'atteste (`fil::IDENTITE`), pour le service de fichiers.
    identite: Vec<u8>,
    /// Clés de ses fichiers (`fil::CLES_OCTETS`), pour le même service.
    cles: [u8; fil::CLES_OCTETS],
    /// Branchement de la clé de sécurité qui tient la session. Zéro : aucune.
    cle: u64,
}
static GARDE: Mutex<Garde> = Mutex::new(Garde {
    saisie: Saisie::Repos, question: String::new(), visible: false, secret: [0; fil::SECRET], n: 0, qr: Vec::new(), remis: 0, verrou: false, a_traiter: false,
    usb: false, nom: String::new(), identite: Vec::new(), cles: [0; fil::CLES_OCTETS], cle: 0,
});

impl Garde {
    fn effacer(&mut self) {
        effacer(&mut self.secret);
        self.n = 0;
        // Une question peut porter un code de secours.
        let mut q = core::mem::take(&mut self.question).into_bytes();
        effacer(&mut q);
    }
    fn cacher_qr(&mut self) {
        effacer(&mut self.qr);
        self.qr.clear();
    }
    fn oublier(&mut self) {
        self.cacher_qr();
        self.nom.clear();
        self.identite.clear();
        self.cle = 0;
        effacer(&mut self.cles);
    }
}

// --- Processus --------------------------------------------------------------------

/// À lancer avant la session : dès lors, une demande de compte a un destinataire.
pub(crate) fn lancer() -> Result<(), &'static str> {
    spawn(superviser).map(|_| ()).map_err(|_| "Service des comptes non lancé.")
}
fn superviser() {
    for essai in 0..=RELANCES {
        let cle = crate::alea::u64() | 1;
        let mut config = [0u8; 16];
        for (mot, v) in config.chunks_exact_mut(8).zip([fil::MAGIE, cle]) {
            mot.copy_from_slice(&v.to_le_bytes());
        }
        // Le nouveau doit relire la clé si elle est déjà ouverte.
        CLE_VUE.store(0, Ordering::Release);
        // La garde empêche le service de tourner avant que la clé soit la sienne.
        let enfant = {
            let _garde = Guard::new();
            create_image(SERVICE, &config, None, None).inspect(|c| {
                CLE.store(cle, Ordering::Relaxed);
                TITULAIRE.store(c.0.number, Ordering::Release);
            })
        };
        let enfant = match enfant {
            Ok(enfant) => enfant,
            Err(e) => {
                hal::log(format_args!("COMPTES service non lance : {e:?}"));
                break;
            }
        };
        hal::log(format_args!("COMPTES service pid={} essai={essai}", enfant.0.number));
        let issue = enfant.join();
        TITULAIRE.store(0, Ordering::Release);
        {
            // Un écran verrouillé le reste : le service suivant redemandera le mot de passe.
            let mut g = GARDE.lock();
            g.saisie = Saisie::Repos;
            g.effacer();
            g.cacher_qr();
            g.a_traiter = g.verrou;
            if !g.verrou {
                g.oublier();
            }
        }
        effacer(&mut ECHANGE.lock().octets);
        accueil::service_perdu();
        hal::log(format_args!("COMPTES service fini : {issue:?}"));
    }
}

pub(super) fn en_marche() -> bool {
    TITULAIRE.load(Ordering::Acquire) != 0
}
/// Le service n'a plus rien à faire ni à écrire.
pub(super) fn au_repos() -> bool {
    !en_marche() || REPOS.load(Ordering::Acquire) && !FIN.load(Ordering::Acquire)
}
pub(super) fn titulaire(pid: u64, cle: u64) -> bool {
    pid != 0 && cle != 0 && TITULAIRE.load(Ordering::Acquire) == pid && CLE.load(Ordering::Relaxed) == cle
}

/// Nom porté par une identité bien formée, vide sans identité.
pub(super) fn nom_atteste(b: &[u8]) -> Option<String> {
    let Some((tete, personnes)) = b.split_at_checked(8) else { return b.is_empty().then(String::new) };
    if tete[0] > 1 || tete[2..] != [0; 6] || personnes.len() != (1 + usize::from(tete[1])) * fil::PERSONNE {
        return None;
    }
    let nom = &personnes[16..fil::PERSONNE];
    let n = nom.iter().position(|&o| o == 0).unwrap_or(nom.len());
    (n != 0).then_some(())?;
    core::str::from_utf8(&nom[..n]).ok().map(String::from)
}
/// Identité attestée du compte connecté, vide sinon.
pub(super) fn identite() -> Vec<u8> {
    GARDE.lock().identite.clone()
}
/// Identifiant porté par une identité, zéro sans compte.
pub(super) fn compte(identite: &[u8]) -> u128 {
    identite.get(8..24).map_or(0, |b| u128::from_le_bytes(b.try_into().unwrap()))
}
/// Compte pour lequel la session en cours a été ouverte. Zéro : aucun.
static OUVERTE_POUR: Mutex<u128> = Mutex::new(0);
pub(super) fn debut_de_session(identite: &[u8]) {
    *OUVERTE_POUR.lock() = compte(identite);
}

// --- Service de fichiers --------------------------------------------------------------

/// Demande d'accès à une donnée surprotégée, et son accord. Le service de fichiers dit de
/// quoi il s'agit, le service des comptes demande le mot de passe : la session nsh ne
/// voit passer ni la clé, ni le mot de passe, et ne choisit pas le chemin affiché.
struct Coffre {
    demande: Vec<u8>,
    /// Le service des comptes a lu cette demande-ci, pour la montrer.
    lue: bool,
    accord: Option<[u8; fil::ACCORD]>,
    durables: [Durable; DURABLES],
}
/// Accord qui évite de redemander, à un seul programme et pour une seule racine.
#[derive(Clone, Copy)]
struct Durable {
    programme: u8,
    accord: [u8; fil::ACCORD],
    /// Millisecondes depuis le démarrage. Zéro : place libre.
    fin: u64,
}
const DURABLES: usize = 8;
impl Durable {
    const VIDE: Self = Self { programme: 0, accord: [0; fil::ACCORD], fin: 0 };
    fn vider(&mut self) {
        effacer(&mut self.accord);
        self.fin = 0;
    }
}
static COFFRE: Mutex<Coffre> = Mutex::new(Coffre { demande: Vec::new(), lue: false, accord: None, durables: [Durable::VIDE; DURABLES] });
static FICHIERS: AtomicU64 = AtomicU64::new(0);
static FICHIERS_CLE: AtomicU64 = AtomicU64::new(0);
/// Fermetures : le service de fichiers oublie alors ses clés de données surprotégées.
static VERROUS: AtomicU64 = AtomicU64::new(0);
/// Un seul lancement du programme accordé : `ARME | rang` avant, son processus pendant.
static BAIL: AtomicU64 = AtomicU64::new(0);
const ARME: u64 = 1 << 63;

fn maintenant() -> u64 {
    ticks() * 1000 / u64::from(HZ)
}
fn finir_bail() {
    if BAIL.swap(0, Ordering::AcqRel) != 0 {
        VERROUS.fetch_add(1, Ordering::AcqRel);
    }
}
/// La session a créé un processus, qui n'a pas encore tourné. Tout autre que le programme
/// accordé, ou un second, met fin à l'accord.
pub(super) fn lance(rang: u64, pid: u64, fichiers: bool) {
    if fichiers && BAIL.compare_exchange(ARME | rang, pid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        return;
    }
    finir_bail();
}
/// Le programme accordé est fini, qu'on l'ait attendu ou non.
fn suivre_bail() {
    let pid = BAIL.load(Ordering::Acquire);
    if pid != 0 && pid & ARME == 0 && !with(|s| s.processes.slots.iter().flatten().any(|p| p.pid.number == pid && p.outcome.is_none())) {
        finir_bail();
    }
}

impl Coffre {
    fn vider(&mut self) {
        self.demande.clear();
        self.lue = false;
        if let Some(a) = &mut self.accord {
            effacer(a);
        }
        self.accord = None;
    }
    fn tout_vider(&mut self) {
        self.vider();
        self.durables.iter_mut().for_each(Durable::vider);
    }
    fn perimer(&mut self) {
        let t = maintenant();
        self.durables.iter_mut().filter(|d| d.fin != 0 && d.fin <= t).for_each(Durable::vider);
    }
}
/// Clés du compte que porte `identite`, et la clé de portail du service qui les reçoit.
/// `None` : le compte n'a pas donné ses clés, ses fichiers restent fermés.
pub(super) fn ouvrir_fichiers(identite: &[u8]) -> Option<[u64; 6]> {
    let g = GARDE.lock();
    if identite.is_empty() || identite.get(8..24) != Some(&g.cles[..16]) || g.identite != identite {
        return None;
    }
    let mut mots = [0; 6];
    mots.iter_mut().zip(g.cles[16..].chunks_exact(8)).for_each(|(m, o)| *m = u64::from_le_bytes(o.try_into().unwrap()));
    drop(g);
    mots[5] = ouvrir_portail();
    Some(mots)
}
/// Mêmes mots pour une session ouverte pour les seules tâches : aucune clé.
pub(super) fn ouvrir_veille() -> [u64; 6] {
    [0, 0, 0, 0, fil::VEILLE, ouvrir_portail()]
}
fn ouvrir_portail() -> u64 {
    let cle = crate::alea::u64() | 1;
    COFFRE.lock().tout_vider();
    FICHIERS_CLE.store(cle, Ordering::Relaxed);
    cle
}
pub(super) const C_FICHIERS: usize = fil::C_FICHIERS;
pub(super) fn servir_fichiers(pid: u64) {
    FICHIERS.store(pid, Ordering::Release);
}
/// La session est finie : plus de service de fichiers, plus d'accord.
pub(super) fn fermer_fichiers() {
    FICHIERS.store(0, Ordering::Release);
    finir_bail();
    COFFRE.lock().tout_vider();
}
pub(super) fn fichiers(pid: u64, cle: u64) -> bool {
    pid != 0 && cle != 0 && FICHIERS.load(Ordering::Acquire) == pid && FICHIERS_CLE.load(Ordering::Relaxed) == cle
}
/// Appel du service de fichiers sur son portail.
pub(super) fn appel_fichiers(pid: Pid, demande: u64, adresse: u64) -> Result<u64, u64> {
    match ((demande >> 32) as u32, demande as u32 as usize) {
        (fil::F_DEMANDER, n) if n > fil::DEMANDE_TETE && n <= fil::DEMANDE_MAX => {
            let mut b = Vec::new();
            b.try_reserve_exact(n).map_err(|_| REFUSED)?;
            b.resize(n, 0);
            recevoir(pid, adresse, &mut b)?;
            if !(fil::A_PROTEGER..=fil::A_PARTAGER).contains(&b[0]) || b[0] != fil::A_OUVRIR && b[1] != 0 || b[2..8] != [0; 6] {
                return Err(BAD_ARGUMENT);
            }
            // Un même lancement peut ouvrir plusieurs objets.
            if b[0] != fil::A_OUVRIR || BAIL.load(Ordering::Acquire) != ARME | u64::from(b[1]) {
                finir_bail();
            }
            let mut c = COFFRE.lock();
            c.vider();
            c.perimer();
            if b[0] == fil::A_OUVRIR {
                c.accord = c.durables.iter().find(|d| d.fin != 0 && d.programme == b[1] && d.accord[..8] == b[8..16]).map(|d| d.accord);
            }
            c.demande = b;
            Ok(c.accord.is_some().into())
        }
        (fil::F_PRENDRE, 0) => {
            let mut c = COFFRE.lock();
            let mut a = c.accord.ok_or(DENIED)?;
            if c.demande[0] == fil::A_OUVRIR {
                BAIL.store(ARME | u64::from(c.demande[1]), Ordering::Release);
            }
            c.vider();
            drop(c);
            let r = livrer(pid, adresse, &a);
            effacer(&mut a);
            r.map(|()| 0)
        }
        (fil::F_VERROUS, 0) if adresse == 0 => {
            suivre_bail();
            COFFRE.lock().perimer();
            Ok(VERROUS.load(Ordering::Acquire))
        }
        (fil::F_TACHE, 0) => taches::donner(pid, adresse),
        (fil::F_JOURNAL, 0) => taches::donner_journal(pid, adresse),
        (fil::F_ECRIT, 0) if adresse == 0 => {
            taches::journal_ecrit();
            Ok(0)
        }
        _ => Err(BAD_ARGUMENT),
    }
}

pub(super) fn recevoir(pid: Pid, adresse: u64, b: &mut [u8]) -> Result<(), u64> {
    let lu = with(|s| {
        let espace = s.processes.get(pid).space.as_ref().unwrap();
        heap::with_pages(|m| Ok(espace.copy_from_user(m, adresse, b))).unwrap()
    });
    if lu { Ok(()) } else { Err(BAD_ADDRESS) }
}
pub(super) fn livrer(pid: Pid, adresse: u64, b: &[u8]) -> Result<(), u64> {
    let ecrit = with(|s| {
        let espace = s.processes.get(pid).space.as_ref().unwrap();
        heap::with_pages(|m| Ok(espace.copy_to_user(m, adresse, b))).unwrap()
    });
    if ecrit { Ok(()) } else { Err(BAD_ADDRESS) }
}

/// Appel du service sur son portail.
pub(super) fn appel(pid: Pid, demande: u64, adresse: u64) -> Result<u64, u64> {
    let (op, detail) = ((demande >> 32) as u32, demande as u32 as usize);
    let page = || detail.checked_mul(fil::PAGE).ok_or(BAD_ARGUMENT);
    match op {
        fil::ATTENDRE => attendre(pid, adresse),
        fil::REPONDRE if detail != 0 && detail <= fil::ECHANGE => {
            let mut b = [0; fil::ECHANGE];
            recevoir(pid, adresse, &mut b[..detail])?;
            let mut e = ECHANGE.lock();
            e.tour = match e.tour {
                Tour::Prise => {
                    e.octets = b;
                    e.n = detail;
                    Tour::Repondue
                }
                Tour::Abandonnee => Tour::Libre,
                _ => return Err(BAD_ARGUMENT),
            };
            drop(e);
            reposer();
            Ok(0)
        }
        fil::SAISIR => {
            let n = detail & !(fil::VISIBLE as usize);
            if n == 0 || n > fil::QUESTION_MAX {
                return Err(BAD_ARGUMENT);
            }
            saisir(pid, adresse, n, n != detail)
        }
        fil::CLES if detail == fil::CLES_OCTETS => {
            let mut b = [0; fil::CLES_OCTETS];
            recevoir(pid, adresse, &mut b)?;
            let mut g = GARDE.lock();
            // Écran masqué : seul le compte à prouver peut redonner ses clés.
            let admis = !g.verrou || g.identite.get(8..24) == Some(&b[..16]);
            if admis {
                g.cles = b;
            }
            effacer(&mut b);
            if admis { Ok(0) } else { Err(REFUSED) }
        }
        fil::DEMANDE if detail == 0 => {
            let mut c = COFFRE.lock();
            let demande = c.demande.clone();
            c.lue = !demande.is_empty();
            drop(c);
            livrer(pid, adresse, &demande)?;
            Ok(demande.len() as u64)
        }
        fil::ACCORDER if detail == fil::ACCORD_DUREE => {
            let mut b = [0; fil::ACCORD_DUREE];
            recevoir(pid, adresse, &mut b)?;
            let mut c = COFFRE.lock();
            // Une autre demande posée pendant la saisie n'a pas été montrée.
            let admis = c.lue && c.demande.get(8..16) == Some(&b[..8]);
            let duree = u64::from_le_bytes(b[fil::ACCORD..].try_into().unwrap());
            let admis = admis && duree <= fil::DUREE_MAX;
            if admis {
                let mut accord = b[..fil::ACCORD].try_into().unwrap();
                c.accord = Some(accord);
                if duree != 0 && c.demande[0] == fil::A_OUVRIR {
                    // Le plus proche de sa fin laisse sa place.
                    let programme = c.demande[1];
                    let d = c.durables.iter_mut().min_by_key(|d| d.fin).unwrap();
                    d.vider();
                    *d = Durable { programme, accord, fin: maintenant() + duree * 60_000 };
                }
                effacer(&mut accord);
            }
            effacer(&mut b);
            if admis { Ok(0) } else { Err(REFUSED) }
        }
        fil::VERROU if adresse == 0 && detail <= 1 => {
            if detail == 1 {
                return if verrouiller() { Ok(0) } else { Err(REFUSED) };
            }
            let mut g = GARDE.lock();
            // Un nouveau verrou demandé entre-temps doit d'abord être traité.
            if !g.verrou || g.a_traiter {
                return Err(REFUSED);
            }
            g.verrou = false;
            g.saisie = Saisie::Repos;
            let usb_avant = g.usb;
            drop(g);
            usb::verrouiller(usb_avant);
            hal::log(format_args!("COMPTES session deverrouillee"));
            Ok(0)
        }
        fil::SESSION if detail == 0 || detail >= fil::IDENTITE && detail <= fil::PAGE => {
            let mut b = Vec::new();
            b.try_reserve_exact(detail).map_err(|_| REFUSED)?;
            b.resize(detail, 0);
            recevoir(pid, adresse, &mut b)?;
            let nom = nom_atteste(&b).ok_or(BAD_ARGUMENT)?;
            let mut g = GARDE.lock();
            // Le nom à prouver ne change pas pendant que l'écran est masqué.
            if g.verrou && nom != g.nom {
                return Err(REFUSED);
            }
            if b.is_empty() || g.cles[..16] != b[8..24] {
                // Les clés d'un compte ne survivent pas à son départ.
                g.oublier();
            }
            (g.nom, g.identite) = (nom, b);
            Ok(0)
        }
        fil::OUVERTURE => Ok(support::ouverture()),
        fil::LIRE => {
            let mut b = [0; fil::PAGE];
            if !support::copier(page()?, &mut b) {
                return Err(BAD_ARGUMENT);
            }
            livrer(pid, adresse, &b)?;
            Ok(0)
        }
        fil::POSER => {
            let mut b = [0; fil::PAGE];
            recevoir(pid, adresse, &mut b)?;
            if support::preparer(page()?, &b) { Ok(0) } else { Err(BAD_ARGUMENT) }
        }
        fil::PUBLIER => if support::publier(detail) { Ok(0) } else { Err(REFUSED) },
        fil::CLE_ATTENDRE => {
            let n = detail & !(fil::VISIBLE as usize);
            if n == 0 || n > fil::QUESTION_MAX {
                return Err(BAD_ARGUMENT);
            }
            attendre_cle(pid, adresse, n, n != detail)
        }
        fil::CLE_ECHANGER => {
            let (question, demande) = (detail & 0xff, detail >> 8);
            if question == 0 || question > fil::QUESTION_MAX || demande == 0 || demande > usb::fil::CLE_DEMANDE_MAX {
                return Err(BAD_ARGUMENT);
            }
            echanger_cle(pid, adresse, question, demande)
        }
        fil::CLE_TENIR if detail == 0 => {
            // Suivi par `surveiller_cle` : une clé déjà partie verrouille aussitôt.
            GARDE.lock().cle = adresse;
            Ok(0)
        }
        fil::QR if detail <= fil::QR_MAX => {
            let mut b = [0; fil::QR_MAX];
            if detail != 0 {
                recevoir(pid, adresse, &mut b[..detail])?;
            }
            let mut g = GARDE.lock();
            g.cacher_qr();
            // Écran masqué : rien d'un compte ne s'affiche.
            if !g.verrou {
                g.qr.extend_from_slice(&b[..detail]);
            }
            effacer(&mut b);
            Ok(0)
        }
        fil::USB if adresse == 0 && detail <= 1 => {
            usb::bloquer(detail == 1);
            Ok(0)
        }
        fil::ACCUEIL if detail & 0xff <= fil::S_ILLISIBLE as usize && detail >> 8 <= fil::ACCUEIL_MAX => {
            let mut b = [0; fil::ACCUEIL_MAX];
            let n = detail >> 8;
            if n != 0 {
                recevoir(pid, adresse, &mut b[..n])?;
            }
            let message = question(&b[..n])?;
            reposer();
            accueil::repondre(detail as u32 & 0xff, CLE_VUE.load(Ordering::Acquire), &message);
            Ok(0)
        }
        fil::HEURE => Ok(maintenant()),
        fil::PLANIFIER => taches::planifier(pid, detail, adresse),
        _ => Err(BAD_ARGUMENT),
    }
}

fn attendre(pid: Pid, adresse: u64) -> Result<u64, u64> {
    let rendre = |origine: u32, n: usize| Ok(u64::from(origine) << 32 | n as u64);
    loop {
        REPOS.store(false, Ordering::Release);
        with(|s| threads::status(s))?;
        // La fin d'une session passe avant la demande de la suivante.
        if FIN.swap(false, Ordering::AcqRel) {
            return rendre(fil::DE_FIN, 0);
        }
        let nom = {
            let mut g = GARDE.lock();
            core::mem::take(&mut g.a_traiter).then(|| g.nom.clone())
        };
        if let Some(nom) = nom {
            livrer(pid, adresse, nom.as_bytes())?;
            return rendre(fil::DE_VERROU, nom.len());
        }
        let demande = {
            let mut e = ECHANGE.lock();
            match e.tour {
                Tour::Posee => {
                    e.tour = Tour::Prise;
                    Some((e.octets, e.n))
                }
                // Aucune réponse n'est venue pour celle-ci : le service est neuf.
                Tour::Abandonnee => {
                    e.tour = Tour::Libre;
                    None
                }
                _ => None,
            }
        };
        if let Some((octets, n)) = demande {
            livrer(pid, adresse, &octets[..n])?;
            return rendre(fil::DE_SESSION, n);
        }
        // Les tâches planifiées n'attendent personne : la clé ouverte, le service donne leurs
        // tables sans qu'on lui demande rien.
        let ouverture = support::ouverture();
        if ouverture != 0 && CLE_VUE.swap(ouverture, Ordering::AcqRel) != ouverture {
            return rendre(fil::DE_CLE, 0);
        }
        if let Some(nom) = accueil::prendre_nom() {
            livrer(pid, adresse, nom.as_bytes())?;
            return rendre(fil::DE_CONNEXION, nom.len());
        }
        REPOS.store(true, Ordering::Release);
        sleep(1)
    }
}

fn question(b: &[u8]) -> Result<String, u64> {
    core::str::from_utf8(b).ok().filter(|q| !q.contains(|c: char| !crate::terminal::printable(c))).map(String::from).ok_or(BAD_ARGUMENT)
}
/// Montre une question à laquelle répond une clé de sécurité.
fn montrer_cle(question: String, entree: bool) -> Result<(), u64> {
    let mut g = GARDE.lock();
    if g.a_traiter {
        return Err(CANCELLED);
    }
    g.effacer();
    g.question = question;
    g.saisie = Saisie::Cle(entree);
    Ok(())
}
/// Vrai tant que la question posée à la clé vaut encore.
fn cle_attendue() -> bool {
    let fini = with(|s| threads::status(s)).is_err();
    let orphelin = ECHANGE.lock().tour == Tour::Abandonnee;
    let g = GARDE.lock();
    matches!(g.saisie, Saisie::Cle(_)) && !fini && (g.verrou || !orphelin)
}
/// La question est finie, le service a la main. Rend l'état où elle s'est arrêtée.
fn finir_cle() -> Saisie {
    let mut g = GARDE.lock();
    g.effacer();
    g.remis = ticks();
    core::mem::replace(&mut g.saisie, Saisie::Examen)
}
/// Attend une clé branchée, autre que celle du tampon. Rend son branchement, ou zéro pour
/// Entrée. Écran masqué, c'est le seul moment où un appareil nouveau est regardé.
fn attendre_cle(pid: Pid, adresse: u64, n: usize, entree: bool) -> Result<u64, u64> {
    let mut b = [0; 8 + fil::QUESTION_MAX];
    recevoir(pid, adresse, &mut b[..8 + n])?;
    let sauf = u64::from_le_bytes(b[..8].try_into().unwrap());
    montrer_cle(question(&b[8..8 + n])?, entree)?;
    // Une clé déjà servie n'a pas à être cherchée : les ports écartés restent en paix.
    let k = usb::cle::presente();
    if k == 0 || k == sauf {
        usb::cle::chercher(true);
    }
    let trouvee = loop {
        if !cle_attendue() {
            break 0;
        }
        let k = usb::cle::presente();
        if k != 0 && k != sauf {
            break k;
        }
        sleep(1)
    };
    usb::cle::chercher(false);
    match finir_cle() {
        Saisie::Cle(_) if trouvee != 0 => Ok(trouvee),
        Saisie::Validee => Ok(0),
        _ => {
            GARDE.lock().saisie = Saisie::Repos;
            Err(CANCELLED)
        }
    }
}
fn echanger_cle(pid: Pid, adresse: u64, n: usize, demande: usize) -> Result<u64, u64> {
    let mut b = Vec::new();
    b.try_reserve_exact(8 + n + demande).map_err(|_| REFUSED)?;
    b.resize(8 + n + demande, 0);
    recevoir(pid, adresse, &mut b)?;
    let branchement = u64::from_le_bytes(b[..8].try_into().unwrap());
    montrer_cle(question(&b[8..8 + n])?, false)?;
    let r = usb::cle::echanger(branchement, &b[8 + n..], cle_attendue);
    match (finir_cle(), r) {
        (Saisie::Cle(_), Some(mut r)) => {
            // Issue d'une commande CTAP2, sans secret. Celles d'une carte commencent par zéro.
            if b[8 + n] != 0 && r[0] != 0 {
                hal::log(format_args!("COMPTES cle de securite commande={:02x} erreur={:02x}", b[8 + n], r[0]));
            }
            let ecrit = livrer(pid, adresse, &r);
            effacer(&mut r);
            ecrit.map(|()| r.len() as u64)
        }
        (Saisie::Cle(_), None) => Err(REFUSED),
        _ => {
            GARDE.lock().saisie = Saisie::Repos;
            Err(CANCELLED)
        }
    }
}

fn saisir(pid: Pid, adresse: u64, n: usize, visible: bool) -> Result<u64, u64> {
    let mut b = [0; fil::SECRET];
    // Contrôlé avant la saisie : le secret doit pouvoir être remis ensuite.
    recevoir(pid, adresse, &mut b)?;
    let question = question(&b[..n])?;
    {
        let mut g = GARDE.lock();
        // Un verrou posé entre-temps passe avant toute autre question.
        if g.a_traiter {
            return Err(CANCELLED);
        }
        g.effacer();
        (g.question, g.visible) = (question, visible);
        g.saisie = Saisie::Ouverte;
        effacer(&mut b);
    }
    loop {
        let fini = with(|s| threads::status(s)).is_err();
        // Le demandeur est parti : sa question n'a plus de sens.
        let orphelin = ECHANGE.lock().tour == Tour::Abandonnee;
        let mut g = GARDE.lock();
        if g.saisie == Saisie::Validee {
            let n = g.n;
            b = g.secret;
            g.effacer();
            (g.saisie, g.remis) = (Saisie::Examen, ticks());
            drop(g);
            let r = livrer(pid, adresse, &b);
            effacer(&mut b);
            return r.map(|()| n as u64);
        }
        if g.saisie != Saisie::Ouverte || fini || orphelin && !g.verrou {
            g.effacer();
            g.saisie = Saisie::Repos;
            return Err(CANCELLED);
        }
        drop(g);
        sleep(1)
    }
}

// --- Session nsh --------------------------------------------------------------------

/// Demande de la session, remplacée par la réponse du service. `syscall.rs` a vérifié
/// que l'appelant possède la session interactive.
pub(super) fn demander(pid: Pid, adresse: u64, n: u64) -> Result<u64, u64> {
    let n = usize::try_from(n).ok().filter(|n| (1..=fil::ECHANGE).contains(n)).ok_or(BAD_ARGUMENT)?;
    // Une session ouverte pour les seules tâches ne parle jamais au nom de qui se connecte
    // pendant ce temps.
    if accueil::ouvert() {
        let mut b = [0; crate::terminal::accounts::HEADER];
        b[0] = crate::terminal::accounts::NOBODY;
        livrer(pid, adresse, &b)?;
        return Ok(b.len() as u64);
    }
    // Les fichiers d'un compte sont ouverts : une fois ce compte parti, seule une nouvelle
    // session peut en connecter un autre.
    let pour = *OUVERTE_POUR.lock();
    if pour != 0 && compte(&GARDE.lock().identite) != pour {
        return Err(REVOKED);
    }
    let mut b = [0; fil::ECHANGE];
    recevoir(pid, adresse, &mut b[..n])?;
    let service = TITULAIRE.load(Ordering::Acquire);
    loop {
        with(|s| threads::status(s))?;
        if service == 0 || TITULAIRE.load(Ordering::Acquire) != service {
            return Err(REVOKED);
        }
        let mut e = ECHANGE.lock();
        if e.tour == Tour::Libre {
            (e.tour, e.n) = (Tour::Posee, n);
            e.octets.copy_from_slice(&b);
            break;
        }
        drop(e);
        sleep(1)
    }
    loop {
        let parti = with(|s| threads::status(s)).is_err();
        let mut e = ECHANGE.lock();
        match e.tour {
            Tour::Repondue => {
                b.copy_from_slice(&e.octets);
                e.tour = Tour::Libre;
                let n = e.n;
                drop(e);
                livrer(pid, adresse, &b[..n])?;
                return Ok(n as u64);
            }
            // Un autre service ne répondra pas à ce que celui-ci avait pris.
            tour if parti || TITULAIRE.load(Ordering::Acquire) != service => {
                let en_cours = tour == Tour::Prise && TITULAIRE.load(Ordering::Acquire) == service;
                e.tour = if en_cours { Tour::Abandonnee } else { Tour::Libre };
                return Err(if parti { CANCELLED } else { REVOKED });
            }
            _ => {}
        }
        drop(e);
        sleep(1)
    }
}
/// La session est finie : le compte ne sert pas à la suivante.
pub(super) fn fin_de_session() {
    let mut g = GARDE.lock();
    // Un écran masqué garde le nom à prouver.
    if !g.verrou {
        g.oublier();
    }
    drop(g);
    FIN.store(true, Ordering::Release);
}

// --- Clavier et écran ---------------------------------------------------------------

/// Masque l'écran si quelqu'un est connecté. Prend effet avant tout avis du service.
pub(crate) fn verrouiller() -> bool {
    let mut g = GARDE.lock();
    if g.nom.is_empty() {
        return false;
    }
    if g.verrou {
        return true;
    }
    (g.verrou, g.a_traiter, g.usb) = (true, true, usb::verrouillee());
    // Ce qui est surprotégé se referme avec l'écran. Sous la garde du coffre : une clé prise
    // juste avant est refermée, et il n'y en a plus à prendre juste après.
    let mut c = COFFRE.lock();
    BAIL.store(0, Ordering::Release);
    VERROUS.fetch_add(1, Ordering::AcqRel);
    c.tout_vider();
    drop(c);
    // Une saisie en cours est abandonnée : son secret n'est remis à personne.
    g.effacer();
    g.cacher_qr();
    if matches!(g.saisie, Saisie::Ouverte | Saisie::Validee | Saisie::Cle(_)) {
        g.saisie = Saisie::Annulee;
    }
    drop(g);
    usb::verrouiller(true);
    hal::log(format_args!("COMPTES session verrouillee"));
    true
}
/// La clé de sécurité qui tient la session vient de partir : l'écran se masque. À appeler
/// souvent.
pub(crate) fn surveiller_cle() {
    let partie = {
        let g = GARDE.lock();
        g.cle != 0 && !g.verrou && g.cle != usb::cle::presente()
    };
    if partie && verrouiller() {
        hal::log(format_args!("COMPTES cle de securite retiree"));
    }
}
/// Une touche d'un clavier admis vient d'être frappée.
pub(crate) fn activite() {
    ACTIVITE.store(ticks(), Ordering::Release);
}
/// Plus une frappe depuis [`INACTIVITE`] : l'écran d'un compte se masque. Sur l'écran de
/// connexion, la saisie commencée est abandonnée. À appeler souvent.
pub(crate) fn surveiller_inactivite() {
    if ticks().saturating_sub(ACTIVITE.load(Ordering::Acquire)) < INACTIVITE {
        return;
    }
    activite();
    if verrouillee() {
        return;
    }
    if verrouiller() {
        return hal::log(format_args!("COMPTES aucune activite"));
    }
    let mut g = GARDE.lock();
    if matches!(g.saisie, Saisie::Ouverte | Saisie::Validee | Saisie::Cle(_)) {
        g.effacer();
        g.cacher_qr();
        g.saisie = Saisie::Annulee;
    }
    drop(g);
    accueil::oublier();
}
/// Un texte est en train d'être tapé sous une question.
pub(crate) fn saisit() -> bool {
    GARDE.lock().saisie == Saisie::Ouverte
}
/// Quelqu'un est connecté.
pub(crate) fn connecte() -> bool {
    !GARDE.lock().nom.is_empty()
}
pub(crate) fn verrouillee() -> bool {
    GARDE.lock().verrou
}
fn reposer() {
    let mut g = GARDE.lock();
    if g.saisie == Saisie::Examen {
        g.saisie = Saisie::Repos;
        // Calcul et écriture sur la clé compris.
        hal::log(format_args!("COMPTES verification ms={}", (ticks() - g.remis) * 1000 / u64::from(HZ)));
    }
}

/// Prend la frappe si elle n'est pas pour la session.
pub(crate) fn frappe(c: char) -> bool {
    let mut g = GARDE.lock();
    if g.saisie == Saisie::Ouverte {
        match c {
            '\n' | '\r' => g.saisie = Saisie::Validee,
            '\u{8}' => {
                let garde = core::str::from_utf8(&g.secret[..g.n]).ok().and_then(|s| s.char_indices().next_back()).map_or(0, |(i, _)| i);
                effacer(&mut g.secret[garde..]);
                g.n = garde;
            }
            // Session verrouillée : on recommence, sans jamais sortir.
            '\u{1b}' | '\u{3}' if g.verrou => g.effacer(),
            '\u{1b}' | '\u{3}' => {
                g.effacer();
                g.saisie = Saisie::Annulee;
            }
            c if crate::terminal::printable(c) && !('\u{e000}'..='\u{f8ff}').contains(&c) => {
                let n = g.n;
                // Au-delà, rien ne s'ajoute : les points à l'écran le montrent.
                if let Some(place) = g.secret.get_mut(n..n + c.len_utf8()) {
                    c.encode_utf8(place);
                    g.n += c.len_utf8();
                }
            }
            _ => {}
        }
        return true;
    }
    if let Saisie::Cle(entree) = g.saisie {
        match c {
            '\n' | '\r' if entree => g.saisie = Saisie::Validee,
            // Session verrouillée : retour au mot de passe.
            '\u{1b}' | '\u{3}' => g.saisie = Saisie::Annulee,
            _ => {}
        }
        return true;
    }
    g.verrou || g.saisie != Saisie::Repos
}

/// Adresse à dessiner en QR code, copiée dans `b`. Rend sa longueur, zéro sans rien à montrer.
pub(crate) fn qr(b: &mut [u8; fil::QR_MAX]) -> usize {
    let g = GARDE.lock();
    b[..g.qr.len()].copy_from_slice(&g.qr);
    g.qr.len()
}

/// Texte du noyau sur la ligne du curseur : question et points, sans le secret. Vide sans saisie.
pub(crate) fn ligne() -> String {
    let g = GARDE.lock();
    match g.saisie {
        Saisie::Ouverte | Saisie::Validee => {
            let tape = core::str::from_utf8(&g.secret[..g.n]).unwrap_or("");
            let mut t = g.question.clone();
            t.push(' ');
            tape.chars().for_each(|c| t.push(if g.visible { c } else { '*' }));
            t
        }
        Saisie::Cle(_) => g.question.clone(),
        Saisie::Examen => String::from("Vérification..."),
        _ if g.verrou && TITULAIRE.load(Ordering::Acquire) == 0 => String::from("Service des comptes arrêté. Éteins le PC pour recommencer."),
        _ => String::new(),
    }
}
