// SPDX-License-Identifier: MIT
//! Service des comptes : son processus, la saisie des mots de passe et le verrou
//! de session.
//!
//! Le noyau ne juge aucun mot de passe. Il garantit d'où vient une demande, qui
//! reçoit les frappes d'un secret, et que l'écran reste masqué tant que le
//! service n'a pas rendu la main.
use super::*;
use crate::{
    abi::{BAD_ADDRESS, BAD_ARGUMENT, CANCELLED, REFUSED, REVOKED},
    hardware::usb::{self, comptes as support},
    sched::sync::Mutex,
};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[path = "../../../../user/novaauth/service-comptes/fil.rs"]
mod fil;

/// Écriture que le compilateur ne peut pas retirer.
fn effacer(octets: &mut [u8]) {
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

#[derive(Clone, Copy, PartialEq)]
enum Saisie {
    /// Rien à saisir pour le service.
    Repos,
    Ouverte,
    Validee,
    Annulee,
    /// Secret remis, réponse attendue : les frappes sont perdues, pour qu'un mot
    /// de passe tapé trop tôt ne s'affiche pas dans nsh.
    Examen,
}
struct Garde {
    saisie: Saisie,
    question: String,
    secret: [u8; fil::SECRET],
    n: usize,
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
}
static GARDE: Mutex<Garde> = Mutex::new(Garde {
    saisie: Saisie::Repos, question: String::new(), secret: [0; fil::SECRET], n: 0, remis: 0, verrou: false, a_traiter: false,
    usb: false, nom: String::new(), identite: Vec::new(),
});

impl Garde {
    fn effacer(&mut self) {
        effacer(&mut self.secret);
        self.n = 0;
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
            g.a_traiter = g.verrou;
            if !g.verrou {
                g.nom.clear();
                g.identite.clear();
            }
        }
        effacer(&mut ECHANGE.lock().octets);
        hal::log(format_args!("COMPTES service fini : {issue:?}"));
    }
}

pub(super) fn titulaire(pid: u64, cle: u64) -> bool {
    pid != 0 && cle != 0 && TITULAIRE.load(Ordering::Acquire) == pid && CLE.load(Ordering::Relaxed) == cle
}

/// Nom porté par une identité bien formée, vide sans identité.
fn nom_atteste(b: &[u8]) -> Option<String> {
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

fn recevoir(pid: Pid, adresse: u64, b: &mut [u8]) -> Result<(), u64> {
    let lu = with(|s| {
        let espace = s.processes.get(pid).space.as_ref().unwrap();
        heap::with_pages(|m| Ok(espace.copy_from_user(m, adresse, b))).unwrap()
    });
    if lu { Ok(()) } else { Err(BAD_ADDRESS) }
}
fn livrer(pid: Pid, adresse: u64, b: &[u8]) -> Result<(), u64> {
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
        fil::SAISIR if detail != 0 && detail <= fil::QUESTION_MAX => saisir(pid, adresse, detail),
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
        fil::HEURE => Ok(ticks() * 1000 / u64::from(HZ)),
        _ => Err(BAD_ARGUMENT),
    }
}

fn attendre(pid: Pid, adresse: u64) -> Result<u64, u64> {
    let rendre = |origine: u32, n: usize| Ok(u64::from(origine) << 32 | n as u64);
    loop {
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
        sleep(1)
    }
}

fn saisir(pid: Pid, adresse: u64, n: usize) -> Result<u64, u64> {
    let mut b = [0; fil::SECRET];
    // Contrôlé avant la saisie : le secret doit pouvoir être remis ensuite.
    recevoir(pid, adresse, &mut b)?;
    let question = core::str::from_utf8(&b[..n]).ok().filter(|q| !q.contains(|c: char| !crate::terminal::printable(c))).ok_or(BAD_ARGUMENT)?;
    {
        let mut g = GARDE.lock();
        // Un verrou posé entre-temps passe avant toute autre question.
        if g.a_traiter {
            return Err(CANCELLED);
        }
        g.effacer();
        g.question = String::from(question);
        g.saisie = Saisie::Ouverte;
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
        g.nom.clear();
        g.identite.clear();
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
    // Une saisie en cours est abandonnée : son secret n'est remis à personne.
    g.effacer();
    if g.saisie == Saisie::Ouverte || g.saisie == Saisie::Validee {
        g.saisie = Saisie::Annulee;
    }
    drop(g);
    usb::verrouiller(true);
    hal::log(format_args!("COMPTES session verrouillee"));
    true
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
    g.verrou || g.saisie != Saisie::Repos
}

/// Texte du noyau sur la ligne du curseur : question et points, sans le secret. Vide sans saisie.
pub(crate) fn ligne() -> String {
    let g = GARDE.lock();
    match g.saisie {
        Saisie::Ouverte | Saisie::Validee => {
            let n = core::str::from_utf8(&g.secret[..g.n]).map_or(0, |s| s.chars().count());
            let mut t = g.question.clone();
            t.push(' ');
            (0..n).for_each(|_| t.push('*'));
            t
        }
        Saisie::Examen => String::from("Vérification..."),
        _ if g.verrou && TITULAIRE.load(Ordering::Acquire) == 0 => String::from("Service des comptes arrêté. Éteins le PC pour recommencer."),
        _ => String::new(),
    }
}
