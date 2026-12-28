// SPDX-License-Identifier: MIT
//! Écran de connexion d'un PC, dessiné par le noyau tant que personne n'est connecté.
//!
//! Aucun programme de session ne tourne derrière lui. Il ne propose que de se connecter,
//! d'éteindre ou de redémarrer. Le service des comptes dit ce que la clé permet et pose
//! lui-même ses questions ; ici, un nom est seulement tapé.
use super::comptes::{self, fil};
use crate::{hardware::usb, sched::sync::Mutex, terminal_pc as touches};
use alloc::string::String;

const NOM_MAX: usize = 32;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Choix {
    Connexion,
    Eteindre,
    Redemarrer,
}
use Choix::*;
const TOUS: [Choix; 3] = [Connexion, Eteindre, Redemarrer];

struct Accueil {
    ouvert: bool,
    /// Ce que le service a lu, et pour quelle ouverture de la clé.
    situation: u32,
    ouverture: u64,
    message: String,
    nom: String,
    choix: Choix,
    /// Choix validé, pas encore mené à son terme.
    demande: Option<Choix>,
    /// Le service a pris le nom : ses questions suivent.
    prise: bool,
}
static ACCUEIL: Mutex<Accueil> = Mutex::new(Accueil {
    ouvert: false, situation: fil::S_ABSENTE, ouverture: 0, message: String::new(), nom: String::new(), choix: Connexion, demande: None, prise: false,
});

#[derive(Clone, Copy, PartialEq)]
enum Etat {
    Arrete,
    Absente,
    Lecture,
    Vierge,
    Prete,
    Illisible,
}
impl Etat {
    fn connexion(self) -> bool {
        matches!(self, Self::Vierge | Self::Prete)
    }
}
impl Accueil {
    /// `ouverture` et `service` sont lus avant la garde.
    fn etat(&self, (ouverture, service): (u64, bool)) -> Etat {
        match self.situation {
            _ if !service => Etat::Arrete,
            _ if ouverture == 0 => Etat::Absente,
            _ if ouverture != self.ouverture => Etat::Lecture,
            fil::S_VIERGE => Etat::Vierge,
            fil::S_PRETE => Etat::Prete,
            fil::S_ILLISIBLE => Etat::Illisible,
            _ => Etat::Lecture,
        }
    }
    fn dire(&mut self, texte: &str) {
        self.message.clear();
        self.message.push_str(texte);
    }
}

pub(super) fn ouvrir(message: &str) {
    let mut a = ACCUEIL.lock();
    a.ouvert = true;
    (a.choix, a.demande, a.prise) = (Connexion, None, false);
    a.nom.clear();
    a.dire(message);
}
pub(super) fn fermer() {
    ACCUEIL.lock().ouvert = false;
}
pub(crate) fn ouvert() -> bool {
    ACCUEIL.lock().ouvert
}
/// Quelqu'un attend : les tâches planifiées laissent leur place.
pub(crate) fn pressante() -> bool {
    let connecte = comptes::connecte();
    let a = ACCUEIL.lock();
    a.ouvert && (connecte || a.demande.is_some())
}
/// Extinction ou redémarrage demandé.
pub(super) fn alimentation() -> Option<Choix> {
    ACCUEIL.lock().demande.filter(|d| *d != Connexion)
}
/// L'extinction n'a pas marché : le PC tourne encore, tout est fermé.
pub(super) fn rater(texte: &str) {
    let mut a = ACCUEIL.lock();
    a.demande = None;
    a.dire(texte);
}
/// Nom à connecter, remis une seule fois au service.
pub(super) fn prendre_nom() -> Option<String> {
    let mut a = ACCUEIL.lock();
    (a.ouvert && a.demande == Some(Connexion) && !a.prise).then(|| {
        a.prise = true;
        a.nom.clone()
    })
}
/// Le service a fini avec la demande en cours, s'il y en avait une.
pub(super) fn repondre(situation: u32, ouverture: u64, message: &str) {
    let mut a = ACCUEIL.lock();
    (a.situation, a.ouverture) = (situation, ouverture);
    if a.prise {
        (a.prise, a.demande) = (false, None);
        a.dire(message);
    }
}
/// Le service est tombé : ce qu'il savait est à relire.
pub(super) fn service_perdu() {
    repondre(fil::S_ABSENTE, 0, "Le service des comptes a été relancé. Recommence.");
}
/// Personne n'a rien tapé depuis longtemps : le nom ne reste pas à l'écran.
pub(super) fn oublier() {
    let mut a = ACCUEIL.lock();
    if a.demande.is_none() {
        a.nom.clear();
        a.message.clear();
    }
}

fn contexte() -> (u64, bool) {
    (crate::hardware::usb::comptes::ouverture(), comptes::en_marche())
}
/// Prend la frappe si l'écran de connexion est ouvert.
pub(crate) fn frappe(c: char) -> bool {
    let (contexte, connecte) = (contexte(), comptes::connecte());
    let mut a = ACCUEIL.lock();
    if !a.ouvert || connecte {
        // La session de ce compte s'ouvre : la frappe est pour elle.
        return false;
    }
    if a.demande.is_some() {
        return true;
    }
    let connexion = a.etat(contexte).connexion();
    let deplacer = |de: Choix, pas: usize| {
        let mut n = de as usize;
        loop {
            n = (n + pas) % TOUS.len();
            if TOUS[n] != Connexion || connexion {
                return TOUS[n];
            }
        }
    };
    match c {
        touches::HAUT | touches::GAUCHE => a.choix = deplacer(a.choix, TOUS.len() - 1),
        touches::BAS | touches::DROITE | '\t' => a.choix = deplacer(a.choix, 1),
        '\n' | '\r' if a.choix != Connexion => a.demande = Some(a.choix),
        '\n' | '\r' if connexion && a.nom.is_empty() => a.dire("Tape d'abord un nom."),
        '\n' | '\r' if connexion => {
            a.message.clear();
            a.demande = Some(Connexion);
        }
        '\u{8}' if connexion => {
            a.nom.pop();
            a.choix = Connexion;
        }
        '\u{1b}' | '\u{3}' => {
            a.nom.clear();
            a.message.clear();
        }
        // Un nom n'a pas de majuscule : une touche Maj bloquée ne gêne pas.
        c if connexion && (c.is_ascii_alphanumeric() || c == '-') => {
            a.choix = Connexion;
            if a.nom.len() < NOM_MAX {
                a.nom.push(c.to_ascii_lowercase());
            }
        }
        _ => {}
    }
    true
}

/// Une ligne de l'écran, et si elle est mise en avant.
pub(crate) type Ligne = (String, bool);
pub(crate) const LIGNES: usize = 14;
/// Lignes sous l'en-tête. `question` : celle du service des comptes, vide sans saisie.
pub(crate) fn page(question: &str) -> [Ligne; LIGNES] {
    let (contexte, saisit) = (contexte(), comptes::saisit());
    let a = ACCUEIL.lock();
    let etat = a.etat(contexte);
    let mut l = [const { (String::new(), false) }; LIGNES];
    let (titre, aide) = match etat {
        // Deux clés branchées, ou une clé rebranchée : elle est peut-être là, sans son accord.
        Etat::Absente if matches!(usb::message(), usb::Message::SupportBloque(_) | usb::Message::QuestionSupport(..)) => {
            ("Clé de démarrage à confirmer", "Une clé USB attend ta réponse, en haut de l'écran. Les comptes sont sur celle qui a démarré ce PC.")
        }
        Etat::Vierge => ("Première utilisation", "Choisis le nom du premier compte. Il administre ce NovaOS : minuscules, chiffres et « - »."),
        Etat::Prete => ("Connexion", "Tape ton nom, puis Entrée."),
        Etat::Absente => ("Clé de démarrage absente", "Branche la clé qui a démarré ce PC. Les comptes y sont."),
        Etat::Lecture => ("Lecture des comptes", "Un instant…"),
        Etat::Illisible => ("Comptes illisibles", "Personne ne peut se connecter avec cette clé. Éteins le PC et démarre sur une autre."),
        Etat::Arrete => ("Service des comptes arrêté", "Personne ne peut se connecter. Redémarre le PC."),
    };
    l[0] = (titre.into(), true);
    l[1].0.push_str(aide);
    if etat.connexion() {
        l[3].0.push_str("Nom : ");
        l[3].0.push_str(&a.nom);
        if a.choix == Connexion && a.demande.is_none() {
            l[3].0.push('_');
        }
    }
    for (n, choix) in TOUS.into_iter().enumerate() {
        if choix == Connexion && !etat.connexion() {
            continue;
        }
        let choisi = a.choix == choix;
        let texte = match choix {
            Connexion if etat == Etat::Vierge => "Créer l'administrateur",
            Connexion => "Se connecter",
            Eteindre => "Éteindre",
            Redemarrer => "Redémarrer",
        };
        l[5 + n].0.push_str(if choisi { "> " } else { "  " });
        l[5 + n].0.push_str(texte);
        l[5 + n].1 = choisi;
    }
    l[9] = match a.demande {
        _ if !question.is_empty() => (alloc::format!("{question}{}", if saisit { "_" } else { "" }), false),
        Some(Eteindre) => ("Extinction…".into(), true),
        Some(Redemarrer) => ("Redémarrage…".into(), true),
        _ => (a.message.clone(), true),
    };
    if question.is_empty() && a.demande.is_none() {
        l[11].0.push_str("Flèches : choisir. Entrée : valider.");
    }
    l
}
