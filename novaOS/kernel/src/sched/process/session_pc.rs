// SPDX-License-Identifier: MIT
//! Sessions nsh d'un PC, l'une après l'autre : services ordinaires sur un disque NovaFS.
//!
//! Sans compte connecté, aucune session : l'écran de connexion (`accueil.rs`) attend. Avec un
//! compte, le disque est la partition des fichiers de la clé de démarrage, et le service de
//! fichiers reçoit du noyau l'identité qu'il doit servir. Changer de compte change toujours de session : aucun fichier ouvert
//! ne passe de l'un à l'autre.
use super::*;
use crate::{hardware::{block::{cle, memoire}, usb::{self, fichiers}}, sched::sync::Mutex, terminal_pc};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Sessions perdues de suite sans une seule commande lue, avant d'abandonner.
const PERTES: usize = 4;
static VOLUME: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// Identité servie par la session en cours, pour [`ipc::service`].
/// Vrai avec elle si la session n'est ouverte que pour des tâches planifiées.
static IDENTITE: Mutex<(Vec<u8>, bool)> = Mutex::new((Vec::new(), false));

pub(super) fn identite() -> (Vec<u8>, bool) {
    IDENTITE.lock().clone()
}

fn disque_neuf() -> bool {
    for mot in &VOLUME {
        mot.store(crate::alea::u64() | 1, Ordering::Relaxed);
    }
    memoire::renouveler().is_ok()
}

fn session(sur_cle: bool) -> bool {
    let (ouvert, volume) = if sur_cle {
        // Le volume porte l'identité du disque de démarrage : celui d'une autre clé est refusé.
        (cle::ouvrir(), usb::disque_de_demarrage())
    } else {
        let mut volume = [0; 16];
        for (octets, mot) in volume.chunks_exact_mut(8).zip(&VOLUME) {
            octets.copy_from_slice(&mot.load(Ordering::Relaxed).to_le_bytes());
        }
        (memoire::ouvrir(), volume)
    };
    match ouvert {
        Ok(bail) => storage::volume_avec(41, Some((bail, volume))),
        Err(e) => {
            hal::log(format_args!("SESSION disque refuse cle={sur_cle} {e:?}"));
            false
        }
    }
}

/// Personne n'est connecté et des tâches planifiées sont dues : la clé s'ouvre pour elles
/// seules, sans rien changer à l'écran.
fn veiller() -> bool {
    let Some(qui) = taches::identite_de_veille() else { return true };
    *IDENTITE.lock() = (qui, true);
    let ok = session(true);
    *IDENTITE.lock() = (Vec::new(), false);
    comptes::fermer_fichiers();
    hal::log(format_args!("SESSION taches ok={ok}"));
    ok
}

/// Bancs seulement : une session sans compte s'ouvre à la place de l'écran de connexion.
const ANONYME: bool = cfg!(feature = "session-anonyme");
/// Secondes laissées aux écritures en cours avant d'éteindre.
const ECRITURES: u64 = 15;

/// Plus aucun programme de session, volume rendu : le PC peut s'éteindre.
fn arreter(choix: accueil::Choix) {
    let fin = ticks() + ECRITURES * u64::from(HZ);
    while (!comptes::au_repos() || usb::message() == usb::Message::Ecriture) && ticks() < fin {
        sleep(1);
    }
    if choix == accueil::Choix::Eteindre {
        crate::arch::arret::eteindre();
        accueil::rater("Ce PC ne s'éteint pas tout seul. Tout est enregistré : garde son bouton appuyé.");
    } else {
        crate::arch::arret::redemarrer();
        accueil::rater("Ce PC ne redémarre pas tout seul. Tout est enregistré : garde son bouton appuyé.");
    }
}

fn superviser() {
    let mut pertes = 0;
    let mut echecs = 0;
    // Ouverture de la clé dont les fichiers n'ont pas pu être montés.
    let mut illisible = 0;
    let mut pret = disque_neuf();
    if !ANONYME {
        accueil::ouvrir("");
    }
    while pret {
        let qui = comptes::identite();
        let compte = comptes::compte(&qui);
        let ouverture = fichiers::ouverte().map_or(0, |(o, _)| o);
        if compte == 0 && ouverture != 0 && ouverture != illisible && !terminal_pc::attendue() && taches::a_faire() {
            if veiller() {
                echecs = 0;
            } else {
                echecs += 1;
                if echecs == 2 {
                    echecs = 0;
                    illisible = ouverture;
                    taches::abandonner();
                }
            }
            continue;
        }
        if compte == 0 && !ANONYME {
            match accueil::alimentation() {
                Some(choix) => arreter(choix),
                None => sleep(1),
            }
            continue;
        }
        let sur_cle = compte != 0 && ouverture != 0 && ouverture != illisible;
        if compte != 0 {
            if !ANONYME {
                terminal_pc::effacer();
                accueil::fermer();
            }
            terminal_pc::annoncer(if sur_cle {
                "Tes fichiers sont sur la clé, dans ton dossier. « logout » les ferme."
            } else if ouverture != 0 {
                "Fichiers de la clé illisibles : aucun n'est ouvert. Ceux de cette session sont en mémoire."
            } else {
                "Cette clé n'a pas de place pour des fichiers. Ceux de cette session sont en mémoire."
            });
        }
        comptes::debut_de_session(&qui);
        *IDENTITE.lock() = (if sur_cle { qui } else { Vec::new() }, false);
        let ok = session(sur_cle);
        IDENTITE.lock().0.clear();
        comptes::fermer_fichiers();
        if compte != 0 {
            terminal_pc::effacer();
        }
        comptes::debut_de_session(&[]);
        let servie = terminal_pc::a_servi();
        let suivant = comptes::compte(&comptes::identite());
        hal::log(format_args!("SESSION fin ok={ok} servie={servie} cle={sur_cle} change={}", suivant != compte));
        if taches::retrait() && ok && suivant == 0 {
            // L'invite s'est effacée d'elle-même : rien à dire.
            pertes = 0;
            continue;
        }
        if suivant != 0 && suivant != compte {
            // Quelqu'un vient de se connecter : la session suivante est la sienne.
            pertes = 0;
            terminal_pc::annoncer("");
            continue;
        }
        if sur_cle && !ok && !servie {
            // Une seconde tentative, puis la mémoire : jamais de réparation silencieuse.
            pertes += 1;
            if pertes == 2 {
                pertes = 0;
                illisible = ouverture;
            }
            terminal_pc::annoncer("");
            continue;
        }
        if !ANONYME {
            // Les fichiers en mémoire partent avec leur compte. Un disque qui ne s'ouvre pas aussi.
            if !sur_cle {
                pret = disque_neuf();
            }
            comptes::fin_de_session();
            accueil::ouvrir(if ok || servie { "Session terminée." } else { "La session ne s'est pas ouverte. Recommence." });
            continue;
        }
        comptes::fin_de_session();
        if ok || servie {
            pertes = 0;
            terminal_pc::annoncer(if compte != 0 {
                "Session terminée. Nouvelle session, sans compte."
            } else {
                "Session terminée. Les fichiers en mémoire sont gardés. Nouvelle session."
            });
            continue;
        }
        pertes += 1;
        if pertes == PERTES {
            break;
        }
        sleep(u64::from(HZ));
        if pertes == PERTES / 2 {
            // Un volume illisible ne doit pas condamner la session.
            terminal_pc::annoncer("La session ne s'ouvre pas. Nouveau disque en mémoire, vide.");
            pret = disque_neuf();
        } else {
            terminal_pc::annoncer("La session ne s'ouvre pas. Nouvel essai.");
        }
    }
    accueil::fermer();
    terminal_pc::annoncer("Session indisponible. Éteins le PC pour recommencer.");
}

pub(crate) fn lancer() -> Result<(), &'static str> {
    spawn(superviser).map(|_| ()).map_err(|_| "Session nsh non lancée.")
}
