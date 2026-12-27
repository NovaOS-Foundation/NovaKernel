// SPDX-License-Identifier: MIT
//! Sessions nsh d'un PC, l'une après l'autre : services ordinaires sur un disque NovaFS.
//!
//! Sans compte connecté, le disque est en mémoire. Avec un compte, c'est la partition des
//! fichiers de la clé de démarrage, et le service de fichiers reçoit du noyau l'identité
//! qu'il doit servir. Changer de compte change toujours de session : aucun fichier ouvert
//! ne passe de l'un à l'autre.
use super::*;
use crate::{hardware::{block::{cle, memoire}, usb::{self, fichiers}}, sched::sync::Mutex, terminal_pc};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Sessions perdues de suite sans une seule commande lue, avant d'abandonner.
const PERTES: usize = 4;
static VOLUME: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
/// Identité servie par la session en cours, pour [`ipc::service`].
static IDENTITE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub(super) fn identite() -> Vec<u8> {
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

fn superviser() {
    let mut pertes = 0;
    // Ouverture de la clé dont les fichiers n'ont pas pu être montés.
    let mut illisible = 0;
    let mut pret = disque_neuf();
    while pret {
        let qui = comptes::identite();
        let compte = comptes::compte(&qui);
        let ouverture = fichiers::ouverte().map_or(0, |(o, _)| o);
        let sur_cle = compte != 0 && ouverture != 0 && ouverture != illisible;
        if compte != 0 {
            terminal_pc::annoncer(if sur_cle {
                "Tes fichiers sont sur la clé, dans ton dossier. « logout » les ferme."
            } else if ouverture != 0 {
                "Fichiers de la clé illisibles : aucun n'est ouvert. Ceux de cette session sont en mémoire."
            } else {
                "Cette clé n'a pas de place pour des fichiers. Ceux de cette session sont en mémoire."
            });
        }
        comptes::debut_de_session(&qui);
        *IDENTITE.lock() = if sur_cle { qui } else { Vec::new() };
        let ok = session(sur_cle);
        IDENTITE.lock().clear();
        comptes::fermer_fichiers();
        if compte != 0 {
            terminal_pc::effacer();
        }
        comptes::debut_de_session(&[]);
        let servie = terminal_pc::a_servi();
        let suivant = comptes::compte(&comptes::identite());
        hal::log(format_args!("SESSION fin ok={ok} servie={servie} cle={sur_cle} change={}", suivant != compte));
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
    terminal_pc::annoncer("Session indisponible. Éteins le PC pour recommencer.");
}

pub(crate) fn lancer() -> Result<(), &'static str> {
    spawn(superviser).map(|_| ()).map_err(|_| "Session nsh non lancée.")
}
