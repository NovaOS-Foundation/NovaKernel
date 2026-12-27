// SPDX-License-Identifier: MIT
//! Session nsh d'un PC : services ordinaires sur un disque NovaFS en mémoire.
use super::*;
use crate::{hardware::block::memoire, terminal_pc};
use core::sync::atomic::{AtomicU64, Ordering};

/// Sessions perdues de suite sans une seule commande lue, avant d'abandonner.
const PERTES: usize = 4;
static IDENTITE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn disque_neuf() -> bool {
    for mot in &IDENTITE {
        mot.store(crate::alea::u64() | 1, Ordering::Relaxed);
    }
    memoire::renouveler().is_ok()
}

fn session() -> bool {
    let mut volume = [0; 16];
    for (octets, mot) in volume.chunks_exact_mut(8).zip(&IDENTITE) {
        octets.copy_from_slice(&mot.load(Ordering::Relaxed).to_le_bytes());
    }
    match memoire::ouvrir() {
        Ok(cle) => storage::volume_avec(41, Some((cle, volume))),
        Err(e) => {
            hal::log(format_args!("SESSION disque en memoire refuse {e:?}"));
            false
        }
    }
}

fn superviser() {
    let mut pertes = 0;
    let mut pret = disque_neuf();
    while pret {
        let ok = session();
        comptes::fin_de_session();
        let servie = terminal_pc::a_servi();
        hal::log(format_args!("SESSION fin ok={ok} servie={servie}"));
        if ok || servie {
            pertes = 0;
            terminal_pc::annoncer("Session terminée. Les fichiers en mémoire sont gardés. Nouvelle session.");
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
