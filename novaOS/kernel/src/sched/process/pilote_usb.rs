// SPDX-License-Identifier: MIT
//! Lancement et surveillance du pilote USB, un processus par contrôleur.
use super::*;
use crate::{abi, hardware::usb::{self, fil}};

const PILOTE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pilote-usb.elf"));
/// Un pilote qui tombe est relancé, contrôleur remis à zéro, sans boucler.
const RELANCES: usize = 3;

/// Appel du titulaire sur le portail matériel.
pub(super) fn appel(pid: Pid, i: usize, demande: u64, valeur: u64) -> Result<u64, u64> {
    use usb::Erreur;
    let r = match (demande >> 32) as u32 {
        fil::BASE => return Ok(with(|s| s.processes.get(pid).space.as_ref().unwrap().base_partagee())),
        fil::PAGE => {
            let n = demande as u32 as usize;
            usb::accorder(i, n).and_then(|(pa, vue)| {
                let posee = with(|s| {
                    let espace = s.processes.get_mut(pid).space.as_mut().unwrap();
                    heap::with_pages(|m| espace.projeter_partagee(m, n, pa))
                });
                if posee.is_ok() { Ok(vue) } else {
                    usb::revoquer(i);
                    Err(Erreur::Memoire)
                }
            })
        }
        _ => usb::servir(i, demande, valeur),
    };
    r.map_err(|e| match e {
        Erreur::Memoire => abi::NO_MEMORY,
        Erreur::Argument => abi::BAD_ARGUMENT,
        _ => abi::REVOKED,
    })
}

struct Pilote {
    i: usize,
    rid: u16,
    enfant: Child,
}

fn lancer(i: usize, rid: u16) -> Option<Pilote> {
    if let Err(e) = usb::prendre(i, rid) {
        hal::log(format_args!("USB {rid:04x} non pris : {e:?}"));
        return None;
    }
    let cle = crate::alea::u64() | 1;
    let mut config = [0u8; 24];
    for (mot, v) in config.chunks_exact_mut(8).zip([fil::MAGIE, cle, 0]) {
        mot.copy_from_slice(&v.to_le_bytes());
    }
    // La garde empêche le pilote de tourner avant que la clé soit la sienne.
    let enfant = {
        let _garde = Guard::new();
        create_image(PILOTE, &config, None, None).map(|c| {
            usb::remettre(i, c.0.number, cle);
            c
        })
    };
    match enfant {
        Ok(enfant) => {
            hal::log(format_args!("USB {rid:04x} pilote pid={}", enfant.0.number));
            Some(Pilote { i, rid, enfant })
        }
        Err(e) => {
            hal::log(format_args!("USB {rid:04x} pilote non lance : {e:?}"));
            if let Ok((_, pages)) = usb::fermer(i) {
                // Sûreté : aucun processus n'a reçu ces pages.
                unsafe { usb::liberer(pages) }
            }
            None
        }
    }
}

impl Pilote {
    /// Contrôleur d'abord, processus ensuite, mémoire en dernier. Rend l'issue
    /// du pilote, et vrai si le contrôleur peut être repris.
    fn retirer(self) -> (Outcome, bool) {
        let ferme = usb::fermer(self.i);
        with(|s| {
            if s.processes.get(self.enfant.0).outcome.is_none() {
                stop_process(s, self.enfant.0, Outcome::Exit(125), hal::timer::counter());
            }
        });
        // `join` attend la destruction de l'espace, donc des projections.
        let issue = self.enfant.join();
        let repris = match ferme {
            Ok((_, pages)) => {
                // Sûreté : domaine fermé et espace du processus détruit.
                unsafe { usb::liberer(pages) }
                true
            }
            Err(_) => false,
        };
        (issue, repris)
    }
}

/// Banc : ordres reçus sur le port série, un caractère chacun.
pub(crate) fn banc() {
    let trouves = usb::chercher();
    // Un cycle complet à blanc : les tables de la fenêtre des registres et les
    // réserves du noyau restent acquises, ce ne sont pas des pertes.
    for (i, &rid) in trouves.iter().enumerate() {
        if let Some(p) = lancer(i, rid) {
            usb::ordonner(i, fil::O_FINIR);
            while p.enfant.try_result().is_none() && usb::surveiller(i).is_none() {
                sleep(1);
            }
            p.retirer();
        }
    }
    reap();
    let libres = heap::with_pages(|m| Ok(m.free_pages())).unwrap();
    let mut pilotes: [Option<Pilote>; usb::MAX] = [const { None }; usb::MAX];
    for (i, rid) in trouves.into_iter().enumerate() {
        pilotes[i] = lancer(i, rid);
    }
    let mut relances = 0;
    let mut finir = false;
    while pilotes.iter().any(Option::is_some) {
        let ordre = match crate::arch::serial::input() {
            Some(b'v') => fil::O_VERROUILLER,
            Some(b'd') => fil::O_DEVERROUILLER,
            Some(b'a') => fil::O_ACCEPTER,
            Some(b'r') => fil::O_REFUSER,
            Some(b's') => fil::O_BILAN,
            Some(b'q') => {
                finir = true;
                fil::O_FINIR
            }
            Some(c @ b'1'..=b'9') => fil::O_HOSTILE + u64::from(c - b'0'),
            _ => 0,
        };
        for place in &mut pilotes {
            let Some(p) = place else { continue };
            if ordre != 0 && !usb::ordonner(p.i, ordre) {
                hal::log(format_args!("USB ordre perdu"));
            }
            // Fin lue d'abord : un refus qui l'a causée reste le motif rendu.
            let fini = p.enfant.try_result().is_some();
            let motif = usb::surveiller(p.i).or(fini.then_some("pilote termine"));
            let Some(motif) = motif else { continue };
            let p = place.take().unwrap();
            let (i, rid) = (p.i, p.rid);
            let (issue, repris) = p.retirer();
            hal::log(format_args!("USB {rid:04x} pilote arrete : {motif}, {issue:?}"));
            if repris && !finir && relances < RELANCES {
                relances += 1;
                *place = lancer(i, rid);
            }
        }
        sleep(1);
    }
    reap();
    let reste = heap::with_pages(|m| Ok(m.free_pages())).unwrap();
    hal::log(format_args!("USB banc termine relances={relances} pages_perdues={}", libres.saturating_sub(reste)));
}
