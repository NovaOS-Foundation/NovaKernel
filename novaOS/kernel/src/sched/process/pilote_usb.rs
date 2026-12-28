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
        usb::noter(format_args!("USB {rid:04x} non pris : {e:?}"));
        return None;
    }
    let cle = crate::alea::u64() | 1;
    let mut config = [0u8; 16];
    for (mot, v) in config.chunks_exact_mut(8).zip([fil::MAGIE, cle]) {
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
            usb::noter(format_args!("USB {rid:04x} pilote pid={}", enfant.0.number));
            Some(Pilote { i, rid, enfant })
        }
        Err(e) => {
            usb::noter(format_args!("USB {rid:04x} pilote non lance : {e:?}"));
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
        // Après la fermeture : ses derniers faits ne comptent plus.
        usb::oublier(self.i);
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

/// Un pilote par contrôleur, remplacé s'il tombe.
struct Superviseur {
    pilotes: [Option<Pilote>; usb::MAX],
    relances: usize,
}

impl Superviseur {
    fn demarrer() -> Self {
        usb::connaitre_demarrage();
        let mut pilotes = [const { None }; usb::MAX];
        for (i, rid) in usb::chercher().into_iter().enumerate() {
            pilotes[i] = lancer(i, rid);
        }
        Self { pilotes, relances: 0 }
    }

    /// À appeler souvent. `relancer` : un pilote tombé est remplacé.
    fn passer(&mut self, relancer: bool) {
        usb::heure();
        for place in &mut self.pilotes {
            let Some(p) = place else { continue };
            // Fin lue d'abord : un refus qui l'a causée reste le motif rendu.
            let fini = p.enfant.try_result().is_some();
            let Some(motif) = usb::surveiller(p.i).or(fini.then_some("pilote termine")) else { continue };
            let p = place.take().unwrap();
            let (i, rid) = (p.i, p.rid);
            let (issue, repris) = p.retirer();
            usb::noter(format_args!("USB {rid:04x} pilote arrete : {motif}, {issue:?}"));
            if !relancer {
                continue;
            }
            if repris && self.relances < RELANCES {
                self.relances += 1;
                *place = lancer(i, rid);
            }
            if place.is_none() {
                usb::en_panne();
            }
        }
    }
}

/// Saisie : clavier interne et claviers USB admis. Chaque appel surveille aussi
/// les pilotes et rend la frappe déjà arrivée, sans attendre.
pub(crate) fn saisie() -> Option<impl FnMut() -> Option<char>> {
    use crate::{arch::keyboard::Keyboard, terminal_pc::VERROU};
    // Les contrôleurs d'abord : le firmware cesse alors d'imiter un clavier
    // interne avec un clavier USB.
    let mut superviseur = Superviseur::demarrer();
    let mut interne = Keyboard::init()
        .inspect(|_| hal::log(format_args!("Clavier PS/2 prêt (AZERTY).")))
        .inspect_err(|e| hal::log(format_args!("Clavier interne absent : {e}")))
        .ok();
    let mut usb = usb::clavier::Decodeur::neuf();
    Some(move || loop {
        superviseur.passer(true);
        comptes::surveiller_cle();
        comptes::surveiller_inactivite();
        let frappe = if let Some(c) = interne.as_mut().and_then(Keyboard::try_char) {
            usb::interne();
            Some(c)
        } else {
            usb.composeur.suivant().or_else(|| usb::frappe().and_then(|f| usb.decoder(f)))
        };
        if frappe.is_some() {
            comptes::activite();
        }
        match frappe {
            // Session verrouillée : aucune décision avant le mot de passe.
            Some('\u{f}' | '\u{e}' | VERROU) if comptes::verrouillee() => {}
            Some('\u{f}') => drop(usb::repondre(true)),
            Some('\u{e}') => drop(usb::repondre(false)),
            // Quelqu'un est connecté : la session entière. Sinon, les seuls appareils.
            Some(VERROU) => if !comptes::verrouiller() { usb::verrouiller(!usb::verrouillee()) },
            frappe => return frappe,
        }
    })
}

/// La même saisie pour l'invite du noyau : elle attend une frappe, et rend `\0`
/// quand la ligne d'état de l'USB a changé.
pub(crate) fn attendre(mut saisie: impl FnMut() -> Option<char>) -> impl FnMut() -> char {
    let mut affiche = usb::message();
    move || loop {
        if let Some(c) = saisie() {
            return c;
        }
        let m = usb::message();
        if m != affiche {
            affiche = m;
            return '\0';
        }
        sleep(1);
    }
}

/// Banc : ordres reçus sur le port série, un caractère chacun.
#[cfg(feature = "pile-usb-hostile")]
pub(crate) fn banc() {
    // Un cycle complet à blanc : les tables de la fenêtre des registres et les
    // réserves du noyau restent acquises, ce ne sont pas des pertes.
    let mut s = Superviseur::demarrer();
    (0..usb::MAX).for_each(|i| usb::ordonner(i, fil::O_FINIR));
    while s.pilotes.iter().any(Option::is_some) {
        s.passer(false);
        sleep(1);
    }
    reap();
    let libres = heap::with_pages(|m| Ok(m.free_pages())).unwrap();
    (0..usb::MAX).for_each(usb::oublier);
    let mut s = Superviseur::demarrer();
    let mut finir = false;
    while s.pilotes.iter().any(Option::is_some) {
        let tous = |ordre| s.pilotes.iter().flatten().for_each(|p| usb::ordonner(p.i, ordre));
        match crate::arch::serial::input() {
            Some(c @ (b'v' | b'd')) => usb::verrouiller(c == b'v'),
            Some(c @ (b'a' | b'r')) => usb::noter(format_args!("USB reponse admise={}", usb::repondre(c == b'a'))),
            Some(b's') => tous(fil::O_BILAN),
            Some(b'q') => {
                finir = true;
                tous(fil::O_FINIR)
            }
            Some(c @ b'0'..=b'9') => tous(fil::O_HOSTILE | u64::from(c - b'0') << 8),
            _ => {}
        }
        while let Some((touche, modif)) = usb::frappe() {
            usb::noter(format_args!("USB frappe touche={touche:02x} modif={modif:02x}"));
        }
        s.passer(!finir);
        sleep(1);
    }
    reap();
    let reste = heap::with_pages(|m| Ok(m.free_pages())).unwrap();
    usb::noter(format_args!("USB banc termine relances={} pages_perdues={}", s.relances, libres.saturating_sub(reste)));
}
