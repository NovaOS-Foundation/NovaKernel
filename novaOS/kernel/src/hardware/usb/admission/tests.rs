// SPDX-License-Identifier: MIT
use super::*;

const CODE: [u8; 6] = [4, 8, 2, 9, 1, 3];
fn code() -> [u8; 6] {
    CODE
}
fn touche(a: &mut Admission, i: usize, slot: u8, t: u8) {
    a.rapport(i, slot, [0, 0, t, 0, 0, 0, 0, 0], &mut code);
    a.rapport(i, slot, [0; 8], &mut code);
}
fn taper(a: &mut Admission, i: usize, slot: u8, c: [u8; 6]) {
    c.iter().for_each(|c| touche(a, i, slot, if *c == 0 { 0x27 } else { 0x1d + c }));
}
fn ordre(nature: u64, slot: u64, date: u64) -> u64 {
    nature | slot << 8 | date << 16
}
fn premier() -> Admission {
    let mut a = Admission::neuve();
    assert!(a.demander(0, 1, 4, 7, &mut code));
    assert_eq!((a.message(), a.ordre(0)), (Message::Code(CODE, false, 0), ordre(fil::O_EPROUVER, 1, 7)));
    taper(&mut a, 0, 1, CODE);
    assert_eq!((a.message(), a.ordre(0), a.frappe()), (Message::Accepte, ordre(fil::O_ACCEPTER, 1, 7), None));
    a
}

#[test]
fn chiffres_recus_affiches() {
    let mut a = Admission::neuve();
    a.demander(0, 1, 4, 1, &mut code);
    a.demander(0, 2, 5, 2, &mut code);
    assert!(a.rapport(0, 2, [0, 0, 0x1e, 0, 0, 0, 0, 0], &mut code));
    assert!(!a.rapport(0, 2, [0; 8], &mut code));
    assert_eq!(a.message(), Message::Code(CODE, false, 1));
}

#[test]
fn premier_clavier_par_le_code() {
    let mut a = premier();
    touche(&mut a, 0, 1, 4);
    assert_eq!((a.frappe(), a.frappe()), (Some((4, 0)), None));
}

#[test]
fn frappes_sans_accord_ignorees() {
    let mut a = Admission::neuve();
    touche(&mut a, 0, 30, 4);
    a.demander(0, 1, 4, 1, &mut code);
    touche(&mut a, 0, 1, 4);
    a.demander(1, 2, 4, 1, &mut code);
    touche(&mut a, 1, 2, 4);
    touche(&mut a, 9, 1, 4);
    touche(&mut a, 0, 0, 4);
    touche(&mut a, 0, 255, 4);
    assert_eq!(a.frappe(), None);
}

#[test]
fn second_clavier_sur_un_autre_controleur_demande_l_accord() {
    let mut a = premier();
    a.demander(2, 5, 4, 3, &mut code);
    assert_eq!((a.message(), a.ordre(2)), (Message::Question(4, true), 0));
    taper(&mut a, 2, 5, CODE);
    assert_eq!(a.message(), Message::Question(4, true), "le code ne sert plus une fois un clavier autorisé");
    assert!(!a.repondre(true, &mut code), "trop tôt pour avoir lu la question");
    a.heure(1000, &mut code);
    assert!(a.repondre(true, &mut code));
    assert_eq!(a.ordre(2), ordre(fil::O_ACCEPTER, 5, 3));
    assert!(!a.repondre(true, &mut code));
}

#[test]
fn personne_ne_repond_sans_clavier_autorise() {
    let mut a = Admission::neuve();
    a.demander(0, 1, 4, 1, &mut code);
    assert!(!a.repondre(true, &mut code));
    a.interne(&mut code);
    a.heure(1000, &mut code);
    assert!(a.repondre(true, &mut code));
}

#[test]
fn un_appareil_interne_muet_ne_vole_pas_le_code() {
    let mut a = Admission::neuve();
    a.demander(0, 5, 8, 1, &mut code);
    a.heure(9000, &mut code);
    a.demander(0, 6, 4, 2, &mut code);
    assert_eq!([a.ordre(0), a.ordre(0)], [ordre(fil::O_EPROUVER, 5, 1), ordre(fil::O_EPROUVER, 6, 2)]);
    taper(&mut a, 0, 6, CODE);
    assert_eq!(a.ordre(0), ordre(fil::O_ACCEPTER, 6, 2));
    // L'autre reste bloqué, et l'écran le nomme.
    assert_eq!(a.message(), Message::Question(8, true));
    touche(&mut a, 0, 5, 4);
    assert_eq!(a.frappe(), None);
    a.heure(9500, &mut code);
    assert!(!a.repondre(true, &mut code));
    a.heure(10_000, &mut code);
    assert!(a.repondre(false, &mut code));
    assert_eq!((a.ordre(0), a.message()), (ordre(fil::O_REFUSER, 5, 1), Message::Refuse));
}

#[test]
fn une_question_ne_change_pas_sous_les_yeux() {
    let mut a = premier();
    a.heure(9000, &mut code);
    a.demander(1, 1, 7, 1, &mut code);
    a.heure(10_000, &mut code);
    a.demander(0, 2, 3, 1, &mut code);
    assert_eq!(a.message(), Message::Question(7, false));
    a.partir(1, 1, &mut code);
    assert_eq!(a.message(), Message::Question(3, false));
    assert!(!a.repondre(true, &mut code), "la nouvelle question doit être lue");
}

#[test]
fn codes_faux_communs_et_pause_croissante() {
    let mut a = Admission::neuve();
    let mut t = 0;
    let mut attentes = [0; 8];
    for (n, attente) in attentes.iter_mut().enumerate() {
        a.demander(0, 1, 4, 2 * n as u64, &mut code);
        a.demander(0, 2, 5, 2 * n as u64 + 1, &mut code);
        taper(&mut a, 0, 1, [5; 6]);
        assert_eq!(a.message(), Message::Code(CODE, true, 0));
        taper(&mut a, 0, 2, [5; 6]);
        taper(&mut a, 0, 1, [5; 6]);
        assert_eq!(a.message(), Message::Pause);
        taper(&mut a, 0, 2, CODE);
        assert_eq!(a.message(), Message::Pause, "l'ancien code ne vaut plus");
        let debut = t;
        while a.message() == Message::Pause {
            t += 500;
            a.heure(t, &mut code);
        }
        *attente = t - debut;
        a.partir(0, 2, &mut code);
        while a.ordre(0) != 0 {}
    }
    assert_eq!(attentes, [1000, 2000, 4000, 8000, 16_000, 32_000, 64_000, 64_000]);
}

#[test]
fn verrou_ferme_les_demandes_et_garde_les_admis() {
    let mut a = premier();
    a.demander(0, 2, 4, 8, &mut code);
    a.verrouiller(true, &mut code);
    assert!(!a.repondre(true, &mut code));
    assert_eq!(a.ordre(0), fil::O_VERROUILLER);
    assert!(a.demander(0, 3, 4, 9, &mut code));
    assert_eq!((a.ordre(0), a.message()), (ordre(fil::O_REFUSER, 3, 9), Message::Verrouille));
    touche(&mut a, 0, 1, 5);
    assert_eq!(a.frappe(), Some((5, 0)));
    // Un pilote relancé naît verrouillé, et rien n'est éprouvé.
    a.oublier(0, &mut code);
    assert_eq!((a.ordre(0), a.ordre(0)), (fil::O_VERROUILLER, 0));
    a.demander(0, 1, 4, 1, &mut code);
    assert_eq!(a.ordre(0), ordre(fil::O_REFUSER, 1, 1));
}

#[test]
fn dernier_clavier_parti_un_code_est_exige() {
    let mut a = premier();
    a.demander(1, 1, 4, 1, &mut code);
    a.partir(0, 1, &mut code);
    assert_eq!((a.message(), a.ordre(1)), (Message::Code(CODE, false, 0), ordre(fil::O_EPROUVER, 1, 1)));
}

#[test]
fn faits_impossibles_refuses() {
    let mut a = premier();
    assert!(!a.demander(0, 1, 4, 9, &mut code), "slot déjà tenu");
    assert!(!a.demander(0, 0, 4, 9, &mut code) && !a.demander(0, 33, 4, 9, &mut code) && !a.demander(4, 1, 4, 9, &mut code));
    assert!(!a.demander(0, 2, 4, 1 << 48, &mut code));
}

#[test]
fn touche_tenue_et_debordement() {
    let mut a = premier();
    for r in [[2, 0, 4, 0, 0, 0, 0, 0], [2, 0, 4, 5, 5, 0, 0, 0], [0, 0, 1, 1, 1, 1, 1, 1], [0, 0, 4, 5, 0, 0, 0, 0]] {
        a.rapport(0, 1, r, &mut code);
    }
    assert_eq!([a.frappe(), a.frappe(), a.frappe()], [Some((4, 2)), Some((5, 2)), None]);
}

#[test]
fn ordres_bornes() {
    let mut a = Admission::neuve();
    (0..ORDRES).for_each(|_| a.ordonner(0, fil::O_BILAN));
    assert!(!a.sourd(0));
    a.ordonner(0, fil::O_BILAN);
    assert!(a.sourd(0));
}

#[test]
fn hub_plein_de_claviers_ne_rend_pas_le_pilote_sourd() {
    let n = SLOTS as u8 - 1;
    let mut a = Admission::neuve();
    for s in 1..=n {
        assert!(a.demander(0, s, 1, s.into(), &mut code));
        assert_eq!(a.ordre(0), ordre(fil::O_EPROUVER, s.into(), s.into()));
    }
    // Code perdu, puis un nouveau : tous les claviers restants sont éprouvés d'un coup.
    (0..3).for_each(|_| taper(&mut a, 0, 1, [0; 6]));
    a.heure(PAUSE_MAX_MS, &mut code);
    assert!(!a.sourd(0));
    // De même quand un administrateur bloque les ports.
    a.interne(&mut code);
    a.bloquer(true, &mut code);
    assert!(!a.sourd(0));
}

#[test]
fn hub_qui_se_rebranche_en_boucle_ne_rend_pas_le_pilote_sourd() {
    let n = SLOTS as u8 - 1;
    let mut a = Admission::neuve();
    // Le pilote, occupé ailleurs, ne prend aucun ordre.
    for tour in 0..50u64 {
        (1..=n).for_each(|s| assert!(a.demander(0, s, 1, tour * 100 + u64::from(s), &mut code)));
        assert!(!a.sourd(0));
        if tour < 49 {
            (1..=n).for_each(|s| a.partir(0, s, &mut code));
        }
    }
    // Restent les seuls ordres du dernier branchement, dans l'ordre.
    for s in 1..=n {
        assert_eq!(a.ordre(0), ordre(fil::O_EPROUVER, s.into(), 4900 + u64::from(s)));
    }
    assert_eq!(a.ordre(0), 0);
}
#[test]
fn refuser_remplace_les_ordres_du_meme_appareil() {
    let mut a = Admission::neuve();
    assert!(a.demander(0, 1, 1, 7, &mut code));
    assert!(a.demander(0, 2, 1, 8, &mut code));
    a.verrouiller(true, &mut code);
    a.verrouiller(false, &mut code);
    a.viser(0, 1, fil::O_REFUSER);
    assert_eq!(a.ordre(0), ordre(fil::O_EPROUVER, 2, 8));
    assert_eq!(a.ordre(0), fil::O_VERROUILLER);
    assert_eq!(a.ordre(0), fil::O_DEVERROUILLER);
    assert_eq!(a.ordre(0), ordre(fil::O_REFUSER, 1, 7));
}
#[test]
fn verrouiller_remplace_les_verrous_en_attente() {
    let mut a = Admission::neuve();
    assert!(a.demander(0, 1, 1, 7, &mut code));
    a.verrouiller(true, &mut code);
    a.ordonner(0, fil::O_CLE_CHERCHER | 1 << 8);
    for _ in 0..4 * ORDRES {
        a.verrouiller(false, &mut code);
        a.verrouiller(true, &mut code);
    }
    a.verrouiller(false, &mut code);
    assert!(!a.sourd(0));
    // Le verrou passe toujours, puis son contraire ; le reste garde sa place.
    let recus: [u64; 5] = core::array::from_fn(|_| a.ordre(0));
    assert_eq!(recus, [ordre(fil::O_EPROUVER, 1, 7), fil::O_CLE_CHERCHER | 1 << 8, fil::O_VERROUILLER, fil::O_DEVERROUILLER, 0]);
}

// --- Clés et disques ---------------------------------------------------------------

const ISSUE: Result<(u8, bool), u8> = Ok((3, true));
/// Un clavier interne, puis une clé dont la question est affichée depuis assez longtemps.
fn cle() -> Admission {
    let mut a = Admission::neuve();
    a.interne(&mut code);
    assert!(a.demander_support(1, 2, 6, 9, &mut code));
    assert_eq!((a.message(), a.ordre(1), a.depose(1)), (Message::QuestionSupport(6, true), 0, false));
    a.heure(LECTURE_MS, &mut code);
    a
}

#[test]
fn support_ouvert_par_un_accord_et_pour_un_seul_depot() {
    let mut a = cle();
    assert!(a.repondre(true, &mut code));
    assert_eq!((a.message(), a.ordre(1)), (Message::Ecriture, ordre(fil::O_ACCEPTER, 2, 9)));
    // Seul le pilote de ce contrôleur lit le journal, et seulement maintenant.
    assert_eq!((a.depose(0), a.depose(1), a.depose(9)), (false, true, false));
    a.conclure(1, 2, ISSUE, &mut code);
    assert_eq!((a.message(), a.depose(1)), (Message::Journal(3, true), false));
    a.conclure(1, 2, Err(4), &mut code);
    assert_eq!(a.message(), Message::Journal(3, true));
    // Rebranchée, la même clé redevient inconnue.
    assert!(a.demander_support(1, 2, 6, 10, &mut code));
    assert_eq!((a.message(), a.depose(1)), (Message::QuestionSupport(6, true), false));
}

#[test]
fn support_refuse_ou_reponse_trop_rapide() {
    let mut a = Admission::neuve();
    a.interne(&mut code);
    a.demander_support(0, 1, 6, 9, &mut code);
    assert!(!a.repondre(true, &mut code));
    assert_eq!((a.depose(0), a.ordre(0)), (false, 0));
    let mut a = cle();
    assert!(a.repondre(false, &mut code));
    assert_eq!((a.message(), a.ordre(1), a.depose(1)), (Message::SupportRefuse, ordre(fil::O_REFUSER, 2, 9), false));
    assert!(!a.repondre(true, &mut code));
}

#[test]
fn support_sans_clavier_reste_ferme_et_ne_recoit_aucun_code() {
    let mut a = Admission::neuve();
    a.demander_support(0, 1, 6, 9, &mut code);
    a.heure(60_000, &mut code);
    assert_eq!((a.message(), a.ordre(0), a.repondre(true, &mut code)), (Message::SupportBloque(6), 0, false));
    // Une clé qui se dit clavier plus tard ne tape rien, même le bon code.
    taper(&mut a, 0, 1, CODE);
    assert_eq!((a.frappe(), a.depose(0), a.message()), (None, false, Message::SupportBloque(6)));
    // Un clavier en attente reçoit son code malgré la clé.
    a.demander(0, 2, 4, 10, &mut code);
    assert_eq!(a.message(), Message::Code(CODE, false, 0));
    taper(&mut a, 0, 2, CODE);
    assert_eq!(a.message(), Message::QuestionSupport(6, true));
}

#[test]
fn clavier_avant_support_et_delai_repris() {
    let mut a = cle();
    a.demander(0, 1, 4, 7, &mut code);
    assert_eq!((a.message(), a.repondre(true, &mut code)), (Message::Question(4, true), false));
    a.heure(2 * LECTURE_MS, &mut code);
    assert!(a.repondre(true, &mut code));
    // L'accord valait pour le clavier : la clé attend sa propre réponse.
    assert_eq!((a.message(), a.depose(1), a.repondre(true, &mut code)), (Message::QuestionSupport(6, true), false, false));
}

#[test]
fn un_seul_support_ouvert() {
    let mut a = cle();
    a.demander_support(0, 3, 8, 11, &mut code);
    a.repondre(true, &mut code);
    a.heure(5 * LECTURE_MS, &mut code);
    assert_eq!((a.message(), a.repondre(true, &mut code), a.depose(0)), (Message::Ecriture, false, false));
    a.conclure(1, 2, Err(4), &mut code);
    assert_eq!(a.message(), Message::QuestionSupport(8, true));
}

#[test]
fn retrait_pendant_la_question_ou_le_depot() {
    let mut a = cle();
    a.partir(1, 2, &mut code);
    assert!(!a.repondre(true, &mut code));
    // Un autre appareil au même slot n'hérite de rien.
    a.demander_support(1, 2, 6, 12, &mut code);
    assert!(!a.repondre(true, &mut code));
    a.heure(3 * LECTURE_MS, &mut code);
    a.repondre(true, &mut code);
    assert_eq!(a.ordre(1), ordre(fil::O_ACCEPTER, 2, 12));
    a.partir(1, 2, &mut code);
    assert_eq!((a.message(), a.depose(1)), (Message::JournalRefuse(RETIRE), false));
    a.conclure(1, 2, ISSUE, &mut code);
    assert_eq!(a.message(), Message::JournalRefuse(RETIRE));
}

#[test]
fn verrou_et_pilote_tombe_referment_les_supports() {
    let mut a = cle();
    a.verrouiller(true, &mut code);
    assert_eq!((a.message(), a.repondre(true, &mut code), a.ordre(1)), (Message::Verrouille, false, fil::O_VERROUILLER));
    a.demander_support(1, 3, 6, 13, &mut code);
    assert_eq!((a.message(), a.ordre(1)), (Message::Verrouille, ordre(fil::O_REFUSER, 3, 13)));
    let mut a = cle();
    a.repondre(true, &mut code);
    a.oublier(1, &mut code);
    assert_eq!((a.message(), a.depose(1), a.ordre(1)), (Message::JournalRefuse(0), false, 0));
}

#[test]
fn conclusion_sans_accord_ignoree() {
    let mut a = cle();
    a.conclure(1, 2, ISSUE, &mut code);
    a.conclure(1, 40, ISSUE, &mut code);
    a.conclure(7, 2, ISSUE, &mut code);
    assert_eq!((a.message(), a.depose(1)), (Message::QuestionSupport(6, true), false));
}

// --- Clé des comptes ----------------------------------------------------------------

/// Clé acceptée, dont les comptes viennent d'être remis.
fn comptes() -> Admission {
    let mut a = cle();
    assert!(!a.garder(1, 2) && a.comptes().is_none(), "rien sans accord");
    assert!(a.repondre(true, &mut code) && a.ouvre(1) && !a.ouvre(0));
    assert_eq!(a.ordre(1), ordre(fil::O_ACCEPTER, 2, 9));
    assert!(!a.garder(0, 2) && !a.garder(1, 3) && a.garder(1, 2) && !a.garder(1, 2));
    assert_eq!((a.message(), a.comptes(), a.ouvre(1), a.depose(1)), (Message::Comptes, Some((1, 2)), false, false));
    a
}

#[test]
fn cle_des_comptes_gardee_puis_journal_a_la_demande() {
    let mut a = comptes();
    assert!(a.ecrire_comptes(1) && !a.ecrire_comptes(2));
    assert_eq!(a.ordre(1), ordre(fil::O_COMPTES + 1, 2, 9));
    assert!(!a.repondre(true, &mut code), "le second accord doit être voulu");
    a.heure(3 * LECTURE_MS, &mut code);
    assert!(!a.repondre(false, &mut code) && a.repondre(true, &mut code) && a.depose(1));
    assert_eq!((a.message(), a.ordre(1)), (Message::Ecriture, ordre(fil::O_JOURNAL, 2, 9)));
    assert!(!a.repondre(true, &mut code), "un dépôt à la fois");
    a.conclure(1, 2, ISSUE, &mut code);
    assert_eq!((a.message(), a.depose(1), a.comptes()), (Message::JournalGarde(3, true), false, Some((1, 2))));
}

#[test]
fn cle_des_comptes_et_verrou() {
    let mut a = comptes();
    a.heure(5000, &mut code);
    a.verrouiller(true, &mut code);
    assert_eq!((a.comptes(), a.ordre(1)), (Some((1, 2)), fil::O_VERROUILLER));
    assert!(!a.repondre(true, &mut code), "aucun dépôt session verrouillée");
    // La trace du déverrouillage peut encore être écrite.
    assert!(a.ecrire_comptes(0));
}

#[test]
fn cle_des_comptes_partie_ou_douteuse() {
    let mut a = comptes();
    // Une seconde clé attend : une seule est ouverte.
    a.demander_support(0, 1, 3, 1, &mut code);
    assert_eq!(a.message(), Message::Comptes);
    a.perdre_comptes(0, 1, &mut code);
    assert!(a.comptes().is_some());
    a.perdre_comptes(1, 2, &mut code);
    assert_eq!((a.comptes(), a.ecrire_comptes(0), a.message()), (None, false, Message::QuestionSupport(3, true)));
    let mut a = comptes();
    a.partir(1, 2, &mut code);
    assert_eq!((a.comptes(), a.message()), (None, Message::ComptesPartis));
    let mut a = comptes();
    a.oublier(1, &mut code);
    assert_eq!((a.comptes(), a.message()), (None, Message::ComptesPartis));
}

// --- Clé de démarrage ouverte sans accord --------------------------------------------

/// Pilote prêt, identité du disque de démarrage connue, une clé branchée.
fn allumage() -> Admission {
    let mut a = Admission::neuve();
    a.connaitre_demarrage();
    a.pret(1);
    assert!(a.demander_support(1, 2, 6, 9, &mut code));
    a
}

#[test]
fn cle_de_demarrage_ouverte_seule() {
    let mut a = allumage();
    a.interne(&mut code);
    a.heure(SEULE_MS - 1, &mut code);
    assert_eq!((a.message(), a.ordre(1), a.ouvre(1)), (Message::Pret, 0, false));
    a.heure(SEULE_MS, &mut code);
    assert_eq!((a.message(), a.ordre(1)), (Message::Ecriture, ordre(fil::O_ACCEPTER, 2, 9)));
    // Elle peut remettre ses comptes, mais ne reçoit pas le journal.
    assert!(a.ouvre(1) && !a.depose(1) && !a.ouvre(0));
    assert!(a.garder(1, 2) && a.comptes() == Some((1, 2)));
    // Le journal garde son accord.
    a.heure(SEULE_MS + LECTURE_MS, &mut code);
    assert!(a.repondre(true, &mut code) && a.depose(1));
}

#[test]
fn autre_cle_au_demarrage_ecartee() {
    let mut a = allumage();
    a.heure(SEULE_MS, &mut code);
    a.ordre(1);
    a.conclure(1, 2, Err(9), &mut code);
    assert_eq!((a.message(), a.ouvre(1), a.comptes()), (Message::NonReconnu(9), false, None));
    // Rebranchée plus tard, elle attend un accord.
    a.interne(&mut code);
    a.heure(DEMARRAGE_MS, &mut code);
    assert!(a.demander_support(1, 2, 6, 10, &mut code));
    a.heure(DEMARRAGE_MS + 10 * SEULE_MS, &mut code);
    assert_eq!((a.message(), a.ordre(1)), (Message::QuestionSupport(6, false), 0));
}

#[test]
fn jamais_ouverte_seule_sans_certitude() {
    // Une seconde clé, arrivée après le démarrage : l'utilisateur choisit.
    let mut a = Admission::neuve();
    a.pret(1);
    a.demander_support(1, 2, 6, 9, &mut code);
    a.interne(&mut code);
    a.heure(DEMARRAGE_MS, &mut code);
    a.demander_support(1, 3, 7, 10, &mut code);
    a.connaitre_demarrage();
    a.heure(10 * SEULE_MS, &mut code);
    assert_eq!((a.ordre(1), a.ouvre(1), a.examine(1)), (0, false, false));
    assert!(matches!(a.message(), Message::QuestionSupport(..)));
    // Identité du démarrage inconnue.
    let mut a = Admission::neuve();
    a.pret(1);
    a.demander_support(1, 2, 6, 9, &mut code);
    a.heure(10 * SEULE_MS, &mut code);
    assert_eq!((a.ordre(1), a.message()), (0, Message::SupportBloque(6)));
    // Session verrouillée avant l'essai.
    let mut a = allumage();
    a.verrouiller(true, &mut code);
    a.heure(10 * SEULE_MS, &mut code);
    assert!(a.ordre(1) == fil::O_VERROUILLER && a.ordre(1) == 0 && !a.ouvre(1));
    // Un pilote relancé n'a plus ce droit.
    let mut a = allumage();
    a.oublier(1, &mut code);
    a.heure(DEMARRAGE_MS + 1, &mut code);
    a.pret(1);
    a.demander_support(1, 2, 6, 11, &mut code);
    a.heure(DEMARRAGE_MS + 10 * SEULE_MS, &mut code);
    assert_eq!((a.ordre(1), a.ouvre(1)), (0, false));
}

/// Une seconde clé dès le démarrage, sur un autre contrôleur.
fn deux_cles() -> Admission {
    let mut a = allumage();
    a.interne(&mut code);
    a.pret(0);
    assert!(a.demander_support(0, 1, 3, 4, &mut code));
    a.heure(SEULE_MS - 1, &mut code);
    assert_eq!((a.message(), a.ordre(0), a.ordre(1)), (Message::Pret, 0, 0));
    a.heure(SEULE_MS, &mut code);
    // Une à la fois, et rien d'autre à lire que l'identité du démarrage.
    assert_eq!((a.message(), a.ordre(0), a.ordre(1)), (Message::Ecriture, ordre(fil::O_RECONNAITRE, 1, 4), 0));
    assert!(a.examine(0) && !a.examine(1) && !a.ouvre(0) && !a.depose(0) && !a.garder(0, 1));
    a
}

#[test]
fn deux_cles_au_demarrage_la_bonne_trouvee() {
    // L'autre d'abord : écartée, la clé restante s'ouvre comme si elle était seule.
    let mut a = deux_cles();
    a.conclure(0, 1, Err(9), &mut code);
    assert_eq!((a.ordre(0), a.ordre(1)), (0, ordre(fil::O_ACCEPTER, 2, 9)));
    assert!(a.garder(1, 2));
    // La bonne d'abord : l'autre est vérifiée avant de l'ouvrir. Même ports bloqués.
    let mut a = deux_cles();
    a.bloquer(true, &mut code);
    assert!(a.reconnaitre(0, 1, &mut code) && !a.reconnaitre(0, 1, &mut code));
    assert_eq!((a.ordre(0), a.ordre(1), a.ouvre(0)), (0, ordre(fil::O_RECONNAITRE, 2, 9), false));
    a.conclure(1, 2, Err(9), &mut code);
    assert_eq!((a.ordre(0), a.ordre(1)), (ordre(fil::O_OUVRIR, 1, 4), 0));
    assert!(a.ouvre(0) && !a.depose(0) && a.garder(0, 1));
}

#[test]
fn copie_de_la_cle_au_demarrage_l_utilisateur_choisit() {
    let deux = || {
        let mut a = deux_cles();
        a.reconnaitre(0, 1, &mut code);
        a.ordre(1);
        a.reconnaitre(1, 2, &mut code);
        a.heure(10 * SEULE_MS, &mut code);
        assert_eq!((a.message(), a.ordre(0), a.ordre(1)), (Message::QuestionSupport(3, true), 0, 0));
        a
    };
    let mut a = deux();
    a.heure(20 * SEULE_MS, &mut code);
    assert!(a.repondre(true, &mut code));
    assert_eq!(a.ordre(0), ordre(fil::O_OUVRIR, 1, 4));
    assert!(a.garder(0, 1) && !a.garder(1, 2));
    // L'une refusée, l'autre est seule.
    let mut a = deux();
    a.heure(20 * SEULE_MS, &mut code);
    assert!(a.repondre(false, &mut code));
    assert_eq!((a.ordre(0), a.ordre(1)), (ordre(fil::O_REFUSER, 1, 4), ordre(fil::O_OUVRIR, 2, 9)));
    // Verrou : le pilote les avait admises, il doit les retirer.
    let mut a = deux();
    a.verrouiller(true, &mut code);
    assert_eq!((a.ordre(0), a.ordre(1)), (ordre(fil::O_REFUSER, 1, 4), ordre(fil::O_REFUSER, 2, 9)));
}

#[test]
fn examen_interrompu() {
    // Partie, ou pilote tombé : l'autre reste, et s'ouvre seule.
    for tombe in [false, true] {
        let mut a = deux_cles();
        if tombe { a.oublier(0, &mut code) } else { a.partir(0, 1, &mut code) }
        assert_eq!((a.ordre(1), a.ouvre(1)), (ordre(fil::O_ACCEPTER, 2, 9), true));
    }
    // Verrouillée pendant l'examen : rien ne reste ouvert.
    let mut a = deux_cles();
    a.verrouiller(true, &mut code);
    assert!(a.reconnaitre(0, 1, &mut code) && !a.ouvre(0));
    assert_eq!((a.ordre(0), a.ordre(0)), (fil::O_VERROUILLER, ordre(fil::O_REFUSER, 1, 4)));
}

#[test]
fn cle_seule_partie_ou_pilote_tombe() {
    let mut a = allumage();
    a.heure(SEULE_MS, &mut code);
    a.partir(1, 2, &mut code);
    assert_eq!((a.message(), a.ouvre(1)), (Message::NonReconnu(RETIRE), false));
    let mut a = allumage();
    a.heure(SEULE_MS, &mut code);
    a.oublier(1, &mut code);
    assert_eq!((a.message(), a.ouvre(1)), (Message::NonReconnu(0), false));
}

#[test]
fn ports_bloques() {
    // Clavier admis, clé des comptes ouverte, second clavier du démarrage encore en question.
    let mut a = premier();
    a.pret(0);
    a.connaitre_demarrage();
    a.demander_support(0, 2, 5, 2, &mut code);
    a.demander(0, 3, 6, 3, &mut code);
    a.heure(1000, &mut code);
    assert_eq!(a.ordre(0), ordre(fil::O_ACCEPTER, 2, 2));
    assert!(a.garder(0, 2));
    a.heure(9000, &mut code);
    a.demander(0, 4, 7, 4, &mut code);
    a.bloquer(true, &mut code);
    // Le clavier branché après le démarrage est écarté, celui du démarrage attend toujours.
    assert_eq!((a.ordre(0), a.ordre(0)), (ordre(fil::O_REFUSER, 4, 4), 0));
    assert_eq!(a.message(), Message::Question(6, true));
    a.heure(20_000, &mut code);
    assert!(a.repondre(true, &mut code));
    assert_eq!(a.ordre(0), ordre(fil::O_ACCEPTER, 3, 3));
    // Plus rien de nouveau n'entre, et aucune question ne le propose.
    a.demander(1, 1, 1, 5, &mut code);
    a.demander_support(1, 2, 2, 6, &mut code);
    assert_eq!((a.ordre(1), a.ordre(1)), (ordre(fil::O_REFUSER, 1, 5), ordre(fil::O_REFUSER, 2, 6)));
    assert_eq!(a.message(), Message::Ecarte);
    touche(&mut a, 1, 1, 4);
    assert_eq!(a.frappe(), None);
    // Les claviers et la clé des comptes servent toujours, journal compris.
    touche(&mut a, 0, 1, 4);
    touche(&mut a, 0, 3, 5);
    assert_eq!((a.frappe(), a.frappe()), (Some((4, 0)), Some((5, 0))));
    assert!(a.ecrire_comptes(0) && a.repondre(true, &mut code));
}

#[test]
fn ports_bloques_cle_de_demarrage_rebranchee() {
    let mut a = premier();
    a.bloquer(true, &mut code);
    assert_eq!(a.message(), Message::Bloques);
    a.heure(9000, &mut code);
    // La clé des comptes manque : un support se propose, jamais de lui-même.
    a.demander_support(0, 2, 5, 2, &mut code);
    a.demander_support(0, 3, 6, 3, &mut code);
    a.heure(10_000, &mut code);
    assert_eq!((a.message(), a.ordre(0)), (Message::QuestionSupport(5, false), 0));
    assert!(a.repondre(true, &mut code));
    // Ouvert pour remettre des comptes seulement, et les autres sont écartés.
    assert_eq!((a.ordre(0), a.ordre(0)), (ordre(fil::O_ACCEPTER, 2, 2), ordre(fil::O_REFUSER, 3, 3)));
    assert!(a.ouvre(0) && !a.depose(0));
    a.conclure(0, 2, Err(9), &mut code);
    assert_eq!(a.message(), Message::NonReconnu(9));
    a.demander_support(0, 4, 5, 4, &mut code);
    a.heure(11_000, &mut code);
    assert!(a.repondre(true, &mut code) && a.garder(0, 4));
    // Rendus, les ports redemandent un accord comme avant.
    a.bloquer(false, &mut code);
    assert_eq!(a.message(), Message::Debloques);
    a.demander(1, 1, 1, 5, &mut code);
    assert_eq!(a.message(), Message::Question(1, false));
}

#[test]
fn ports_bloques_et_session_verrouillee() {
    let mut a = premier();
    a.bloquer(true, &mut code);
    a.verrouiller(true, &mut code);
    a.heure(9000, &mut code);
    a.demander(1, 1, 1, 5, &mut code);
    assert_eq!((a.ordre(1), a.ordre(1)), (fil::O_VERROUILLER, ordre(fil::O_REFUSER, 1, 5)));
    a.verrouiller(false, &mut code);
    a.demander(1, 2, 1, 6, &mut code);
    assert_eq!((a.ordre(1), a.ordre(1)), (fil::O_DEVERROUILLER, ordre(fil::O_REFUSER, 2, 6)));
}
