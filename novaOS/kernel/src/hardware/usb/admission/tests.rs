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
    assert!(a.demander(0, 1, 7, &mut code));
    assert_eq!((a.message(), a.ordre(0)), (Message::Code(CODE, false), ordre(fil::O_EPROUVER, 1, 7)));
    taper(&mut a, 0, 1, CODE);
    assert_eq!((a.message(), a.ordre(0), a.frappe()), (Message::Accepte, ordre(fil::O_ACCEPTER, 1, 7), None));
    a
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
    a.demander(0, 1, 1, &mut code);
    touche(&mut a, 0, 1, 4);
    a.demander(1, 2, 1, &mut code);
    touche(&mut a, 1, 2, 4);
    touche(&mut a, 9, 1, 4);
    touche(&mut a, 0, 0, 4);
    touche(&mut a, 0, 255, 4);
    assert_eq!(a.frappe(), None);
}

#[test]
fn second_clavier_sur_un_autre_controleur_demande_l_accord() {
    let mut a = premier();
    a.demander(2, 5, 3, &mut code);
    assert_eq!((a.message(), a.ordre(2)), (Message::Question, 0));
    taper(&mut a, 2, 5, CODE);
    assert_eq!(a.message(), Message::Question, "le code ne sert plus une fois un clavier autorisé");
    assert!(a.repondre(true, &mut code));
    assert_eq!(a.ordre(2), ordre(fil::O_ACCEPTER, 5, 3));
    assert!(!a.repondre(true, &mut code));
}

#[test]
fn personne_ne_repond_sans_clavier_autorise() {
    let mut a = Admission::neuve();
    a.demander(0, 1, 1, &mut code);
    assert!(!a.repondre(true, &mut code));
    a.interne();
    assert!(a.repondre(true, &mut code));
}

#[test]
fn trois_codes_faux_puis_clavier_suivant() {
    let mut a = Admission::neuve();
    a.demander(0, 1, 1, &mut code);
    a.demander(0, 2, 2, &mut code);
    a.ordre(0);
    taper(&mut a, 0, 1, [1; 6].map(|_| 5));
    assert_eq!(a.message(), Message::Code(CODE, true));
    taper(&mut a, 0, 1, [5; 6]);
    taper(&mut a, 0, 1, [5; 6]);
    assert_eq!(a.ordre(0), ordre(fil::O_REFUSER, 1, 1));
    assert_eq!((a.ordre(0), a.message()), (ordre(fil::O_EPROUVER, 2, 2), Message::Code(CODE, false)));
    taper(&mut a, 0, 1, CODE);
    assert_eq!(a.message(), Message::Code(CODE, false), "un clavier écarté ne répond plus");
}

#[test]
fn verrou_ferme_les_demandes_et_garde_les_admis() {
    let mut a = premier();
    a.demander(0, 2, 8, &mut code);
    a.verrouiller(true);
    assert!(!a.repondre(true, &mut code));
    assert_eq!(a.ordre(0), fil::O_VERROUILLER);
    assert!(a.demander(0, 3, 9, &mut code));
    assert_eq!((a.ordre(0), a.message()), (ordre(fil::O_REFUSER, 3, 9), Message::Verrouille));
    touche(&mut a, 0, 1, 5);
    assert_eq!(a.frappe(), Some((5, 0)));
    // Un pilote relancé naît verrouillé, et rien n'est éprouvé.
    a.oublier(0, &mut code);
    assert_eq!((a.ordre(0), a.ordre(0)), (fil::O_VERROUILLER, 0));
    a.demander(0, 1, 1, &mut code);
    assert_eq!(a.ordre(0), ordre(fil::O_REFUSER, 1, 1));
}

#[test]
fn dernier_clavier_parti_un_code_est_exige() {
    let mut a = premier();
    a.demander(1, 1, 1, &mut code);
    a.partir(0, 1, &mut code);
    assert_eq!((a.message(), a.ordre(1)), (Message::Code(CODE, false), ordre(fil::O_EPROUVER, 1, 1)));
}

#[test]
fn faits_impossibles_refuses() {
    let mut a = premier();
    assert!(!a.demander(0, 1, 9, &mut code), "slot déjà tenu");
    assert!(!a.demander(0, 0, 9, &mut code) && !a.demander(0, 33, 9, &mut code) && !a.demander(4, 1, 9, &mut code));
    assert!(!a.demander(0, 2, 1 << 48, &mut code));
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
