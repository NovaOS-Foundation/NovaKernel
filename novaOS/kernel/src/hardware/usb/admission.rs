// SPDX-License-Identifier: MIT
//! Qui a le droit de taper. Décidé ici, dans le noyau, et non par le pilote :
//! un pilote pris en main n'accepte rien lui-même et ne voit jamais le code.
//!
//! Sans dépendance ni accès matériel, pour être essayé sur l'hôte.
#[path = "../../../../libs/xhci/src/epreuve.rs"]
mod epreuve;
#[path = "../../../../user/usb/fil.rs"]
#[allow(dead_code)]
mod fil;

use epreuve::{CHIFFRES, Epreuve, Etape};

pub const CONTROLEURS: usize = 4;
/// Slots ouverts au plus par le pilote, numérotés à partir de un.
const SLOTS: usize = 33;
/// Ordres en attente par pilote. Un code perdu ou des ports bloqués en donnent un par slot d'un
/// seul coup, et un hub qui se rebranche en boucle autant à chaque fois : ceux d'un appareil
/// parti sont donc retirés, sinon le pilote passerait pour sourd.
const ORDRES: usize = 4 * SLOTS;
const FRAPPES: usize = 64;
/// Codes faux permis pour un code affiché, tous claviers confondus.
const FAUX: u8 = 3;
/// Attente après un code perdu, doublée à chaque fois jusqu'au plafond : un
/// appareil qui essaie des codes au hasard n'aboutit pas en un temps utile.
const PAUSE_MS: u64 = 1000;
const PAUSE_MAX_MS: u64 = 64_000;
/// Une question reste affichée ce temps avant qu'une réponse compte : une
/// frappe destinée à la précédente ne décide pas de la suivante.
const LECTURE_MS: u64 = 1000;
/// Motif d'un support retiré pendant le dépôt (`xhci::stockage::Motif`).
const RETIRE: u8 = 1;
/// Au-delà de ce délai après le départ du pilote, l'appareil vient d'être branché.
const DEMARRAGE_MS: u64 = 5000;

/// Temps laissé à une seconde clé pour se montrer avant d'ouvrir seule la première.
const SEULE_MS: u64 = 1000;

/// Rend un code neuf, tiré du générateur du noyau.
pub type Tirage<'a> = &'a mut dyn FnMut() -> [u8; CHIFFRES];

#[derive(Clone, Copy)]
enum Etat {
    Libre,
    Demande,
    Epreuve(Epreuve),
    Admis,
    /// Clé ou disque, à accepter. Jamais par un code : seul un clavier autorisé
    /// ouvre un support.
    Support,
    /// Présent au démarrage avec d'autres : en cours de vérification. Il ne remet rien.
    Examen,
    /// Vérifié : c'est la clé de démarrage, ou sa copie. Encore à ouvrir.
    Connu,
    /// Présent au démarrage et seul : ouvert sans accord, le temps de vérifier que c'est la clé
    /// de démarrage. Il peut remettre des comptes, jamais recevoir le journal.
    Reconnu,
    /// Ouvert pour un seul travail : remettre les comptes, ou recevoir le journal.
    Ouvert,
    /// Clé des comptes, gardée ouverte. Vrai pendant un dépôt du journal.
    Comptes(bool),
}
#[derive(Clone, Copy)]
struct Place {
    etat: Etat,
    date: u64,
    port: u8,
    /// Déjà là au démarrage du pilote.
    ancien: bool,
    /// Là depuis le premier départ du pilote, et depuis quand il attend. Un support peut alors
    /// s'essayer sans accord, un clavier servir malgré des ports bloqués.
    seul: Option<u64>,
    /// Un premier rapport est arrivé pendant l'épreuve.
    lu: bool,
    avant: [u8; 6],
}

impl Etat {
    /// Clé ou disque à ouvrir, vérifié ou non.
    fn support(&self) -> bool {
        matches!(self, Etat::Support | Etat::Connu)
    }
    /// Un support travaille, ou garde les comptes : aucun autre ne s'ouvre.
    fn sert(&self) -> bool {
        matches!(self, Etat::Examen | Etat::Reconnu | Etat::Ouvert | Etat::Comptes(_))
    }
}

impl Place {
    fn reconnu(&self) -> bool {
        matches!(self.etat, Etat::Reconnu)
    }
}

/// Ce que l'écran doit dire. Le texte appartient au noyau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Rien,
    /// Un pilote sert au moins un contrôleur.
    Pret,
    /// Recopier ce code sur le clavier branché ; vrai après un code faux ;
    /// chiffres déjà reçus.
    Code([u8; CHIFFRES], bool, u8),
    /// Le clavier de ce port attend l'accord d'un clavier déjà autorisé. Vrai
    /// s'il était branché dès le démarrage.
    Question(u8, bool),
    /// Trop de codes faux : le prochain code se fait attendre.
    Pause,
    Accepte,
    Refuse,
    /// Une clé ou un disque attend sur ce port, sans clavier pour décider.
    SupportBloque(u8),
    /// Même question que pour un clavier, pour écrire le journal.
    QuestionSupport(u8, bool),
    SupportRefuse,
    /// Ouvert sans accord, il n'est pas la clé de démarrage ou n'a pas pu servir.
    NonReconnu(u8),
    /// Dépôt en cours.
    Ecriture,
    /// Dossier BOOT écrit ; faux si le support ne confirme pas ses écritures.
    Journal(u8, bool),
    /// Motif d'abandon donné par le pilote.
    JournalRefuse(u8),
    /// Comptes remis au noyau, clé gardée ouverte.
    Comptes,
    /// Journal écrit sur cette clé, qui reste ouverte.
    JournalGarde(u8, bool),
    /// Clé des comptes partie, ou écriture non confirmée.
    ComptesPartis,
    Verrouille,
    Deverrouille,
    /// Un administrateur a bloqué les ports, puis les a rendus.
    Bloques,
    Debloques,
    /// Appareil écarté par ce blocage.
    Ecarte,
    /// Classe de l'appareil écarté.
    Appareil(u8),
    Panne,
    /// Clé de sécurité branchée, puis retirée. Elle ne demande aucun accord.
    Cle,
    ClePartie,
    /// Sans réponse : elle ne sert plus avant d'être rebranchée.
    CleMuette,
}

struct Anneau<T, const N: usize> {
    v: [T; N],
    tete: usize,
    n: usize,
}
impl<T: Copy, const N: usize> Anneau<T, N> {
    const fn neuf(vide: T) -> Self {
        Self { v: [vide; N], tete: 0, n: 0 }
    }
    fn poser(&mut self, x: T) -> bool {
        if self.n == N {
            return false;
        }
        self.v[(self.tete + self.n) % N] = x;
        self.n += 1;
        true
    }
    fn prendre(&mut self) -> Option<T> {
        if self.n == 0 {
            return None;
        }
        let x = self.v[self.tete];
        self.tete = (self.tete + 1) % N;
        self.n -= 1;
        Some(x)
    }
    /// Ne garde que ce que `f` accepte, dans le même ordre.
    fn garder(&mut self, f: impl Fn(T) -> bool) {
        for _ in 0..self.n {
            if let Some(x) = self.prendre().filter(|x| f(*x)) {
                self.poser(x);
            }
        }
    }
}
impl<T: Copy + PartialEq, const N: usize> Anneau<T, N> {
    fn contient(&self, x: T) -> bool {
        (0..self.n).any(|k| self.v[(self.tete + k) % N] == x)
    }
}

pub struct Admission {
    places: [[Place; SLOTS]; CONTROLEURS],
    ordres: [Anneau<u64, ORDRES>; CONTROLEURS],
    /// Le pilote n'obéit plus : ses ordres débordent.
    sourds: [bool; CONTROLEURS],
    /// Usage HID et modificateurs de chaque nouvel appui.
    frappes: Anneau<(u8, u8), FRAPPES>,
    interne: bool,
    verrou: bool,
    /// Ports bloqués par un administrateur : rien de nouveau n'entre, sauf la clé de démarrage
    /// quand elle manque.
    bloque: bool,
    /// Code affiché et codes faux déjà reçus.
    code: Option<([u8; CHIFFRES], u8)>,
    /// Clavier de la question affichée, et depuis quand.
    question: Option<(usize, u8, u64)>,
    /// Instant où la clé des comptes a été ouverte.
    garde_depuis: u64,
    maintenant: u64,
    reprise: u64,
    pause: u64,
    prets: [u64; CONTROLEURS],
    /// Premier départ du pilote. Celui qui remplace un pilote tombé n'ouvre rien seul.
    premiers: [Option<u64>; CONTROLEURS],
    /// L'identité du disque de démarrage est connue : sa clé peut s'ouvrir sans accord.
    demarrage: bool,
    fait: Message,
}

impl Admission {
    pub const fn neuve() -> Self {
        const LIBRE: Place = Place { etat: Etat::Libre, date: 0, port: 0, ancien: false, seul: None, lu: false, avant: [0; 6] };
        Self {
            places: [[LIBRE; SLOTS]; CONTROLEURS],
            ordres: [const { Anneau::neuf(0) }; CONTROLEURS],
            sourds: [false; CONTROLEURS],
            frappes: Anneau::neuf((0, 0)),
            interne: false,
            verrou: false,
            bloque: false,
            code: None,
            question: None,
            garde_depuis: 0,
            maintenant: 0,
            reprise: 0,
            pause: PAUSE_MS,
            prets: [0; CONTROLEURS],
            premiers: [None; CONTROLEURS],
            demarrage: false,
            fait: Message::Rien,
        }
    }

    fn place(&mut self, i: usize, slot: u8) -> Option<&mut Place> {
        self.places.get_mut(i)?.get_mut(slot as usize).filter(|_| slot != 0)
    }
    fn trouver(&self, g: fn(&Etat) -> bool) -> Option<(usize, u8)> {
        self.places.iter().enumerate().find_map(|(i, p)| p.iter().position(|p| g(&p.etat)).map(|s| (i, s as u8)))
    }
    /// Un clavier autorisé peut répondre à une question.
    fn autorise(&self) -> bool {
        self.interne || self.trouver(|e| matches!(e, Etat::Admis)).is_some()
    }
    fn commander(&mut self, i: usize, ordre: u64) {
        if !self.ordres[i].poser(ordre) {
            self.sourds[i] = true;
        }
    }
    fn viser(&mut self, i: usize, slot: u8, nature: u64) {
        let ordre = nature | u64::from(slot) << 8 | self.places[i][slot as usize].date << 16;
        if nature == fil::O_REFUSER {
            self.oublier_ordres(i, slot);
        }
        if !self.ordres[i].contient(ordre) {
            self.commander(i, ordre);
        }
    }
    /// Retire les ordres en attente qui visent l'appareil de ce slot : parti ou refusé, plus
    /// aucun ne vaut.
    fn oublier_ordres(&mut self, i: usize, slot: u8) {
        self.ordres[i].garder(|o| (o >> 8) as u8 != slot || matches!(o & 0xff, fil::O_HOSTILE | fil::O_CLE_CHERCHER));
    }
    /// Remet d'accord les places, le code et la question. Sans clavier autorisé,
    /// un seul code pour tous : celui qui le recopie est admis, quel que soit
    /// l'appareil interne qui se dit aussi clavier. Sinon, une question à la fois.
    fn revoir(&mut self, tirer: Tirage) {
        if self.bloque && !self.verrou {
            self.trier();
        }
        if self.verrou || self.autorise() {
            self.oublier_code();
        } else if self.trouver(|e| matches!(e, Etat::Demande | Etat::Epreuve(_))).is_none() {
            self.code = None;
        } else {
            if self.code.is_none() && self.maintenant >= self.reprise {
                self.code = Some((tirer(), 0));
            }
            if let Some(e) = self.code.and_then(|(c, _)| Epreuve::neuve(c)) {
                while let Some((i, slot)) = self.trouver(|e| matches!(e, Etat::Demande)) {
                    self.places[i][slot as usize].etat = Etat::Epreuve(e);
                    self.viser(i, slot, fil::O_EPROUVER);
                }
            }
        }
        if let Some((i, slot)) = self.seule() {
            // Rien à demander avant de savoir si elle est seule.
            if self.places[i][slot as usize].seul.is_some_and(|t| self.maintenant - t >= SEULE_MS) {
                self.ouvrir(i, slot, Etat::Reconnu);
            }
        } else if let Some((i, slot)) = self.a_examiner() && self.places[i][slot as usize].seul.is_some_and(|t| self.maintenant - t >= SEULE_MS) {
            self.liberer(i, slot);
            self.places[i][slot as usize].etat = Etat::Examen;
            self.viser(i, slot, fil::O_RECONNAITRE);
            self.fait = Message::Ecriture;
        }
        if self.verrou || !self.autorise() {
            self.question = None;
            return;
        }
        // Un clavier passe avant une clé : la question d'une clé peut rester
        // longtemps sans réponse. Un seul support est ouvert à la fois.
        let clavier = self.trouver(|e| matches!(e, Etat::Demande));
        let posee = self.question.map(|(i, s, _)| self.places[i][s as usize].etat);
        if posee.is_none() || posee.is_some_and(|e| e.support()) && clavier.is_some() {
            let libre = self.seule().or(self.a_examiner()).is_none() && self.trouver(Etat::sert).is_none();
            let support = || self.trouver(Etat::support).filter(|_| libre);
            self.question = clavier.or_else(support).map(|(i, s)| (i, s, self.maintenant));
        }
    }
    /// Ports bloqués : écarte ce qui attendait un accord. Restent un clavier branché depuis le
    /// démarrage, sans quoi personne ne pourrait se connecter, et un support tant que la clé des
    /// comptes manque : ce peut être elle, et rien d'autre ne servira (voir `admettre`).
    fn trier(&mut self) {
        let manque = self.trouver(|e| matches!(e, Etat::Reconnu | Etat::Ouvert | Etat::Comptes(_))).is_none();
        for i in 0..CONTROLEURS {
            for slot in 1..SLOTS as u8 {
                let p = &self.places[i][slot as usize];
                let garde = match p.etat {
                    Etat::Demande | Etat::Epreuve(_) => p.seul.is_some(),
                    Etat::Support | Etat::Connu => manque,
                    _ => true,
                };
                if !garde {
                    self.liberer(i, slot);
                    self.viser(i, slot, fil::O_REFUSER);
                    self.fait = Message::Ecarte;
                }
            }
        }
    }
    /// Support présent au démarrage, sans aucun autre : le seul qui puisse s'ouvrir sans accord.
    fn seule(&self) -> Option<(usize, u8)> {
        let (i, slot) = self.trouver(Etat::support)?;
        let autres = |p: &&Place| p.etat.support() || p.etat.sert();
        let n = self.places.iter().flatten().filter(autres).count();
        (n == 1 && !self.verrou && self.demarrage && self.places[i][slot as usize].seul.is_some()).then_some((i, slot))
    }
    /// Plusieurs supports présents dès le démarrage : chacun est vérifié à son tour, et les autres
    /// que la clé de démarrage sont écartés. Si deux portent son identité, l'une est une copie :
    /// l'utilisateur choisit.
    fn a_examiner(&self) -> Option<(usize, u8)> {
        let mut supports = self.places.iter().flatten().filter(|p| p.etat.support());
        let permis = !self.verrou && self.demarrage && self.trouver(Etat::sert).is_none();
        (permis && supports.all(|p| p.seul.is_some())).then(|| self.trouver(|e| matches!(e, Etat::Support))).flatten()
            .filter(|_| self.seule().is_none())
    }
    /// Fait ouvrir un support, vérifié ou non.
    fn ouvrir(&mut self, i: usize, slot: u8, etat: Etat) {
        let connu = matches!(self.places[i][slot as usize].etat, Etat::Connu);
        self.liberer(i, slot);
        self.places[i][slot as usize].etat = etat;
        self.viser(i, slot, if connu { fil::O_OUVRIR } else { fil::O_ACCEPTER });
        self.fait = Message::Ecriture;
    }
    /// Le code ne vaut plus : ceux qui le recopiaient attendent à nouveau.
    fn oublier_code(&mut self) {
        self.code = None;
        for p in self.places.iter_mut().flatten().filter(|p| matches!(p.etat, Etat::Epreuve(_))) {
            p.etat = Etat::Demande;
        }
    }
    fn liberer(&mut self, i: usize, slot: u8) {
        if matches!(self.places[i][slot as usize].etat, Etat::Comptes(_)) {
            self.fait = Message::ComptesPartis;
        }
        self.places[i][slot as usize].etat = Etat::Libre;
        self.question = self.question.filter(|q| (q.0, q.1) != (i, slot));
    }

    // --- Faits rapportés par le pilote --------------------------------------------

    /// L'identité du disque de démarrage est connue du noyau.
    pub fn connaitre_demarrage(&mut self) {
        self.demarrage = true;
    }
    /// Un pilote sert ce contrôleur.
    pub fn pret(&mut self, i: usize) {
        self.prets[i] = self.maintenant;
        self.premiers[i].get_or_insert(self.maintenant);
        if self.fait == Message::Rien {
            self.fait = Message::Pret;
        }
    }

    /// Clavier nouveau, bloqué. Faux si le pilote dit une chose impossible.
    pub fn demander(&mut self, i: usize, slot: u8, port: u8, date: u64, tirer: Tirage) -> bool {
        self.inscrire(i, slot, port, date, Etat::Demande, tirer)
    }
    /// Clé ou disque nouveau, bloqué.
    pub fn demander_support(&mut self, i: usize, slot: u8, port: u8, date: u64, tirer: Tirage) -> bool {
        self.inscrire(i, slot, port, date, Etat::Support, tirer)
    }
    fn inscrire(&mut self, i: usize, slot: u8, port: u8, date: u64, etat: Etat, tirer: Tirage) -> bool {
        let verrou = self.verrou;
        let ancien = self.prets.get(i).is_some_and(|t| self.maintenant - t < DEMARRAGE_MS);
        let maintenant = self.maintenant;
        let premier = self.premiers.get(i).is_some_and(|t| t.is_some_and(|t| maintenant - t < DEMARRAGE_MS));
        let Some(p) = self.place(i, slot) else { return false };
        if date >> 48 != 0 || !matches!(p.etat, Etat::Libre) {
            return false;
        }
        *p = Place { etat: if verrou { Etat::Libre } else { etat }, date, port, ancien, seul: (premier && ancien).then_some(maintenant), lu: false, avant: [0; 6] };
        if verrou {
            self.viser(i, slot, fil::O_REFUSER);
        } else {
            self.revoir(tirer);
        }
        true
    }

    pub fn partir(&mut self, i: usize, slot: u8, tirer: Tirage) {
        if let Some(p) = self.place(i, slot) {
            if matches!(p.etat, Etat::Ouvert) {
                self.fait = Message::JournalRefuse(RETIRE);
            }
            if self.places[i][slot as usize].reconnu() {
                self.fait = Message::NonReconnu(RETIRE);
            }
            self.liberer(i, slot);
            self.oublier_ordres(i, slot);
        }
        self.revoir(tirer);
    }

    /// Le pilote sert un support que l'utilisateur vient d'ouvrir : lui seul
    /// peut lire le journal du noyau.
    pub fn depose(&self, i: usize) -> bool {
        self.places.get(i).is_some_and(|p| p.iter().any(|p| matches!(p.etat, Etat::Ouvert | Etat::Comptes(true))))
    }
    /// Un support vient d'être ouvert : lui seul peut remettre des comptes.
    pub fn ouvre(&self, i: usize) -> bool {
        self.places.get(i).is_some_and(|p| p.iter().any(|p| matches!(p.etat, Etat::Reconnu | Etat::Ouvert)))
    }
    /// Un support se vérifie : le pilote peut lire l'identité à comparer, rien d'autre.
    pub fn examine(&self, i: usize) -> bool {
        self.places.get(i).is_some_and(|p| p.iter().any(|p| matches!(p.etat, Etat::Examen)))
    }
    /// Le support vérifié porte l'identité du démarrage. Faux si rien ne l'était là.
    pub fn reconnaitre(&mut self, i: usize, slot: u8, tirer: Tirage) -> bool {
        let verrou = self.verrou;
        let Some(p) = self.place(i, slot).filter(|p| matches!(p.etat, Etat::Examen)) else { return false };
        p.etat = if verrou { Etat::Libre } else { Etat::Connu };
        if verrou {
            self.viser(i, slot, fil::O_REFUSER);
        }
        self.revoir(tirer);
        true
    }
    /// Contrôleur et slot de la clé des comptes.
    pub fn comptes(&self) -> Option<(usize, u8)> {
        self.trouver(|e| matches!(e, Etat::Comptes(_)))
    }
    /// Comptes entièrement remis. Faux si aucun support n'a été ouvert là.
    pub fn garder(&mut self, i: usize, slot: u8) -> bool {
        let Some(p) = self.place(i, slot).filter(|p| matches!(p.etat, Etat::Reconnu | Etat::Ouvert)) else { return false };
        p.etat = Etat::Comptes(false);
        self.garde_depuis = self.maintenant;
        self.fait = Message::Comptes;
        true
    }
    /// Fait écrire un emplacement par le pilote qui tient la clé des comptes.
    pub fn ecrire_comptes(&mut self, emplacement: usize) -> bool {
        let Some((i, slot)) = self.comptes().filter(|_| emplacement < 2) else { return false };
        self.viser(i, slot, fil::O_COMPTES + emplacement as u64);
        true
    }
    /// Fait servir une demande sur les fichiers par ce même pilote.
    pub fn demander_fichiers(&mut self) -> bool {
        let Some((i, slot)) = self.comptes() else { return false };
        self.viser(i, slot, fil::O_FICHIERS);
        true
    }
    /// Une écriture n'a pas été confirmée : le pilote a retiré la clé.
    pub fn perdre_comptes(&mut self, i: usize, slot: u8, tirer: Tirage) {
        if self.comptes() == Some((i, slot)) {
            self.liberer(i, slot);
            self.revoir(tirer);
        }
    }
    /// Fin du dépôt : l'accord est consommé, réussite ou non. Sauf sur la clé des
    /// comptes, un nouveau dépôt demande un nouveau branchement et un nouvel accord.
    pub fn conclure(&mut self, i: usize, slot: u8, issue: Result<(u8, bool), u8>, tirer: Tirage) {
        if let Some(p) = self.place(i, slot) && matches!(p.etat, Etat::Comptes(true)) {
            p.etat = Etat::Comptes(false);
            self.fait = match issue {
                Ok((n, durable)) => Message::JournalGarde(n, durable),
                Err(motif) => Message::JournalRefuse(motif),
            };
            return;
        }
        if self.place(i, slot).is_some_and(|p| p.reconnu() || matches!(p.etat, Etat::Examen)) {
            self.liberer(i, slot);
            self.fait = Message::NonReconnu(issue.err().unwrap_or(0));
            return self.revoir(tirer);
        }
        if !self.place(i, slot).is_some_and(|p| matches!(p.etat, Etat::Ouvert)) {
            return;
        }
        self.liberer(i, slot);
        self.fait = match issue {
            Ok((n, durable)) => Message::Journal(n, durable),
            Err(motif) => Message::JournalRefuse(motif),
        };
        self.revoir(tirer);
    }

    /// Rapport Boot. Celui d'un clavier ni admis ni éprouvé ne compte pas. Rend
    /// vrai au premier rapport d'un clavier éprouvé.
    pub fn rapport(&mut self, i: usize, slot: u8, r: [u8; 8], tirer: Tirage) -> bool {
        let Some(p) = self.place(i, slot) else { return false };
        let premier = matches!(p.etat, Etat::Epreuve(_)) && !core::mem::replace(&mut p.lu, true);
        let touches = [r[2], r[3], r[4], r[5], r[6], r[7]];
        match &mut p.etat {
            Etat::Admis if !touches.contains(&1) => {
                let avant = core::mem::replace(&mut p.avant, touches);
                for (n, t) in touches.into_iter().enumerate() {
                    if t > 3 && !avant.contains(&t) && !touches[..n].contains(&t) {
                        // Au-delà, la frappe est perdue, jamais réordonnée.
                        let _ = self.frappes.poser((t, r[0]));
                    }
                }
            }
            Etat::Epreuve(e) => match e.suivre(&r) {
                Etape::EnCours => {}
                Etape::Recommencer => self.compter_faux(i, slot, false, tirer),
                Etape::Reussie => {
                    // Les touches encore enfoncées du code ne sont pas une saisie.
                    p.avant = touches;
                    self.pause = PAUSE_MS;
                    self.admettre(i, slot, tirer);
                }
                Etape::Echouee => self.compter_faux(i, slot, true, tirer),
            },
            _ => {}
        }
        premier
    }

    /// Le compte est commun : dix appareils n'ont pas dix fois plus d'essais.
    fn compter_faux(&mut self, i: usize, slot: u8, dernier: bool, tirer: Tirage) {
        let Some((_, n)) = self.code.as_mut() else { return };
        *n += 1;
        if dernier || *n >= FAUX {
            self.oublier_code();
            self.reprise = self.maintenant.saturating_add(self.pause);
            self.pause = (self.pause * 2).min(PAUSE_MAX_MS);
            self.ecarter(i, slot, tirer);
        }
    }

    /// Le pilote est parti : tout ce qu'il servait redevient inconnu.
    pub fn oublier(&mut self, i: usize, tirer: Tirage) {
        if self.depose(i) {
            self.fait = Message::JournalRefuse(0);
        } else if self.places[i].iter().any(Place::reconnu) {
            self.fait = Message::NonReconnu(0);
        }
        (0..SLOTS as u8).for_each(|s| self.liberer(i, s));
        self.ordres[i] = Anneau::neuf(0);
        self.sourds[i] = false;
        if self.verrou {
            // Le pilote suivant naît verrouillé.
            self.commander(i, fil::O_VERROUILLER);
        }
        self.revoir(tirer);
    }

    fn admettre(&mut self, i: usize, slot: u8, tirer: Tirage) {
        if self.places[i][slot as usize].etat.support() {
            // Ports bloqués : la clé de démarrage, ou rien. Le journal n'ira pas sur une autre.
            self.ouvrir(i, slot, if self.bloque { Etat::Reconnu } else { Etat::Ouvert });
        } else {
            self.liberer(i, slot);
            self.places[i][slot as usize].etat = Etat::Admis;
            self.viser(i, slot, fil::O_ACCEPTER);
            self.fait = Message::Accepte;
        }
        self.revoir(tirer);
    }
    fn ecarter(&mut self, i: usize, slot: u8, tirer: Tirage) {
        let support = self.places[i][slot as usize].etat.support();
        self.liberer(i, slot);
        self.viser(i, slot, fil::O_REFUSER);
        self.fait = if support { Message::SupportRefuse } else { Message::Refuse };
        self.revoir(tirer);
    }

    // --- Décisions de l'utilisateur ------------------------------------------------

    /// Fait passer le temps, en millisecondes depuis le démarrage.
    pub fn heure(&mut self, ms: u64, tirer: Tirage) {
        self.maintenant = self.maintenant.max(ms);
        self.revoir(tirer);
    }
    /// Le clavier interne vient de servir : il existe, et il est autorisé.
    pub fn interne(&mut self, tirer: Tirage) {
        if !self.interne {
            self.interne = true;
            self.revoir(tirer);
        }
    }
    /// Réponse d'un clavier autorisé à la question affichée, et à elle seule.
    pub fn repondre(&mut self, oui: bool, tirer: Tirage) -> bool {
        let Some((i, slot, depuis)) = self.question else { return oui && self.deposer() };
        if self.maintenant - depuis < LECTURE_MS {
            return false;
        }
        if oui { self.admettre(i, slot, tirer) } else { self.ecarter(i, slot, tirer) }
        true
    }
    /// Sans question affichée, un accord dépose le journal sur la clé des comptes.
    fn deposer(&mut self) -> bool {
        let Some((i, slot)) = self.trouver(|e| matches!(e, Etat::Comptes(false))) else { return false };
        if self.verrou || !self.autorise() || self.maintenant - self.garde_depuis < LECTURE_MS {
            return false;
        }
        self.places[i][slot as usize].etat = Etat::Comptes(true);
        self.viser(i, slot, fil::O_JOURNAL);
        self.fait = Message::Ecriture;
        true
    }
    /// Plus aucun nouvel appareil. Les claviers admis et la clé des comptes continuent.
    pub fn verrouiller(&mut self, oui: bool, tirer: Tirage) {
        if self.verrou == oui {
            return;
        }
        self.verrou = oui;
        if oui {
            // Le pilote a déjà admis ceux-là : le verrou seul ne les retirerait pas.
            while let Some((i, slot)) = self.trouver(|e| matches!(e, Etat::Connu)) {
                self.liberer(i, slot);
                self.viser(i, slot, fil::O_REFUSER);
            }
            for p in self.places.iter_mut().flatten().filter(|p| !matches!(p.etat, Etat::Admis) && !p.etat.sert()) {
                p.etat = Etat::Libre;
            }
        }
        self.fait = if oui { Message::Verrouille } else { Message::Deverrouille };
        for i in 0..CONTROLEURS {
            if oui {
                // Il remet tout à zéro : ceux qui attendent encore ne feraient qu'occuper le
                // pilote, qui relit chaque appareil à chaque fois.
                self.ordres[i].garder(|o| !matches!(o & 0xff, fil::O_VERROUILLER | fil::O_DEVERROUILLER));
            }
            self.commander(i, if oui { fil::O_VERROUILLER } else { fil::O_DEVERROUILLER });
        }
        self.revoir(tirer);
    }
    /// Réglage d'un administrateur, pour le serveur ou le compte connecté. Ce qui sert déjà
    /// continue ; ce qui a été écarté doit être rebranché.
    pub fn bloquer(&mut self, oui: bool, tirer: Tirage) {
        if self.bloque != oui {
            self.bloque = oui;
            self.revoir(tirer);
            self.fait = if oui { Message::Bloques } else { Message::Debloques };
        }
    }
    pub fn verrouillee(&self) -> bool {
        self.verrou
    }

    // --- Sorties -------------------------------------------------------------------

    pub fn ordonner(&mut self, i: usize, ordre: u64) {
        self.commander(i, ordre);
    }
    pub fn ordre(&mut self, i: usize) -> u64 {
        self.ordres[i].prendre().unwrap_or(0)
    }
    pub fn en_attente(&self, i: usize) -> bool {
        self.ordres[i].n != 0
    }
    pub fn sourd(&self, i: usize) -> bool {
        self.sourds[i]
    }
    pub fn frappe(&mut self) -> Option<(u8, u8)> {
        self.frappes.prendre()
    }
    pub fn dire(&mut self, m: Message) {
        self.fait = m;
    }
    /// Une décision à prendre passe avant le dernier fait.
    pub fn message(&self) -> Message {
        if let Some((code, faux)) = self.code {
            let recus = self.places.iter().flatten().map(|p| if let Etat::Epreuve(e) = &p.etat { e.recus() } else { 0 }).max();
            Message::Code(code, faux != 0, recus.unwrap_or(0))
        } else if let Some((i, slot, _)) = self.question {
            let p = &self.places[i][slot as usize];
            if p.etat.support() { Message::QuestionSupport(p.port, p.ancien) } else { Message::Question(p.port, p.ancien) }
        } else if self.trouver(|e| matches!(e, Etat::Demande)).is_some() {
            Message::Pause
        } else if let Some((i, s)) = self.trouver(Etat::support).filter(|_| !self.autorise() && self.trouver(Etat::sert).or(self.seule()).or(self.a_examiner()).is_none()) {
            Message::SupportBloque(self.places[i][s as usize].port)
        } else {
            self.fait
        }
    }
}

#[cfg(test)]
#[path = "admission/tests.rs"]
mod tests;
