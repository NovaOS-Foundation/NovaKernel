// SPDX-License-Identifier: MIT
//! Terminal de la session nsh d'un PC : écran et claviers à la place du port série.
//! Les programmes écrivent dans une grille en mémoire, sous la garde. Un seul fil
//! dessine ce qui a changé et lit les claviers ; la mémoire vidéo n'est jamais relue.
//! Aucun client n'envoie de contrôle : ceux reconnus ici viennent du noyau.
use crate::{
    hardware::{framebuffer::{Police, Screen}, usb},
    sched::{Guard, process::{accueil, comptes}},
};
use alloc::{string::String, vec::Vec};
use core::{cell::UnsafeCell, fmt};

/// Touches sans caractère, rendues par les décodeurs de clavier.
pub(crate) const HAUT: char = '\u{f700}';
pub(crate) const BAS: char = '\u{f701}';
pub(crate) const GAUCHE: char = '\u{f702}';
pub(crate) const DROITE: char = '\u{f703}';
pub(crate) const DEBUT: char = '\u{f704}';
pub(crate) const FIN: char = '\u{f705}';
/// Windows+L ou Ctrl+Alt+L. La session ne reçoit jamais ce signe.
pub(crate) const VERROU: char = '\u{f706}';

pub(crate) fn speciale(k: pc_keyboard::KeyCode) -> Option<char> {
    use pc_keyboard::KeyCode::*;
    Some(match k {
        ArrowUp => HAUT,
        ArrowDown => BAS,
        ArrowLeft => GAUCHE,
        ArrowRight => DROITE,
        Home => DEBUT,
        End => FIN,
        _ => return None,
    })
}

const FILE: usize = 256;
#[derive(Clone, Copy, PartialEq)]
enum Encre {
    Texte,
    Dossier,
    /// Rang ANSI, de noir (0) à blanc (7).
    Couleur(u8),
}
#[derive(Clone, Copy, PartialEq)]
struct Forme {
    encre: Encre,
    gras: bool,
    souligne: bool,
}
const ORDINAIRE: Forme = Forme { encre: Encre::Texte, gras: false, souligne: false };
#[derive(Clone, Copy, PartialEq)]
struct Case {
    ch: char,
    forme: Forme,
}
const VIDE: Case = Case { ch: ' ', forme: ORDINAIRE };

/// Forme composée par `syscall.rs` : graisse 0 ou 1, soulignement 04 ou 24, puis
/// couleur de 30 à 37, ou 39.
fn forme(sequence: &str) -> Option<Forme> {
    let &[0x1b, b'[', gras @ (b'0' | b'1'), b';', trait_bas @ (b'0' | b'2'), b'4', b';', b'3', couleur @ (b'0'..=b'7' | b'9'), b'm'] =
        sequence.as_bytes()
    else {
        return None;
    };
    let encre = if couleur == b'9' { Encre::Texte } else { Encre::Couleur(couleur - b'0') };
    Some(Forme { encre, gras: gras == b'1', souligne: trait_bas == b'0' })
}

struct Grille {
    colonnes: usize,
    lignes: usize,
    cases: Vec<Case>,
    /// L'autre page. Celle d'un programme en plein écran a plus de lignes que celle de
    /// l'invite : elle prend aussi la place de l'en-tête.
    autre: Vec<Case>,
    plein: bool,
    x: usize,
    y: usize,
    /// Dernière colonne écrite : le caractère suivant passe à la ligne.
    attente: bool,
    position: (usize, usize),
    forme: Forme,
    change: bool,
    touches: [u8; FILE],
    tete: usize,
    nombre: usize,
    /// 1 : un texte est lu par la session, 2 : sa ligne est validée, 3 : une réponse a suivi.
    dialogue: u8,
}
struct Partage(UnsafeCell<Option<Grille>>);
// Sûreté : chaque accès se fait sous la garde de l'ordonnanceur, commune aux processeurs.
unsafe impl Sync for Partage {}
static GRILLE: Partage = Partage(UnsafeCell::new(None));

fn avec<R>(f: impl FnOnce(&mut Grille) -> R) -> Option<R> {
    let _garde = Guard::new();
    // Sûreté : la garde exclut tout autre lecteur, et `f` ne rappelle pas ce module.
    unsafe { (*GRILLE.0.get()).as_mut().map(f) }
}

impl Grille {
    fn nouvelle(colonnes: usize, lignes: usize, tout: usize) -> Option<Self> {
        let page = |lignes: usize| {
            let mut v = Vec::new();
            v.try_reserve_exact(colonnes * lignes).ok()?;
            v.resize(colonnes * lignes, VIDE);
            Some(v)
        };
        Some(Self {
            colonnes, lignes, cases: page(lignes)?, autre: page(tout)?, plein: false, x: 0, y: 0, attente: false,
            position: (0, 0), forme: ORDINAIRE, change: true, touches: [0; FILE], tete: 0, nombre: 0, dialogue: 0,
        })
    }
    fn aller(&mut self, x: usize, y: usize) {
        (self.x, self.y, self.attente) = (x.min(self.colonnes - 1), y.min(self.lignes - 1), false);
    }
    fn descendre(&mut self) {
        self.attente = false;
        if self.y + 1 < self.lignes {
            self.y += 1;
        } else {
            self.cases.copy_within(self.colonnes.., 0);
            let fin = self.cases.len() - self.colonnes;
            self.cases[fin..].fill(VIDE);
        }
    }
    fn texte(&mut self, texte: &str) {
        for ch in texte.chars() {
            match ch {
                '\r' => self.aller(0, self.y),
                '\n' => self.descendre(),
                '\u{8}' => self.aller(self.x.saturating_sub(1), self.y),
                _ => {
                    if self.attente {
                        self.descendre();
                        self.x = 0;
                    }
                    self.cases[self.y * self.colonnes + self.x] = Case { ch, forme: self.forme };
                    self.attente = self.x + 1 == self.colonnes;
                    self.x += usize::from(!self.attente);
                }
            }
        }
    }
    fn changer_de_page(&mut self, plein: bool) {
        self.plein = plein;
        core::mem::swap(&mut self.cases, &mut self.autre);
        self.lignes = self.cases.len() / self.colonnes;
    }
    /// Séquences composées par `syscall.rs`, et elles seules.
    fn controle(&mut self, s: &str) -> bool {
        match s {
            "\x1b[34m" => self.forme = Forme { encre: Encre::Dossier, ..ORDINAIRE },
            "\x1b[0m" => self.forme = ORDINAIRE,
            "\x1b[2J\x1b[H" => {
                self.cases.fill(VIDE);
                self.aller(0, 0);
            }
            "\x1b[K" => {
                let debut = self.y * self.colonnes;
                self.cases[debut + self.x..debut + self.colonnes].fill(VIDE);
            }
            "\x1b[A" => self.aller(self.x, self.y.saturating_sub(1)),
            "\x1b[?1049h" => {
                if !self.plein {
                    self.position = (self.x, self.y);
                    self.changer_de_page(true);
                    self.cases.fill(VIDE);
                }
            }
            "\x1b[?1049l" => {
                if self.plein {
                    self.changer_de_page(false);
                    self.aller(self.position.0, self.position.1);
                }
            }
            "\x1b7\x1b[999;999H\x1b[6n\x1b8" => {
                let mut r = Reponse([0; 12], 0);
                let _ = fmt::Write::write_fmt(&mut r, format_args!("\x1b[{};{}R", self.lignes, self.colonnes));
                return self.frapper(&r.0[..r.1]);
            }
            _ if let Some(f) = forme(s) => self.forme = f,
            _ => {
                let nombre = |s: &str| s.parse::<usize>().ok()?.checked_sub(1);
                let Some((y, x)) = s.strip_prefix("\x1b[").and_then(|s| s.strip_suffix('H')).and_then(|s| s.split_once(';'))
                else { return false };
                let (Some(y), Some(x)) = (nombre(y), nombre(x)) else { return false };
                self.aller(x, y);
            }
        }
        true
    }
    /// Une touche entière, ou rien si la session ne lit plus.
    fn frapper(&mut self, octets: &[u8]) -> bool {
        if self.nombre + octets.len() > FILE {
            return false;
        }
        for &o in octets {
            self.touches[(self.tete + self.nombre) % FILE] = o;
            self.nombre += 1;
        }
        true
    }
}
struct Reponse([u8; 12], usize);
impl fmt::Write for Reponse {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.get_mut(self.1..self.1 + s.len()).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.1 += s.len();
        Ok(())
    }
}

/// Octet suivant de la session. Sans terminal PC, le port série sert comme avant.
pub(crate) fn input() -> Option<u8> {
    avec(|g| {
        if g.nombre == 0 {
            return None;
        }
        let o = g.touches[g.tete];
        g.tete = (g.tete + 1) % FILE;
        g.nombre -= 1;
        g.dialogue = match (g.dialogue, o) {
            (0, b'!'..=b'~') => 1,
            (1, b'\r') => 2,
            (d, _) => d,
        };
        Some(o)
    })
    .unwrap_or_else(crate::arch::serial::input)
}

pub(crate) fn output(texte: &str) -> fmt::Result {
    avec(|g| {
        g.change = true;
        if texte.starts_with('\x1b') {
            return g.controle(texte).then_some(()).ok_or(fmt::Error);
        }
        g.texte(texte);
        if g.dialogue == 2 && texte.contains(|c: char| c > ' ') {
            g.dialogue = 3;
        }
        Ok(())
    })
    .unwrap_or_else(|| crate::arch::serial::output(texte))
}

/// Des frappes attendent une session, ou quelqu'un l'écran de connexion.
pub(crate) fn attendue() -> bool {
    avec(|g| g.nombre != 0).unwrap_or(false) || accueil::pressante()
}
/// Une ligne a été tapée puis lue par la session en cours.
pub(crate) fn a_servi() -> bool {
    avec(|g| g.dialogue >= 2).unwrap_or(false)
}
/// Une commande a reçu une réponse.
#[cfg(feature = "etapes-ecran")]
fn a_repondu() -> bool {
    avec(|g| g.dialogue == 3).unwrap_or(false)
}

/// Rien de ce qu'un compte a affiché ou tapé ne reste après lui, page du plein écran comprise.
pub(crate) fn effacer() {
    avec(|g| {
        g.cases.fill(VIDE);
        for page in ["\x1b[?1049h", "\x1b[?1049l", "\x1b[0m", "\x1b[2J\x1b[H"] {
            g.controle(page);
        }
        g.nombre = 0;
        g.touches.fill(0);
        g.change = true;
    });
}

/// Message du noyau entre deux sessions, sur une page propre à l'invite. Vide : rien ne
/// s'affiche, mais la session suivante repart de zéro.
pub(crate) fn annoncer(texte: &str) {
    avec(|g| {
        g.controle("\x1b[?1049l");
        g.controle("\x1b[0m");
        if g.x != 0 {
            g.texte("\r\n");
        }
        if !texte.is_empty() {
            g.texte(texte);
            g.texte("\r\n");
        }
        g.dialogue = 0;
        g.change = true;
    });
}

#[cfg(feature = "etapes-ecran")]
const ENTETE: usize = 4;
#[cfg(not(feature = "etapes-ecran"))]
const ENTETE: usize = 2;

/// Durée d'un avis USB sans question par-dessus un programme en plein écran.
const AVIS: u64 = 5 * crate::sched::HZ as u64;

/// À la place de l'avis USB pendant une saisie. Un programme de l'invite n'écrit jamais
/// dans l'en-tête : une question sans ce témoin ne vient pas de NovaOS.
const TEMOIN: &str = "Saisie protégée par NovaOS : aucun programme ne voit ton mot de passe.";

/// Le curseur n'est pas dessiné : il le sera au prochain passage.
const NULLE_PART: (usize, usize) = (usize::MAX, usize::MAX);

/// Copie de ce qui est à l'écran, au seul fil qui dessine.
struct Affichage {
    ecran: Screen,
    police: Police,
    colonnes: usize,
    vu: Vec<Case>,
    ligne: Vec<Case>,
    curseur: (usize, usize),
    /// Un programme occupe tout l'écran, en-tête compris.
    plein: bool,
    /// Un avis USB couvre la première ligne du programme, jusqu'à cet instant.
    couvert: Option<u64>,
    message: Option<usb::Message>,
    /// Session verrouillée : rien de la session n'est dessiné.
    masque: bool,
    /// Écran de connexion, avec ses lignes déjà dessinées.
    accueil: bool,
    page: [accueil::Ligne; accueil::LIGNES],
    /// Question du service des comptes, par-dessus la ligne du curseur.
    question: String,
    /// Le QR code d'un secret est à l'écran.
    qr: bool,
    #[cfg(feature = "etapes-ecran")]
    reussi: bool,
    papier: u32,
    encre: u32,
    dossier: u32,
    avis: u32,
    couleurs: [u32; 8],
}

impl Affichage {
    fn ouvrir(ecran: Screen) -> Result<Self, &'static str> {
        let police = Police::automatique(ecran.width, ecran.height);
        let colonnes = (ecran.width / police.colonne()).saturating_sub(2).min(crate::terminal::MAX_AXIS.into());
        // L'en-tête et une ligne vide restent au-dessus de la session.
        let tout = (ecran.height / police.ligne()).min(crate::terminal::MAX_AXIS.into());
        let lignes = tout.saturating_sub(ENTETE + 1);
        if colonnes < 40 || lignes < 8 {
            return Err("Erreur : écran trop petit pour la session.");
        }
        let grille = Grille::nouvelle(colonnes, lignes, tout).ok_or("Mémoire insuffisante pour l'écran de la session.")?;
        let (vu, ligne) = (grille.autre.clone(), grille.autre[..colonnes].to_vec());
        let (papier, encre) = (ecran.rgb(5, 12, 22), ecran.rgb(255, 255, 255));
        let (dossier, avis) = (ecran.rgb(110, 180, 255), ecran.rgb(255, 210, 90));
        // Ordre ANSI. Noir et bleu sont éclaircis pour rester lisibles sur le fond sombre.
        let couleurs = [
            (110, 120, 135), (255, 105, 97), (80, 225, 110), (255, 215, 90),
            (105, 155, 255), (225, 130, 255), (90, 215, 230), (255, 255, 255),
        ].map(|(r, g, b)| ecran.rgb(r, g, b));
        {
            let _garde = Guard::new();
            // Sûreté : seule publication, sous la garde, avant tout client.
            unsafe { *GRILLE.0.get() = Some(grille) };
        }
        let mut a = Self {
            ecran, police, colonnes, vu, ligne, curseur: NULLE_PART, plein: false, couvert: None, message: None, masque: false, accueil: false, page: Default::default(), question: String::new(), qr: false,
            #[cfg(feature = "etapes-ecran")]
            reussi: false,
            papier, encre, dossier, avis, couleurs,
        };
        a.page(false);
        Ok(a)
    }
    /// Page de l'invite sous l'en-tête, ou programme sur tout l'écran.
    fn page(&mut self, plein: bool) {
        (self.plein, self.couvert) = (plein, None);
        self.page = Default::default();
        self.vu.fill(VIDE);
        self.curseur = NULLE_PART;
        self.ecran.fill(0, 0, self.ecran.width, self.ecran.height, self.papier);
        if plein {
            return;
        }
        self.entete(0, crate::BANNER, self.encre);
        #[cfg(feature = "etapes-ecran")]
        {
            self.entete(1, crate::etapes::resume().as_str(), self.encre);
            self.entete(2, crate::etapes::verdict(self.reussi.then_some(true)), self.avis);
        }
        if let Some(m) = self.message {
            self.entete(ENTETE - 1, usb::phrase(m).as_str(), self.avis);
        }
    }
    /// Verrou de session et saisie d'un secret. La question n'entre pas dans la grille :
    /// la session ne peut ni la lire, ni la couvrir.
    fn comptes(&mut self) {
        let masque = comptes::verrouillee();
        if masque != self.masque {
            (self.masque, self.accueil) = (masque, false);
            self.question.clear();
            self.qr = false;
            if masque {
                self.ecran.fill(0, 0, self.ecran.width, self.ecran.height, self.papier);
                self.entete(0, crate::BANNER, self.encre);
                self.entete(2, "Session verrouillée.", self.avis);
            } else {
                self.page(self.plein);
                avec(|g| g.change = true);
            }
        }
        if !masque {
            let accueil = accueil::ouvert();
            if accueil != self.accueil {
                self.accueil = accueil;
                self.question.clear();
                self.qr = false;
                // Un avis déjà lu par quelqu'un d'autre reste affiché : il parle de l'USB, pas de lui.
                self.page(false);
                avec(|g| g.change = true);
            }
            self.code_qr();
        }
        let question = comptes::ligne();
        if question == self.question {
            return;
        }
        if masque {
            self.entete(4, &question, self.encre);
        } else {
            self.decouvrir();
            if question.is_empty() {
                // Le dernier avis USB reprend sa ligne.
                self.message = None;
            } else if self.question.is_empty() && !self.plein {
                self.entete(ENTETE - 1, TEMOIN, self.avis);
            }
            avec(|g| g.change = true);
        }
        self.question = question;
    }
    /// Dessine ou retire le QR code d'un secret, dans la moitié droite, loin de la question. Il
    /// n'entre pas dans la grille : la session ne peut pas le lire. Elle attend la commande qui
    /// l'a demandé, et n'écrit donc pas dessus.
    fn code_qr(&mut self) {
        use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
        const V: Version = Version::new(12);
        /// Marge blanche exigée par la norme, en modules.
        const MARGE: usize = 4;
        let mut adresse = [0; comptes::QR_MAX];
        let n = comptes::qr(&mut adresse);
        if (n != 0) == self.qr {
            return comptes::effacer(&mut adresse);
        }
        self.qr = n != 0;
        if n == 0 {
            self.page(self.plein);
            self.question.clear();
            avec(|g| g.change = true);
            return;
        }
        let (mut tampon, mut sortie) = ([0; V.buffer_len()], [0; V.buffer_len()]);
        let texte = core::str::from_utf8(&adresse[..n]).unwrap_or("");
        // Trop long ou trop grand pour l'écran : le secret reste écrit dans la question.
        if let Ok(code) = QrCode::encode_text(texte, &mut tampon, &mut sortie, QrCodeEcc::Medium, Version::MIN, V, None, true) {
            let (cote, h) = (code.size() as usize, self.police.ligne());
            let modules = cote + 2 * MARGE;
            // Une ligne libre reste au-dessus et au-dessous.
            let place = (self.ecran.height / 2).saturating_sub((ENTETE + 2) * h);
            let pas = (place.min(self.ecran.width / 3) / modules).min(8);
            if pas >= 2 {
                let taille = modules * pas;
                let ligne = if self.accueil { accueil::LIGNES } else { avec(|g| g.y).unwrap_or(0) } + ENTETE + 1;
                let haut = if ligne * h > self.ecran.height / 2 { (ENTETE + 1) * h } else { self.ecran.height - taille - h };
                let gauche = self.ecran.width - taille - self.police.colonne();
                self.ecran.fill(gauche, haut, taille, taille, self.encre);
                for y in 0..cote {
                    for x in 0..cote {
                        if code.get_module(x as i32, y as i32) {
                            self.ecran.fill(gauche + (x + MARGE) * pas, haut + (y + MARGE) * pas, pas, pas, self.papier);
                        }
                    }
                }
            }
        }
        for b in [&mut adresse[..], &mut tampon[..], &mut sortie[..]] {
            comptes::effacer(b);
        }
    }
    /// Rend au programme la ligne prise par un avis USB.
    fn decouvrir(&mut self) {
        if self.couvert.take().is_some() {
            // La ligne effacée est redessinée par la suite du rafraîchissement.
            self.entete(0, "", self.avis);
            self.vu[..self.colonnes].fill(VIDE);
            self.curseur = NULLE_PART;
            avec(|g| g.change = true);
        }
    }
    /// L'en-tête est caché pendant un programme en plein écran : un nouvel avis prend sa
    /// première ligne, tant que la question est posée ou le temps de le lire.
    fn avis_usb(&mut self) {
        use usb::Message::*;
        if !self.question.is_empty() {
            return;
        }
        let m = usb::message();
        if self.message != Some(m) {
            self.message = Some(m);
            self.entete(if self.plein { 0 } else { ENTETE - 1 }, usb::phrase(m).as_str(), self.avis);
            self.couvert = self.plein.then(|| match m {
                Code(..) | Question(..) | SupportBloque(_) | QuestionSupport(..) | Ecriture => u64::MAX,
                _ => crate::sched::ticks() + AVIS,
            });
        }
        if self.couvert.is_some_and(|fin| crate::sched::ticks() >= fin) {
            self.decouvrir();
        }
    }
    fn entete(&mut self, n: usize, texte: &str, encre: u32) {
        let (l, h) = (self.police.colonne(), self.police.ligne());
        self.ecran.fill(0, n * h, self.ecran.width, h, self.papier);
        for (i, ch) in texte.chars().take(self.colonnes).enumerate() {
            self.police.tracer(&mut self.ecran, (i + 1) * l, n * h, ch, encre);
        }
    }
    fn case(&mut self, x: usize, y: usize, c: Case, curseur: bool) {
        let (l, h) = (self.police.colonne(), self.police.ligne());
        let (px, py) = ((x + 1) * l, (y + if self.plein { 0 } else { ENTETE + 1 }) * h);
        self.ecran.fill(px, py, l, h, self.papier);
        let encre = match c.forme.encre {
            Encre::Texte => self.encre,
            Encre::Dossier => self.dossier,
            Encre::Couleur(n) => self.couleurs[usize::from(n)],
        };
        if c.forme.souligne {
            // Sous le dessin des lettres, d'un bord à l'autre de la case : le trait est continu,
            // et le bas d'un « g » ou un « _ » restent lisibles.
            let fin = self.police.trait_fin();
            self.ecran.fill(px, py + h - 2 * fin, l, fin, encre);
        }
        if c.ch != ' ' {
            if c.forme.gras {
                self.police.tracer_gras(&mut self.ecran, px, py, c.ch, encre);
            } else {
                self.police.tracer(&mut self.ecran, px, py, c.ch, encre);
            }
        }
        if curseur {
            self.ecran.fill(px, py + h - 3, l - 1, 3, self.encre);
        }
    }
    /// Les lignes de l'écran de connexion qui ont changé.
    fn connexion(&mut self) {
        let page = accueil::page(&self.question);
        for (n, ligne) in page.iter().enumerate() {
            if self.page[n] != *ligne {
                self.entete(ENTETE + 1 + n, &ligne.0, if ligne.1 { self.avis } else { self.encre });
            }
        }
        self.page = page;
        self.avis_usb();
    }
    fn rafraichir(&mut self) {
        self.comptes();
        if self.masque {
            return;
        }
        if self.accueil {
            return self.connexion();
        }
        #[cfg(feature = "etapes-ecran")]
        if !self.reussi && a_repondu() {
            self.reussi = crate::etapes::ligne_saisie();
            if !self.plein {
                self.entete(2, crate::etapes::verdict(Some(true)), self.avis);
            }
            if !self.reussi {
                avec(|g| g.dialogue = 0);
            }
        }
        let Some(Some((mut curseur, plein, lignes))) = avec(|g| core::mem::take(&mut g.change).then_some(((g.x, g.y), g.plein, g.lignes))) else {
            return self.avis_usb();
        };
        if plein != self.plein {
            self.page(plein);
            // Une saisie en cours est redessinée en entier au prochain passage.
            self.question.clear();
        }
        // Une commande a pu laisser du texte sur la ligne : la question la prend en entier.
        let saisie = (!self.question.is_empty()).then_some(curseur.1);
        if saisie.is_some() {
            curseur.0 = self.question.chars().count().min(self.colonnes - 1);
        }
        self.avis_usb();
        let ancien = core::mem::replace(&mut self.curseur, curseur);
        for y in usize::from(self.couvert.is_some())..lignes {
            let debut = y * self.colonnes;
            // Une ligne à la fois : la garde n'est jamais tenue pendant un dessin. Si la page
            // a changé entre-temps, le prochain passage la dessine en entier.
            let lue = avec(|g| {
                if g.plein == plein {
                    self.ligne.copy_from_slice(&g.cases[debut..debut + self.colonnes]);
                }
                g.plein == plein
            });
            if lue != Some(true) {
                return;
            }
            if saisie == Some(y) {
                self.ligne.fill(VIDE);
                for (case, ch) in self.ligne.iter_mut().zip(self.question.chars()) {
                    case.ch = ch;
                }
            }
            for x in 0..self.colonnes {
                let c = self.ligne[x];
                let bouge = ancien != curseur && ((x, y) == ancien || (x, y) == curseur);
                if c != self.vu[debut + x] || bouge {
                    self.vu[debut + x] = c;
                    self.case(x, y, c, (x, y) == curseur);
                }
            }
        }
    }
}

/// Frappe d'un clavier admis, telle qu'un terminal l'enverrait.
fn transmettre(ch: char) {
    let mut octets = [0; 4];
    let suite: &[u8] = match ch {
        HAUT => b"\x1b[A",
        BAS => b"\x1b[B",
        DROITE => b"\x1b[C",
        GAUCHE => b"\x1b[D",
        DEBUT => b"\x1b[H",
        FIN => b"\x1b[F",
        '\u{7f}' => b"\x1b[3~",
        '\n' => b"\r",
        c => c.encode_utf8(&mut octets).as_bytes(),
    };
    avec(|g| g.frapper(suite));
}

/// Tient l'écran et les claviers jusqu'à l'arrêt. `suivante` ne bloque pas.
pub(crate) fn servir(ecran: Screen, mut suivante: impl FnMut() -> Option<char>) -> Result<(), &'static str> {
    let mut affichage = Affichage::ouvrir(ecran)?;
    comptes::lancer()?;
    crate::sched::process::taches::lancer()?;
    crate::sched::process::session_pc::lancer()?;
    loop {
        // Toutes les frappes arrivées, puis un seul dessin.
        while let Some(ch) = suivante() {
            if !comptes::frappe(ch) && !accueil::frappe(ch) {
                transmettre(ch);
            }
        }
        affichage.rafraichir();
        crate::sched::sleep(1);
    }
}
