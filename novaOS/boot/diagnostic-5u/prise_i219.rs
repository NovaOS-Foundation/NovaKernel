// SPDX-License-Identifier: MIT
//! Prise et restitution de l'I219 : sans trame (lot L5), avec une trame émise
//! (L7), ou avec une trame reçue (`trame_recue` juge son contenu).
//!
//! Écritures possibles, et aucune autre : SWFLAG, des lectures PHY par MDIC, le
//! masque d'interruptions, une cause d'interruption logicielle et le seul bit
//! d'arrêt des accès maîtres de CTRL. Pour une trame, s'y ajoutent les neuf
//! registres d'`EMISSION`, tous remis à leur valeur. Le firmware laisse la carte capable
//! d'accès maîtres : ils sont arrêtés et leur vidange est prouvée avant tout
//! usage, puis CTRL est remis tel quel. Réception, émission, interruptions ou
//! gestion à distance actives restent un refus.
pub const CTRL: usize = 0x0000;
pub const STATUS: usize = 0x0008;
pub const MDIC: usize = 0x0020;
pub const ICR: usize = 0x00c0;
pub const ICS: usize = 0x00c8;
pub const IMS: usize = 0x00d0;
pub const IMC: usize = 0x00d8;
pub const RCTL: usize = 0x0100;
pub const TCTL: usize = 0x0400;
pub const EXTCNF: usize = 0x0f00;
pub const MANC: usize = 0x5820;
pub const FWSM: usize = 0x5b54;
/// FFLT_DBG. Son bit 12 maintient une horloge DMA : le pilote le pose avant la
/// première trame (perte de paquets sur Tiger Lake). À zéro au sortir du
/// firmware, il n'indique aucune activité.
pub const DEBUG: usize = 0x5f04;
pub const TIPG: usize = 0x0410;
pub const TDBAL: usize = 0x3800;
pub const TDBAH: usize = 0x3804;
pub const TDLEN: usize = 0x3808;
pub const TDH: usize = 0x3810;
pub const TDT: usize = 0x3818;
pub const TXDCTL: usize = 0x3828;
/// Trames émises, remis à zéro par la lecture.
pub const TPT: usize = 0x40d4;
/// Réception : file 0, descripteurs anciens, filtres et compteurs.
pub const RDBAL: usize = 0x2800;
pub const RDBAH: usize = 0x2804;
pub const RDLEN: usize = 0x2808;
pub const RDH: usize = 0x2810;
pub const RDT: usize = 0x2818;
pub const RFCTL: usize = 0x5008;
pub const MRQC: usize = 0x5818;
/// Trente-deux mots du filtre de multidiffusion.
pub const MTA: usize = 0x5200;
/// Erreurs de somme, trames manquées faute de descripteur, trames vues, trames
/// envoyées. Tous remis à zéro par la lecture.
pub const COMPTEURS: [usize; 4] = [0x4000, 0x4010, 0x40d0, TPT];
pub const RAL: usize = 0x5400;
pub const RAH: usize = 0x5404;
/// Registres d'émission modifiés, dans l'ordre de leur restitution.
const EMISSION: [usize; 9] = [TCTL, TDBAL, TDBAH, TDLEN, TDH, TDT, TXDCTL, TIPG, DEBUG];
/// Registres de réception modifiés, même disposition : commande en tête, puis
/// tête et queue aux rangs 4 et 5.
const RECEPTION: [usize; 9] = [RCTL, RDBAL, RDBAH, RDLEN, RDH, RDT, RFCTL, MRQC, DEBUG];
/// Réception permise, somme de contrôle retirée. Ni diffusion, ni
/// multidiffusion, ni écoute générale, ni trame longue ; tampon de 2048 octets.
const RECOIT: u32 = 1 << 1 | 1 << 26;
const SWFLAG: u32 = 1 << 5;

/// Valeurs à remettre après usage d'une file.
struct Reprise {
    registres: &'static [usize; 9],
    valeurs: [u32; 9],
    /// Filtre du firmware, s'il a fallu l'effacer.
    filtre: Option<[u32; 32]>,
}
/// CTRL : la carte n'émet plus aucune requête maître, messages compris.
const ARRET_MAITRE: u32 = 1 << 2;
/// STATUS : requêtes maîtres permises ou encore en cours.
const MAITRE: u32 = 1 << 19;
/// CTRL : réinitialisations de la carte et du PHY.
const REINIT: u32 = 1 << 26 | 1 << 31;
/// Changement de lien : cause sans descripteur ni DMA.
pub const CAUSE: u32 = 1 << 2;
const PHY: u32 = 2;
/// Famille de PHY des I217 à I219, révision exclue.
const PHY_ID: u32 = 0x0154_00a0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Faute {
    /// Titre, projection, garde ou configuration PCI.
    Acces,
    /// Lecture à tous les bits : fonction disparue.
    Absente,
    /// Gestion à distance active ou suspecte.
    Gestion,
    /// Émission, réception, interruption ou vidange en cours.
    Agitee,
    /// Requête maître jamais soldée côté carte, tout le reste étant arrêté.
    /// Constaté sur le Dynabook après un refus de VT-d (essai v8).
    Vidange,
    /// Verrou tenu par le micrologiciel, refusé ou perdu.
    Verrou,
    Phy,
    /// Aucune interruption, ou plus d'une.
    Interruption,
    /// Pas de câble, ou carte et PHY en désaccord : rien n'est envoyé.
    SansLien,
    /// Protection mémoire refusée, ou accès refusé par VT-d.
    Memoire,
    /// Trame non émise, ou plus d'une.
    Envoi,
    /// Aucune trame reçue, ou pas celle qui est attendue.
    Reception,
}

pub trait Carte {
    /// Faux : la carte est prise et rendue sans MSI ni bus mastering.
    fn interruption(&self) -> bool {
        true
    }
    /// Vrai : l'état du lien est lu pendant la prise et remis à `lien`.
    fn veut_lien(&self) -> bool {
        false
    }
    fn lien(&mut self, _lu: Lien) {}
    /// Vrai : une seule trame est envoyée pendant la prise, réception arrêtée.
    fn veut_envoi(&self) -> bool {
        false
    }
    /// Écrit l'anneau et la trame, accorde ces deux seules pages à la carte et
    /// rend l'adresse de l'anneau. N'ouvre pas le bus mastering.
    fn accorder(&mut self, _source: [u8; 6]) -> Result<u64, Faute> {
        Err(Faute::Memoire)
    }
    fn ouvrir_bus(&mut self) -> Result<(), Faute> {
        Err(Faute::Memoire)
    }
    /// La carte a marqué le descripteur comme traité.
    fn traitee(&mut self) -> bool {
        false
    }
    /// Ferme le bus mastering, puis retire les pages. Toujours tenté, sans
    /// effet si rien n'a été accordé. Un échec est définitif : les appels
    /// suivants le répètent. Erreur si VT-d a refusé un accès.
    fn retirer(&mut self) -> Result<(), Faute> {
        Ok(())
    }
    /// Vrai : le descripteur désigne une adresse interdite. Le refus de VT-d
    /// est le résultat attendu, la carte n'est jamais déclarée rendue.
    fn veut_refus(&self) -> bool {
        false
    }
    /// VT-d a noté un accès refusé à la carte.
    fn refuse(&mut self) -> bool {
        false
    }
    /// Vrai : une seule trame est attendue du câble, émission arrêtée.
    fn veut_reception(&self) -> bool {
        false
    }
    /// Pages déjà retirées. Vrai si la trame, tenue pour hostile, est celle
    /// qui est attendue pour cette adresse.
    fn recue(&mut self, _carte: [u8; 6]) -> bool {
        false
    }
    /// Valeurs de `COMPTEURS` pendant l'écoute.
    fn comptes(&mut self, _n: [u32; 4]) {}
    fn envoyee(&mut self, _trames: u32) {}
    /// Registre qui n'a pas gardé la valeur écrite.
    fn ecart(&mut self, _registre: usize, _voulu: u32, _lu: u32) {}
    /// Annonce l'étape avant de l'exécuter : si la machine se fige, elle reste lisible.
    fn etape(&mut self, _nom: &'static str) {}
    fn lire(&mut self, o: usize) -> Result<u32, Faute>;
    fn ecrire(&mut self, o: usize, v: u32) -> Result<(), Faute>;
    /// Rappelle `pret` jusqu'à vrai (`Ok(true)`) ou la borne de temps.
    fn attendre(&mut self, pret: impl FnMut(&mut Self) -> Result<bool, Faute>) -> Result<bool, Faute>;
    /// Route et MSI ouverts, bus mastering permis pour les seuls messages.
    fn ouvrir_irq(&mut self) -> Result<(), Faute>;
    /// Bus mastering, MSI et route fermés. Toujours tenté.
    fn fermer_irq(&mut self) -> Result<(), Faute>;
    /// Interruptions reçues depuis l'ouverture.
    fn recues(&mut self) -> u32;
}

/// Résultat final. `Perdue` interdit tout nouvel usage jusqu'au redémarrage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issue {
    Rendue { phy: u32 },
    /// Refusée ou en défaut, mais rendue dans son état d'origine.
    Refusee(Faute),
    /// La restitution n'a pas pu être prouvée.
    Perdue(Faute, Faute),
}

/// État du lien, lu sans rien changer : STATUS côté MAC, registres standard
/// 0, 1, 4, 5, 9 et 10 côté PHY. Aucun sélecteur de page n'est écrit : les
/// registres 0 à 15 n'en dépendent pas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lien {
    pub status: u32,
    pub commande: u16,
    pub etat: u16,
    pub annonce: u16,
    pub pair: u16,
    pub annonce_giga: u16,
    pub pair_giga: u16,
}
impl Lien {
    pub fn etabli(&self) -> bool {
        self.status & 2 != 0
    }
    /// Débit en Mb/s et duplex intégral, si le lien est établi.
    pub fn debit(&self) -> Option<(u32, bool)> {
        self.etabli().then(|| (match self.status >> 6 & 3 { 0 => 10, 1 => 100, _ => 1000 }, self.status & 1 != 0))
    }
    /// Le MAC et le PHY disent la même chose.
    pub fn coherent(&self) -> bool {
        self.etabli() == (self.etat & 4 != 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Repos {
    ctrl: u32,
    ext: u32,
    gestion: (u32, u32),
}

fn mot(c: &mut impl Carte, o: usize) -> Result<u32, Faute> {
    match c.lire(o)? {
        u32::MAX => Err(Faute::Absente),
        v => Ok(v),
    }
}

/// Registres de décision, lus sans aucun effet de bord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Etat {
    pub ctrl: u32,
    pub status: u32,
    pub rctl: u32,
    pub tctl: u32,
    pub ims: u32,
    pub ext: u32,
    pub fwsm: u32,
    pub manc: u32,
    pub debug: u32,
}
impl Etat {
    pub fn lire(c: &mut impl Carte) -> Result<Self, Faute> {
        Ok(Self {
            fwsm: mot(c, FWSM)?, manc: mot(c, MANC)?, ims: mot(c, IMS)?, rctl: mot(c, RCTL)?,
            tctl: mot(c, TCTL)?, status: mot(c, STATUS)?, debug: mot(c, DEBUG)?, ctrl: mot(c, CTRL)?,
            ext: mot(c, EXTCNF)?,
        })
    }
    /// Critères du port existant de la pile réseau, sauf le bit d'horloge de
    /// DEBUG : relevé à zéro sur le Dynabook, carte au repos. Les accès
    /// maîtres sont jugés à part : la prise sait les arrêter.
    pub fn juger(&self) -> Result<(), Faute> {
        if self.fwsm & 0x0100_838e != 0 || self.manc & 0x0036_2003 != 0 {
            return Err(Faute::Gestion);
        }
        if self.ims != 0 || (self.rctl | self.tctl) & 2 != 0 || self.ctrl & REINIT != 0 {
            return Err(Faute::Agitee);
        }
        Ok(())
    }
    pub fn maitre(&self) -> bool {
        self.status & MAITRE != 0
    }
}

fn repos(c: &mut impl Carte) -> Result<(Repos, bool), Faute> {
    let e = Etat::lire(c)?;
    e.juger()?;
    Ok((Repos { ctrl: e.ctrl, ext: e.ext, gestion: (e.fwsm, e.manc) }, e.maitre()))
}

/// Arrête les requêtes maîtres et attend la fin de celles déjà parties. CTRL
/// est relu avant et après : aucun autre bit ne change.
fn vidanger(c: &mut impl Carte, avant: Repos) -> Result<(), Faute> {
    let ctrl = mot(c, CTRL)?;
    if (ctrl ^ avant.ctrl) & !ARRET_MAITRE != 0 {
        return Err(Faute::Agitee);
    }
    if ctrl & ARRET_MAITRE == 0 {
        c.ecrire(CTRL, avant.ctrl | ARRET_MAITRE)?;
    }
    if mot(c, CTRL)? != avant.ctrl | ARRET_MAITRE {
        return Err(Faute::Agitee);
    }
    if !c.attendre(|c| Ok(mot(c, STATUS)? & MAITRE == 0))? {
        return Err(Faute::Vidange);
    }
    Ok(())
}

fn tenue(c: &mut impl Carte, avant: Repos) -> Result<(), Faute> {
    match repos(c)? {
        (_, true) => Err(Faute::Agitee),
        (r, false) if r == (Repos { ext: avant.ext | SWFLAG, ctrl: avant.ctrl | ARRET_MAITRE, ..avant }) => Ok(()),
        _ => Err(Faute::Verrou),
    }
}

fn phy(c: &mut impl Carte, avant: Repos, registre: u32) -> Result<u32, Faute> {
    tenue(c, avant)?;
    if mot(c, MDIC)? & 1 << 29 != 0 {
        return Err(Faute::Phy);
    }
    let commande = 2 << 26 | PHY << 21 | registre << 16;
    c.ecrire(MDIC, commande)?;
    let mut lu = 0;
    if !c.attendre(|c| {
        lu = mot(c, MDIC)?;
        Ok(lu & 1 << 28 != 0)
    })? || lu & 1 << 30 != 0 || lu & 0x03ff_0000 != commande & 0x03ff_0000 {
        return Err(Faute::Phy);
    }
    tenue(c, avant)?;
    Ok(lu & 0xffff)
}

/// Bits dont la relecture compte. Le bit 22 de TXDCTL peut rester muet ;
/// 5F04 est un registre de diagnostic, seul son bit 12 est réglé.
fn exige(o: usize) -> u32 {
    match o { TXDCTL => !(1 << 22), DEBUG => 1 << 12, _ => u32::MAX }
}

/// Écrit et relit ; un registre qui ne garde pas sa valeur est signalé.
fn poser(c: &mut impl Carte, o: usize, v: u32, f: Faute) -> Result<(), Faute> {
    c.ecrire(o, v)?;
    let lu = mot(c, o)?;
    if (lu ^ v) & exige(o) != 0 {
        c.ecart(o, v, lu);
        return Err(f);
    }
    Ok(())
}

/// Adresse matérielle chargée et valide, sinon rien.
fn adresse(c: &mut impl Carte) -> Result<Option<[u8; 6]>, Faute> {
    let (b, haut) = (mot(c, RAL)?.to_le_bytes(), mot(c, RAH)?);
    let h = haut.to_le_bytes();
    let a = [b[0], b[1], b[2], b[3], h[0], h[1]];
    Ok((haut >> 31 != 0 && a[0] & 1 == 0 && a != [0; 6]).then_some(a))
}

/// Registres de la file, arrêtée et vide. Des descripteurs laissés en suspens
/// par le firmware bloqueraient la file ou viseraient son ancienne mémoire.
fn relever(c: &mut impl Carte, registres: &[usize; 9]) -> Result<[u32; 9], Faute> {
    let mut r = [0; 9];
    for (v, o) in r.iter_mut().zip(registres) {
        *v = mot(c, *o)?;
    }
    if r[0] & 2 != 0 {
        return Err(Faute::Agitee);
    }
    if r[4] != r[5] {
        c.ecart(registres[4], r[5], r[4]);
        return Err(Faute::Agitee);
    }
    Ok(r)
}

/// Une trame au plus : un seul descripteur est offert, la carte n'a nulle part
/// où écrire la suivante. Rien n'est lu avant le retrait des pages.
fn recevoir(c: &mut impl Carte, avant: Repos, reprise: &mut Option<Reprise>) -> Result<(), Faute> {
    let carte = adresse(c)?.ok_or(Faute::Reception)?;
    let releve = relever(c, &RECEPTION)?;
    let mut filtre = [0; 32];
    for (i, v) in filtre.iter_mut().enumerate() {
        // Un filtre plein vaut tous les bits : ce n'est pas une carte absente.
        *v = c.lire(MTA + 4 * i)?;
    }
    tenue(c, avant)?;
    c.etape("protection memoire");
    let anneau = c.accorder(carte)?;
    let garni = filtre != [0; 32];
    *reprise = Some(Reprise { registres: &RECEPTION, valeurs: releve, filtre: garni.then_some(filtre) });
    if garni {
        for i in 0..32 {
            poser(c, MTA + 4 * i, 0, Faute::Reception)?;
        }
    }
    for (o, v) in [
        (RDBAL, anneau as u32), (RDBAH, (anneau >> 32) as u32), (RDLEN, 128), (RDH, 0), (RDT, 0),
        // Descripteurs anciens, une seule file.
        (RFCTL, releve[6] & !(1 << 15)), (MRQC, 0), (DEBUG, releve[8] | 1 << 12),
    ] {
        poser(c, o, v, Faute::Reception)?;
    }
    for o in COMPTEURS {
        mot(c, o)?;
    }
    c.etape("attente d'une trame du Mac");
    c.ouvrir_bus()?;
    let ouvert = avant.ctrl & !ARRET_MAITRE;
    c.ecrire(CTRL, ouvert)?;
    if mot(c, CTRL)? != ouvert {
        return Err(Faute::Agitee);
    }
    poser(c, RCTL, RECOIT, Faute::Reception)?;
    poser(c, RDT, 1, Faute::Reception)?;
    let mut vu = Ok(false);
    for _ in 0..8 {
        // Au moindre refus de VT-d, l'écoute cesse.
        vu = c.attendre(|c| Ok(c.refuse() || c.traitee()));
        if vu != Ok(false) {
            break;
        }
    }
    // Tout est arrêté et retiré avant de rapporter quoi que ce soit.
    let arret = arreter(c, RCTL, releve[0]);
    let vide = vidanger(c, avant);
    let retrait = c.retirer();
    let mut n = [0; 4];
    for (v, o) in n.iter_mut().zip(COMPTEURS) {
        *v = c.lire(o).unwrap_or(u32::MAX);
    }
    c.comptes(n);
    let bonne = c.recue(carte);
    vu?;
    arret.and(vide).and(retrait)?;
    // La carte devait se taire.
    if n[3] != 0 {
        return Err(Faute::Envoi);
    }
    // Le contenu et la tête de file font foi : la trame peut arriver juste
    // après le dernier sondage.
    if c.veut_refus() || !bonne || mot(c, RDH)? != 1 {
        return Err(Faute::Reception);
    }
    tenue(c, avant)
}

/// Une trame, un descripteur, aucune réception ni interruption. L'anneau est
/// posé avant d'ouvrir le bus ; la seule écriture qui déclenche est TDT.
fn envoyer(c: &mut impl Carte, avant: Repos, reprise: &mut Option<Reprise>) -> Result<(), Faute> {
    let source = adresse(c)?.ok_or(Faute::Envoi)?;
    let releve = relever(c, &EMISSION)?;
    tenue(c, avant)?;
    c.etape("protection memoire");
    let anneau = c.accorder(source)?;
    *reprise = Some(Reprise { registres: &EMISSION, valeurs: releve, filtre: None });
    let espace = if releve[7] & 0x3ff == 0 { 0x0060_2008 } else { releve[7] };
    for (o, v) in [
        (TDBAL, anneau as u32), (TDBAH, (anneau >> 32) as u32), (TDLEN, 128), (TDH, 0), (TDT, 0),
        (TXDCTL, releve[6] & !0x017f_3f3f | 0x0141_001f), (TIPG, espace), (DEBUG, releve[8] | 1 << 12),
    ] {
        poser(c, o, v, Faute::Envoi)?;
    }
    // Compteur soldé : seules les trames de NovaOS comptent ensuite.
    mot(c, TPT)?;
    c.etape("envoi d'une trame");
    c.ouvrir_bus()?;
    let ouvert = avant.ctrl & !ARRET_MAITRE;
    c.ecrire(CTRL, ouvert)?;
    if mot(c, CTRL)? != ouvert {
        return Err(Faute::Agitee);
    }
    c.ecrire(TCTL, releve[0] | 2)?;
    if mot(c, TCTL)? != releve[0] | 2 {
        return Err(Faute::Envoi);
    }
    c.ecrire(TDT, 1)?;
    let mut trames = 0;
    if c.veut_refus() {
        let vu = c.attendre(|c| {
            trames += mot(c, TPT)?;
            Ok(c.refuse())
        });
        // Une trame peut suivre le refus de peu, avec des données de remplacement.
        let suite = c.attendre(|c| {
            trames += mot(c, TPT)?;
            Ok(false)
        });
        c.envoyee(trames);
        // Tout est tenté avant de rapporter : une trame tardive doit se voir.
        let arret = arreter(c, TCTL, releve[0]);
        let vide = vidanger(c, avant);
        let retrait = c.retirer();
        let tardives = mot(c, TPT);
        if let Ok(n @ 1..) = tardives {
            c.envoyee(trames + n);
        }
        vu.and(suite).and(arret).and(vide).and(retrait).and(tardives)?;
        return Err(Faute::Envoi);
    }
    let faite = c.attendre(|c| {
        trames += mot(c, TPT)?;
        Ok(trames != 0 && c.traitee())
    })?;
    // Noté avant tout arrêt possible : une trame partie doit se voir.
    c.envoyee(trames);
    arreter(c, TCTL, releve[0])?;
    vidanger(c, avant)?;
    c.retirer()?;
    let tardives = mot(c, TPT)?;
    if tardives != 0 {
        trames += tardives;
        c.envoyee(trames);
    }
    if !faite || trames != 1 || mot(c, TDH)? != 1 {
        return Err(Faute::Envoi);
    }
    tenue(c, avant)
}

fn arreter(c: &mut impl Carte, commande: usize, repos: u32) -> Result<(), Faute> {
    c.ecrire(commande, repos)?;
    if mot(c, commande)? == repos { Ok(()) } else { Err(Faute::Agitee) }
}

fn usage(c: &mut impl Carte, avant: Repos, reprise: &mut Option<Reprise>) -> Result<u32, Faute> {
    if !c.attendre(|c| Ok(mot(c, EXTCNF)? & SWFLAG != 0))? {
        return Err(Faute::Verrou);
    }
    c.etape("arret des acces");
    vidanger(c, avant)?;
    c.etape("lecture du PHY");
    let id = phy(c, avant, 2)? << 16 | phy(c, avant, 3)?;
    if id & !15 != PHY_ID {
        return Err(Faute::Phy);
    }
    if c.veut_lien() {
        c.etape("lecture du lien");
        let mut r = [0u16; 7];
        // Le registre 1 garde la dernière coupure : seule la seconde lecture compte.
        for (v, n) in r.iter_mut().zip([0, 1, 1, 4, 5, 9, 10]) {
            *v = phy(c, avant, n)? as u16;
        }
        let status = mot(c, STATUS)?;
        let lien = Lien {
            status, commande: r[0], etat: r[2], annonce: r[3], pair: r[4], annonce_giga: r[5], pair_giga: r[6],
        };
        c.lien(lien);
        if c.veut_envoi() || c.veut_reception() {
            if !lien.etabli() || !lien.coherent() {
                return Err(Faute::SansLien);
            }
            if c.veut_reception() { recevoir(c, avant, reprise)? } else { envoyer(c, avant, reprise)? }
        }
    }
    if !c.interruption() {
        tenue(c, avant)?;
        return Ok(id);
    }
    c.etape("interruption");
    // Le message d'interruption est une requête maître. Réception et émission
    // sont arrêtées et la garde n'accorde aucune mémoire : lui seul peut sortir.
    c.ouvrir_irq()?;
    let ouvert = avant.ctrl & !ARRET_MAITRE;
    c.ecrire(CTRL, ouvert)?;
    if mot(c, CTRL)? != ouvert {
        return Err(Faute::Agitee);
    }
    // Causes anciennes effacées par lecture, sous masque complet.
    mot(c, ICR)?;
    c.ecrire(IMS, CAUSE)?;
    if mot(c, IMS)? != CAUSE || c.recues() != 0 {
        return Err(Faute::Interruption);
    }
    c.ecrire(ICS, CAUSE)?;
    if !c.attendre(|c| Ok(c.recues() != 0))? {
        return Err(Faute::Interruption);
    }
    c.ecrire(IMC, u32::MAX)?;
    mot(c, ICR)?;
    vidanger(c, avant)?;
    c.fermer_irq()?;
    if c.recues() != 1 {
        return Err(Faute::Interruption);
    }
    tenue(c, avant)?;
    Ok(id)
}

/// Toutes les étapes sont tentées, même après une faute : la première est
/// rapportée. Le masque et la fermeture PCI précèdent le verrou.
fn rendre(c: &mut impl Carte, avant: Repos, reprise: Option<Reprise>) -> Result<(), Faute> {
    let masque = c.ecrire(IMC, u32::MAX);
    let arret = reprise.as_ref().map_or(Ok(()), |e| arreter(c, e.registres[0], e.valeurs[0]));
    // Vidange avant la coupure PCI, si la prise a commencé.
    let vide = match mot(c, EXTCNF) {
        Ok(e) if e & SWFLAG != 0 => vidanger(c, avant),
        r => r.map(|_| ()),
    };
    let pci = c.fermer_irq();
    let memoire = c.retirer();
    // Bus et pages fermés : l'ancien anneau du firmware ne peut plus servir.
    // File impossible à arrêter : l'anneau n'est pas touché.
    let anneau = reprise.filter(|_| arret.is_ok()).map_or(Ok(()), |e| {
        let faute = if c.veut_reception() { Faute::Reception } else { Faute::Envoi };
        // Descripteur jamais achevé : la file interne n'est pas prouvée vide.
        if c.veut_refus() || mot(c, e.registres[4])? != mot(c, e.registres[5])? {
            return Err(faute);
        }
        for (i, v) in e.filtre.iter().flatten().enumerate() {
            c.ecrire(MTA + 4 * i, *v)?;
            let lu = c.lire(MTA + 4 * i)?;
            if lu != *v {
                c.ecart(MTA + 4 * i, *v, lu);
                return Err(faute);
            }
        }
        for (&o, v) in e.registres.iter().zip(e.valeurs) {
            c.ecrire(o, v)?;
        }
        for (&o, v) in e.registres.iter().zip(e.valeurs) {
            let lu = mot(c, o)?;
            if (lu ^ v) & exige(o) != 0 {
                c.ecart(o, v, lu);
                return Err(faute);
            }
        }
        Ok(())
    });
    let verrou = (|| {
        let ext = mot(c, EXTCNF)?;
        if ext | SWFLAG != avant.ext | SWFLAG {
            return Err(Faute::Verrou);
        }
        let ctrl = mot(c, CTRL)?;
        if (ctrl ^ avant.ctrl) & !ARRET_MAITRE != 0 {
            return Err(Faute::Verrou);
        }
        // Le bus mastering PCI est déjà coupé : rien ne repart.
        if ctrl != avant.ctrl {
            c.ecrire(CTRL, avant.ctrl)?;
        }
        if ext & SWFLAG != 0 {
            c.ecrire(EXTCNF, avant.ext)?;
        }
        mot(c, ICR)?;
        for _ in 0..2 {
            if repos(c)?.0 != avant {
                return Err(Faute::Verrou);
            }
        }
        Ok(())
    })();
    masque.and(arret).and(vide).and(pci).and(memoire).and(anneau).and(verrou)
}

pub fn cycle(c: &mut impl Carte) -> Issue {
    let avant = match (repos(c), repos(c)) {
        (Ok((a, _)), Ok((b, _))) if a == b && a.ext & SWFLAG == 0 => a,
        (Err(f), _) | (_, Err(f)) => return Issue::Refusee(f),
        _ => return Issue::Refusee(Faute::Verrou),
    };
    // Négociation propre au PHY : attendue sans verrou et sans écriture. Son
    // absence n'est pas une faute, elle est rapportée.
    if c.veut_lien() {
        c.etape("attente du lien");
        // Plus long avant un envoi. L'appelant a réarmé le délai de garde du
        // démarrage : 2^35 cycles, chaque attente en prend 2·10^9 au plus.
        let long = c.veut_envoi() || c.veut_reception();
        for _ in 0..if long { 8 } else { 3 } {
            match c.attendre(|c| Ok(mot(c, STATUS)? & 2 != 0)) {
                Ok(true) => break,
                Ok(false) => {}
                Err(f) => return Issue::Refusee(f),
            }
        }
        // Lien stable plusieurs secondes : l'appareil d'en face est prêt.
        for _ in 0..if long { 4 } else { 0 } {
            match c.attendre(|c| Ok(mot(c, STATUS)? & 2 == 0)) {
                Ok(false) => {}
                Ok(true) => return Issue::Refusee(Faute::SansLien),
                Err(f) => return Issue::Refusee(f),
            }
        }
    }
    c.etape("verrou");
    let mut reprise = None;
    let r = c.ecrire(EXTCNF, avant.ext | SWFLAG).and_then(|()| usage(c, avant, &mut reprise));
    c.etape("restitution");
    match (r, rendre(c, avant, reprise)) {
        (Ok(phy), Ok(())) => Issue::Rendue { phy },
        (Err(f), Ok(())) => Issue::Refusee(f),
        (Ok(_), Err(r)) => Issue::Perdue(r, r),
        (Err(f), Err(r)) => Issue::Perdue(f, r),
    }
}

#[cfg(test)]
#[path = "tests_prise_i219.rs"]
mod tests;
