// SPDX-License-Identifier: MIT
//! Prise et restitution de l'I219 sans aucune trame (lot L5).
//!
//! Écritures possibles, et aucune autre : SWFLAG, des lectures PHY par MDIC, le
//! masque d'interruptions, une cause d'interruption logicielle et le seul bit
//! d'arrêt des accès maîtres de CTRL. Le firmware laisse la carte capable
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
const SWFLAG: u32 = 1 << 5;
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
    /// Verrou tenu par le micrologiciel, refusé ou perdu.
    Verrou,
    Phy,
    /// Aucune interruption, ou plus d'une.
    Interruption,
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
    if mot(c, CTRL)? != avant.ctrl | ARRET_MAITRE || !c.attendre(|c| Ok(mot(c, STATUS)? & MAITRE == 0))? {
        return Err(Faute::Agitee);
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

fn usage(c: &mut impl Carte, avant: Repos) -> Result<u32, Faute> {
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
        c.lien(Lien {
            status, commande: r[0], etat: r[2], annonce: r[3], pair: r[4], annonce_giga: r[5], pair_giga: r[6],
        });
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
fn rendre(c: &mut impl Carte, avant: Repos) -> Result<(), Faute> {
    let masque = c.ecrire(IMC, u32::MAX);
    // Vidange avant la coupure PCI, si la prise a commencé.
    let vide = match mot(c, EXTCNF) {
        Ok(e) if e & SWFLAG != 0 => vidanger(c, avant),
        r => r.map(|_| ()),
    };
    let pci = c.fermer_irq();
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
    masque.and(vide).and(pci).and(verrou)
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
        for _ in 0..3 {
            match c.attendre(|c| Ok(mot(c, STATUS)? & 2 != 0)) {
                Ok(true) => break,
                Ok(false) => {}
                Err(f) => return Issue::Refusee(f),
            }
        }
    }
    c.etape("verrou");
    let r = c.ecrire(EXTCNF, avant.ext | SWFLAG).and_then(|()| usage(c, avant));
    c.etape("restitution");
    match (r, rendre(c, avant)) {
        (Ok(phy), Ok(())) => Issue::Rendue { phy },
        (Err(f), Ok(())) => Issue::Refusee(f),
        (Ok(_), Err(r)) => Issue::Perdue(r, r),
        (Err(f), Err(r)) => Issue::Perdue(f, r),
    }
}

#[cfg(test)]
#[path = "tests_prise_i219.rs"]
mod tests;
