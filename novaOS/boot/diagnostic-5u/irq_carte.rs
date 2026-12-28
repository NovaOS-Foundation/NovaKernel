// SPDX-License-Identifier: MIT
//! Interruptions remappées en refus par défaut (lot L4, admission I219).
//!
//! Après le relais de `garde_pmr`, chaque unité reçoit une table de 256
//! entrées absentes. Toute interruption par message est alors rejetée, format
//! historique compris (CFI nul). Des routes peuvent être ouvertes ensuite, une
//! par fonction, avec vérification de l'émetteur par le matériel.
use super::garde_pmr::{Cadres, Etape, CAP, GCMD, GSTS, RTADDR, Refus, Registres, FECTL, FSTS, IQH, IQT, ECAP};

pub const IQA: usize = 0x90;
pub const IRTA: usize = 0xb8;
const TE: u32 = 1 << 31;
const RTP: u32 = 1 << 30;
const QIE: u32 = 1 << 26;
const IRE: u32 = 1 << 25;
const IRTP: u32 = 1 << 24;
const CFI: u32 = 1 << 23;
const PERSISTANTS: u32 = 0x96ff_ffff;
/// Erreur de file, de délai ou de descripteur.
const ERREURS: u32 = 0x70;
const ENTREES: usize = 256;
/// L'entrée 0 reste absente : un message nul ne désigne rien.
const PREMIERE: usize = 1;

/// Écritures poussées jusqu'à la mémoire : les unités ne sondent pas toutes
/// les caches du processeur.
pub trait Memoire: Cadres {
    fn vider(&self);
}

/// Structures d'une unité, référencées par le matériel jusqu'à l'arrêt.
#[derive(Debug, PartialEq, Eq)]
pub struct Unite {
    racine: u64,
    table: u64,
    file: u64,
    etat: u64,
    queue: usize,
    sequence: u32,
    x2: bool,
    /// Contenu attendu de la table : deux mots par entrée, nuls si elle est absente.
    routes: alloc::vec::Vec<(u64, u64)>,
}

/// Route ouverte. Ni copiable ni clonable : sa fermeture la consomme.
#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    unite: usize,
    entree: usize,
}

/// Message à écrire dans la capacité MSI de la fonction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub adresse: u32,
    pub donnee: u16,
}

pub fn capacite(ecap: u64, x2: bool) -> bool {
    ecap != u64::MAX && ecap & 0b1010 == 0b1010 && (!x2 || ecap & 16 != 0)
}

fn commander(r: &mut impl Registres, u: usize, pose: u32) -> Result<(), Refus> {
    let g = r.lire32(u, GSTS) & PERSISTANTS & !CFI;
    r.ecrire32(u, GCMD, g | pose);
    if !r.attendre(|r| r.lire32(u, GSTS) & pose == pose) {
        return Err(Refus::Delai);
    }
    Ok(())
}

/// Vidage global du cache d'interruptions, confirmé par une écriture d'état.
pub fn invalider(r: &mut impl Registres, m: &mut impl Memoire, u: usize, x: &mut Unite) -> Result<(), Refus> {
    soumettre(r, m, u, x, 4)
}

/// Vide contextes et traductions de l'unité, écritures et lectures en cours
/// menées à leur terme quand l'unité sait le faire.
pub fn vider_traductions(r: &mut impl Registres, m: &mut impl Memoire, u: usize, x: &mut Unite) -> Result<(), Refus> {
    let cap = r.lire64(u, CAP);
    let drains = (cap >> 54 & 1) << 6 | (cap >> 55 & 1) << 7;
    // Contextes achevés d'abord, traductions ensuite.
    soumettre(r, m, u, x, 1 << 4 | 1)?;
    soumettre(r, m, u, x, 1 << 4 | 2 | drains)?;
    if en_vigueur(r, u, x) { Ok(()) } else { Err(Refus::Protection) }
}

/// Accès refusé, tel que l'unité l'a noté. L'adresse est celle de la page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refuse {
    pub adresse: u64,
    pub lecture: bool,
    pub cause: u8,
}

/// Refus noté pour `rid`, celui de `voulue` (adresse, lecture) de préférence, et nombre de refus
/// notés pour cette carte. Lectures seulement, rien n'est acquitté.
pub fn lire_refus(r: &mut impl Registres, u: usize, rid: u16, voulue: (u64, bool)) -> (Option<Refuse>, usize) {
    let (mut choisi, mut total) = (None, 0);
    for (o, haut) in notes(r, u) {
        if haut >> 63 != 0 && haut as u16 == rid {
            total += 1;
            let x = Refuse { adresse: r.lire64(u, o) & !4095, lecture: haut >> 62 & 1 != 0, cause: (haut >> 32) as u8 };
            if choisi.is_none() || (x.adresse, x.lecture) == voulue {
                choisi = Some(x);
            }
        }
    }
    (choisi, total)
}

/// Vrai si un refus de plus n'a pas pu être noté, faute de place.
pub fn debordee(r: &mut impl Registres, u: usize) -> bool {
    r.lire32(u, FSTS) & 1 != 0
}

/// Aucun refus en attente, d'aucune carte, et interruption de faute masquée :
/// le prochain refus sera noté et n'interrompra rien.
pub fn journal_vierge(r: &mut impl Registres, u: usize) -> bool {
    let n = notes(r, u);
    !n.is_empty() && n.iter().all(|x| x.1 >> 63 == 0) && r.lire32(u, FSTS) & 1 == 0 && r.lire32(u, FECTL) >> 31 != 0
}

/// Position et mot haut de chaque enregistrement ; vide hors de la page.
fn notes(r: &mut impl Registres, u: usize) -> alloc::vec::Vec<(usize, u64)> {
    let cap = r.lire64(u, CAP);
    let (debut, n) = ((cap >> 24 & 0x3ff) as usize * 16, (cap >> 40 & 0xff) as usize + 1);
    if debut + n * 16 > 4096 {
        return alloc::vec::Vec::new();
    }
    (0..n).map(|i| (debut + i * 16, r.lire64(u, debut + i * 16 + 8))).collect()
}

/// Vrai si l'unité a refusé un accès de `rid`, ou en a perdu le compte.
/// Lectures seulement.
pub fn refus_note(r: &mut impl Registres, u: usize, rid: u16) -> bool {
    let cap = r.lire64(u, CAP);
    let (debut, n) = ((cap >> 24 & 0x3ff) as usize * 16, (cap >> 40 & 0xff) as usize + 1);
    // Hors de la page projetée, rien ne peut être lu : tenu pour un refus.
    debut + n * 16 > 4096 || r.lire32(u, FSTS) & 1 != 0
        || (0..n).any(|i| {
            let f = r.lire64(u, debut + i * 16 + 8);
            f >> 63 != 0 && f as u16 == rid
        })
}

/// Lit et acquitte tout le journal de l'unité, l'émetteur de chaque refus allant
/// à `noter` : c'est à l'appelant de ne pas les oublier. Rend vrai si un refus
/// de plus n'a pas pu être noté, et peut donc venir de n'importe qui. `None` si
/// le journal est illisible ou si l'unité n'est plus tenue.
pub fn recolter(r: &mut impl Registres, u: usize, x: &Unite, mut noter: impl FnMut(u16)) -> Option<bool> {
    recolter_brut(r, u, x, |_, _, haut| noter(haut as u16))
}

/// Comme `recolter`, avec la position et le mot haut de l'enregistrement, encore
/// lisible en entier : il n'est acquitté qu'au retour de `noter`.
pub fn recolter_brut<R: Registres>(r: &mut R, u: usize, x: &Unite, noter: impl FnMut(&mut R, usize, u64)) -> Option<bool> {
    let n = notes(r, u);
    if n.is_empty() || !en_vigueur(r, u, x) {
        return None;
    }
    Some(acquitter(r, u, n, noter))
}

/// Même relevé avant que l'unité soit entièrement tenue, pendant la pose.
pub fn recolter_pose<R: Registres>(r: &mut R, u: usize, noter: impl FnMut(&mut R, usize, u64)) -> bool {
    let n = notes(r, u);
    acquitter(r, u, n, noter)
}

fn acquitter<R: Registres>(r: &mut R, u: usize, n: alloc::vec::Vec<(usize, u64)>, mut noter: impl FnMut(&mut R, usize, u64)) -> bool {
    for (o, haut) in n {
        if haut >> 63 != 0 {
            noter(r, o, haut);
            r.ecrire32(u, o + 12, 1 << 31);
        }
    }
    // Lu après : un débordement pendant la lecture compte aussi.
    let perdus = r.lire32(u, FSTS) & 1 != 0;
    if perdus {
        r.ecrire32(u, FSTS, 1);
    }
    perdus
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Genre {
    Lecture,
    Ecriture,
    Atomique,
    Page,
    Interruption,
}

/// Enregistrement de refus décodé. Pour une interruption, `adresse` est le
/// numéro d'entrée demandé, sans valeur si le message est au format historique.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faute {
    pub rid: u16,
    pub cause: u8,
    pub genre: Genre,
    pub adresse: u64,
}

pub fn decoder(bas: u64, haut: u64) -> Faute {
    let cause = (haut >> 32) as u8;
    let (genre, adresse) = match (cause, haut >> 62 & 1, haut >> 28 & 1) {
        (0x20..=0x2f, _, _) => (Genre::Interruption, bas >> 48),
        (_, 1, 0) => (Genre::Lecture, bas & !4095),
        (_, 0, 0) => (Genre::Ecriture, bas & !4095),
        (_, 1, _) => (Genre::Atomique, bas & !4095),
        _ => (Genre::Page, bas & !4095),
    };
    Faute { rid: haut as u16, cause, genre, adresse }
}

/// Journal lisible et interruption de faute masquée. Un refus attend sa lecture.
pub fn masquer_fautes(r: &mut impl Registres, u: usize) -> Result<(), Refus> {
    if notes(r, u).is_empty() {
        return Err(Refus::Capacite);
    }
    r.ecrire32(u, FECTL, 1 << 31);
    if r.lire32(u, FECTL) >> 31 == 0 { Err(Refus::Relecture) } else { Ok(()) }
}
pub fn journal_lisible(r: &mut impl Registres, u: usize) -> bool {
    !notes(r, u).is_empty()
}

fn soumettre(r: &mut impl Registres, m: &mut impl Memoire, u: usize, x: &mut Unite, ordre: u64) -> Result<(), Refus> {
    x.sequence = x.sequence.checked_add(1).ok_or(Refus::Delai)?;
    m.ecrire(x.file, x.queue * 2, ordre);
    m.ecrire(x.file, x.queue * 2 + 1, 0);
    let suite = (x.queue + 1) % 256;
    // Attente : écriture d'état et barrière sur les descripteurs précédents.
    m.ecrire(x.file, suite * 2, u64::from(x.sequence) << 32 | 1 << 6 | 1 << 5 | 5);
    m.ecrire(x.file, suite * 2 + 1, x.etat);
    m.vider();
    x.queue = (suite + 1) % 256;
    r.ecrire64(u, IQT, (x.queue << 4) as u64);
    let (etat, voulu) = (x.etat, x.sequence);
    if !r.attendre(|r| r.lire32(u, FSTS) & ERREURS != 0 || m.lire(etat, 0) as u32 == voulu)
        || r.lire32(u, FSTS) & ERREURS != 0
        || m.lire(etat, 0) as u32 != voulu
    {
        return Err(Refus::Delai);
    }
    Ok(())
}

/// Traduction et remappage tous deux tenus par NovaOS, sans format historique.
pub fn en_vigueur(r: &mut impl Registres, u: usize, x: &Unite) -> bool {
    const TOUT: u32 = TE | RTP | QIE | IRE | IRTP;
    r.lire32(u, GSTS) & (TOUT | CFI) == TOUT
        && r.lire64(u, RTADDR) == x.racine
        && r.lire64(u, IQA) == x.file
        && r.lire64(u, IRTA) == x.irta()
        && r.lire32(u, FSTS) & ERREURS == 0
}

impl Unite {
    fn irta(&self) -> u64 {
        // 2^(7+1) entrées ; identifiants de 32 bits en x2APIC.
        self.table | u64::from(self.x2) << 11 | 7
    }
    /// Vrai si la table en mémoire ne contient que les routes ouvertes.
    fn intacte(&self, m: &impl Memoire) -> bool {
        self.routes.iter().enumerate().all(|(i, &r)| (m.lire(self.table, i * 2), m.lire(self.table, i * 2 + 1)) == r)
    }
    /// Retire une entrée. Le matériel peut l'avoir encore en cache.
    fn retirer(&mut self, m: &mut impl Memoire, entree: usize) {
        // Le bit de présence d'abord : jamais d'entrée présente sans émetteur vérifié.
        m.ecrire(self.table, entree * 2, 0);
        m.vider();
        m.ecrire(self.table, entree * 2 + 1, 0);
        m.vider();
        self.routes[entree] = (0, 0);
    }
}

/// Ferme les interruptions par message sur toutes les unités. La traduction
/// DMA en place n'est jamais interrompue. Aucune écriture si une unité n'a pas
/// la capacité.
pub fn fermer(
    r: &mut impl Registres,
    m: &mut impl Memoire,
    racines: &[u64],
    x2: bool,
    mut garder: impl FnMut(Unite),
) -> Result<(), Etape> {
    let ici = |unite| move |refus| Etape { unite, refus };
    for (u, &racine) in racines.iter().enumerate() {
        if !capacite(r.lire64(u, ECAP), x2) {
            return Err(ici(u)(Refus::Capacite));
        }
        if !super::garde_pmr::en_vigueur(r, u, racine) || r.lire32(u, FSTS) & ERREURS != 0 {
            return Err(ici(u)(Refus::Protection));
        }
    }
    for (u, &racine) in racines.iter().enumerate() {
        r.etape(u, "tables d'interruptions en memoire");
        let mut cadre = || m.nouveau().ok_or(ici(u)(Refus::Memoire));
        let (table, file, etat) = (cadre()?, cadre()?, cadre()?);
        let mut x = Unite { racine, table, file, etat, queue: 0, sequence: 0, x2, routes: alloc::vec![(0, 0); ENTREES] };
        m.vider();
        let suite = (|| {
            r.etape(u, "file de commandes");
            r.ecrire64(u, IQT, 0);
            r.ecrire64(u, IQA, file);
            commander(r, u, QIE)?;
            // La file est vide : rien n'est lu avant la première écriture de IQT.
            if r.lire64(u, IQA) != file || r.lire64(u, IQH) != 0 {
                return Err(Refus::Relecture);
            }
            r.etape(u, "table d'interruptions vide");
            r.ecrire64(u, IRTA, x.irta());
            if r.lire64(u, IRTA) != x.irta() {
                return Err(Refus::Relecture);
            }
            commander(r, u, IRTP)?;
            invalider(r, m, u, &mut x)?;
            r.etape(u, "filtrage des interruptions");
            commander(r, u, IRE)?;
            if en_vigueur(r, u, &x) { Ok(()) } else { Err(Refus::Relecture) }
        })();
        suite.map_err(ici(u))?;
        garder(x);
    }
    Ok(())
}

/// Ouvre une route : messages de `rid` seulement, vers un vecteur fixe d'un seul
/// processeur, sur front. Une fonction n'en a qu'une à la fois. Celles des
/// autres fonctions de l'unité restent en service.
pub fn ouvrir(
    r: &mut impl Registres,
    m: &mut impl Memoire,
    u: usize,
    x: &mut Unite,
    rid: u16,
    vecteur: u8,
    processeur: u32,
) -> Result<(Route, Message), Refus> {
    if vecteur < 0x30 || vecteur == 0xff || (!x.x2 && processeur > 0xfe) {
        return Err(Refus::Table);
    }
    if !en_vigueur(r, u, x) {
        return Err(Refus::Protection);
    }
    if !x.intacte(m) {
        return Err(Refus::Relecture);
    }
    if x.routes.iter().any(|&(bas, haut)| bas != 0 && haut as u16 == rid) {
        return Err(Refus::Reservation);
    }
    let entree = (PREMIERE..ENTREES).find(|&i| x.routes[i] == (0, 0)).ok_or(Refus::Reservation)?;
    let destination = if x.x2 { processeur } else { processeur << 8 };
    let bas = u64::from(destination) << 32 | u64::from(vecteur) << 16 | 1;
    // SVT=1, SQ=0 : les seize bits de l'émetteur sont comparés.
    let haut = 1 << 18 | u64::from(rid);
    m.ecrire(x.table, entree * 2 + 1, haut);
    m.vider();
    m.ecrire(x.table, entree * 2, bas);
    m.vider();
    x.routes[entree] = (bas, haut);
    let route = Route { unite: u, entree };
    if !x.intacte(m) {
        fermer_route(r, m, x, route)?;
        return Err(Refus::Relecture);
    }
    // Vide aussi ce que l'unité gardait d'un ancien titulaire de l'entrée.
    if let Err(e) = invalider(r, m, u, x) {
        x.retirer(m, entree);
        return Err(e);
    }
    Ok((route, Message { adresse: 0xfee0_0000 | (entree as u32) << 5 | 1 << 4, donnee: 0 }))
}

/// Entrée retirée puis cache vidé : plus aucun message n'est livrable par cette
/// route. Les autres restent en service.
pub fn fermer_route(
    r: &mut impl Registres,
    m: &mut impl Memoire,
    x: &mut Unite,
    route: Route,
) -> Result<(), Refus> {
    x.retirer(m, route.entree);
    invalider(r, m, route.unite, x)?;
    if en_vigueur(r, route.unite, x) { Ok(()) } else { Err(Refus::Protection) }
}

#[cfg(test)]
#[path = "tests_irq_carte.rs"]
mod tests;
