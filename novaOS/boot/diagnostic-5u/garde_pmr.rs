// SPDX-License-Identifier: MIT
//! Relais sans trou de la protection DMA : régions protégées (PMR) armées par
//! le chargeur avant ExitBootServices, puis traduction NovaOS en refus par
//! défaut. Machine d'états sans accès matériel, éprouvée sur l'hôte.
//!
//! Invariant tenu après CHAQUE écriture : une unité est couverte par ses PMR,
//! ou bien elle traduit avec la racine NovaOS et des caches vidés.
//! Tout échec laisse les PMR actives. Aucun chemin ne coupe la traduction.
use super::ajouter;
use alloc::vec::Vec;

pub const VER: usize = 0x00;
pub const CAP: usize = 0x08;
pub const ECAP: usize = 0x10;
pub const GCMD: usize = 0x18;
pub const GSTS: usize = 0x1c;
pub const RTADDR: usize = 0x20;
pub const CCMD: usize = 0x28;
pub const FSTS: usize = 0x34;
pub const FECTL: usize = 0x38;
pub const PMEN: usize = 0x64;
pub const PLMBASE: usize = 0x68;
pub const PLMLIMIT: usize = 0x6c;
pub const PHMBASE: usize = 0x70;
pub const PHMLIMIT: usize = 0x78;
pub const IQH: usize = 0x80;
pub const IQT: usize = 0x88;

const TE: u32 = 1 << 31;
const RTP: u32 = 1 << 30;
const QIE: u32 = 1 << 26;
const IRE: u32 = 1 << 25;
/// Bits de GSTS recopiables dans GCMD (les commandes ponctuelles sont exclues).
const PERSISTANTS: u32 = 0x96ff_ffff;
const PMR_ACTIVES: u32 = 0x8000_0001;
pub const UNITES_MAX: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Table DMAR ou remise du chargeur invalide.
    Table,
    /// Unité hors du profil (version, PMR, tampon d'écriture, niveaux).
    Capacite,
    /// PMR inactives à l'entrée : la continuité ne peut plus être prouvée.
    Protection,
    /// PMR actives mais n'englobant pas toute la mémoire vive.
    Couverture,
    /// Réservation firmware refusée (recouvrement, taille, portée).
    Reservation,
    /// Le matériel n'a pas acquitté une étape dans le temps imparti.
    Delai,
    /// Relecture différente de l'écriture ou état modifié par un tiers.
    Relecture,
    Memoire,
    /// L'unité a noté un accès refusé, tout le reste étant prouvé.
    Acces,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Etape {
    pub unite: usize,
    pub refus: Refus,
}

/// Accès aux registres d'une unité. `attendre` borne le temps lui-même.
pub trait Registres {
    fn lire32(&mut self, unite: usize, o: usize) -> u32;
    fn lire64(&mut self, unite: usize, o: usize) -> u64;
    fn ecrire32(&mut self, unite: usize, o: usize, v: u32);
    fn ecrire64(&mut self, unite: usize, o: usize, v: u64);
    /// Rappelle `pret` jusqu'à vrai ou jusqu'à la borne de temps.
    fn attendre(&mut self, pret: impl FnMut(&mut Self) -> bool) -> bool;
    /// Appelé juste avant chaque opération de la pose, pour situer un gel.
    fn etape(&mut self, _unite: usize, _quoi: &'static str) {}
}

/// Mémoire vive [debut, fin[.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plage {
    pub debut: u64,
    pub fin: u64,
}

impl Plage {
    pub fn recouvre(self, autre: Self) -> bool {
        self.debut < autre.fin && autre.debut < self.fin
    }
}

/// Ce que le noyau attend d'une unité. Les masques d'alignement viennent du
/// chargeur : ils ne sont plus mesurables tant que les PMR sont actives.
#[derive(Clone, Copy, Debug)]
pub struct Attendu {
    pub masque_bas: u32,
    pub masque_haut: u64,
    pub racine: u64,
    /// Début de la mémoire réservée à l'écran, pour la seule unité propre à
    /// l'affichage : ses PMR s'arrêtent au bloc qui précède. Sinon `u64::MAX`.
    pub plafond: u64,
    /// Essai seulement : unité laissée sans PMR par le chargeur.
    pub exempte: bool,
    /// Garde permanente sans remise du chargeur : les cartes ont été coupées
    /// une à une, les PMR peuvent manquer ou dater du firmware. Elles ne sont
    /// retirées qu'une fois la traduction NovaOS en vigueur.
    pub libre: bool,
}

fn masque_admis(m: u64) -> bool {
    (m + 1).is_power_of_two() && (0xfff..=0xfff_ffff).contains(&m)
}

fn couverture(
    r: &mut impl Registres,
    u: usize,
    a: &Attendu,
    ram: &[Plage],
) -> Result<(), Refus> {
    if !masque_admis(a.masque_bas.into()) || !masque_admis(a.masque_haut) {
        return Err(Refus::Table);
    }
    let (bb, bl) = (r.lire32(u, PLMBASE), r.lire32(u, PLMLIMIT));
    let (hb, hl) = (r.lire64(u, PHMBASE), r.lire64(u, PHMLIMIT));
    if (bb | bl) & a.masque_bas != 0 || (hb | hl) & a.masque_haut != 0 {
        return Err(Refus::Couverture);
    }
    let plafond = a.plafond & !u64::from(a.masque_bas);
    // Limite incluse. Une base au-delà de la limite désigne une région vide.
    let bas = Plage { debut: bb.into(), fin: u64::from(bl | a.masque_bas) + 1 };
    let haut = Plage { debut: hb, fin: (hl | a.masque_haut) + 1 };
    for p in ram {
        // Une entrée peut enjamber 4 Gio : chaque moitié a sa région.
        let quatre = 1u64 << 32;
        for (m, zone) in [
            (Plage { debut: p.debut, fin: p.fin.min(quatre).min(plafond) }, bas),
            (Plage { debut: p.debut.max(quatre), fin: p.fin }, haut),
        ] {
            if m.debut < m.fin && !(zone.debut <= m.debut && m.fin <= zone.fin) {
                return Err(Refus::Couverture);
            }
        }
    }
    Ok(())
}

/// Version majeure 1 à 5 : l'invalidation par registres existe encore et le
/// mode historique (racine sans PASID) est admis. RWBF demanderait un vidage
/// de tampon que ce relais ne fait pas.
pub fn capacite(ver: u32, cap: u64, ecap: u64) -> bool {
    cap & (1 << 5) != 0 && capacite_libre(ver, cap, ecap)
}

/// Même contrat, sans exiger de régions protégées.
pub fn capacite_libre(ver: u32, cap: u64, ecap: u64) -> bool {
    (1..=5).contains(&((ver >> 4) & 15))
        && ver >> 8 == 0
        && cap != u64::MAX
        && ecap != u64::MAX
        && cap & (1 << 4) == 0
        && registre_iotlb(ecap) + 8 <= 4096
}

fn registre_iotlb(ecap: u64) -> usize {
    ((ecap >> 8) & 0x3ff) as usize * 16 + 8
}

fn commander(r: &mut impl Registres, u: usize, pose: u32, retire: u32) -> Result<(), Refus> {
    let g = r.lire32(u, GSTS);
    r.ecrire32(u, GCMD, (g & PERSISTANTS & !retire) | pose);
    let attendu = pose & !RTP;
    if !r.attendre(|r| {
        let s = r.lire32(u, GSTS);
        s & pose == pose && s & retire == 0
    }) {
        return Err(Refus::Delai);
    }
    if r.lire32(u, GSTS) & attendu != attendu {
        return Err(Refus::Relecture);
    }
    Ok(())
}

/// Traduction NovaOS en vigueur sur l'unité, caches déjà vidés.
pub fn en_vigueur(r: &mut impl Registres, u: usize, racine: u64) -> bool {
    r.lire32(u, GSTS) & (TE | RTP | QIE | IRE) == TE | RTP && r.lire64(u, RTADDR) == racine
}

fn prendre(r: &mut impl Registres, u: usize, a: &Attendu) -> Result<(), Refus> {
    // Interruptions remappées puis file héritées du firmware : leurs tables
    // ne nous appartiennent pas. L'invalidation par registres exige QIE nul.
    r.etape(u, "lecture de l'etat");
    if r.lire32(u, GSTS) & IRE != 0 {
        r.etape(u, "arret du remappage herite");
        commander(r, u, 0, IRE)?;
    }
    if r.lire32(u, GSTS) & QIE != 0 {
        r.etape(u, "arret de la file heritee");
        if !r.attendre(|r| r.lire64(u, IQH) == r.lire64(u, IQT)) {
            return Err(Refus::Delai);
        }
        commander(r, u, 0, QIE)?;
    }
    r.etape(u, "racine NovaOS");
    r.ecrire64(u, RTADDR, a.racine);
    if r.lire64(u, RTADDR) != a.racine {
        return Err(Refus::Relecture);
    }
    commander(r, u, RTP, 0)?;
    // Cache de contextes, puis IOTLB, tous deux globaux, drainage si offert.
    r.etape(u, "vidage des caches");
    r.ecrire64(u, CCMD, 1 << 63 | 1 << 61);
    if !r.attendre(|r| r.lire64(u, CCMD) >> 63 == 0) {
        return Err(Refus::Delai);
    }
    if (r.lire64(u, CCMD) >> 59) & 3 != 1 {
        return Err(Refus::Relecture);
    }
    let cap = r.lire64(u, CAP);
    let iotlb = registre_iotlb(r.lire64(u, ECAP));
    let drains = ((cap >> 54) & 1) << 48 | ((cap >> 55) & 1) << 49;
    r.ecrire64(u, iotlb, 1 << 63 | 1 << 60 | drains);
    if !r.attendre(|r| r.lire64(u, iotlb) >> 63 == 0) {
        return Err(Refus::Delai);
    }
    if (r.lire64(u, iotlb) >> 57) & 3 != 1 {
        return Err(Refus::Relecture);
    }
    if r.lire32(u, GSTS) & TE == 0 {
        r.etape(u, "traduction active");
        commander(r, u, TE, 0)?;
    }
    if !en_vigueur(r, u, a.racine) {
        return Err(Refus::Relecture);
    }
    Ok(())
}

/// Contrôle du contrat de toutes les unités. Lectures seulement.
pub fn examiner(r: &mut impl Registres, unites: &[Attendu], ram: &[Plage]) -> Result<(), Etape> {
    let ici = |unite| move |refus| Etape { unite, refus };
    if unites.is_empty() || unites.len() > UNITES_MAX || ram.is_empty() {
        return Err(Etape { unite: 0, refus: Refus::Table });
    }
    for (u, a) in unites.iter().enumerate() {
        if a.racine == 0 || a.racine & 4095 != 0 {
            return Err(ici(u)(Refus::Table));
        }
        let (ver, cap, ecap) = (r.lire32(u, VER), r.lire64(u, CAP), r.lire64(u, ECAP));
        if !(if a.libre { capacite_libre(ver, cap, ecap) } else { capacite(ver, cap, ecap) }) {
            return Err(ici(u)(Refus::Capacite));
        }
        if a.libre {
            continue;
        }
        if a.exempte {
            if r.lire32(u, PMEN) & PMR_ACTIVES != 0 {
                return Err(ici(u)(Refus::Protection));
            }
            continue;
        }
        if r.lire32(u, PMEN) != PMR_ACTIVES {
            return Err(ici(u)(Refus::Protection));
        }
        couverture(r, u, a, ram).map_err(ici(u))?;
    }
    Ok(())
}

/// Relais complet. Les tables désignées par `Attendu::racine` doivent être
/// écrites et vidées du cache processeur avant l'appel, puis ne plus changer.
pub fn relayer(
    r: &mut impl Registres,
    unites: &[Attendu],
    ram: &[Plage],
) -> Result<(), Etape> {
    let ici = |unite| move |refus| Etape { unite, refus };
    // 1. Rien n'est écrit tant qu'une seule unité s'écarte du contrat.
    examiner(r, unites, ram)?;
    // 2. Traduction partout, sous protection des PMR.
    for (u, a) in unites.iter().enumerate() {
        prendre(r, u, a).map_err(ici(u))?;
    }
    // 3. Dernière relecture de toutes les unités avant le premier retrait.
    for (u, a) in unites.iter().enumerate() {
        if !a.exempte && !a.libre && r.lire32(u, PMEN) != PMR_ACTIVES {
            return Err(ici(u)(Refus::Protection));
        }
        if !en_vigueur(r, u, a.racine) {
            return Err(ici(u)(Refus::Relecture));
        }
    }
    for (u, a) in unites.iter().enumerate() {
        // Sans régions protégées, le registre PMEN n'existe pas.
        if a.exempte || a.libre && (r.lire64(u, CAP) & 3 << 5 == 0 || r.lire32(u, PMEN) & PMR_ACTIVES == 0) {
            continue;
        }
        r.etape(u, "retrait des regions du chargeur");
        r.ecrire32(u, PMEN, 0);
        if !r.attendre(|r| r.lire32(u, PMEN) & PMR_ACTIVES == 0) {
            return Err(ici(u)(Refus::Delai));
        }
        if !en_vigueur(r, u, a.racine) {
            return Err(ici(u)(Refus::Relecture));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- DMAR

/// Portée PCI directe : une fonction du bus zéro, sans pont intermédiaire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub unite: usize,
    pub rid: u16,
    pub plage: Plage,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Table {
    /// (base des registres, INCLUDE_PCI_ALL), dans l'ordre de la table.
    pub unites: Vec<(u64, bool)>,
    /// Réservations directes. Les autres restent refusées (DMA bloqué).
    pub reservations: Vec<Reservation>,
    /// Réservations refusées sans examen (pont, segment, portée multiple).
    pub ecartees: usize,
    /// Fonctions du bus rattachées à une unité par une portée directe.
    pub directes: Vec<(u16, usize)>,
    /// Ponts du bus zéro (ports Thunderbolt, par exemple) dont une unité
    /// traduit tout l'aval, cartes branchées plus tard comprises.
    pub ports: Vec<(u16, usize)>,
}

impl Table {
    /// Unité qui traduit `rid`, fonction directe ou INCLUDE_PCI_ALL.
    pub fn unite(&self, rid: u16) -> Option<usize> {
        self.directes.iter().find(|d| d.0 == rid).map(|d| d.1)
            .or_else(|| self.unites.iter().position(|u| u.1))
    }

    /// Unité réservée à cette fonction, hors unité « toutes les autres ».
    pub fn propre(&self, rid: u16) -> Option<usize> {
        self.directes.iter().find(|d| d.0 == rid).map(|d| d.1).filter(|&u| !self.unites[u].1)
    }
}

fn u16_de(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u64_de(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn enregistrements(t: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut reste = t.get(48..)?;
    let mut v = Vec::new();
    while !reste.is_empty() {
        let (genre, n) = (u16_de(reste, 0)?, usize::from(u16_de(reste, 2)?));
        if n < 4 {
            return None;
        }
        ajouter(&mut v, (genre, reste.get(..n)?)).ok()?;
        reste = &reste[n..];
    }
    Some(v)
}

/// RID des portées directes d'un genre : 1, carte ; 2, pont et tout son aval.
fn portees_de(mut s: &[u8], genre: u8) -> Option<Vec<u16>> {
    let mut v = Vec::new();
    while !s.is_empty() {
        let p = s.get(..usize::from(*s.get(1)?)).filter(|p| p.len() >= 8)?;
        if p[0] == genre && p.len() == 8 && p[6] < 32 && p[7] < 8 {
            ajouter(&mut v, u16::from(p[5]) << 8 | u16::from(p[6]) << 3 | u16::from(p[7])).ok()?;
        }
        s = &s[p.len()..];
    }
    Some(v)
}

/// RID des portées « endpoint » directes et présence d'autres portées.
fn portees(mut s: &[u8]) -> Option<(Vec<u16>, bool)> {
    let (mut v, mut autres) = (Vec::new(), false);
    while !s.is_empty() {
        let n = usize::from(*s.get(1)?);
        if n < 8 || n % 2 != 0 {
            return None;
        }
        let p = s.get(..n)?;
        if p[0] == 1 && n == 8 && p[6] < 32 && p[7] < 8 {
            let rid = u16::from(p[5]) << 8 | u16::from(p[6]) << 3 | u16::from(p[7]);
            ajouter(&mut v, rid).ok()?;
        } else {
            autres = true;
        }
        s = &s[n..];
    }
    Some((v, autres))
}

/// Table DMAR déjà contrôlée (signature, somme) par le lecteur ACPI.
pub fn lire_dmar(t: &[u8]) -> Result<Table, Refus> {
    let table = lire_dmar_enumeree(t)?;
    // Sans unité « toutes les autres fonctions », un périphérique échapperait
    // à la fois aux PMR et à la traduction.
    if table.unites.iter().any(|u| u.1) { Ok(table) } else { Err(Refus::Table) }
}

/// Même lecture, mais une table qui énumère ses fonctions sans unité par
/// défaut est admise. L'appelant doit alors refuser toute fonction présente
/// qu'aucune unité ne traduit.
pub fn lire_dmar_enumeree(t: &[u8]) -> Result<Table, Refus> {
    if t.get(..4) != Some(b"DMAR")
        || t.get(4..8).is_none_or(|n| u32::from_le_bytes(n.try_into().unwrap()) as usize != t.len())
    {
        return Err(Refus::Table);
    }
    let liste = enregistrements(t).ok_or(Refus::Table)?;
    let mut table = Table { unites: Vec::new(), reservations: Vec::new(), ecartees: 0, directes: Vec::new(), ports: Vec::new() };
    let mut directes: Vec<(u16, usize)> = Vec::new();
    for &(genre, r) in &liste {
        if genre != 0 {
            continue;
        }
        let base = u64_de(r, 8).ok_or(Refus::Table)?;
        // Seul le segment zéro est connu de ce relais : une autre hiérarchie
        // PCI resterait hors de toute vérification.
        if base == 0 || base & 4095 != 0 || u16_de(r, 6) != Some(0)
            || table.unites.iter().any(|&(b, _)| b == base)
            || table.unites.len() == UNITES_MAX
        {
            return Err(Refus::Table);
        }
        for rid in portees(&r[16..]).ok_or(Refus::Table)?.0 {
            ajouter(&mut directes, (rid, table.unites.len())).map_err(|_| Refus::Memoire)?;
        }
        for rid in portees_de(&r[16..], 2).ok_or(Refus::Table)? {
            ajouter(&mut table.ports, (rid, table.unites.len())).map_err(|_| Refus::Memoire)?;
        }
        ajouter(&mut table.unites, (base, r[4] & 1 != 0)).map_err(|_| Refus::Memoire)?;
    }
    let defaut = table.unites.iter().position(|u| u.1);
    if table.unites.is_empty() || table.unites.iter().filter(|u| u.1).count() > 1 {
        return Err(Refus::Table);
    }
    for &(genre, r) in &liste {
        if genre != 1 {
            continue;
        }
        let (debut, limite) = (
            u64_de(r, 8).ok_or(Refus::Table)?,
            u64_de(r, 16).ok_or(Refus::Table)?,
        );
        let fin = limite.checked_add(1).ok_or(Refus::Table)?;
        let (rids, autres) = portees(r.get(24..).ok_or(Refus::Table)?).ok_or(Refus::Table)?;
        if u16_de(r, 6) != Some(0) || autres || rids.is_empty()
            || debut >= fin || (debut | fin) & 4095 != 0
        {
            table.ecartees += 1;
            continue;
        }
        for rid in rids {
            let Some(unite) = directes.iter().find(|d| d.0 == rid).map(|d| d.1).or(defaut) else {
                table.ecartees += 1;
                continue;
            };
            ajouter(&mut table.reservations, Reservation { unite, rid, plage: Plage { debut, fin } })
                .map_err(|_| Refus::Memoire)?;
        }
    }
    table.directes = directes;
    Ok(table)
}

// ---------------------------------------------------------------- tables

/// Cadres de tables, mis à zéro par le fournisseur.
pub trait Cadres {
    fn nouveau(&mut self) -> Option<u64>;
    fn lire(&self, cadre: u64, mot: usize) -> u64;
    fn ecrire(&mut self, cadre: u64, mot: usize, v: u64);
}

/// Bornes d'une réservation d'affichage : au-delà, l'écran passe après la mémoire.
pub const RESERVATION_MAX: u64 = 4 << 30;
const SUPERPAGE: u64 = 2 << 20;

/// Ouvre à `rid`, et à lui seul, l'identité des plages réservées. Jamais une
/// plage qui touche la mémoire vive utilisable.
pub fn ouvrir(
    c: &mut impl Cadres,
    racine: u64,
    cap: u64,
    rid: u16,
    plages: &[Plage],
    ram: &[Plage],
) -> Result<(), Refus> {
    let largeur = ((cap >> 16) & 63) + 1;
    if cap & (1 << 10) == 0 || largeur > 52 {
        return Err(Refus::Capacite);
    }
    for (i, p) in plages.iter().enumerate() {
        if (p.debut | p.fin) & 4095 != 0 || p.debut >= p.fin
            || p.fin > 1u64 << largeur.min(48)
            || p.fin - p.debut > RESERVATION_MAX
            // Une écriture DMA vers cette plage est une interruption.
            || p.recouvre(Plage { debut: 0xfee0_0000, fin: 0xfef0_0000 })
            || ram.iter().any(|r| p.recouvre(*r))
            || plages[..i].iter().any(|q| p.recouvre(*q))
        {
            return Err(Refus::Reservation);
        }
    }
    let grande = cap & (1 << 34) != 0;
    let mut contextes = None;
    let bus = usize::from(rid >> 8) * 2;
    if c.lire(racine, bus) & 1 != 0 {
        contextes = Some(c.lire(racine, bus) & !4095);
    }
    let sommet = c.nouveau().ok_or(Refus::Memoire)?;
    for p in plages {
        let mut a = p.debut;
        while a < p.fin {
            let grand = grande && a % SUPERPAGE == 0 && p.fin - a >= SUPERPAGE;
            let mut t = sommet;
            for niveau in (if grand { 2 } else { 1 }..4).rev() {
                let i = (a >> (12 + 9 * niveau)) as usize & 511;
                let e = c.lire(t, i);
                t = if e & 3 != 0 {
                    if e & 128 != 0 {
                        return Err(Refus::Reservation);
                    }
                    e & !4095
                } else {
                    let n = c.nouveau().ok_or(Refus::Memoire)?;
                    c.ecrire(t, i, n | 3);
                    n
                };
            }
            let (i, pas, bit) = if grand {
                ((a >> 21) as usize & 511, SUPERPAGE, 128)
            } else {
                ((a >> 12) as usize & 511, 4096, 0)
            };
            c.ecrire(t, i, a | bit | 3);
            a += pas;
        }
    }
    let ctx = match contextes {
        Some(t) => t,
        None => {
            let t = c.nouveau().ok_or(Refus::Memoire)?;
            c.ecrire(racine, bus, t | 1);
            t
        }
    };
    let i = usize::from(rid & 255) * 2;
    if c.lire(ctx, i) & 1 != 0 {
        return Err(Refus::Reservation);
    }
    // Domaine 1, quatre niveaux, requêtes non traduites seulement.
    c.ecrire(ctx, i + 1, 1 << 8 | 2);
    c.ecrire(ctx, i, sommet | 1);
    Ok(())
}

/// Page ouverte à une seule fonction, à une adresse choisie par NovaOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accord {
    pub adresse: u64,
    pub page: u64,
    /// `LECTURE`, `ECRITURE`, ou les deux.
    pub droits: u64,
}
pub const LECTURE: u64 = 1;
pub const ECRITURE: u64 = 2;

/// Étendue où une adresse d'accord ne désigne rien si VT-d est contourné.
pub const ETENDUE: u64 = 1 << 30;
const CANDIDATS: [u64; 5] = [0x20_0000_0000, 0x10_0000_0000, 0x30_0000_0000, 0x18_0000_0000, 0x08_0000_0000];

/// Première étendue libre de tout : ni mémoire, ni carte, ni fenêtre. Un accès
/// qui échapperait à la traduction n'y trouverait aucun destinataire.
pub fn adresse_vide(cap: u64, occupes: &[Plage]) -> Option<u64> {
    let largeur = (((cap >> 16) & 63) + 1).min(48);
    CANDIDATS.into_iter().find(|&d| {
        let e = Plage { debut: d, fin: d + ETENDUE };
        e.fin <= 1 << largeur && !occupes.iter().any(|o| o.recouvre(e))
    })
}

/// Une BAR de base `b` est alignée sur sa taille : elle finit au plus tard ici.
/// La mesurer demanderait de l'écrire.
pub fn fin_naturelle(b: u64) -> u64 {
    b.saturating_add(b & b.wrapping_neg())
}

/// Donne à `rid` ces seules pages. Le contexte est écrit en dernier. Retourne
/// son cadre, pour le retrait. L'appelant vide ensuite les caches de l'unité.
pub fn accorder(
    c: &mut impl Cadres, racine: u64, cap: u64, rid: u16, accords: &[Accord], occupes: &[Plage],
) -> Result<u64, Refus> {
    // Quatre niveaux, sans tampon d'écriture à vider à part.
    if cap & (1 << 10 | 1 << 4) != 1 << 10 {
        return Err(Refus::Capacite);
    }
    let base = adresse_vide(cap, occupes).ok_or(Refus::Reservation)?;
    for (i, a) in accords.iter().enumerate() {
        if (a.adresse | a.page) & 4095 != 0 || a.page == 0 || !(1..=3).contains(&a.droits)
            || a.adresse < base || a.adresse >= base + ETENDUE
            || accords[..i].iter().any(|b| b.adresse == a.adresse || b.page == a.page)
        {
            return Err(Refus::Reservation);
        }
    }
    let bus = usize::from(rid >> 8) * 2;
    let i = usize::from(rid & 255) * 2;
    let e = c.lire(racine, bus);
    if e & 1 != 0 && (c.lire(e & !4095, i) | c.lire(e & !4095, i + 1)) != 0 {
        return Err(Refus::Reservation);
    }
    let sommet = c.nouveau().ok_or(Refus::Memoire)?;
    for a in accords {
        let mut t = sommet;
        for niveau in (1..4).rev() {
            let i = (a.adresse >> (12 + 9 * niveau)) as usize & 511;
            let e = c.lire(t, i);
            t = if e & 3 != 0 { e & !4095 } else {
                let n = c.nouveau().ok_or(Refus::Memoire)?;
                c.ecrire(t, i, n | 3);
                n
            };
        }
        c.ecrire(t, (a.adresse >> 12) as usize & 511, a.page | a.droits);
    }
    let ctx = if e & 1 != 0 { e & !4095 } else {
        let t = c.nouveau().ok_or(Refus::Memoire)?;
        c.ecrire(racine, bus, t | 1);
        t
    };
    // Domaine 2, quatre niveaux, requêtes non traduites seulement.
    c.ecrire(ctx, i + 1, 2 << 8 | 2);
    c.ecrire(ctx, i, sommet | 1);
    Ok(ctx)
}

/// Retire tout à `rid` : le contexte redevient absent.
pub fn retirer(c: &mut impl Cadres, ctx: u64, rid: u16) {
    let i = usize::from(rid & 255) * 2;
    c.ecrire(ctx, i, 0);
    c.ecrire(ctx, i + 1, 0);
}

#[cfg(test)]
#[path = "tests_garde_pmr.rs"]
mod tests;
