//! Vérification hors matériel d'un dossier VT-d à partir de descriptions figées.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

#[allow(dead_code)]
#[path = "../diagnostic-5e/topologie5i.rs"]
mod topologie5i;
use topologie5i::{Dmar, Function, Rid, validate_bridges};

mod permissions;
pub use permissions::*;
mod pcie;
mod ponts;
mod groupes;
mod garde;
pub mod reprise_native;
pub mod remise_plateforme;
pub use garde::{Perimetre, ProfilUnite, commande_emission, vierge};
pub use ponts::{PontIsole, trajets};
pub use pcie::{CapacitesEndpoint, configuration_pci_conventionnelle};

/// Limite de travail du résolveur de démarrage (inventaire, affectations et
/// bitsets RMRR), ajustable par le noyau selon la mémoire disponible.
pub const BUDGET_DEFAUT: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Ensemble(Vec<u64>);

impl Ensemble {
    fn vide(fonctions: usize) -> Resultat<Self> {
        let n = fonctions.div_ceil(64);
        let mut mots = Vec::new();
        mots.try_reserve_exact(n).map_err(|_| Refus::Limite)?;
        mots.resize(n, 0);
        Ok(Self(mots))
    }

    pub fn contient(&self, index: usize) -> bool {
        self.0.get(index / 64).is_some_and(|mot| mot & (1u64 << (index % 64)) != 0)
    }

    fn ajouter(&mut self, index: usize) -> Resultat<()> {
        let mot = self.0.get_mut(index / 64).ok_or(Refus::Portee)?;
        let bit = 1u64 << (index % 64);
        if *mot & bit != 0 { return Err(Refus::Ambigu); }
        *mot |= bit;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adresse {
    pub segment: u16,
    pub rid: u16,
}

impl Adresse {
    fn pci(self) -> Rid {
        Rid {
            seg: self.segment,
            bus: (self.rid >> 8) as u8,
            dev: (self.rid as u8) >> 3,
            fun: self.rid as u8 & 7,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Fonction {
    pub adresse: Adresse,
    /// Titulaire attesté par le fournisseur de l'inventaire, y compris pour un RID aliasé.
    pub titulaire: Option<Adresse>,
    /// Code de classe PCI à 24 bits.
    pub classe: u32,
    pub pont: Option<(u8, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    Limite,
    Table,
    Portee,
    Ambigu,
    Couverture,
    Alias,
    Role,
    Unite,
    Domaine,
    Plage,
    Permission,
    Reservation,
    Stockage,
    Continuite,
}

type Resultat<T> = Result<T, Refus>;

/// Localisation dans les octets ACPI ou dans l'inventaire PCI remis par le firmware.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Position {
    #[default]
    Entete,
    Inventaire,
    Pci(Adresse),
    Structure { offset: usize, genre: u16, portee: Option<u8> },
}

fn ajouter<T>(v: &mut Vec<T>, x: T) -> Resultat<()> {
    v.try_reserve(1).map_err(|_| Refus::Limite)?;
    v.push(x);
    Ok(())
}

pub struct Inventaire<'a> {
    fonctions: &'a [Fonction],
    unites: Vec<u64>,
    affectation: Vec<u64>,
    reservations: Vec<(Ensemble, Plage)>,
    bits: u8,
    drapeaux: u8,
    sources_irq: Vec<SourceInterruption>,
}

fn valider_fonctions(fs: &[Fonction], position: &mut Position) -> Resultat<()> {
    *position = Position::Inventaire;
    if fs.is_empty() {
        return Err(Refus::Limite);
    }
    let mut ponts = Vec::new();
    for (i, f) in fs.iter().enumerate() {
        *position = Position::Pci(f.adresse);
        let id = f.adresse.pci();
        if fs[..i].iter().any(|x| x.adresse == f.adresse)
            || f.classe > 0xffffff
            || (f.classe >> 8 == 0x0604) != f.pont.is_some()
            || f.pont.is_some_and(|(s, e)| s <= id.bus || s > e)
        {
            return Err(Refus::Portee);
        }
        ajouter(
            &mut ponts,
            Function {
                id,
                class: f.classe,
                bridge: f.pont,
                ident: 0,
                header: 0,
                command: 0,
            },
        )?;
    }
    *position = Position::Inventaire;
    validate_bridges(&ponts).map_err(|_| Refus::Ambigu)?;
    for f in fs {
        *position = Position::Pci(f.adresse);
        let bus = f.adresse.pci().bus;
        let parent = fs
            .iter()
            .filter(|p| p.adresse.segment == f.adresse.segment)
            .filter_map(|p| p.pont)
            .filter(|&(s, e)| (s..=e).contains(&bus))
            .max_by_key(|&(s, _)| s);
        if parent.is_some_and(|(s, _)| s != bus) {
            return Err(Refus::Portee);
        }
    }
    Ok(())
}

// Les bornes du chemin PCI sont déjà validées par le décodeur 5I.
enum Cible {
    Dma,
    Interruption(Adresse, bool),
}

fn portee(sc: &[u8], segment: u16, fs: &[Fonction], masque: &mut Ensemble) -> Resultat<Cible> {
    let mut bus = sc[5];
    let mut chemin = sc[6..].chunks_exact(2).peekable();
    while let Some(df) = chemin.next() {
        let adresse = Adresse {
            segment,
            rid: u16::from_be_bytes([bus, df[0] << 3 | df[1]]),
        };
        let index = fs.iter().position(|f| f.adresse == adresse);
        if chemin.peek().is_none() && matches!(sc[0], 3 | 4) {
            return Ok(Cible::Interruption(adresse, index.is_some()));
        }
        let i = index.ok_or(Refus::Portee)?;
        if chemin.peek().is_some() {
            bus = fs[i].pont.ok_or(Refus::Portee)?.0;
        } else {
            return match (sc[0], fs[i].pont) {
                (1, None) => { masque.ajouter(i)?; Ok(Cible::Dma) }
                (2, Some((s, e))) => {
                    masque.ajouter(i)?;
                    for (j, f) in fs.iter().enumerate() {
                        if f.adresse.segment == segment && (s..=e).contains(&f.adresse.pci().bus) {
                            masque.ajouter(j)?;
                        }
                    }
                    Ok(Cible::Dma)
                }
                _ => Err(Refus::Portee),
            };
        }
    }
    Err(Refus::Portee)
}

impl<'a> Inventaire<'a> {
    /// Une table DMAR ACPI et l'inventaire PCI complet déclaré par l'appelant.
    /// Le succès décrit la couverture de ces données et ne concède aucun droit.
    pub fn decouvrir(tables: &[&[u8]], fs: &'a [Fonction]) -> Resultat<Self> {
        Self::decouvrir_avec_budget(tables, fs, BUDGET_DEFAUT)
    }

    pub fn decouvrir_avec_budget(tables: &[&[u8]], fs: &'a [Fonction], budget: usize) -> Resultat<Self> {
        let inv = Self::resoudre(tables, fs, false, &mut Position::Entete, budget)?;
        inv.valider_titulaires()?;
        Ok(inv)
    }

    /// Conserve les collisions IRQ/PCI dans l'inventaire. Leur portée est
    /// vérifiée pour tous les SID du groupe lors de la demande d'admission.
    pub fn decouvrir_groupes(tables: &[&[u8]], fs: &'a [Fonction]) -> Resultat<Self> {
        let inv = Self::resoudre(tables, fs, true, &mut Position::Entete, BUDGET_DEFAUT)?;
        inv.valider_titulaires()?;
        Ok(inv)
    }

    fn valider_titulaires(&self) -> Resultat<()> {
        for (i, f) in self.fonctions.iter().enumerate() {
            let owner = f.titulaire.ok_or(Refus::Alias)?;
            let j = self.index(owner).map_err(|_| Refus::Alias)?;
            if owner.segment != f.adresse.segment || self.fonctions[j].titulaire != Some(owner)
                || self.affectation[i] != self.affectation[j] {
                return Err(Refus::Alias);
            }
        }
        Ok(())
    }

    fn resoudre(tables: &[&[u8]], fs: &'a [Fonction], passif: bool, pos: &mut Position, budget: usize) -> Resultat<Self> {
        *pos = Position::Entete;
        let [t] = tables else {
            return Err(Refus::Table);
        };
        if !(48..=16384).contains(&t.len())
            || &t[..4] != b"DMAR"
            || u32::from_le_bytes(t[4..8].try_into().unwrap()) as usize != t.len()
            || !matches!(t[8], 1 | 2)
            || !(31..=63).contains(&t[36])
            || t[37] & !7 != 0
            || t[38..48] != [0; 10]
            || t.iter().fold(0u8, |n, b| n.wrapping_add(*b)) != 0
        {
            return Err(Refus::Table);
        }
        // Les enregistrements et les portées du décodeur ont leurs propres
        // bornes. Réserver le budget proportionnel avant la validation PCI.
        let octets_fixes = fs.len().checked_mul(core::mem::size_of::<Function>() + 8)
            .ok_or(Refus::Limite)?;
        let budget_masques = budget.checked_sub(octets_fixes).ok_or(Refus::Limite)?;
        valider_fonctions(fs, pos)?;
        let mut incomplet = None;
        let d = Dmar::parcourir(t, true, |offset, genre, portee, inconnu| {
            *pos = Position::Structure { offset, genre, portee };
            if inconnu { incomplet.get_or_insert(*pos); }
        }).map_err(|_| Refus::Table)?;
        if d.incomplete {
            if let Some(p) = incomplet { *pos = p; }
            return Err(Refus::Portee);
        }
        let masques = d.records.iter().filter(|r| r.kind == 1).count() + 1;
        if fs.len().div_ceil(64).checked_mul(8).and_then(|n| n.checked_mul(masques))
            .is_none_or(|n| n > budget_masques) { return Err(Refus::Limite); }
        let mut affectation = Vec::new();
        affectation.try_reserve_exact(fs.len()).map_err(|_| Refus::Limite)?;
        affectation.resize(fs.len(), 0);
        let mut inv = Self {
            fonctions: fs,
            affectation,
            unites: Vec::new(),
            reservations: Vec::new(),
            bits: t[36] + 1,
            drapeaux: t[37],
            sources_irq: Vec::new(),
        };
        let mut defauts = Vec::new();
        for r in d.records {
            let offset = r.offset;
            *pos = Position::Structure { offset, genre: r.kind, portee: None };
            if (r.kind == 1 && t[offset + 4..offset + 6] != [0; 2]) || !inv.adressable(r.end) {
                return Err(Refus::Table);
            }
            let mut masque = Ensemble::vide(fs.len())?;
            let mut scopes = r.scopes;
            while !scopes.is_empty() {
                *pos = Position::Structure {
                    offset: offset + if r.kind == 1 { 24 } else { 16 } + r.scopes.len() - scopes.len(),
                    genre: r.kind, portee: Some(scopes[0]),
                };
                let (sc, rest) = scopes.split_at(scopes[1] as usize);
                scopes = rest;
                if (matches!(sc[0], 1 | 2) && (sc[4] != 0 || r.all))
                    || (matches!(sc[0], 3 | 4) && r.kind == 1)
                {
                    return Err(Refus::Portee);
                }
                match portee(sc, r.segment, fs, &mut masque)? {
                    Cible::Dma => (),
                    Cible::Interruption(adresse, pci_visible) => {
                        if inv.sources_irq.iter().any(|s|
                            s.adresse == adresse || (s.type_portee, s.numero) == (sc[0], sc[4])) {
                            return Err(Refus::Ambigu);
                        }
                        ajouter(&mut inv.sources_irq, SourceInterruption {
                            adresse, pci_visible, type_portee: sc[0], numero: sc[4], unite: r.start,
                        })?;
                        continue;
                    }
                }
            }
            if r.kind == 1 {
                let plage = Plage {
                    debut: r.start,
                    octets: r
                        .end
                        .checked_sub(r.start)
                        .and_then(|d| d.checked_add(1))
                        .ok_or(Refus::Plage)?,
                };
                ajouter(&mut inv.reservations, (masque, plage))?;
            } else {
                if defauts.iter().any(|&(s, _)| s == r.segment) {
                    return Err(Refus::Ambigu);
                }
                ajouter(&mut inv.unites, r.start)?;
                if r.all {
                    ajouter(&mut defauts, (r.segment, r.start))?;
                } else {
                    if r.scopes.is_empty() {
                        return Err(Refus::Portee);
                    }
                    for (i, u) in inv.affectation[..fs.len()].iter_mut().enumerate() {
                        if masque.contient(i) {
                            if *u != 0 {
                                return Err(Refus::Ambigu);
                            }
                            *u = r.start;
                        }
                    }
                }
            }
        }
        for (i, f) in fs.iter().enumerate() {
            *pos = Position::Pci(f.adresse);
            if inv.affectation[i] == 0 {
                inv.affectation[i] = defauts
                    .iter()
                    .find(|(s, _)| *s == f.adresse.segment)
                    .ok_or(Refus::Couverture)?
                    .1;
            }
        }
        // Un même RID peut être routé vers deux DRHD distinctes. Sur une même
        // unité, la comparaison du SID ne peut distinguer les deux émetteurs.
        if !passif && inv.sources_irq.iter().any(|irq| irq.pci_visible
            && inv.unite(irq.adresse) == Ok(irq.unite)) { return Err(Refus::Ambigu); }
        Ok(inv)
    }

    fn adressable(&self, p: u64) -> bool {
        self.bits == 64 || p < 1u64 << self.bits
    }
    fn index(&self, id: Adresse) -> Resultat<usize> {
        self.fonctions
            .iter()
            .position(|f| f.adresse == id)
            .ok_or(Refus::Couverture)
    }
    pub fn unite(&self, id: Adresse) -> Resultat<u64> {
        Ok(self.affectation[self.index(id)?])
    }
    pub fn classe(&self, id: Adresse) -> Resultat<u32> {
        Ok(self.fonctions[self.index(id)?].classe)
    }
    pub fn nombre_unites(&self) -> usize {
        self.unites.len()
    }

    /// Éligibilité topologique au backend à racine neuve. L'appelant reste
    /// responsable des preuves dynamiques de propriété et de drainage.
    pub fn unite_froide_singleton(&self, source: Adresse, x2apic: bool) -> Resultat<(u64, u8)> {
        if self.drapeaux & 1 == 0 || (x2apic && self.drapeaux & 2 != 0) {
            return Err(Refus::Unite);
        }
        let i = self.index(source)?;
        let unite = self.affectation[i];
        if self.fonctions[i].classe != 0x020000 || self.fonctions[i].titulaire != Some(source) {
            return Err(Refus::Role);
        }
        for (j, f) in self.fonctions.iter().enumerate() {
            if self.affectation[j] == unite {
                if f.titulaire != Some(f.adresse) {
                    return Err(Refus::Alias);
                }
                if f.pont.is_some() {
                    // Aucune preuve ACS de confinement entre pairs dans cette remise.
                    return Err(Refus::Portee);
                }
                if self.reservations.iter().any(|(m, _)| m.contient(j)) {
                    return Err(Refus::Reservation);
                }
            }
            if f.adresse.segment == source.segment && f.pont.is_some_and(|(s, e)|
                (s..=e).contains(&source.pci().bus)) {
                return Err(Refus::Portee);
            }
        }
        if self.sources_irq.iter().any(|s| s.adresse == source && s.unite == unite) {
            return Err(Refus::Ambigu);
        }
        Ok((unite, self.bits))
    }
}

/// Source IOAPIC ou HPET déclarée par DMAR. Ne prouve ni SID exclusif ni routage IRQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceInterruption {
    pub adresse: Adresse,
    pub pci_visible: bool,
    pub type_portee: u8,
    pub numero: u8,
    pub unite: u64,
}

/// Affectations déclarées par ACPI, dans l’ordre des fonctions fournies.
/// Ce type ne peut pas être utilisé pour vérifier un bail ou accorder un droit.
pub struct CouvertureDeclaree {
    pub unites: Vec<u64>,
    pub affectations: Vec<u64>,
    pub sources_irq: Vec<SourceInterruption>,
    /// RID couverts par chaque RMRR, dans l'ordre de l'inventaire.
    pub reservations: Vec<(Ensemble, Plage)>,
}

/// Comptage des déclarations même si la résolution des portées PCI échoue.
/// L'appelant a vérifié la somme de contrôle ACPI. N'accorde aucun accès MMIO.
pub struct Declarations {
    /// Segment, base déclarée et indicateur INCLUDE_PCI_ALL.
    pub drhd: Vec<(u16, u64, bool)>,
    /// (base, type de portée, device, fonction) pour une portée PCI unique du bus zéro.
    pub directes: Vec<(u64, u8, u8, u8)>,
    pub rmrr: usize,
    pub autres: usize,
}

pub fn structures(table: &[u8]) -> Option<Declarations> {
    if table.len() > 16384 || table.get(..4)? != b"DMAR"
        || u32::from_le_bytes(table.get(4..8)?.try_into().ok()?) as usize != table.len() { return None; }
    let mut tail = table.get(48..)?;
    let mut declarations = Declarations { drhd: Vec::new(), directes: Vec::new(), rmrr: 0, autres: 0 };
    while !tail.is_empty() {
        let head = tail.get(..4)?;
        let len = usize::from(u16::from_le_bytes([head[2],head[3]]));
        match u16::from_le_bytes([head[0],head[1]]) {
            0 if len >= 16 => {
                let r = tail.get(..len)?;
                let base = u64::from_le_bytes(r[8..16].try_into().ok()?);
                let segment = u16::from_le_bytes([r[6], r[7]]);
                ajouter(&mut declarations.drhd, (segment, base, r[4]&1 != 0)).ok()?;
                if segment == 0 && r[4] == 0 {
                    if let &[genre @ (1 | 2), 8, 0, 0, 0, 0, dev @ 0..=31, f @ 0..=7] = &r[16..] {
                        ajouter(&mut declarations.directes, (base, genre, dev, f)).ok()?;
                    }
                }
            }
            1 if len >= 24 => declarations.rmrr += 1,
            0 | 1 => return None,
            _ if len >= 4 => declarations.autres += 1,
            _ => return None,
        }
        tail = tail.get(len..)?;
    }
    Some(declarations)
}

pub fn decrire(table: &[u8], fs: &[Fonction]) -> Resultat<CouvertureDeclaree> {
    decrire_localise(table, fs, &mut Position::Entete)
}

pub fn decrire_localise(table: &[u8], fs: &[Fonction], pos: &mut Position) -> Resultat<CouvertureDeclaree> {
    let inv = Inventaire::resoudre(&[table], fs, true, pos, BUDGET_DEFAUT)?;
    Ok(CouvertureDeclaree {
        unites: inv.unites,
        sources_irq: inv.sources_irq,
        affectations: inv.affectation,
        reservations: inv.reservations,
    })
}

#[cfg(test)]
mod tests;
