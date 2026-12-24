// SPDX-License-Identifier: MIT
//! Fermeture des entrées de l'IOAPIC avant la pose de la protection DMA.
//!
//! NovaOS n'utilise aucune entrée de l'IOAPIC. Le firmware peut en laisser une
//! ouverte : VT-d refuse ses messages, mais ce bruit occupe le journal des
//! refus et peut y cacher une carte hostile. Chaque entrée est relevée, puis
//! masquée, puis relue. Seul le bit de masque change.
use alloc::vec::Vec;

/// Le registre d'index n'a que huit bits utiles : 0x10 + 2 × 120 = 0x100.
pub const BROCHES_MAX: u32 = 120;
pub const PUCES_MAX: usize = 32;
/// Seule plage où Intel place ses IOAPIC. Ni le LAPIC, ni les unités VT-d, ni
/// les fenêtres des cartes n’y sont : une adresse fausse n’atteint aucun d’eux.
const PLAGE: core::ops::Range<u32> = 0xfec0_0000..0xfed0_0000;
const MASQUE: u32 = 1 << 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Table MADT illisible ou contradictoire.
    Table,
    /// Adresse hors plage, mal alignée, en mémoire ou déjà prise : jamais touchée.
    Adresse,
    Projection,
    /// La fenêtre ne se comporte pas comme un IOAPIC. Seul son registre d'index
    /// a été écrit : aucune entrée n'a changé.
    Puce,
    Memoire,
}
impl Refus {
    pub fn texte(self) -> &'static str {
        match self {
            Self::Table => "table MADT illisible",
            Self::Adresse => "adresse refusee",
            Self::Projection => "projection impossible",
            Self::Puce => "ne repond pas comme un IOAPIC",
            Self::Memoire => "memoire insuffisante",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Puce {
    pub id: u8,
    pub adresse: u32,
    pub gsi: u32,
    /// Faux : la puce est annoncée, mais son adresse n'est pas crue.
    pub admise: bool,
}

/// IOAPIC déclarés et déplacements des anciennes lignes ISA (ligne, entrée).
#[derive(Debug, PartialEq, Eq)]
pub struct Madt {
    pub puces: Vec<Puce>,
    /// Puces annoncées au-delà de `PUCES_MAX`, jamais touchées.
    pub surplus: usize,
    pub isa: Vec<(u8, u32)>,
}

pub fn lire_madt(t: &[u8]) -> Result<Madt, Refus> {
    let mut m = Madt { puces: Vec::new(), surplus: 0, isa: Vec::new() };
    let mut r = t.get(44..).ok_or(Refus::Table)?;
    let mot = |r: &[u8], o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
    while !r.is_empty() {
        let n = usize::from(*r.get(1).ok_or(Refus::Table)?);
        if n < 2 || n > r.len() {
            return Err(Refus::Table);
        }
        match r[0] {
            1 => {
                if n < 12 {
                    return Err(Refus::Table);
                }
                let a = mot(r, 4);
                // Deux registres, à 0 et 0x10, dans une seule page. Deux fenêtres
                // mêlées feraient écrire l'index de l'une dans l'autre.
                let admise = PLAGE.contains(&a) && a & 15 == 0 && a & 0xfff <= 0xfe0
                    && !m.puces.iter().any(|q| q.admise && q.adresse.abs_diff(a) < 0x20);
                if m.puces.len() == PUCES_MAX {
                    m.surplus += 1;
                } else {
                    m.puces.try_reserve(1).map_err(|_| Refus::Memoire)?;
                    m.puces.push(Puce { id: r[2], adresse: a, gsi: mot(r, 8), admise });
                }
            }
            2 => {
                if n < 10 {
                    return Err(Refus::Table);
                }
                m.isa.try_reserve(1).map_err(|_| Refus::Memoire)?;
                m.isa.push((r[3], mot(r, 4)));
            }
            _ => {}
        }
        r = &r[n..];
    }
    Ok(m)
}

impl Madt {
    /// Ancienne ligne ISA câblée sur cette entrée, d'après la table seulement.
    pub fn ligne_isa(&self, gsi: u32) -> Option<u8> {
        if let Some(&(l, _)) = self.isa.iter().find(|x| x.1 == gsi) {
            return Some(l);
        }
        let l = u8::try_from(gsi).ok().filter(|&l| l < 16)?;
        (!self.isa.iter().any(|x| x.0 == l)).then_some(l)
    }
}

/// Paire index/donnée d'un IOAPIC.
pub trait Fenetre {
    fn choisir(&mut self, registre: u32);
    fn index(&mut self) -> u32;
    fn donnee(&mut self) -> u32;
    fn poser(&mut self, v: u32);
}

fn lire(f: &mut impl Fenetre, registre: u32) -> u32 {
    f.choisir(registre);
    f.donnee()
}

/// Une entrée avant et après, mot bas et mot haut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entree {
    pub avant: (u32, u32),
    pub apres: u32,
}
impl Entree {
    pub fn ouverte_avant(&self) -> bool {
        self.avant.0 & MASQUE == 0
    }
    pub fn ouverte_apres(&self) -> bool {
        self.apres & MASQUE == 0
    }
    pub fn vecteur(&self) -> u8 {
        self.avant.0 as u8
    }
    pub fn mode(&self) -> &'static str {
        match self.avant.0 >> 8 & 7 {
            0 => "fixe",
            1 => "priorite basse",
            2 => "SMI",
            4 => "NMI",
            5 => "INIT",
            7 => "ExtINT",
            _ => "reserve",
        }
    }
    pub fn niveau(&self) -> bool {
        self.avant.0 & 1 << 15 != 0
    }
    /// Une entrée au format remappé ne passe pas pour de l'ancien format.
    pub fn remappee(&self) -> bool {
        self.avant.1 & 1 << 16 != 0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Releve {
    pub version: u8,
    pub entrees: Vec<Entree>,
}
impl Releve {
    pub fn ouvertes_avant(&self) -> usize {
        self.entrees.iter().filter(|e| e.ouverte_avant()).count()
    }
    pub fn ouvertes_apres(&self) -> usize {
        self.entrees.iter().filter(|e| e.ouverte_apres()).count()
    }
}

/// Nombre d'entrées, si la fenêtre répond bien comme un IOAPIC.
fn reconnaitre(f: &mut impl Fenetre) -> Result<(u8, u32), Refus> {
    f.choisir(0x10);
    if f.index() & 0xff != 0x10 {
        return Err(Refus::Puce);
    }
    let v = lire(f, 1);
    if f.index() & 0xff != 1 || v == 0 || v == u32::MAX || lire(f, 1) != v {
        return Err(Refus::Puce);
    }
    let n = (v >> 16 & 0xff) + 1;
    if n > BROCHES_MAX { Err(Refus::Puce) } else { Ok((v as u8, n)) }
}

/// Relève tout, masque ce qui est ouvert, puis relit tout. Une entrée restée
/// ouverte n'est pas une erreur ici : elle est dite par `ouvertes_apres`.
pub fn masquer(f: &mut impl Fenetre) -> Result<Releve, Refus> {
    let (version, n) = reconnaitre(f)?;
    let mut entrees = Vec::new();
    entrees.try_reserve_exact(n as usize).map_err(|_| Refus::Memoire)?;
    for i in 0..n {
        let avant = (lire(f, 0x10 + 2 * i), lire(f, 0x11 + 2 * i));
        entrees.push(Entree { avant, apres: avant.0 });
    }
    for (i, e) in (0..).zip(&entrees) {
        if e.ouverte_avant() {
            f.choisir(0x10 + 2 * i);
            f.poser(e.avant.0 | MASQUE);
        }
    }
    for (i, e) in (0..).zip(&mut entrees) {
        e.apres = lire(f, 0x10 + 2 * i);
    }
    Ok(Releve { version, entrees })
}

/// Relecture seule : entrées ouvertes maintenant, ou rien si la puce ne répond plus.
pub fn ouvertes(f: &mut impl Fenetre) -> Option<usize> {
    let (_, n) = reconnaitre(f).ok()?;
    Some((0..n).filter(|i| lire(f, 0x10 + 2 * i) & MASQUE == 0).count())
}

#[cfg(test)]
#[path = "tests_ioapic.rs"]
mod tests;
