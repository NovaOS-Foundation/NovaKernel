// SPDX-License-Identifier: MIT
//! Relecture par le superviseur d'une unité VT-d legacy à trois ou quatre niveaux.
//! L'appelant détient les cadres des tables et un inventaire indépendant des baux.
//! Les pointeurs du matériel ne sont jamais déréférencés. Un état ATS, PASID,
//! alias ou format non qualifié doit être refusé par le fournisseur en amont.
extern crate alloc;
use alloc::vec::Vec;

pub(crate) struct Registres {
    pub version: u32,
    pub cap: u64,
    pub gsts: u32,
    pub racine: u64,
    /// Largeur physique établie indépendamment par le superviseur.
    pub bits_physiques: u8,
}
pub(crate) struct Table<'a> {
    pub cadre: u64,
    pub copie: &'a [u8; 4096],
}
#[derive(Clone, Copy)]
pub(crate) struct Contexte {
    pub rid: u16,
    pub did: u16,
}
#[derive(Clone, Copy)]
pub(crate) struct Feuille {
    pub did: u16,
    pub iova: u64,
    pub cadre: u64,
    /// 1 lecture périphérique, 2 écriture, 3 anneau bidirectionnel explicitement délégué.
    pub droits: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Erreur {
    Mode,
    Provenance,
    Contexte,
    Permission,
    Memoire,
}

type Resultat<T> = Result<T, Erreur>;
fn suivi(taille: usize) -> Resultat<Vec<bool>> {
    let mut vus = Vec::new();
    vus.try_reserve_exact(taille).map_err(|_| Erreur::Memoire)?;
    vus.resize(taille, false);
    Ok(vus)
}
fn mot(page: &[u8; 4096], index: usize) -> u64 {
    u64::from_le_bytes(page[index * 8..index * 8 + 8].try_into().unwrap())
}
struct Lecture<'a> {
    tables: &'a [Table<'a>],
    feuilles: &'a [Feuille],
    tables_vues: Vec<bool>,
    feuilles_vues: Vec<bool>,
}
impl<'a> Lecture<'a> {
    fn table(&mut self, pa: u64) -> Resultat<&'a [u8; 4096]> {
        let i = self
            .tables
            .iter()
            .position(|t| t.cadre == pa)
            .ok_or(Erreur::Provenance)?;
        if core::mem::replace(&mut self.tables_vues[i], true) {
            return Err(Erreur::Provenance);
        }
        Ok(self.tables[i].copie)
    }
    fn traductions(&mut self, pa: u64, niveau: u32, prefixe: u64, did: u16) -> Resultat<()> {
        let p = self.table(pa)?;
        for i in 0..512 {
            let entree = mot(p, i);
            if entree == 0 {
                continue;
            }
            let cible = entree & !4095;
            let bits = entree & 4095;
            let iova = prefixe | (i as u64) << (12 + 9 * niveau);
            if niveau > 0 {
                if bits != 3 {
                    return Err(Erreur::Permission);
                }
                self.traductions(cible, niveau - 1, iova, did)?;
            } else {
                let j = self
                    .feuilles
                    .iter()
                    .position(|f| {
                        f.did == did
                            && f.iova == iova
                            && f.cadre == cible
                            && u64::from(f.droits) == bits
                    })
                    .ok_or(Erreur::Permission)?;
                if core::mem::replace(&mut self.feuilles_vues[j], true) {
                    return Err(Erreur::Permission);
                }
            }
        }
        Ok(())
    }
}

/// Vérifie aussi les autres domaines sur la même racine. Aucune adresse de
/// table ou de données ne doit désigner un cadre extérieur au registre fourni.
pub(crate) fn verifier(
    r: Registres,
    tables: &[Table<'_>],
    attendus: &[Contexte],
    feuilles: &[Feuille],
) -> Resultat<()> {
    let nd = r.cap & 7;
    let mgaw = ((r.cap >> 16) & 63) + 1;
    if r.version >> 4 != 1
        || r.gsts & 0xc0000000 != 0xc0000000
        || r.cap & (3 << 9) == 0
        || nd == 7
        || !(32..=52).contains(&r.bits_physiques)
        || mgaw < 39
    {
        return Err(Erreur::Mode);
    }
    let cadre_valide =
        |pa: u64| pa != 0 && pa & 4095 == 0 && pa < (1u64 << mgaw.min(u64::from(r.bits_physiques)));
    if tables.is_empty() || !cadre_valide(r.racine) {
        return Err(Erreur::Provenance);
    }
    for (i, t) in tables.iter().enumerate() {
        if !cadre_valide(t.cadre) || tables[..i].iter().any(|a| a.cadre == t.cadre) {
            return Err(Erreur::Provenance);
        }
    }
    for (i, c) in attendus.iter().enumerate() {
        if u32::from(c.did) >= 1u32 << (4 + 2 * nd).min(16)
            || attendus[..i]
                .iter()
                .any(|a| a.rid == c.rid || a.did == c.did)
        {
            return Err(Erreur::Contexte);
        }
    }
    for (i, f) in feuilles.iter().enumerate() {
        if !(1..=3).contains(&f.droits)
            || !cadre_valide(f.cadre)
            || f.iova & 4095 != 0
            || f.iova >> mgaw.min(48) != 0
            || tables.iter().any(|t| t.cadre == f.cadre)
            || feuilles[..i]
                .iter()
                .any(|a| a.cadre == f.cadre || (a.did, a.iova) == (f.did, f.iova))
        {
            return Err(Erreur::Permission);
        }
    }
    let mut l = Lecture {
        tables,
        feuilles,
        tables_vues: suivi(tables.len())?,
        feuilles_vues: suivi(feuilles.len())?,
    };
    let mut vus = suivi(attendus.len())?;
    let root = l.table(r.racine)?;
    for bus in 0..256 {
        let (lo, hi) = (mot(root, 2 * bus), mot(root, 2 * bus + 1));
        if (lo, hi) == (0, 0) {
            continue;
        }
        if lo & 4095 != 1 || hi != 0 {
            return Err(Erreur::Mode);
        }
        let ctx = l.table(lo & !4095)?;
        for df in 0..256 {
            let (lo, hi) = (mot(ctx, 2 * df), mot(ctx, 2 * df + 1));
            if (lo, hi) == (0, 0) {
                continue;
            }
            let aw = (hi & 7) as u32;
            if lo & 4095 != 1 || hi & !0xffff07 != 0 || !matches!(aw, 1 | 2)
                || r.cap & (1 << (8 + aw)) == 0 {
                return Err(Erreur::Mode);
            }
            let rid = (bus * 256 + df) as u16;
            let did = (hi >> 8) as u16;
            let j = attendus
                .iter()
                .position(|c| (c.rid, c.did) == (rid, did))
                .ok_or(Erreur::Contexte)?;
            vus[j] = true;
            l.traductions(lo & !4095, aw + 1, 0, did)?;
        }
    }
    if !vus.iter().all(|v| *v)
        || !l.tables_vues.iter().all(|v| *v)
        || !l.feuilles_vues.iter().all(|v| *v)
    {
        return Err(Erreur::Provenance);
    }
    Ok(())
}

/// Construit en RAM privée le sous-arbre d'un seul domaine legacy. Le registre
/// de propriété fournit les cadres de tables et de données déjà épinglés.
/// Aucune entrée de contexte ou de racine active n'est modifiée. Le courtier
/// doit relire l'unité entière et synchroniser son matériel avant toute ouverture.
pub(crate) fn construire_traductions(
    cap: u64,
    bits_physiques: u8,
    aw: u8,
    did: u16,
    cadres: &[u64],
    feuilles: &[Feuille],
) -> Resultat<Vec<u64>> {
    let nd = cap & 7;
    let mgaw = ((cap >> 16) & 63) + 1;
    if nd == 7 || !(32..=52).contains(&bits_physiques) || mgaw < 39
        || !matches!(aw, 1 | 2) || cap & (1 << (8 + aw)) == 0
    {
        return Err(Erreur::Mode);
    }
    if u32::from(did) >= 1u32 << (4 + 2 * nd).min(16) {
        return Err(Erreur::Contexte);
    }
    let valide = |pa: u64| pa != 0 && pa & 4095 == 0
        && pa < (1u64 << mgaw.min(u64::from(bits_physiques)));
    if cadres.is_empty() || cadres.iter().enumerate().any(|(i, &p)| !valide(p) || cadres[..i].contains(&p)) {
        return Err(Erreur::Provenance);
    }
    let mut mots = Vec::new();
    let nouvelle_table = |mots: &mut Vec<u64>| -> Resultat<usize> {
        let index = mots.len() / 512;
        if index >= cadres.len() {
            return Err(Erreur::Memoire);
        }
        let fin = mots.len().checked_add(512).ok_or(Erreur::Memoire)?;
        mots.try_reserve(512).map_err(|_| Erreur::Memoire)?;
        mots.resize(fin, 0);
        Ok(index)
    };
    nouvelle_table(&mut mots)?;
    let largeur = u64::from(30 + 9 * aw).min(mgaw);
    for (i, f) in feuilles.iter().enumerate() {
        if f.did != did || !(1..=3).contains(&f.droits) || !valide(f.cadre)
            || f.iova & 4095 != 0 || f.iova >> largeur != 0 || cadres.contains(&f.cadre)
            || feuilles[..i].iter().any(|autre| autre.cadre == f.cadre)
        {
            return Err(Erreur::Permission);
        }
        let mut table = 0;
        for niveau in (1..=aw + 1).rev() {
            let index = table * 512 + ((f.iova >> (12 + 9 * niveau)) & 511) as usize;
            table = if mots[index] == 0 {
                let nouvelle = nouvelle_table(&mut mots)?;
                mots[index] = cadres[nouvelle] | 3;
                nouvelle
            } else {
                let cible = mots[index] & !4095;
                cadres.iter().position(|&p| p == cible).ok_or(Erreur::Provenance)?
            };
        }
        let index = table * 512 + ((f.iova >> 12) & 511) as usize;
        if mots[index] != 0 {
            return Err(Erreur::Permission);
        }
        mots[index] = f.cadre | u64::from(f.droits);
    }
    Ok(mots)
}
