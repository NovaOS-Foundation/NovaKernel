// SPDX-License-Identifier: MIT
//! Liste fermée des accès d'un pilote xHCI hors du noyau.
//!
//! Le pilote ne reçoit jamais la BAR : il demande chaque accès, et ce module
//! décide. Tout ce qui n'est pas écrit ici est refusé. Les quatre registres
//! qui donnent une adresse au contrôleur (DCBAAP, CRCR, ERSTBA, ERDP)
//! n'acceptent que des pages accordées par le noyau. Module pur : aucun accès
//! matériel, essayé sur l'hôte.
//!
//! Le contenu des pages accordées n'est pas relu : un pilote hostile peut y
//! écrire n'importe quelle adresse. C'est le domaine VT-d de la carte qui
//! borne alors le contrôleur aux seules pages du pilote.

/// Registres couverts : la fenêtre projetée ne dépasse jamais cette taille.
pub(crate) const FENETRE: u32 = 0x4_0000;
const PAGE: u64 = 4096;
const MAX_PROTOCOLES: usize = 8;

const USBCMD: u32 = 0x00;
const USBSTS: u32 = 0x04;
const PAGESIZE: u32 = 0x08;
const CRCR: u32 = 0x18;
const DCBAAP: u32 = 0x30;
const CONFIG: u32 = 0x38;
const PORTSC: u32 = 0x400;

const IMAN: u32 = 0x00;
const ERSTSZ: u32 = 0x08;
const ERSTBA: u32 = 0x10;
const ERDP: u32 = 0x18;

const RS: u32 = 1;
const HCRST: u32 = 2;
const INTE: u32 = 4;
const HCH: u32 = 1;
/// Bits d'état effaçables en écrivant 1 : HSE, EINT, PCD, SRE.
const STS_EFFACABLES: u32 = 0x041c;

/// PORTSC, bits que le pilote peut mettre à un : reset, alimentation et
/// acquittements. L'extinction du port par PED n'en fait pas partie.
const PS_ACTIONS: u32 = 1 << 4 | 0x00fe_0000;
const PS_PP: u32 = 1 << 9;
/// Lecture-écriture persistante, à réécrire telle que lue : indicateurs et
/// réveils. PLS est ignoré par le contrôleur sans LWS, qui est refusé.
const PS_FIGES: u32 = 0x0e00_c000;
/// Écrits comme lus par un pilote normal, sans effet : CCS, OCA, PLS,
/// vitesse, CAS, DR.
const PS_SANS_EFFET: u32 = 1 | 1 << 3 | 0x1e0 | 0x3c00 | 1 << 24 | 1 << 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Refus {
    /// Contrôleur incohérent ou hors du profil pris en charge.
    Controleur,
    /// Registre absent de la liste, ou mal aligné.
    Registre,
    /// Valeur interdite pour ce registre.
    Valeur,
    /// Adresse hors des pages accordées.
    Adresse,
    /// Accès interdit dans l'état présent du contrôleur.
    Etat,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lecture {
    /// Lire le registre et le rendre tel quel.
    Directe,
    /// En-tête d'une capacité que le pilote n'a pas à connaître : seul le
    /// chaînage est rendu.
    Chainage,
}

/// Ce que le noyau fait lui-même autour d'une écriture admise.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ecriture {
    Simple,
    /// Avant la mise en route, le noyau fixe l'espacement des interruptions.
    MiseEnRoute,
}

/// Pages accordées au contrôleur, par leur adresse vue de la carte.
pub(crate) trait Pages {
    fn accordee(&self, page: u64) -> bool;
}
impl<F: Fn(u64) -> bool> Pages for F {
    fn accordee(&self, page: u64) -> bool {
        self(page)
    }
}

pub(crate) struct Registres {
    op: u32,
    ports: u32,
    slots: u32,
    db: u32,
    ir: u32,
    /// En-têtes de capacités étendues : position, et longueur lisible si le
    /// pilote doit la connaître (Supported Protocol).
    capacites: [(u32, u32); 32],
    nb: usize,
    pub(crate) legacy: Option<u32>,
    /// Programmés depuis le dernier reset : CONFIG, DCBAAP, CRCR, ERSTSZ,
    /// ERSTBA, ERDP.
    poses: u8,
    fin: u32,
}
const TOUS: u8 = 0x3f;

impl Registres {
    /// Lit une fois les capacités. `lire` est appelé dans `FENETRE` seulement.
    pub(crate) fn lire(mut lire: impl FnMut(u32) -> Option<u32>) -> Result<Self, Refus> {
        let mut l = |o: u32| if o % 4 == 0 && o < FENETRE { lire(o).ok_or(Refus::Controleur) } else { Err(Refus::Controleur) };
        let cap = l(0)?;
        let hcs1 = l(4)?;
        let hcc1 = l(0x10)?;
        let (op, db, rt) = (cap & 0xff, l(0x14)? & !3, l(0x18)? & !0x1f);
        let (slots, ports) = (hcs1 & 0xff, hcs1 >> 24);
        if cap == u32::MAX || op < 0x20 || op % 4 != 0 || slots == 0 || ports == 0 || hcs1 >> 8 & 0x7ff == 0 {
            return Err(Refus::Controleur);
        }
        let ir = rt.checked_add(0x20).ok_or(Refus::Controleur)?;
        let mut s = Self { op, ports, slots, db, ir, capacites: [(0, 0); 32], nb: 0, legacy: None, poses: 0, fin: 0 };
        // Les blocs ne se recouvrent pas : un registre n'a qu'une règle.
        let blocs = [
            // Des capacités étendues peuvent tenir entre 0x20 et `op`.
            (0, 0x20),
            (op, op + PORTSC + 0x10 * ports),
            (db, db.checked_add(4 * (slots + 1)).ok_or(Refus::Controleur)?),
            (rt, ir.checked_add(0x20).ok_or(Refus::Controleur)?),
        ];
        for (i, a) in blocs.iter().enumerate() {
            if a.1 > FENETRE || blocs[..i].iter().any(|b| a.0 < b.1 && b.0 < a.1) {
                return Err(Refus::Controleur);
            }
            s.fin = s.fin.max(a.1);
        }
        let mut o = (hcc1 >> 16) * 4;
        let mut protocoles = 0;
        while o != 0 {
            let v = l(o)?;
            // Protocole : quatre mots, puis un par vitesse déclarée.
            let lisible = match v as u8 {
                2 => {
                    protocoles += 1;
                    16 + 4 * (l(o.checked_add(8).ok_or(Refus::Controleur)?)? >> 28)
                }
                1 => {
                    if s.legacy.replace(o).is_some() {
                        return Err(Refus::Controleur);
                    }
                    4
                }
                _ => 4,
            };
            let fin = o + if v as u8 == 1 { 8 } else { lisible };
            if s.nb == s.capacites.len() || protocoles > MAX_PROTOCOLES || fin > FENETRE
                || blocs.iter().any(|b| o < b.1 && b.0 < fin)
            {
                return Err(Refus::Controleur);
            }
            s.capacites[s.nb] = (o, if v as u8 == 2 { lisible } else { 0 });
            s.nb += 1;
            s.fin = s.fin.max(fin);
            // Le chaînage avance toujours : aucune boucle.
            o = match v >> 8 & 0xff {
                0 => 0,
                n => o + 4 * n,
            };
        }
        Ok(s)
    }

    /// Octets à projeter pour que tout registre admis soit atteignable.
    pub(crate) fn etendue(&self) -> u32 {
        self.fin
    }
    pub(crate) fn op(&self) -> u32 {
        self.op
    }
    pub(crate) fn imod(&self) -> u32 {
        self.ir + 4
    }
    fn port(&self, o: u32) -> bool {
        let base = self.op + PORTSC;
        o >= base && o < base + 0x10 * self.ports && (o - base) % 0x10 == 0
    }

    pub(crate) fn lecture(&self, o: u32) -> Result<Lecture, Refus> {
        if o % 4 != 0 {
            return Err(Refus::Registre);
        }
        for &(debut, lisible) in &self.capacites[..self.nb] {
            if o == debut && lisible == 0 {
                return Ok(Lecture::Chainage);
            }
            if o >= debut && o < debut + lisible {
                return Ok(Lecture::Directe);
            }
        }
        let admis = o < 0x20
            || [USBCMD, USBSTS, PAGESIZE, CONFIG].iter().any(|r| o == self.op + r)
            || self.port(o)
            || o == self.ir + IMAN;
        if admis { Ok(Lecture::Directe) } else { Err(Refus::Registre) }
    }

    /// Décide d'une écriture de 32 bits. `actuel` relit un registre voisin.
    pub(crate) fn ecrire32(&mut self, o: u32, v: u32, mut actuel: impl FnMut(u32) -> u32) -> Result<Ecriture, Refus> {
        if o % 4 != 0 {
            return Err(Refus::Registre);
        }
        let arrete = actuel(self.op + USBSTS) & HCH != 0;
        let si = |ok: bool, r: Refus| if ok { Ok(()) } else { Err(r) };
        if o == self.op + USBCMD {
            si(v & !(RS | HCRST | INTE) == 0, Refus::Valeur)?;
            if v & HCRST != 0 {
                // Un reset en marche est indéfini (§5.4.1).
                si(v == HCRST, Refus::Valeur)?;
                si(arrete, Refus::Etat)?;
                self.poses = 0;
                return Ok(Ecriture::Simple);
            }
            if v & RS != 0 {
                si(self.poses == TOUS, Refus::Etat)?;
                return Ok(if arrete { Ecriture::MiseEnRoute } else { Ecriture::Simple });
            }
            return Ok(Ecriture::Simple);
        }
        if o == self.op + USBSTS {
            return si(v & !STS_EFFACABLES == 0, Refus::Valeur).map(|()| Ecriture::Simple);
        }
        if o == self.op + CONFIG {
            si(arrete, Refus::Etat)?;
            si(v != 0 && v <= self.slots, Refus::Valeur)?;
            self.poses |= 1;
            return Ok(Ecriture::Simple);
        }
        if self.port(o) {
            let lu = actuel(o);
            si(v & !(PS_ACTIONS | PS_PP | PS_FIGES | PS_SANS_EFFET) == 0, Refus::Valeur)?;
            si(v & PS_FIGES == lu & PS_FIGES, Refus::Valeur)?;
            return Ok(Ecriture::Simple);
        }
        if o == self.ir + IMAN {
            return si(v & !3 == 0, Refus::Valeur).map(|()| Ecriture::Simple);
        }
        if o == self.ir + ERSTSZ {
            si(arrete, Refus::Etat)?;
            si(v == 1, Refus::Valeur)?;
            self.poses |= 8;
            return Ok(Ecriture::Simple);
        }
        if o >= self.db && o < self.db + 4 * (self.slots + 1) {
            // Sonnette : commande pour le slot 0, sinon un endpoint, sans flux
            // ou sur le premier (UAS).
            let bon = if o == self.db { v == 0 } else { (1..=31).contains(&(v & 0xffff)) && v >> 16 <= 1 };
            return si(bon, Refus::Valeur).map(|()| Ecriture::Simple);
        }
        // IMOD compris : le noyau garde l'espacement des interruptions.
        Err(Refus::Registre)
    }

    /// Les seuls registres de 64 bits : ceux qui portent une adresse.
    pub(crate) fn ecrire64(&mut self, o: u32, v: u64, pages: &impl Pages, mut actuel: impl FnMut(u32) -> u32) -> Result<(), Refus> {
        let arrete = actuel(self.op + USBSTS) & HCH != 0;
        // Bits de service admis, alignement exigé, octets lus au moins.
        let (bit, service, alignement, octets, en_marche) = if o == self.op + DCBAAP {
            (2, 0, 64, 8 * (u64::from(self.slots) + 1), false)
        } else if o == self.op + CRCR {
            (4, 1, 64, 16, false)
        } else if o == self.ir + ERSTBA {
            (16, 0, 64, 16, false)
        } else if o == self.ir + ERDP {
            (32, 8, 16, 16, true)
        } else {
            return Err(Refus::Registre);
        };
        let a = v & !service;
        if a % alignement != 0 {
            return Err(Refus::Valeur);
        }
        if !arrete && !en_marche {
            return Err(Refus::Etat);
        }
        // DCBAA : seuls les slots mis en service par CONFIG sont lus, mais la
        // table entière doit tenir dans sa page.
        if a % PAGE + octets > PAGE || !pages.accordee(a & !(PAGE - 1)) {
            return Err(Refus::Adresse);
        }
        self.poses |= bit;
        Ok(())
    }
}

#[cfg(test)]
#[path = "mediation/tests.rs"]
mod tests;
