// SPDX-License-Identifier: MIT
//! Fournisseur legacy. La plateforme transfère une unité à froid, un groupe
//! singleton et un titulaire précis. La propriété ne se déduit jamais de TES.
//! Les pages de service restent épinglées après la première écriture dans RTADDR.
use super::{Error, Group, Result, Token, tables};
use crate::hardware::block::io::{EMPTY, Frame, Region, barrier, wait};
use crate::sched::sync::Mutex;
use alloc::vec::Vec;

const PAGE: usize = 4096;
const TES: u32 = 1 << 31;
const RTPS: u32 = 1 << 30;
const QIES: u32 = 1 << 26;
const IRES: u32 = 1 << 25;
const IRTPS: u32 = 1 << 24;
const ACTIF: u32 = TES | RTPS | QIES | IRES | IRTPS;
const DID: u16 = 1;
pub(super) const INDEX_IRQ: usize = 5;
pub(super) const VECTEUR: u8 = 0x56;

#[derive(Debug)]
pub(in crate::hardware) struct Faute {
    pub(in crate::hardware) rid: u16,
    pub(in crate::hardware) page: u64,
    pub(in crate::hardware) cause: u8,
}

/// Cliché primaire VT-d. FSTS ou un enregistrement instable immobilisent
/// l'unité entière. Le mot matériel reste disponible pour la réconciliation.
pub(in crate::hardware) fn examiner_faute(groupe: Group) -> Result<Option<Faute>> {
    let mut unites = UNITES.lock();
    let u = unites
        .iter_mut()
        .find(|u| u.remise.groupe == groupe)
        .ok_or(Error::Denied)?;
    let r = u.remise.registres;
    let fsts = r.r32(0x34);
    if fsts == 0 {
        return Ok(None);
    }
    u.quarantaine = true;
    let cap = r.r64(8);
    let index = ((fsts >> 8) & 255) as usize;
    let off = (((cap >> 24) & 1023) as usize + index) * 16;
    if fsts & !0xff00 != 2 || index > ((cap >> 40) & 255) as usize || off > PAGE - 16 {
        return Err(Error::Quarantined);
    }
    let hi = r.r64(off + 8);
    let page = r.r64(off) & !4095;
    if hi >> 63 != 1 || hi != r.r64(off + 8) || fsts != r.r32(0x34) {
        return Err(Error::Quarantined);
    }
    Ok(Some(Faute {
        rid: hi as u16,
        page,
        cause: (hi >> 32) as u8,
    }))
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn preparer_sonde_de_garde(token: Token) -> Result<()> {
    let mut registre = UNITES.lock();
    let u = registre
        .iter_mut()
        .find(|u| u.token == Some(token))
        .ok_or(Error::Denied)?;
    exige(
        !u.quarantaine
            && !u.moteurs
            && u.did_present
            && u.route.is_none()
            && u.feuilles.len() == 2
            && u.feuilles
                .iter()
                .zip([(0x1000, 1), (0x2000, 2)])
                .all(|(f, (i, d))| f.iova == i && f.droits == d),
    )?;
    u.quarantaine = true;
    u.verifier()?;
    u.moteurs = true;
    u.quarantaine = false;
    Ok(())
}

// Enregistrement progressif des DRHD remises exclusivement au noyau. Le DID
// est local au remappeur. Un second client sur une unité déjà remise est
// refusé jusqu'à la prise en charge des tables partagées héritées.
static UNITES: Mutex<Vec<Unite>> = Mutex::new(Vec::new());

pub(in crate::hardware) struct TransfertFroid {
    pub(in crate::hardware) titulaire: u64,
    pub(in crate::hardware) slot_mmio: usize,
    pub(in crate::hardware) x2apic: bool,
    pub(in crate::hardware) budget_cadres: usize,
}

struct Remise {
    groupe: Group,
    rid: u16,
    segment: u16,
    titulaire: u64,
    registres: Region,
    largeur: u8,
    x2apic: bool,
    budget_cadres: usize,
}

struct Unite {
    remise: Remise,
    // racine, contextes, IRTA, QI, mot WAIT (isolé du DMA client).
    service: [Frame; 5],
    boot: [u8; 16],
    epoque: u64,
    token: Option<Token>,
    quarantaine: bool,
    queue: usize,
    sequence: u32,
    ligne: usize,
    pages: Vec<Frame>,
    arbre: Vec<Frame>,
    feuilles: Vec<tables::Feuille>,
    traductions_attendues: Vec<u64>,
    did_present: bool,
    route: Option<(u8, u32)>,
    vecteur_reserve: bool,
    moteurs: bool,
}

fn exige(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Denied) }
}

fn epingler(largeur: u8) -> Result<Frame> {
    let f = Frame::allocate().map_err(|_| Error::Exhausted)?;
    if f.pa == 0 || f.pa & 4095 != 0 || f.pa >= 1u64 << largeur {
        // Aucun registre ni PTE ne connaît encore ce cadre.
        unsafe {
            crate::memory::release_dma(f.pa);
        }
        return Err(Error::Geometry);
    }
    for i in (0..PAGE).step_by(8) {
        f.mem.w64(i, 0);
    }
    Ok(f)
}

fn rendre(frames: &mut Vec<Frame>) {
    for f in frames.drain(..) {
        // Appel uniquement avant publication ou après le WAIT ciblé, source fermée.
        unsafe {
            crate::memory::release_dma(f.pa);
        }
    }
}

pub(super) fn publier(f: Frame, ligne: usize) {
    if ligne != 0 {
        for off in (0..PAGE).step_by(ligne) {
            // Adresse d’une allocation noyau et instruction contrôlée par CPUID.
            unsafe {
                core::arch::x86_64::_mm_clflush((f.mem.base() + off) as *const u8);
            }
        }
    }
    barrier();
}

fn ligne_cache(ecap: u64) -> Result<usize> {
    if ecap & 1 != 0 {
        return Ok(0);
    }
    let id = core::arch::x86_64::__cpuid(1);
    let taille = ((id.ebx >> 8) & 255) as usize * 8;
    exige(id.edx & (1 << 19) != 0 && taille.is_power_of_two() && taille <= PAGE)?;
    Ok(taille)
}

/// Une file, une racine ou une protection héritée impose de traiter avec
/// son propriétaire. Les registres ne sont jamais effacés pour ouvrir le bail.
pub(super) fn initialement_froide(r: Region) -> bool {
    let cap = r.r64(8);
    r.r32(0) == 0x10
        && r.r32(0x1c) == 0
        && r.r32(0x34) == 0
        && (cap & (3 << 5) == 0 || r.r32(0x64) & 0x80000001 == 0)
        && [0x20, 0x80, 0x88, 0x90, 0xb8]
            .iter()
            .all(|off| r.r64(*off) == 0)
}

/// # Safety
/// Transfert exclusif depuis l'autorité de plateforme. Elle possède cette
/// aperture UC, toutes les sources sont drainées, le périphérique et ses IRQ
/// restent fermés et aucun autre agent ne peut programmer l'unité ou ses pairs.
/// L'appelant a vérifié la couverture PCI, les alias, RMRR, ATS, PASID et les
/// sources IRQ. Aucun appelant Ring 3, aucune table empruntée au firmware.
pub(in crate::hardware) unsafe fn installer(
    inventaire: &novaos_vtd_multi::Inventaire<'_>,
    source: novaos_vtd_multi::Adresse,
    configuration: Region,
    transfert: TransfertFroid,
) -> Result<Group> {
    let (unit, largeur) = inventaire
        .unite_froide_singleton(source, transfert.x2apic)
        .map_err(|_| Error::Denied)?;
    let capacites = novaos_vtd_multi::CapacitesEndpoint::lire(|off| Some(configuration.r32(off)))
        .map_err(|_| Error::Denied)?;
    exige(capacites.compatible_sans_cache())?;
    let groupe = Group {
        unit,
        group: (u32::from(source.segment) << 16) | u32::from(source.rid),
    };
    let mut slot = UNITES.lock();
    if slot.iter().any(|u| {
        u.remise.groupe.unit == unit
            || (u.remise.segment, u.remise.rid) == (source.segment, source.rid)
    }) {
        return Err(Error::Busy);
    }
    slot.try_reserve(1).map_err(|_| Error::Exhausted)?;
    // map vérifie la feuille UC, son adresse physique et tout occupant du slot.
    let registres = Region::map(unit, transfert.slot_mmio, PAGE).map_err(|_| Error::Geometry)?;
    let remise = Remise {
        groupe,
        rid: source.rid,
        segment: source.segment,
        largeur,
        registres,
        titulaire: transfert.titulaire,
        x2apic: transfert.x2apic,
        budget_cadres: transfert.budget_cadres,
    };
    let boot = crate::boot_id::current()
        .filter(|v| *v != [0; 16])
        .ok_or(Error::Denied)?;
    let r = remise.registres;
    let cap = r.r64(8);
    let ecap = r.r64(16);
    exige(
        remise.groupe.unit != 0
            && remise.titulaire != 0
            && remise.groupe.group == (u32::from(remise.segment) << 16 | u32::from(remise.rid))
            && remise.budget_cadres >= 5
            && (39..=48).contains(&remise.largeur)
            && initialement_froide(r)
            && ((cap >> 16) & 63) + 1 >= u64::from(remise.largeur)
            && cap & 7 != 7
            && cap & (1 << 10) != 0
            && cap & (3 << 54) == 3 << 54
            && cap & (1 << 4) == 0
            && (!remise.x2apic || ecap & (1 << 4) != 0)
            && ecap & 0xa == 0xa,
    )?;
    let ligne = ligne_cache(ecap)?;
    let mut service = [EMPTY; 5];
    for i in 0..service.len() {
        match epingler(remise.largeur) {
            Ok(f) => service[i] = f,
            Err(e) => {
                for f in &service[..i] {
                    unsafe {
                        crate::memory::release_dma(f.pa);
                    }
                }
                return Err(e);
            }
        }
    }
    // Publier la responsabilité dans le registre AVANT toute écriture MMIO.
    slot.push(Unite {
        remise,
        service,
        boot,
        epoque: 0,
        token: None,
        quarantaine: true,
        queue: 0,
        sequence: 0,
        ligne,
        pages: Vec::new(),
        arbre: Vec::new(),
        feuilles: Vec::new(),
        traductions_attendues: Vec::new(),
        did_present: false,
        route: None,
        vecteur_reserve: false,
        moteurs: false,
    });
    let u = slot.last_mut().expect("unité réservée");
    u.service[0]
        .mem
        .w64(16 * usize::from(u.remise.rid >> 8), u.service[1].pa | 1);
    for f in u.service {
        publier(f, ligne);
    }
    exige(r.r32(0x1c) == 0 && r.r64(0x20) == 0 && r.r32(0x34) == 0)?;
    r.w64(0x20, u.service[0].pa);
    r.w32(0x18, RTPS);
    u.attendre(RTPS)?;
    r.w64(0xb8, u.irta()); // 256 IRTE, toutes absentes.
    r.w32(0x18, IRTPS);
    u.attendre(RTPS | IRTPS)?;
    r.w64(0x90, u.service[3].pa);
    r.w32(0x18, QIES);
    u.attendre(RTPS | IRTPS | QIES)?;
    // Intel VT-d §6.5 et §7.2.3. Les sources sont encore fermées.
    u.soumettre(&[0x11, 0xd2, 0x04])?;
    r.w32(0x18, QIES | IRES | TES);
    u.attendre(ACTIF)?;
    u.verifier()?;
    u.quarantaine = false;
    Ok(groupe)
}

impl Unite {
    fn irta(&self) -> u64 {
        self.service[2].pa | 7 | (u64::from(self.remise.x2apic) << 11)
    }
    fn irte(&self) -> (u64, u64) {
        self.route.map_or((0, 0), |(vecteur, dest)| {
            let decalage = if self.remise.x2apic { 32 } else { 40 };
            (
                (u64::from(dest) << decalage) | (u64::from(vecteur) << 16) | 1,
                (1 << 18) | u64::from(self.remise.rid),
            )
        })
    }

    fn attendre(&self, valeur: u32) -> Result<()> {
        let r = self.remise.registres;
        wait(|| r.r32(0x34) != 0 || r.r32(0x1c) == valeur).map_err(|_| Error::Quarantined)?;
        exige(r.r32(0x34) == 0 && r.r32(0x1c) == valeur)
    }

    fn verifier(&self) -> Result<()> {
        let r = self.remise.registres;
        exige(
            r.r32(0x1c) == ACTIF
                && r.r32(0x34) == 0
                && r.r64(0x20) == self.service[0].pa
                && r.r64(0xb8) == self.irta()
                && r.r64(0x90) == self.service[3].pa
                && r.r64(0x80) == self.queue as u64
                && r.r64(0x88) == self.queue as u64,
        )?;
        let ctx = 2 * usize::from(self.remise.rid as u8);
        for i in 0..512 {
            let root = if i == 2 * usize::from(self.remise.rid >> 8) {
                self.service[1].pa | 1
            } else {
                0
            };
            let entree = if self.did_present && i == ctx {
                self.arbre[0].pa | 1
            } else if self.did_present && i == ctx + 1 {
                (u64::from(DID) << 8) | 2
            } else {
                0
            };
            let ir = match i {
                x if x == 2 * INDEX_IRQ => self.irte().0,
                x if x == 2 * INDEX_IRQ + 1 => self.irte().1,
                _ => 0,
            };
            exige(
                self.service[0].mem.r64(i * 8) == root
                    && self.service[1].mem.r64(i * 8) == entree
                    && self.service[2].mem.r64(i * 8) == ir,
            )?;
        }
        if self.did_present {
            exige(self.arbre.len().checked_mul(512) == Some(self.traductions_attendues.len()))?;
            for (f, mots) in self
                .arbre
                .iter()
                .zip(self.traductions_attendues.chunks_exact(512))
            {
                exige(mots.iter().enumerate().all(|(i, v)| f.mem.r64(i * 8) == *v))?;
            }
        }
        Ok(())
    }

    fn invalider(&mut self, ajout: bool) -> Result<()> {
        self.verifier()?;
        // Un contexte précédemment absent peut être mis en cache sous DID 0.
        let did = if ajout { 0 } else { DID };
        let cc = (u64::from(self.remise.rid) << 32) | (u64::from(did) << 16) | 0x31;
        self.soumettre(&[cc, (u64::from(DID) << 16) | 0xe2])?;
        self.verifier()
    }
    fn soumettre(&mut self, descripteurs: &[u64]) -> Result<()> {
        let r = self.remise.registres;
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let q = self.service[3];
        let statut = self.service[4];
        statut.mem.w32(0, 0);
        publier(statut, self.ligne);
        exige(
            !descripteurs.is_empty()
                && descripteurs.len() < PAGE / 16 - 1
                && r.r64(0x80) == self.queue as u64
                && r.r64(0x88) == self.queue as u64
                && r.r32(0x34) == 0,
        )?;
        for (lo, hi) in descripteurs
            .iter()
            .map(|&d| (d, 0))
            .chain(core::iter::once((
                (u64::from(self.sequence) << 32) | 0x65,
                statut.pa,
            )))
        {
            q.mem.w64(self.queue, lo);
            q.mem.w64(self.queue + 8, hi);
            self.queue = (self.queue + 16) % PAGE;
        }
        publier(q, self.ligne);
        r.w64(0x88, self.queue as u64);
        let recu = || {
            if self.ligne != 0 {
                unsafe {
                    core::arch::x86_64::_mm_clflush(statut.mem.base() as *const u8);
                }
                barrier();
            }
            statut.mem.r32(0) == self.sequence
        };
        wait(|| r.r32(0x34) != 0 || (r.r64(0x80) == self.queue as u64 && recu()))
            .map_err(|_| Error::Quarantined)?;
        exige(recu() && r.r32(0x34) == 0 && r.r64(0x80) == self.queue as u64)
    }
}

pub(super) fn ouvrir(groupe: Group, titulaire: u64) -> Result<Token> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == groupe)
        .ok_or(Error::Denied)?;
    exige(groupe == u.remise.groupe && titulaire == u.remise.titulaire)?;
    if u.quarantaine {
        return Err(Error::Quarantined);
    }
    if u.token.is_some() {
        return Err(Error::Busy);
    }
    u.quarantaine = true;
    u.verifier()?;
    u.epoque = u.epoque.checked_add(1).ok_or(Error::Exhausted)?;
    let token = Token {
        incarnation: 1,
        demarrage: u.boot,
        group: groupe,
        owner: titulaire,
        epoch: u.epoque,
    };
    u.token = Some(token);
    u.quarantaine = false;
    Ok(token)
}

/// Prépare une série de pages neuves, contiguës dans l'espace IOVA seulement.
/// Le périphérique reste désarmé. Toutes les adresses physiques viennent du noyau.
pub(crate) fn preparer(token: Token, droits: &[u8], iova: u64) -> Result<()> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == token.group)
        .ok_or(Error::Denied)?;
    exige(
        !u.quarantaine
            && u.token == Some(token)
            && !u.did_present
            && !droits.is_empty()
            && iova != 0
            && iova % 4096 == 0
            && droits.iter().all(|d| (1..=3).contains(d)),
    )?;
    let octets = u64::try_from(droits.len())
        .ok()
        .and_then(|n| n.checked_mul(4096))
        .ok_or(Error::Geometry)?;
    let fin = iova
        .checked_add(octets - 1)
        .filter(|v| v >> u.remise.largeur == 0)
        .ok_or(Error::Geometry)?;
    // Décompte exact des préfixes nécessaires aux quatre niveaux.
    let n = [21, 30, 39]
        .iter()
        .try_fold(1usize, |n, s| {
            n.checked_add(usize::try_from((fin >> s) - (iova >> s) + 1).ok()?)
        })
        .ok_or(Error::Geometry)?;
    if droits
        .len()
        .checked_add(n)
        .and_then(|v| v.checked_add(u.service.len()))
        .is_none_or(|v| v > u.remise.budget_cadres)
    {
        return Err(Error::Exhausted);
    }
    u.pages
        .try_reserve_exact(droits.len())
        .map_err(|_| Error::Exhausted)?;
    u.feuilles
        .try_reserve_exact(droits.len())
        .map_err(|_| Error::Exhausted)?;
    u.arbre.try_reserve_exact(n).map_err(|_| Error::Exhausted)?;
    u.quarantaine = true;
    u.verifier()?;
    let construire = (|| {
        for (i, &d) in droits.iter().enumerate() {
            let f = epingler(u.remise.largeur)?;
            u.pages.push(f);
            u.feuilles.push(tables::Feuille {
                did: DID,
                iova: iova + i as u64 * 4096,
                cadre: f.pa,
                droits: d,
            });
            publier(f, u.ligne);
        }
        let mut cadres = Vec::new();
        cadres.try_reserve_exact(n).map_err(|_| Error::Exhausted)?;
        for _ in 0..n {
            let f = epingler(u.remise.largeur)?;
            u.arbre.push(f);
            cadres.push(f.pa);
        }
        let mots = tables::construire_traductions(
            u.remise.registres.r64(8),
            u.remise.largeur,
            2,
            DID,
            &cadres,
            &u.feuilles,
        )
        .map_err(|_| Error::Geometry)?;
        exige(mots.len() / 512 == n)?;
        for (f, bloc) in u.arbre.iter().zip(mots.chunks_exact(512)) {
            for (i, &v) in bloc.iter().enumerate() {
                f.mem.w64(i * 8, v);
            }
            publier(*f, u.ligne);
            for (i, &v) in bloc.iter().enumerate() {
                exige(f.mem.r64(i * 8) == v)?;
            }
        }
        u.traductions_attendues = mots;
        Ok(())
    })();
    if let Err(e) = construire {
        rendre(&mut u.pages);
        rendre(&mut u.arbre);
        u.feuilles.clear();
        u.quarantaine = false;
        return Err(e);
    }
    let off = 16 * usize::from(u.remise.rid as u8);
    u.service[1].mem.w64(off + 8, (u64::from(DID) << 8) | 2);
    barrier();
    u.service[1].mem.w64(off, u.arbre[0].pa | 1);
    publier(u.service[1], u.ligne);
    u.did_present = true;
    u.invalider(true)?;
    u.quarantaine = false;
    Ok(())
}

/// Cette interface ne peut activer ni BME ni une IRQ. La remise garantit une
/// source fermée sans transactions héritées et le courtier en conserve la garde.
pub(crate) fn retirer_ferme(token: Token) -> Result<()> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == token.group)
        .ok_or(Error::Denied)?;
    exige(!u.quarantaine && u.token == Some(token) && !u.moteurs && u.route.is_none())?;
    u.quarantaine = true;
    u.verifier()?;
    if u.did_present {
        let off = 16 * usize::from(u.remise.rid as u8);
        u.service[1].mem.w64(off, 0);
        barrier();
        u.service[1].mem.w64(off + 8, 0);
        publier(u.service[1], u.ligne);
        u.did_present = false;
        u.invalider(false)?;
        rendre(&mut u.pages);
        rendre(&mut u.arbre);
        u.feuilles.clear();
        u.traductions_attendues = Vec::new();
    }
    u.token = None;
    u.quarantaine = false;
    Ok(())
}

/// L'index de cette route appartient au domaine singleton fermé. L'appelant
/// maintient MSI et MSI-X masqués pendant la publication ou la suppression.
pub(super) fn router(token: Token, destination: Option<u32>) -> Result<()> {
    let mut slot = UNITES.lock();
    if destination.is_some() && slot.iter().any(|u| u.vecteur_reserve) {
        return Err(Error::Busy);
    }
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == token.group)
        .ok_or(Error::Denied)?;
    exige(
        !u.quarantaine
            && u.token == Some(token)
            && u.did_present
            && u.route.is_none() == destination.is_some()
            && destination.is_none_or(|d| d != u32::MAX && (u.remise.x2apic || d < 255)),
    )?;
    u.quarantaine = true;
    u.verifier()?;
    if destination.is_some() {
        u.vecteur_reserve = true;
    }
    publier_route(u, destination)?;
    u.quarantaine = false;
    Ok(())
}

fn publier_route(u: &mut Unite, destination: Option<u32>) -> Result<()> {
    u.route = destination.map(|d| (VECTEUR, d));
    let (lo, hi) = u.irte();
    let t = u.service[2];
    let o = INDEX_IRQ * 16;
    if lo == 0 {
        t.mem.w64(o, 0);
        barrier();
    }
    t.mem.w64(o + 8, hi);
    barrier();
    t.mem.w64(o, lo);
    publier(t, u.ligne);
    u.verifier()?;
    u.soumettre(&[(INDEX_IRQ as u64) << 32 | 0x14])?;
    u.verifier()?;
    Ok(())
}

/// Une invalidation d'IRQ confirmée ne suffit pas à rendre les pages DMA.
/// L'index et le vecteur restent réservés au titulaire en quarantaine.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn couper_irq_quarantaine(token: Token) -> Result<()> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.token == Some(token))
        .ok_or(Error::Denied)?;
    exige(u.quarantaine && u.vecteur_reserve && u.route.is_some())?;
    u.verifier()?;
    publier_route(u, None)
}

/// Section critique du courtier. Les quatre cadres restent privés au noyau.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn avec_buffers<T>(
    token: Token,
    armer: bool,
    action: impl FnOnce([Frame; 4], usize) -> Result<T>,
) -> Result<T> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == token.group)
        .ok_or(Error::Denied)?;
    exige(
        !u.quarantaine
            && u.token == Some(token)
            && u.did_present
            && u.route.is_some()
            && (!armer || !u.moteurs)
            && u.feuilles.len() == 4
            && u.feuilles
                .iter()
                .zip([3, 3, 1, 2])
                .enumerate()
                .all(|(i, (f, d))| {
                    f.droits == d && f.iova == (i as u64 + 1) * 4096 && f.cadre == u.pages[i].pa
                }),
    )?;
    u.quarantaine = true;
    u.verifier()?;
    if armer {
        u.moteurs = true;
    }
    let result = action(
        u.pages.as_slice().try_into().map_err(|_| Error::Geometry)?,
        u.ligne,
    )?;
    u.verifier()?;
    u.quarantaine = false;
    Ok(result)
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn confirme_drainage(token: Token, _: super::port_82574::Drainage) -> Result<()> {
    let mut slot = UNITES.lock();
    let u = slot
        .iter_mut()
        .find(|u| u.remise.groupe == token.group)
        .ok_or(Error::Denied)?;
    exige(!u.quarantaine && u.token == Some(token) && u.moteurs && u.route.is_none())?;
    u.quarantaine = true;
    u.verifier()?;
    u.invalider(false)?;
    u.vecteur_reserve = false;
    u.moteurs = false;
    u.quarantaine = false;
    Ok(())
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn quarantaine(token: Token) {
    if let Some(u) = UNITES.lock().iter_mut().find(|u| u.token == Some(token)) {
        u.quarantaine = true;
    }
}
