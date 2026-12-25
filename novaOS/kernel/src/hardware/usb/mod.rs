// SPDX-License-Identifier: MIT
//! Contrôleurs xHCI prêtés à un pilote sans privilège.
//!
//! Le noyau garde tout ce qui engage la machine : configuration PCI, reprise
//! au firmware, projection de la BAR, domaine VT-d, interruption et arrêt. Le
//! pilote n'a que le portail : chaque accès y est jugé par [`mediation`], et
//! le premier refus lui retire le contrôleur.
extern crate alloc;

mod mediation;
#[allow(dead_code)]
#[path = "../../../../user/usb/fil.rs"]
pub(crate) mod fil;

use super::{garde_dma::permanente::{self, Titre}, pci_ports};
use crate::{hal::{log, timer}, memory, sched::{self, sync::Mutex}};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use mediation::{Ecriture, Lecture, Registres};

/// Contrôleurs pris en charge à la fois.
pub(crate) const MAX: usize = 4;
const PAGES_FENETRE: usize = mediation::FENETRE as usize / 4096;
/// Fenêtre d'un mébioctet, partagée à la construction avec le seul journal sur
/// clé, incompatible avec ce profil.
const FENETRE: u64 = memory::IO_BASE + 0x00d0_0000;
pub(crate) const VECTEUR: u8 = 0x58;
/// 4000 × 250 ns : au plus mille interruptions par seconde.
const IMOD: u32 = 4000;
/// Faits consignés par seconde au plus, tous pilotes confondus.
const AVIS_PAR_SECONDE: u32 = 200;

static INTERRUPTIONS: AtomicU64 = AtomicU64::new(0);
/// Sous interruption : un seul compte, partagé par tous les contrôleurs.
pub(crate) fn signaler() {
    INTERRUPTIONS.fetch_add(1, Ordering::Release);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Erreur {
    Protection,
    Bar,
    Profil,
    Firmware,
    Arret,
    Bus,
    Memoire,
    Revoque,
    Argument,
}
type Resultat<T> = Result<T, Erreur>;

struct Msi {
    position: usize,
}
struct Bail {
    rid: u16,
    titre: Titre,
    regs: Registres,
    va: usize,
    pages: Vec<u64>,
    /// Adresses des mêmes pages, vues de la carte.
    vues: Vec<u64>,
    msi: Option<Msi>,
    revoque: bool,
    refus: Option<(u32, u64)>,
}
static BAUX: [Mutex<Option<Bail>>; MAX] = [const { Mutex::new(None) }; MAX];
/// Titulaire et clé de chaque bail. Zéro : personne.
static TITULAIRES: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];
static CLES: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];
/// Dernière demande du pilote, en tics : un pilote muet est arrêté.
static VIE: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];
static ORDRES: [AtomicU64; MAX] = [const { AtomicU64::new(0) }; MAX];

fn cfg(rid: u16, o: usize, n: usize) -> u32 {
    pci_ports::port(rid, o, n, None)
}
fn commande(rid: u16, retirer: u32, ajouter: u32) -> bool {
    let c = cfg(rid, 4, 2);
    pci_ports::port(rid, 4, 2, Some(c & !retirer & 0xffff | ajouter));
    let c = cfg(rid, 4, 2);
    c != 0xffff && c & retirer == 0 && c & ajouter == ajouter
}
fn capacite(rid: u16, id: u8) -> Option<usize> {
    if cfg(rid, 4, 4) & 1 << 20 == 0 {
        return None;
    }
    let mut p = cfg(rid, 0x34, 1) as usize & 0xfc;
    for _ in 0..48 {
        if p < 0x40 {
            return None;
        }
        let c = cfg(rid, p, 2);
        if c as u8 == id {
            return Some(p);
        }
        p = (c >> 8) as usize & 0xfc;
    }
    None
}

/// Contrôleurs xHCI du bus 0. Rien n'est lu derrière un pont : cela fige
/// certains PC, et un contrôleur branché par Thunderbolt n'est pas admis.
pub(crate) fn chercher() -> Vec<u16> {
    let mut v = Vec::new();
    for rid in 0..256u16 {
        if rid & 7 != 0 && cfg(rid & !7, 0xc, 4) & 0x80_0000 == 0 || cfg(rid, 0, 2) == 0xffff {
            continue;
        }
        if cfg(rid, 8, 4) >> 8 == 0x0c0330 && cfg(rid, 0xc, 4) >> 16 & 0x7f == 0 && v.len() < MAX && v.try_reserve(1).is_ok() {
            v.push(rid);
        }
    }
    v
}

fn base_bar(rid: u16) -> Resultat<u64> {
    let bas = cfg(rid, 0x10, 4);
    let mut base = u64::from(bas & !0xf);
    match (bas & 1, bas >> 1 & 3) {
        (0, 0) => {}
        (0, 2) => base |= u64::from(cfg(rid, 0x14, 4)) << 32,
        _ => return Err(Erreur::Bar),
    }
    if base == 0 || base % 4096 != 0 { Err(Erreur::Bar) } else { Ok(base) }
}

fn r32(va: usize, o: u32) -> u32 {
    assert!(o < mediation::FENETRE && o % 4 == 0);
    // Sûreté : page Device projetée avant l'appel, accès aligné et borné.
    unsafe { core::ptr::read_volatile((va + o as usize) as *const u32) }
}
fn w32(va: usize, o: u32, v: u32) {
    assert!(o < mediation::FENETRE && o % 4 == 0);
    // Sûreté : idem. La valeur est admise par la médiation ou vient du noyau.
    unsafe { core::ptr::write_volatile((va + o as usize) as *mut u32, v) }
}
fn attendre(ms: u64, mut pret: impl FnMut() -> bool) -> bool {
    let debut = sched::ticks();
    let duree = (ms * u64::from(sched::HZ)).div_ceil(1000) + 1;
    while !pret() {
        if sched::ticks().wrapping_sub(debut) > duree {
            return false;
        }
        sched::sleep(1);
    }
    true
}

/// Arrête le contrôleur puis le remet à zéro : plus aucune adresse retenue.
fn eteindre(va: usize, op: u32) -> bool {
    w32(va, op, 0);
    if !attendre(100, || r32(va, op + 4) & 1 != 0) {
        return false;
    }
    w32(va, op, 2);
    // Certains contrôleurs Intel ne supportent aucune lecture dans la
    // milliseconde qui suit.
    sched::sleep(1);
    attendre(1000, || r32(va, op) & 2 == 0 && r32(va, op + 4) & 1 << 11 == 0) && r32(va, op) != u32::MAX
}

/// Prend un contrôleur au firmware et le laisse arrêté, vide de toute adresse,
/// dans un domaine VT-d qui ne contient encore aucune page.
pub(crate) fn prendre(i: usize, rid: u16) -> Resultat<()> {
    let mut bail = BAUX[i].lock();
    if bail.is_some() {
        return Err(Erreur::Arret);
    }
    let base = base_bar(rid)?;
    // Réservées ici : accorder une page n'alloue plus rien, contrôleur tenu.
    let (mut pages, mut vues) = (Vec::new(), Vec::new());
    pages.try_reserve_exact(fil::PAGES_MAX).map_err(|_| Erreur::Memoire)?;
    vues.try_reserve_exact(fil::PAGES_MAX).map_err(|_| Erreur::Memoire)?;
    let mut titre = permanente::prendre(rid).map_err(|_| Erreur::Protection)?;
    // Mémoire décodée, INTx masqué, bus coupé.
    let r = (|| {
        if !commande(rid, 4, 2 | 1 << 10) {
            return Err(Erreur::Bus);
        }
        let va = FENETRE + (i * PAGES_FENETRE * 4096) as u64;
        let mut projetees = 0;
        let mut projeter = |o: u32| {
            while projetees <= o as usize / 4096 {
                let n = projetees as u64 * 4096;
                memory::map_io(base.checked_add(n)?, va + n).ok()?;
                projetees += 1;
            }
            Some(())
        };
        let va = va as usize;
        let regs = Registres::lire(|o| projeter(o).map(|()| r32(va, o))).map_err(|_| Erreur::Profil)?;
        projeter(regs.etendue() - 4).ok_or(Erreur::Bar)?;
        if let Some(l) = regs.legacy {
            w32(va, l, r32(va, l) | 1 << 24);
            if !attendre(1000, || r32(va, l) & 1 << 16 == 0) {
                return Err(Erreur::Firmware);
            }
            // Plus aucune SMI, états en attente effacés.
            w32(va, l + 4, r32(va, l + 4) & !0xe011 | 0xe000_0000);
        }
        if !eteindre(va, regs.op()) {
            return Err(Erreur::Arret);
        }
        titre.ouvrir().map_err(|_| Erreur::Protection)?;
        if !commande(rid, 0, 4) {
            return Err(Erreur::Bus);
        }
        Ok((va, regs))
    })();
    let (va, regs) = match r {
        Ok(x) => x,
        Err(e) => {
            commande(rid, 4, 0);
            // Une fermeture non prouvée condamne la carte (Drop du titre).
            if titre.fermer().is_ok() {
                titre.rendre();
            }
            return Err(e);
        }
    };
    let msi = brancher(rid, &mut titre);
    log(format_args!("USB {rid:04x} pris : etendue={:x} interruption={}", regs.etendue(), msi.is_some()));
    *bail = Some(Bail { rid, titre, regs, va, pages, vues, msi, revoque: false, refus: None });
    Ok(())
}

/// Un seul message, remappé pour cette carte. Sans lui, le pilote scrute.
fn brancher(rid: u16, titre: &mut Titre) -> Option<Msi> {
    let p = capacite(rid, 5)?;
    // MSI-X coupé : seul le message routé ici peut partir.
    if let Some(x) = capacite(rid, 0x11) {
        let c = cfg(rid, x + 2, 2);
        pci_ports::port(rid, x + 2, 2, Some(c & 0x7fff));
    }
    let c = cfg(rid, p + 2, 2);
    pci_ports::port(rid, p + 2, 2, Some(c & !0x71));
    let m = titre.router(VECTEUR).ok()?;
    let large = c & 0x80 != 0;
    pci_ports::port(rid, p + 4, 4, Some(m.adresse));
    if large {
        pci_ports::port(rid, p + 8, 4, Some(0));
    }
    pci_ports::port(rid, p + if large { 12 } else { 8 }, 2, Some(m.donnee.into()));
    pci_ports::port(rid, p + 2, 2, Some(c & !0x70 | 1));
    if cfg(rid, p + 2, 2) & 0x71 != 1 || cfg(rid, p + 4, 4) != m.adresse {
        pci_ports::port(rid, p + 2, 2, Some(c & !0x71));
        let _ = titre.derouter();
        return None;
    }
    Some(Msi { position: p })
}

/// Remet le contrôleur à un processus. L'ancienne clé ne vaut plus rien.
pub(crate) fn remettre(i: usize, pid: u64, cle: u64) {
    ORDRES[i].store(0, Ordering::Relaxed);
    VIE[i].store(sched::ticks(), Ordering::Relaxed);
    CLES[i].store(cle, Ordering::Relaxed);
    TITULAIRES[i].store(pid, Ordering::Release);
}

pub(crate) fn titulaire(pid: u64, cle: u64) -> Option<usize> {
    (0..MAX).find(|&i| pid != 0 && cle != 0 && TITULAIRES[i].load(Ordering::Acquire) == pid && CLES[i].load(Ordering::Relaxed) == cle)
}

/// Retire le contrôleur. Au retour `Ok`, plus aucun accès de la carte n'est
/// possible ni en cours, et `Ok(vrai)` si VT-d n'a rien refusé. L'appelant
/// rend les pages une fois le processus disparu. Sur erreur, la carte est
/// condamnée et ses pages restent épinglées.
pub(crate) fn fermer(i: usize) -> Resultat<(bool, Vec<u64>)> {
    TITULAIRES[i].store(0, Ordering::Release);
    let Some(mut b) = BAUX[i].lock().take() else { return Err(Erreur::Arret) };
    let muet = eteindre(b.va, b.regs.op());
    let coupe = commande(b.rid, 4, 0);
    if let Some(m) = &b.msi {
        let c = cfg(b.rid, m.position + 2, 2);
        pci_ports::port(b.rid, m.position + 2, 2, Some(c & !1));
    }
    // Le domaine est retiré même si la carte ne répond plus.
    match b.titre.fermer() {
        Ok(saine) => {
            b.titre.rendre();
            log(format_args!("USB {:04x} rendu : arrete={muet} bus_coupe={coupe} pages={} sans_refus_vtd={saine}", b.rid, b.pages.len()));
            Ok((saine, b.pages))
        }
        Err(e) => {
            log(format_args!("USB {:04x} condamne : {e:?}, {} pages gardees", b.rid, b.pages.len()));
            Err(Erreur::Protection)
        }
    }
}

/// # Safety
/// Pages rendues par [`fermer`], et processus titulaire détruit.
pub(crate) unsafe fn liberer(pages: Vec<u64>) {
    // Sûreté : ni la carte ni un processus ne les atteint plus.
    pages.into_iter().for_each(|pa| unsafe { memory::release_dma(pa) });
}

/// Motif d'arrêt immédiat du pilote, s'il y en a un.
pub(crate) fn surveiller(i: usize) -> Option<&'static str> {
    if let Some(b) = BAUX[i].lock().as_mut() {
        if b.revoque {
            if let Some((o, v)) = b.refus.take() {
                log(format_args!("USB {:04x} refuse au pilote : position={o:x} valeur={v:x}", b.rid));
            }
            return Some("acces interdit");
        }
        if !b.titre.saine() {
            b.revoque = true;
            commande(b.rid, 4, 0);
            return Some("acces memoire interdit de la carte");
        }
    }
    (sched::ticks().wrapping_sub(VIE[i].load(Ordering::Relaxed)) > 5 * u64::from(sched::HZ)).then_some("pilote muet")
}

/// Un seul ordre en attente : le suivant est refusé jusqu'à sa prise.
pub(crate) fn ordonner(i: usize, ordre: u64) -> bool {
    ORDRES[i].compare_exchange(0, ordre, Ordering::AcqRel, Ordering::Relaxed).is_ok()
}

/// Page accordée de rang `n`, à projeter dans le processus par l'appelant.
pub(crate) fn accorder(i: usize, n: usize) -> Resultat<(u64, u64)> {
    avec(i, |b| {
        if n != b.pages.len() || n >= fil::PAGES_MAX {
            b.retirer(fil::PAGE, n as u64);
            return Err(Erreur::Argument);
        }
        let (pa, _) = memory::pin_dma().map_err(|_| Erreur::Memoire)?;
        // Inscrite avant d'être posée : rendue seulement après la fermeture.
        b.pages.push(pa);
        let vue = b.titre.poser(n, pa, 3).map_err(|_| Erreur::Protection)?;
        b.vues.push(vue);
        Ok((pa, vue))
    })
}
pub(crate) fn revoquer(i: usize) {
    if let Some(b) = BAUX[i].lock().as_mut() {
        b.revoque = true;
    }
}

impl Bail {
    /// Le bus est coupé sur-le-champ ; le superviseur fait le reste.
    fn retirer(&mut self, o: u32, v: u64) {
        self.revoque = true;
        self.refus.get_or_insert((o, v));
        commande(self.rid, 4, 0);
    }
}

fn avec<R>(i: usize, f: impl FnOnce(&mut Bail) -> Resultat<R>) -> Resultat<R> {
    let mut g = BAUX[i].lock();
    let b = g.as_mut().filter(|b| !b.revoque).ok_or(Erreur::Revoque)?;
    f(b)
}

fn lire(b: &mut Bail, o: u32) -> Result<u64, mediation::Refus> {
    let l = b.regs.lecture(o)?;
    let v = r32(b.va, o);
    Ok(u64::from(match l {
        Lecture::Directe => v,
        Lecture::Chainage => v & 0xff00,
    }))
}
fn ecrire32(b: &mut Bail, o: u32, v: u64) -> Result<u64, mediation::Refus> {
    let v = u32::try_from(v).map_err(|_| mediation::Refus::Valeur)?;
    let va = b.va;
    if b.regs.ecrire32(o, v, |a| r32(va, a))? == Ecriture::MiseEnRoute {
        w32(va, b.regs.imod(), IMOD);
    }
    w32(va, o, v);
    Ok(0)
}
fn ecrire64(b: &mut Bail, o: u32, v: u64) -> Result<u64, mediation::Refus> {
    let (va, vues) = (b.va, &b.vues);
    b.regs.ecrire64(o, v, &|page| vues.contains(&page), |a| r32(va, a))?;
    w32(va, o, v as u32);
    w32(va, o + 4, (v >> 32) as u32);
    Ok(0)
}

/// Demande du pilote titulaire, hors page. Interruptions ouvertes.
pub(crate) fn servir(i: usize, demande: u64, valeur: u64) -> Resultat<u64> {
    let (op, detail) = ((demande >> 32) as u32, demande as u32);
    VIE[i].store(sched::ticks(), Ordering::Relaxed);
    let acces = |f: fn(&mut Bail, u32, u64) -> Result<u64, mediation::Refus>| avec(i, |b| f(b, detail, valeur).map_err(|_| {
        b.retirer(detail, valeur);
        Erreur::Revoque
    }));
    match op {
        fil::LIRE => acces(|b, o, _| lire(b, o)),
        fil::ECRIRE32 => acces(ecrire32),
        fil::ECRIRE64 => acces(ecrire64),
        fil::PAUSE if valeur <= 1_000_000 => {
            pause(valeur);
            Ok(0)
        }
        fil::ATTENDRE if detail <= fil::ATTENTE_MAX_MS => {
            let vu = || INTERRUPTIONS.load(Ordering::Acquire) != valeur || ORDRES[i].load(Ordering::Acquire) != 0
                || TITULAIRES[i].load(Ordering::Acquire) == 0;
            if detail != 0 {
                attendre(detail.into(), vu);
            }
            Ok(INTERRUPTIONS.load(Ordering::Acquire))
        }
        fil::ORDRE => Ok(ORDRES[i].swap(0, Ordering::AcqRel)),
        fil::AVIS => {
            consigner(detail, valeur);
            Ok(0)
        }
        fil::RAPPORT if (1..256).contains(&detail) => {
            rapporter(i, detail as u8, valeur.to_le_bytes());
            Ok(0)
        }
        _ => {
            revoquer(i);
            Err(Erreur::Argument)
        }
    }
}

fn pause(us: u64) {
    static CYCLES_US: AtomicU64 = AtomicU64::new(0);
    let mut par_us = CYCLES_US.load(Ordering::Relaxed);
    if par_us == 0 {
        par_us = (timer::counter_hz() / 1_000_000).max(1);
        CYCLES_US.store(par_us, Ordering::Relaxed);
    }
    let debut = timer::counter();
    // L'essentiel d'une longue attente laisse le processeur aux autres.
    let tics = us * u64::from(sched::HZ) / 1_000_000;
    if tics > 1 {
        sched::sleep(tics);
    }
    while timer::counter().wrapping_sub(debut) < us * par_us {
        core::hint::spin_loop();
    }
}

/// Le pilote ne fournit que des nombres : les phrases sont celles du noyau.
fn consigner(detail: u32, v: u64) {
    static SECONDE: AtomicU64 = AtomicU64::new(0);
    static NOMBRE: AtomicU64 = AtomicU64::new(0);
    static TROP: AtomicBool = AtomicBool::new(false);
    let s = sched::ticks() / u64::from(sched::HZ);
    if SECONDE.swap(s, Ordering::Relaxed) != s {
        NOMBRE.store(0, Ordering::Relaxed);
        TROP.store(false, Ordering::Relaxed);
    }
    if NOMBRE.fetch_add(1, Ordering::Relaxed) >= AVIS_PAR_SECONDE.into() {
        if !TROP.swap(true, Ordering::Relaxed) {
            log(format_args!("USB pilote trop bavard, avis ignores"));
        }
        return;
    }
    let (slot, port) = (detail >> 8 & 0xff, detail >> 16 & 0xff);
    match detail as u8 {
        fil::A_PRET => log(format_args!("USB pret ports={port} version={v:x}")),
        fil::A_ARRIVEE => log(format_args!("USB arrivee slot={slot} port={port} fonction={} classe={:06x}",
            match v >> 24 { 1 => "hub", 2 => "clavier", _ => "autre" }, v & 0xff_ffff)),
        fil::A_DEMANDE => log(format_args!("USB clavier bloque slot={slot} port={port} : a accepter")),
        fil::A_CODE => afficher_code(slot, v),
        fil::A_EPREUVE => log(format_args!("USB code slot={slot} {}", match v { 0 => "a recommencer", 1 => "juste", _ => "refuse" })),
        fil::A_REFUS => log(format_args!("USB refuse port={port} classe={:06x}", v & 0xff_ffff)),
        fil::A_ECHEC => log(format_args!("USB echec port={port}")),
        fil::A_DEPART => log(format_args!("USB depart slot={slot}")),
        fil::A_VERROU => log(format_args!("USB verrou={v}")),
        fil::A_ACCORD => log(format_args!("USB accord={v}")),
        fil::A_BILAN => log(format_args!("USB bilan hors_anneau={} orphelins={} inconnus={} perdus={}", v & 0xffff, v >> 16 & 0xffff, v >> 32 & 0xffff, v >> 48)),
        n => log(format_args!("USB avis inconnu {n}")),
    }
}

/// Lot 3 : le banc est seul destinataire, sur le port série. Le lot 4 le remet
/// à l'écran et à la session. Hors banc, ni code ni touche n'est écrit.
fn afficher_code(slot: u32, code: u64) {
    log(format_args!("USB code slot={slot} chiffres={:06}", code % 1_000_000));
}
fn rapporter(_i: usize, slot: u8, r: [u8; 8]) {
    log(format_args!("USB rapport slot={slot} touches={:02x}{:02x}{:02x} modif={:02x}", r[2], r[3], r[4], r[0]));
}
