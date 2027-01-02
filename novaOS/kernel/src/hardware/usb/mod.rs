// SPDX-License-Identifier: MIT
//! Contrôleurs xHCI prêtés à un pilote sans privilège.
//!
//! Le noyau garde tout ce qui engage la machine : configuration PCI, reprise
//! au firmware, projection de la BAR, domaine VT-d, interruption et arrêt. Le
//! pilote n'a que le portail : chaque accès y est jugé par [`mediation`], et
//! le premier refus lui retire le contrôleur.
extern crate alloc;

mod admission;
pub(crate) mod cle;
mod journal;
pub(crate) mod clavier;
pub(crate) mod comptes;
pub(crate) mod fichiers;
mod mediation;
#[allow(dead_code)]
#[path = "../../../../user/usb/fil.rs"]
pub(crate) mod fil;

use super::{garde_dma::permanente::{self, Titre}, pci_ports};
use crate::{hal::{log, timer}, memory, sched::{self, sync::Mutex}};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub(crate) use admission::Message;
pub(crate) use journal::{ajouter as journaliser, disque as disque_de_demarrage, noter_disque};
use admission::{Admission, Tirage};
use mediation::{Ecriture, Lecture, Registres};

/// Contrôleurs pris en charge à la fois.
pub(crate) const MAX: usize = admission::CONTROLEURS;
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
static ADMISSION: Mutex<Admission> = Mutex::new(Admission::neuve());

/// Consigne un fait. La clé d'essai le montre aussi à l'écran.
pub(crate) fn noter(args: core::fmt::Arguments<'_>) {
    log(args);
    #[cfg(feature = "etapes-ecran")]
    crate::etapes::fait_usb(args);
}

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

/// Anciennes puces Intel à deux contrôleurs : les ports partagés passent de
/// l'EHCI, que NovaOS ne sert pas, au xHCI. Seuls les ports que la puce déclare
/// commutables le sont (registres XUSB2PR et USB3_PSSEN du PCH).
fn router_ports(rid: u16) {
    const INTEL: u32 = 0x8086;
    let ehci = |r: u16| (r & 7 == 0 || cfg(r & !7, 0xc, 4) & 0x80_0000 != 0) && cfg(r, 0, 2) == INTEL && cfg(r, 8, 4) >> 8 == 0x0c0320;
    if cfg(rid, 0, 2) != INTEL || !(0..256).any(ehci) {
        return;
    }
    for (masque, choix) in [(0xdc, 0xd8), (0xd4, 0xd0)] {
        let m = cfg(rid, masque, 4);
        pci_ports::port(rid, choix, 4, Some(m));
        noter(format_args!("USB {rid:04x} ports partages {m:x} -> {:x}", cfg(rid, choix, 4)));
    }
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
        router_ports(rid);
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
    noter(format_args!("USB {rid:04x} pris : etendue={:x} interruption={}", regs.etendue(), msi.is_some()));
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
            noter(format_args!("USB {:04x} rendu : arrete={muet} bus_coupe={coupe} pages={} sans_refus_vtd={saine}", b.rid, b.pages.len()));
            Ok((saine, b.pages))
        }
        Err(e) => {
            noter(format_args!("USB {:04x} condamne : {e:?}, {} pages gardees", b.rid, b.pages.len()));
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
                noter(format_args!("USB {:04x} refuse au pilote : position={o:x} valeur={v:x}", b.rid));
            }
            return Some("acces interdit");
        }
        if !b.titre.saine() {
            b.revoque = true;
            commande(b.rid, 4, 0);
            return Some("acces memoire interdit de la carte");
        }
    }
    if ADMISSION.lock().sourd(i) {
        return Some("pilote sourd aux ordres");
    }
    (sched::ticks().wrapping_sub(VIE[i].load(Ordering::Relaxed)) > 5 * u64::from(sched::HZ)).then_some("pilote muet")
}

pub(crate) fn ordonner(i: usize, ordre: u64) {
    ADMISSION.lock().ordonner(i, ordre);
}

/// Seul passage vers l'admission. Le code naît ici, pour l'écran seulement.
fn admettre<R>(f: impl FnOnce(&mut Admission, Tirage) -> R) -> R {
    let mut a = ADMISSION.lock();
    let _avant = a.message();
    let r = f(&mut a, &mut || {
        let mut n = crate::alea::u64() % 1_000_000;
        core::array::from_fn(|_| {
            let c = (n % 10) as u8;
            n /= 10;
            c
        })
    });
    // Le banc lit le code sur le port série. Le noyau livré ne l'y écrit pas.
    #[cfg(feature = "pile-usb-hostile")]
    if a.message() != _avant {
        noter(format_args!("USB message={:?}", a.message()));
    }
    r
}
/// À appeler souvent : les délais de l'admission en dépendent.
pub(crate) fn heure() {
    let ms = sched::ticks() * 1000 / u64::from(sched::HZ);
    admettre(|a, t| a.heure(ms, t));
}
pub(crate) fn interne() {
    admettre(|a, t| a.interne(t));
}
pub(crate) fn repondre(oui: bool) -> bool {
    admettre(|a, t| a.repondre(oui, t))
}
/// Sans l'identité du disque de démarrage, aucune clé ne s'ouvre sans accord.
pub(crate) fn connaitre_demarrage() {
    if disque_de_demarrage() != [0; 16] {
        admettre(|a, _| a.connaitre_demarrage());
    }
}
/// Session verrouillée ou non : plus aucun nouvel appareil.
pub(crate) fn verrouiller(oui: bool) {
    admettre(|a, t| a.verrouiller(oui, t));
}
/// Ports bloqués par un administrateur, ou rendus.
pub(crate) fn bloquer(oui: bool) {
    admettre(|a, t| a.bloquer(oui, t));
}
pub(crate) fn verrouillee() -> bool {
    ADMISSION.lock().verrouillee()
}
pub(crate) fn oublier(i: usize) {
    cle::partir(i, 0);
    admettre(|a, t| a.oublier(i, t));
}
pub(crate) fn en_panne() {
    admettre(|a, _| a.dire(Message::Panne));
}
pub(crate) fn frappe() -> Option<(u8, u8)> {
    ADMISSION.lock().frappe()
}
pub(crate) fn message() -> Message {
    ADMISSION.lock().message()
}
/// Phrase de la ligne réservée à l'USB. Le pilote n'y écrit jamais.
pub(crate) fn phrase(m: Message) -> alloc::string::String {
    use alloc::{format, string::String};
    let code = |c: [u8; 6]| c.map(|c| char::from(b'0' + c)).iter().collect::<String>();
    match m {
        Message::Rien => String::new(),
        Message::Code(c, faux, n) => format!("{} Tape sur le clavier USB : {} ({n}/6 reçus)",
            if faux { "Code faux." } else { "Clavier USB bloqué." }, code(c)),
        Message::Question(p, ancien) => format!("Clavier USB bloqué, port {p}, {}. Ctrl+O : accepter. Ctrl+N : refuser.",
            if ancien { "présent au démarrage" } else { "vient d'être branché" }),
        Message::Pause => "Trop de codes faux. Un nouveau code va s'afficher.".into(),
        Message::Pret => "USB prêt.".into(),
        Message::Accepte => "Clavier USB accepté.".into(),
        Message::Refuse => "Clavier USB refusé.".into(),
        Message::SupportBloque(p) => format!("Clé USB bloquée, port {p}. Tape sur le clavier du PC pour décider."),
        Message::QuestionSupport(p, ancien) => format!("Clé USB port {p}, {}. Ctrl+O : l'utiliser. Ctrl+N : refuser.",
            if ancien { "présente au démarrage" } else { "vient d'être branchée" }),
        Message::SupportRefuse => "Clé USB refusée.".into(),
        Message::NonReconnu(m) => format!("Clé USB non ouverte : {}. Rebranche-la, puis Ctrl+O.", journal::motif(m)),
        Message::Ecriture => "Travail sur la clé USB. Ne la retire pas.".into(),
        Message::Comptes => "Clé des comptes ouverte. Ctrl+O : y écrire aussi le journal.".into(),
        Message::JournalGarde(n, true) => format!("Journal écrit et relu dans BOOT{n:04}. La clé des comptes reste ouverte."),
        Message::JournalGarde(n, false) => format!("Journal relu dans BOOT{n:04}, sans confirmation d'écriture. La clé des comptes reste ouverte."),
        Message::ComptesPartis => "Clé des comptes fermée : ni les comptes ni les fichiers ne changent plus. Rebranche-la, puis Ctrl+O.".into(),
        Message::Journal(n, true) => format!("Journal écrit et relu dans BOOT{n:04}. La clé peut être retirée."),
        Message::Journal(n, false) => format!("Journal relu dans BOOT{n:04}, mais la clé ne confirme pas ses écritures."),
        Message::JournalRefuse(m) => format!("Journal non écrit : {}.", journal::motif(m)),
        Message::Verrouille => "Nouveaux appareils USB interdits. Windows+L : autoriser.".into(),
        Message::Deverrouille => "Nouveaux appareils USB examinés à nouveau.".into(),
        Message::Bloques => "Ports USB bloqués par un administrateur.".into(),
        Message::Debloques => "Ports USB débloqués. Rebranche un appareil pour t'en servir.".into(),
        Message::Ecarte => "Appareil USB refusé : ports bloqués par un administrateur.".into(),
        Message::Appareil(c) => format!("Appareil USB refusé (classe {c:02x})."),
        Message::Cle => "Clé de sécurité prête.".into(),
        Message::ClePartie => "Clé de sécurité retirée.".into(),
        Message::CleMuette => "Clé de sécurité muette : débranche-la, puis rebranche-la.".into(),
        Message::Panne => "USB arrêté après plusieurs pannes.".into(),
    }
}

/// Le journal pendant un dépôt accordé. Pour écrire les comptes, l'identité du disque seule.
fn journal_permis(i: usize, rang: usize) -> bool {
    let a = ADMISSION.lock();
    a.depose(i) || matches!(rang, fil::J_DISQUE | fil::J_DISQUE_2) && (a.ouvre(i) || a.examine(i) || a.comptes().is_some_and(|(de, _)| de == i))
}
/// Sans garder l'admission : [`comptes`] la prend après son propre verrou.
fn ouvre(i: usize) -> bool {
    ADMISSION.lock().ouvre(i)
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
            let vu = || INTERRUPTIONS.load(Ordering::Acquire) != valeur || ADMISSION.lock().en_attente(i)
                || TITULAIRES[i].load(Ordering::Acquire) == 0;
            if detail != 0 {
                attendre(detail.into(), vu);
            }
            Ok(INTERRUPTIONS.load(Ordering::Acquire))
        }
        fil::ORDRE => Ok(ADMISSION.lock().ordre(i)),
        fil::AVIS => {
            if !apprendre(i, detail as u8, (detail >> 8) as u8, (detail >> 16) as u8, valeur) {
                revoquer(i);
                return Err(Erreur::Argument);
            }
            consigner(detail, valeur);
            Ok(0)
        }
        // Lu mot à mot : aucune adresse du pilote n'entre dans le noyau.
        fil::JOURNAL if journal_permis(i, detail as usize) => journal::lire(detail as usize).ok_or(Erreur::Argument),
        fil::COMPTES_POSER if ouvre(i) && comptes::poser(i, detail as usize, valeur) => Ok(0),
        fil::COMPTES_LIRE => comptes::lire(i, detail as usize).ok_or(Erreur::Argument),
        fil::CLE_LIRE => cle::lire(i, detail as usize).ok_or(Erreur::Argument),
        fil::CLE_POSER if cle::poser(i, detail as usize, valeur) => Ok(0),
        fil::FICHIERS_LIRE => fichiers::lire(i, detail as usize).ok_or(Erreur::Argument),
        fil::FICHIERS_POSER if fichiers::poser(i, detail as usize, valeur) => Ok(0),
        fil::HEURE => Ok(sched::ticks() * 1000 / u64::from(sched::HZ)),
        fil::RAPPORT if (1..256).contains(&detail) => {
            // Ni la touche ni le code : seulement que ce clavier est bien lu.
            if admettre(|a, t| a.rapport(i, detail as u8, valeur.to_le_bytes(), t)) {
                noter(format_args!("USB premiere lecture slot={detail}"));
            }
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

/// Faits qui changent l'admission. Faux : le pilote dit une chose impossible.
fn apprendre(i: usize, nature: u8, slot: u8, port: u8, v: u64) -> bool {
    match nature {
        fil::A_DEMANDE => admettre(|a, t| a.demander(i, slot, port, v, t)),
        fil::A_DEMANDE_SUPPORT => admettre(|a, t| a.demander_support(i, slot, port, v, t)),
        fil::A_JOURNAL => {
            let issue = match (v as u8, v >> 8 & 1 != 0, (v >> 16) as u8) {
                (n @ 1..=8, durable, 0) => Ok((n, durable)),
                (_, _, m) => Err(m),
            };
            admettre(|a, t| a.conclure(i, slot, issue, t));
            true
        }
        fil::A_RECONNU => admettre(|a, t| a.reconnaitre(i, slot, t)),
        fil::A_COMPTES => comptes::remettre(i, slot),
        fil::A_COMPTES_ECRITS => {
            comptes::ecrits(i, slot, v as u8 == 1 && v >> 16 == 0);
            true
        }
        fil::A_FICHIERS => fichiers::annoncer(i, slot, v),
        fil::A_FICHIERS_FAITS => {
            fichiers::faits(i, slot, v as u8 == 1 && v >> 16 == 0);
            true
        }
        fil::A_CLE => cle::arriver(i, slot),
        fil::A_CLE_FAITE => cle::faite(i, slot, v),
        fil::A_DEPART => {
            cle::partir(i, slot);
            admettre(|a, t| a.partir(i, slot, t));
            true
        }
        fil::A_PRET => {
            admettre(|a, _| a.pret(i));
            true
        }
        fil::A_REFUS => {
            admettre(|a, _| a.dire(Message::Appareil((v >> 16) as u8)));
            true
        }
        _ => true,
    }
}

/// Le pilote ne fournit que des nombres : les phrases sont celles du noyau.
fn consigner(detail: u32, v: u64) {
    if detail as u8 == fil::A_FICHIERS_FAITS && v >> 16 == 0 {
        // Une demande servie : trop fréquent pour le journal.
        return;
    }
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
            noter(format_args!("USB pilote trop bavard, avis ignores"));
        }
        return;
    }
    let (slot, port) = (detail >> 8 & 0xff, detail >> 16 & 0xff);
    match detail as u8 {
        fil::A_PRET => noter(format_args!("USB pret ports={port} version={v:x}")),
        fil::A_ARRIVEE => noter(format_args!("USB arrivee slot={slot} port={port} fonction={} classe={:06x}",
            match v >> 24 { 1 => "hub", 2 => "clavier", 3 => "support", 4 => "support-uas", 5 => "cle-de-securite", _ => "autre" }, v & 0xff_ffff)),
        fil::A_DEMANDE => noter(format_args!("USB clavier bloque slot={slot} port={port} : a accepter")),
        fil::A_DEMANDE_SUPPORT => noter(format_args!("USB support bloque slot={slot} port={port} : a accepter")),
        fil::A_JOURNAL => noter(format_args!("USB journal slot={slot} emplacement={} vidage={} motif={}", v & 0xff, v >> 8 & 1, v >> 16 & 0xff)),
        fil::A_SUPPORT => noter(format_args!("USB support ouvert slot={slot} blocs={v}")),
        fil::A_RECONNU => noter(format_args!("USB cle de demarrage reconnue slot={slot}")),
        fil::A_COMPTES => noter(format_args!("USB comptes remis slot={slot}")),
        fil::A_COMPTES_ECRITS => noter(format_args!("USB comptes ecrits={} vidage={} motif={}", v & 1, v >> 8 & 1, v >> 16 & 0xff)),
        fil::A_FICHIERS => noter(format_args!("USB fichiers slot={slot} pages={v}")),
        fil::A_FICHIERS_FAITS => noter(format_args!("USB fichiers perdus slot={slot} motif={}", v >> 16 & 0xff)),
        fil::A_CLE => noter(format_args!("USB cle de securite prete slot={slot} port={port}")),
        // Échec : motif du pilote, et le code que la clé a donné si elle a refusé.
        fil::A_CLE_FAITE if v >> 32 != 0 => noter(format_args!("USB cle de securite echange manque motif={} code={:02x}", v >> 32, v as u8)),
        fil::A_CLE_FAITE => noter(format_args!("USB cle de securite echange octets={} motif=0", v as u32)),
        fil::A_REFUS => noter(format_args!("USB refuse port={port} classe={:06x}", v & 0xff_ffff)),
        fil::A_ECHEC => noter(format_args!("USB echec port={port} cause={v:x}")),
        fil::A_DEPART => noter(format_args!("USB depart slot={slot}")),
        fil::A_VERROU => noter(format_args!("USB verrou={v}")),
        fil::A_ACCORD => noter(format_args!("USB accord slot={slot} suivi={v}")),
        fil::A_FAUTE => noter(format_args!("USB pilote abandonne cause={v:x}")),
        fil::A_INCIDENT => noter(format_args!("USB lecture manquee slot={slot} cause={v:x}")),
        fil::A_IDENTITE => noter(format_args!("USB clavier annonce port={port} modele={:04x}:{:04x}", v >> 16 & 0xffff, v & 0xffff)),
        fil::A_BILAN => noter(format_args!("USB bilan hors_anneau={} orphelins={} inconnus={} perdus={}", v & 0xffff, v >> 16 & 0xffff, v >> 32 & 0xffff, v >> 48)),
        n => noter(format_args!("USB avis inconnu {n}")),
    }
}
