//! Relais de la protection DMA au démarrage (lot L2, admission I219).
//!
//! Le chargeur a armé les régions protégées (PMR) de toutes les unités VT-d
//! juste avant ExitBootServices. Le BSP installe ici une racine NovaOS vide
//! par unité, puis rend les PMR. Seul l'affichage reçoit sa plage réservée.
//! Appelé une fois, avant le lancement des autres processeurs et avant la
//! restitution des pages du chargeur.
extern crate alloc;
use super::{
    acpi,
    block::io::{Frame, Region, barrier, wait},
    pci_ports,
};
use crate::{boot, hal::log, memory};
use alloc::vec::Vec;
use core::{cell::UnsafeCell, sync::atomic::{AtomicBool, Ordering}};
#[cfg(garde_irq)]
use novaos_vtd_multi::irq_carte::{self, Memoire};
use novaos_vtd_multi::garde_pmr::{
    self as regles, Attendu, Cadres, Etape, Plage, Registres, UNITES_MAX,
};

pub(crate) use novaos_vtd_multi::garde_pmr::Refus;

/// Emplacements réservés de la fenêtre E/S du noyau (un par unité).
const SLOT: usize = 3072;
const TAILLE_UNITE: usize = 136;
const ENTETE: usize = 96;
const RAPPORT: usize = ENTETE + UNITES_MAX * TAILLE_UNITE;

#[cfg(garde_permanente)]
pub(crate) mod permanente;

struct Installee {
    #[cfg(feature = "admission-i219")]
    base: u64,
    #[cfg(garde_irq)]
    irq: Option<irq_carte::Unite>,
    regs: Region,
    racine: u64,
}
/// Donnée du BSP, utilisable avant l'ordonnanceur. Un accès concurrent ou
/// récursif arrête le noyau au lieu d'attendre.
pub(super) struct Reserve<T>(AtomicBool, UnsafeCell<T>);
// Sûreté : `avec` impose un accès exclusif, interruptions masquées.
unsafe impl<T: Send> Sync for Reserve<T> {}
impl<T> Reserve<T> {
    pub(super) const fn new(v: T) -> Self {
        Self(AtomicBool::new(false), UnsafeCell::new(v))
    }
    pub(super) fn avec<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let _irq = crate::hal::interrupts::Guard::new();
        assert!(!self.0.swap(true, Ordering::Acquire), "garde DMA déjà en cours d'usage");
        // Sûreté : exclusivité vérifiée ci-dessus, référence limitée à l'appel.
        let r = f(unsafe { &mut *self.1.get() });
        self.0.store(false, Ordering::Release);
        r
    }
}
static INSTALLEES: Reserve<Vec<Installee>> = Reserve::new(Vec::new());

struct Unites<'a>(&'a [Region]);
impl Registres for Unites<'_> {
    fn lire32(&mut self, u: usize, o: usize) -> u32 {
        self.0[u].r32(o)
    }
    fn lire64(&mut self, u: usize, o: usize) -> u64 {
        self.0[u].r64(o)
    }
    fn ecrire32(&mut self, u: usize, o: usize, v: u32) {
        barrier();
        self.0[u].w32(o, v);
    }
    fn ecrire64(&mut self, u: usize, o: usize, v: u64) {
        barrier();
        self.0[u].w64(o, v);
    }
    fn attendre(&mut self, mut pret: impl FnMut(&mut Self) -> bool) -> bool {
        wait(|| pret(self)).is_ok()
    }
    #[cfg(pose_ecran)]
    fn etape(&mut self, u: usize, quoi: &'static str) {
        crate::pas_a_pas::pose(false, format_args!("VT-d {u} {quoi}"));
        // Après la pause : l'opération commence vraiment ici.
        permanente::refus::moment_pose(u, quoi);
    }
}

/// Cadres DMA épinglés pour toujours : ils portent la racine active.
struct Tables(Vec<Frame>);
fn vider_cadre(f: &Frame) {
    // Sûreté : lignes d'un cadre privé, projeté pour toujours. Les barrières
    // ordonnent les vidages après les écritures et avant toute commande VT-d.
    unsafe {
        core::arch::x86_64::_mm_mfence();
        for o in (0..4096).step_by(64) {
            core::arch::x86_64::_mm_clflush((f.mem.base() + o) as *const u8);
        }
        core::arch::x86_64::_mm_mfence();
    }
}
impl Tables {
    fn cadre(&self, pa: u64) -> Frame {
        *self.0.iter().find(|f| f.pa == pa).expect("table étrangère")
    }
    /// Les unités du Dynabook ne sondent pas les caches (ECAP.C nul).
    fn vider(&self) {
        self.0.iter().for_each(vider_cadre);
    }
}
impl Cadres for Tables {
    fn nouveau(&mut self) -> Option<u64> {
        self.0.try_reserve(1).ok()?;
        let f = Frame::allocate().ok()?;
        for o in (0..4096).step_by(8) {
            f.mem.w64(o, 0);
        }
        // En mémoire avant d'être reliée : une unité qui ne sonde pas les caches
        // y lirait sinon l'ancien contenu du cadre comme une table.
        vider_cadre(&f);
        self.0.push(f);
        Some(f.pa)
    }
    fn lire(&self, cadre: u64, mot: usize) -> u64 {
        self.cadre(cadre).mem.r64(mot * 8)
    }
    fn ecrire(&mut self, cadre: u64, mot: usize, v: u64) {
        self.cadre(cadre).mem.w64(mot * 8, v)
    }
}

#[cfg(feature = "garde-dma-pmr")]
fn dmar() -> Result<regles::Table, Refus> {
    dmar_par(regles::lire_dmar)
}
fn dmar_par(lire: fn(&[u8]) -> Result<regles::Table, Refus>) -> Result<regles::Table, Refus> {
    let rsdp = boot::rsdp_physical().ok_or(Refus::Table)?;
    let mut table = Err(Refus::Table);
    acpi::discover_with(rsdp, memory::firmware::copy_acpi, |signature, octets| {
        if &signature == b"DMAR" {
            table = lire(octets);
        }
        Ok(())
    })
    .map_err(|_| Refus::Table)?;
    table
}

/// Toute mémoire que le noyau ou le firmware d'exécution utilise.
fn memoire_vive() -> Result<Vec<Plage>, Refus> {
    use limine::memory_map::EntryType;
    let mut v: Vec<Plage> = Vec::new();
    for e in boot::memory().map_err(|_| Refus::Table)?.entries {
        if e.length == 0
            || matches!(
                e.entry_type,
                EntryType::RESERVED | EntryType::BAD_MEMORY | EntryType::FRAMEBUFFER
            )
        {
            continue;
        }
        v.try_reserve(1).map_err(|_| Refus::Memoire)?;
        v.push(Plage {
            debut: e.base,
            fin: e.base.checked_add(e.length).ok_or(Refus::Table)?,
        });
    }
    Ok(v)
}

fn ouvrir_ecrans(
    table: &regles::Table, regs: &[Region], attendus: &mut [Attendu], tables: &mut Tables, ram: &[Plage],
) -> Result<Vec<u16>, Etape> {
    // Sans sa plage réservée, l'affichage intégré perdrait l'image. Aucune
    // autre réservation n'est honorée : ses accès seront refusés et comptés.
    let mut ecrans = Vec::new();
    for (i, r) in table.reservations.iter().enumerate() {
        if table.reservations[..i].iter().any(|p| p.rid == r.rid) {
            continue;
        }
        let ici = |refus| Etape { unite: r.unite, refus };
        // Seul l'écran intégré est sur le bus zéro. Aucun autre bus n'est lu.
        let classe = if r.rid >> 8 == 0 { pci_ports::port(r.rid, 8, 4, None) >> 24 } else { 0xff };
        let affichage = classe == 3;
        log(format_args!(
            "GARDE DMA reservation rid={:x} classe={classe:x} {:x}-{:x} {}",
            r.rid, r.plage.debut, r.plage.fin, if affichage { "ouverte" } else { "refusee" }
        ));
        if !affichage {
            continue;
        }
        let propre = table.propre(r.rid);
        let mut plages = Vec::new();
        for p in table.reservations.iter().filter(|p| p.rid == r.rid) {
            plages.try_reserve(1).map_err(|_| ici(Refus::Memoire))?;
            plages.push(p.plage);
            if let Some(u) = propre {
                attendus[u].plafond = attendus[u].plafond.min(p.plage.debut);
            }
        }
        regles::ouvrir(
            tables, attendus[r.unite].racine, regs[r.unite].r64(regles::CAP), r.rid, &plages, ram,
        )
        .map_err(ici)?;
        ecrans.push(r.rid);
    }
    Ok(ecrans)
}

#[cfg(feature = "garde-dma-pmr")]
fn preparer(rapport: &[u8; RAPPORT]) -> Result<(Vec<Region>, Vec<Attendu>, Vec<Plage>, Tables), Etape> {
    let general = |refus| Etape { unite: UNITES_MAX, refus };
    let d32 = |o: usize| u32::from_le_bytes(rapport[o..o + 4].try_into().unwrap());
    let d64 = |o: usize| u64::from_le_bytes(rapport[o..o + 8].try_into().unwrap());
    let table = dmar().map_err(general)?;
    let ram = memoire_vive().map_err(general)?;
    let n = table.unites.len();
    if &rapport[..8] != b"NVPMR002" || d32(8) as usize != RAPPORT || d32(12) as usize != n || d32(24) != 2 {
        return Err(general(Refus::Table));
    }
    // Les modes affaiblis (1 et 2) servent au seul relevé, sans aucune prise.
    // Sur le PC, seul l'ordre validé (3) permet de prendre la carte.
    let mode = d64(48);
    let lecture = cfg!(all(feature = "releve-i219", not(feature = "prise-i219")));
    if mode > 3 || (matches!(mode, 1 | 2) && !lecture) || (cfg!(feature = "prise-i219") && mode != 3) {
        return Err(general(Refus::Protection));
    }
    log(format_args!("GARDE DMA mode={mode}"));
    // Une protection tombée pendant ExitBootServices a laissé une fenêtre :
    // la mémoire n'est plus digne de confiance, même réarmée.
    if d32(16) != 0 {
        return Err(general(Refus::Protection));
    }
    let mut regs = Vec::new();
    let mut attendus = Vec::new();
    let mut tables = Tables(Vec::new());
    regs.try_reserve(n).map_err(|_| general(Refus::Memoire))?;
    attendus.try_reserve(n).map_err(|_| general(Refus::Memoire))?;
    for (unite, &(base, _)) in table.unites.iter().enumerate() {
        let ici = |refus| Etape { unite, refus };
        let o = ENTETE + unite * TAILLE_UNITE;
        if d64(o) != base {
            return Err(ici(Refus::Table));
        }
        let r = Region::map(base, SLOT + unite, 4096).map_err(|_| ici(Refus::Memoire))?;
        log(format_args!(
            "GARDE DMA unite={unite} base={base:x} ver={:x} cap={:x} ecap={:x} gsts={:x}/{:x}/{:x} pmen={:x}/{:x} plm={:x}-{:x} phm={:x}-{:x}",
            r.r32(regles::VER), r.r64(regles::CAP), r.r64(regles::ECAP),
            d32(o + 40), d32(o + 44), r.r32(regles::GSTS), d32(o + 48), r.r32(regles::PMEN),
            r.r32(regles::PLMBASE), r.r32(regles::PLMLIMIT), r.r64(regles::PHMBASE), r.r64(regles::PHMLIMIT)
        ));
        let racine = tables.nouveau().ok_or(ici(Refus::Memoire))?;
        regs.push(r);
        let drapeaux = d32(o + 108);
        let exempte = drapeaux & 2 != 0;
        if exempte != (matches!(mode, 1 | 2) && drapeaux & 1 != 0) || (exempte && table.unites[unite].1) {
            return Err(ici(Refus::Table));
        }
        attendus.push(Attendu { masque_bas: d32(o + 52), masque_haut: d64(o + 56), racine, plafond: u64::MAX, exempte, libre: false });
    }
    ouvrir_ecrans(&table, &regs, &mut attendus, &mut tables, &ram)?;
    tables.vider();
    Ok((regs, attendus, ram, tables))
}

#[cfg(feature = "garde-dma-pmr")]
fn relayer() -> Result<usize, Etape> {
    #[cfg(feature = "admission-i219")]
    let bases = dmar().map_err(|refus| Etape { unite: UNITES_MAX, refus })?.unites;
    let mut rapport = [0u8; RAPPORT];
    let absent = Etape { unite: UNITES_MAX, refus: Refus::Protection };
    if !boot::remise_garde(&mut rapport) {
        return Err(absent);
    }
    let (regs, attendus, ram, tables) = preparer(&rapport)?;
    // Désormais référencés par le matériel : jamais rendus, même sur échec.
    #[cfg(feature = "trame-i219")]
    TABLES_DMA.avec(|t| *t = tables);
    #[cfg(not(feature = "trame-i219"))]
    core::mem::forget(tables);
    regles::relayer(&mut Unites(&regs), &attendus, &ram)?;
    INSTALLEES.avec(|installees| {
        for (_unite, (regs, a)) in regs.into_iter().zip(attendus).enumerate() {
            installees.push(Installee {
                #[cfg(feature = "admission-i219")]
                base: bases[_unite].0,
                #[cfg(feature = "admission-i219")]
                irq: None,
                regs,
                racine: a.racine,
            });
        }
        Ok(installees.len())
    })
}

/// Registres des unités tenues par la garde.
#[cfg(feature = "admission-i219")]
pub(crate) fn bases() -> Vec<u64> {
    INSTALLEES.avec(|v| v.iter().map(|i| i.base).collect())
}

/// Tables d'interruptions et files, épinglées jusqu'à l'arrêt.
#[cfg(garde_irq)]
static TABLES_IRQ: Reserve<Tables> = Reserve::new(Tables(Vec::new()));
#[cfg(garde_irq)]
impl Memoire for Tables {
    fn vider(&self) {
        Tables::vider(self);
    }
}

/// Rejette toute interruption par message, sur toutes les unités.
#[cfg(garde_irq)]
fn fermer_interruptions(x2: bool) -> Result<(), Etape> {
    INSTALLEES.avec(|v| {
        if v.is_empty() || v.iter().any(|i| i.irq.is_some()) {
            return Err(Etape { unite: UNITES_MAX, refus: Refus::Protection });
        }
        let regs: Vec<Region> = v.iter().map(|i| i.regs).collect();
        let racines: Vec<u64> = v.iter().map(|i| i.racine).collect();
        let mut faites = Vec::new();
        let r = TABLES_IRQ.avec(|t| irq_carte::fermer(&mut Unites(&regs), t, &racines, x2, |x| faites.push(x)));
        for (i, x) in v.iter_mut().zip(faites) {
            i.irq = Some(x);
        }
        r
    })
}

/// Motif du filtrage absent, pour l'écran final.
#[cfg(feature = "releve-i219")]
static MOTIF: Reserve<Option<alloc::string::String>> = Reserve::new(None);

/// État vivant de chaque unité et premier accès refusé. Lectures seulement :
/// aucune faute n'est acquittée.
#[cfg(feature = "releve-i219")]
pub(crate) fn releve(mut ligne: impl FnMut(&str)) {
    if let Some(m) = MOTIF.avec(Option::take) {
        ligne(&m);
    }
    let mut rapport = [0u8; RAPPORT];
    if boot::remise_garde(&mut rapport) {
        ligne(match rapport[48] {
            0 => "Essai : protection complete avant NovaOS",
            1 => "Essai : ecran sans protection avant NovaOS",
            2 => "Essai secours : ecran exempte, armement apres le firmware",
            _ => "Essai correction : cartes coupees puis protegees a la sortie",
        });
        let n = |o: usize| u16::from_le_bytes([rapport[o], rapport[o + 1]]);
        ligne(&alloc::format!("Cartes : {} coupees, {} restees actives, {} ponts sur {}", n(56), n(58), n(60), n(62)));
        let t = |i: usize| u64::from_le_bytes(rapport[64 + 8 * i..][..8].try_into().unwrap());
        let us = |a: usize, b: usize| t(b).wrapping_sub(t(a)) / (crate::hal::timer::counter_hz() / 1_000_000).max(1);
        if t(3) != 0 {
            ligne(&alloc::format!("Fenetre : sortie du firmware {} us (maximum) | coupure {} us | protection {} us", us(0, 1), us(1, 2), us(2, 3)));
        }
        let g = |u: usize, o: usize| u32::from_le_bytes(rapport[ENTETE + u * TAILLE_UNITE + o..][..4].try_into().unwrap());
        for u in 0..usize::from(rapport[12]).min(UNITES_MAX) {
            ligne(&alloc::format!("VT-d {u} : avant la sortie {:08x} PMEN {:08x}, apres {:08x} PMEN {:08x}", g(u, 40), g(u, 48), g(u, 44), g(u, 104)));
        }
    }
    if let Ok(t) = dmar() {
        for r in &t.reservations {
            ligne(&alloc::format!("RMRR rid {:04x} {:x}-{:x} classe {:06x}", r.rid, r.plage.debut, r.plage.fin,
                pci_ports::port(r.rid, 8, 4, None) >> 8));
        }
    }
    let etats: Vec<_> = INSTALLEES.avec(|v| {
        v.iter().map(|i| {
            let cap = i.regs.r64(regles::CAP);
            let f = (cap >> 24 & 0x3ff) as usize * 16;
            // Enregistrement de faute borné à la page projetée.
            let faute = if f + 16 <= 4096 { (i.regs.r64(f), i.regs.r64(f + 8)) } else { (0, 0) };
            (i.base, i.regs.r32(regles::GSTS), i.regs.r32(regles::PMEN), i.regs.r32(0x34), faute)
        }).collect()
    });
    for (base, gsts, pmen, fsts, (adresse, info)) in etats {
        ligne(&alloc::format!("DRHD {base:x} GSTS {gsts:08x} PMEN {pmen:08x} FSTS {fsts:08x} | {}",
            if info >> 63 != 0 { alloc::format!("refus RID {:04x} adresse {adresse:x} cause {:02x}", info as u16, info >> 32 & 0xff) }
            else { "aucun refus note".into() }));
    }
}

/// Vrai si toutes les unités refusent les interruptions par message.
#[cfg(feature = "admission-i219")]
pub(crate) fn interruptions_fermees() -> bool {
    INSTALLEES.avec(|v| !v.is_empty() && v.iter().all(|i| i.irq.is_some()))
}

/// Depuis l'entrée du noyau, aucune interruption n'a été servie. Les messages
/// reçus avant la fermeture sont donc encore en attente dans le LAPIC : ils
/// sont soldés ici par une porte qui les compte et les jette.
#[cfg(feature = "admission-i219")]
fn isoler_interruptions() {
    let Some(x2) = crate::arch::mode_irq_ethernet() else {
        log(format_args!("GARDE IRQ refusee mode APIC inattendu"));
        #[cfg(feature = "releve-i219")]
        MOTIF.avec(|m| *m = Some("Filtrage IRQ refuse : mode APIC inattendu".into()));
        return;
    };
    if let Err(e) = fermer_interruptions(x2) {
        log(format_args!("GARDE IRQ refusee {e:?}"));
        #[cfg(feature = "releve-i219")]
        MOTIF.avec(|m| *m = Some(alloc::format!("Filtrage IRQ refuse : {e:?}")));
        return;
    }
    match crate::arch::solder_interruptions() {
        Some(n) => log(format_args!("GARDE IRQ active x2apic={x2} politique=refus anterieures_jetees={n}")),
        None => panic!("Garde IRQ : interruption forgée avant la fermeture"),
    }
}

/// Unique route d'interruption, sur l'unité qui traduit `rid`.
#[cfg(feature = "admission-i219")]
pub(crate) struct Voie {
    unite: usize,
    route: irq_carte::Route,
}
#[cfg(feature = "admission-i219")]
pub(crate) fn ouvrir_voie(rid: u16, vecteur: u8, processeur: u32) -> Result<(Voie, irq_carte::Message), Refus> {
    let table = dmar()?;
    let unite = table.unite(rid).ok_or(Refus::Table)?;
    INSTALLEES.avec(|v| {
        let i = v.get_mut(unite).ok_or(Refus::Table)?;
        if i.base != table.unites[unite].0 {
            return Err(Refus::Table);
        }
        let x = i.irq.as_mut().ok_or(Refus::Protection)?;
        let mut r = Unites(core::slice::from_ref(&i.regs));
        TABLES_IRQ.avec(|t| irq_carte::ouvrir(&mut r, t, 0, x, rid, vecteur, processeur))
            .map(|(route, m)| (Voie { unite, route }, m))
    })
}
#[cfg(feature = "admission-i219")]
pub(crate) fn fermer_voie(voie: Voie) -> Result<(), Refus> {
    INSTALLEES.avec(|v| {
        let i = &mut v[voie.unite];
        let x = i.irq.as_mut().ok_or(Refus::Protection)?;
        let mut r = Unites(core::slice::from_ref(&i.regs));
        TABLES_IRQ.avec(|t| irq_carte::fermer_route(&mut r, t, x, voie.route))
    })
}

/// Racines et tables de traduction, gardées pour y accorder deux pages.
#[cfg(feature = "trame-i219")]
static TABLES_DMA: Reserve<Tables> = Reserve::new(Tables(Vec::new()));

/// Deux pages accordées à une seule fonction. Ni copiable ni clonable. Les
/// pages ne sont jamais rendues au noyau, même après le retrait.
#[cfg(feature = "trame-i219")]
pub(crate) struct Acces {
    unite: usize,
    rid: u16,
    contexte: u64,
    pages: Tables,
    /// Adresse de l'anneau vue par la carte.
    pub anneau: u64,
    /// Adresse de la trame dans le descripteur, accordée ou non.
    pub tampon: u64,
}
#[cfg(feature = "trame-i219")]
impl Acces {
    /// Refus notés par l'unité depuis l'accord. Lecture seule.
    #[cfg(any(feature = "refus-i219", feature = "reception-i219"))]
    pub fn refus(&self) -> (Option<irq_carte::Refuse>, usize) {
        INSTALLEES.avec(|v| irq_carte::lire_refus(&mut Unites(core::slice::from_ref(&v[self.unite].regs)), 0, self.rid, (self.tampon, cfg!(not(feature = "reception-i219")))))
    }
    /// L'unité a refusé plus d'accès qu'elle n'a pu en noter.
    #[cfg(feature = "ecriture-i219")]
    pub fn debordee(&self) -> bool {
        INSTALLEES.avec(|v| irq_carte::debordee(&mut Unites(core::slice::from_ref(&v[self.unite].regs)), 0))
    }
    /// La carte a écrit « traité » dans le descripteur.
    pub fn traitee(&self) -> bool {
        // La carte peut écrire sans prévenir les caches.
        // Sûreté : ligne d'un cadre privé, projeté pour toujours.
        unsafe {
            core::arch::x86_64::_mm_clflush(self.pages.0[0].mem.base() as *const u8);
            core::arch::x86_64::_mm_mfence();
        }
        self.pages.0[0].mem.r64(8) >> 32 & 1 != 0
    }
}

/// Descripteur et tampon écrits, puis accordés à `rid` : l'anneau en lecture
/// et écriture ; la trame à émettre en lecture seule, le tampon de réception
/// (`trame` absente) en écriture seule. Rien d'autre n'est accessible.
#[cfg(feature = "trame-i219")]
pub(crate) fn accorder(rid: u16, trame: Option<&[u8; 60]>, occupes: &[Plage]) -> Result<Acces, Refus> {
    let table = dmar()?;
    let unite = table.unite(rid).ok_or(Refus::Table)?;
    let mut pages = Tables(Vec::new());
    let (a, t) = (pages.nouveau().ok_or(Refus::Memoire)?, pages.nouveau().ok_or(Refus::Memoire)?);
    INSTALLEES.avec(|v| {
        let i = v.get_mut(unite).ok_or(Refus::Table)?;
        if i.base != table.unites[unite].0 {
            return Err(Refus::Table);
        }
        let x = i.irq.as_mut().ok_or(Refus::Protection)?;
        let mut r = Unites(core::slice::from_ref(&i.regs));
        // Un refus antérieur de la carte rendrait le contrôle final aveugle.
        if !irq_carte::en_vigueur(&mut r, 0, x) || irq_carte::refus_note(&mut r, 0, rid) {
            return Err(Refus::Protection);
        }
        // L'unité peut ne noter qu'un refus à la fois : celui d'une autre carte
        // cacherait celui qui est attendu.
        #[cfg(feature = "refus-i219")]
        if !irq_carte::journal_vierge(&mut r, 0) {
            return Err(Refus::Acces);
        }
        let cap = r.lire64(0, regles::CAP);
        let base = regles::adresse_vide(cap, occupes).ok_or(Refus::Reservation)?;
        // Pages séparées par des adresses absentes : un débordement est refusé.
        let (anneau, tampon) = (base + 0x5000, base + 0x7000);
        // Essai du refus : l'anneau seul est accordé. L'adresse de la trame
        // reste dans l'étendue vide, sans aucune page derrière elle.
        let accords = if cfg!(feature = "refus-i219") { 1 } else { 2 };
        pages.ecrire(a, 0, tampon);
        if let Some(trame) = trame {
            for (n, m) in trame.chunks(8).enumerate() {
                let mut o = [0; 8];
                o[..m.len()].copy_from_slice(m);
                pages.ecrire(t, n, u64::from_le_bytes(o));
            }
            // Fin de trame, somme ajoutée par la carte, état demandé.
            pages.ecrire(a, 1, 0x0b00_0000 | trame.len() as u64);
        } else {
            // Motif connu : tout octet écrit par la carte se verra.
            (0..512).for_each(|n| pages.ecrire(t, n, 0xa5a5_a5a5_a5a5_a5a5));
        }
        pages.vider();
        let voulu = [
            regles::Accord { adresse: anneau, page: a, droits: regles::LECTURE | regles::ECRITURE },
            regles::Accord { adresse: tampon, page: t, droits: if trame.is_some() { regles::LECTURE } else { regles::ECRITURE } },
        ];
        let contexte = TABLES_DMA.avec(|d| {
            let c = regles::accorder(d, i.racine, cap, rid, &voulu[..accords], occupes);
            d.vider();
            c
        })?;
        // L'accès existe dès ici : il est rendu à l'appelant même si le vidage
        // échoue, sinon personne ne pourrait le retirer.
        let vide = TABLES_IRQ.avec(|q| irq_carte::vider_traductions(&mut r, q, 0, x));
        if let Err(e) = vide {
            TABLES_DMA.avec(|d| {
                regles::retirer(d, contexte, rid);
                d.vider();
            });
            return Err(e);
        }
        log(format_args!("I219 pages accordees {accords} anneau {anneau:x} trame {tampon:x}"));
        Ok(Acces { unite, rid, contexte, pages, anneau, tampon })
    })
}

/// Pages reprises à la carte. Seul moyen de lire ce qu'elle a écrit.
#[cfg(feature = "trame-i219")]
pub(crate) struct Reprises(#[cfg_attr(not(feature = "reception-i219"), allow(dead_code))] Tables);
#[cfg(feature = "reception-i219")]
impl Reprises {
    /// Copie unique de l'état du descripteur et du tampon, caches vidés.
    pub fn copier(self) -> (u64, alloc::boxed::Box<[u8; 4096]>) {
        self.0.vider();
        let mut o = alloc::boxed::Box::new([0; 4096]);
        for (n, m) in o.chunks_exact_mut(8).enumerate() {
            m.copy_from_slice(&self.0.0[1].mem.r64(n * 8).to_le_bytes());
        }
        (self.0.0[0].mem.r64(8), o)
    }
}

/// Bus de la carte déjà fermé. Retire les pages, attend la fin des accès en
/// cours, puis vérifie qu'aucun accès n'a été refusé. Les pages ne sont
/// remises que si le retrait est prouvé.
#[cfg(feature = "trame-i219")]
pub(crate) fn retirer(a: Acces) -> (Result<(), Refus>, Option<Reprises>) {
    let r = fermer(&a);
    let prouve = matches!(r, Ok(()) | Err(Refus::Acces));
    (r, prouve.then_some(Reprises(a.pages)))
}
#[cfg(feature = "trame-i219")]
fn fermer(a: &Acces) -> Result<(), Refus> {
    INSTALLEES.avec(|v| {
        TABLES_DMA.avec(|d| {
            regles::retirer(d, a.contexte, a.rid);
            d.vider();
        });
        let i = &mut v[a.unite];
        let x = i.irq.as_mut().ok_or(Refus::Protection)?;
        let mut r = Unites(core::slice::from_ref(&i.regs));
        TABLES_IRQ.avec(|q| irq_carte::vider_traductions(&mut r, q, 0, x))?;
        if irq_carte::refus_note(&mut r, 0, a.rid) { Err(Refus::Acces) } else { Ok(()) }
    })
}

/// Vrai si chaque unité traduit encore avec la racine posée au démarrage.
pub(crate) fn intacte() -> bool {
    INSTALLEES.avec(|v| {
        !v.is_empty()
            && v.iter().all(|i| {
                let mut r = Unites(core::slice::from_ref(&i.regs));
                #[cfg(garde_irq)]
                if let Some(x) = &i.irq {
                    return irq_carte::en_vigueur(&mut r, 0, x);
                }
                regles::en_vigueur(&mut r, 0, i.racine)
            })
    })
}

/// Refuse de poursuivre si la continuité ne peut pas être établie. Les PMR
/// restent alors actives : la machine s'arrête protégée. Appelé interruptions
/// masquées depuis l'entrée du noyau, avant l'ordonnanceur.
#[cfg(feature = "garde-dma-pmr")]
pub(crate) fn demarrer() {
    if !boot::maintien_demande() {
        panic!("Garde DMA : le chargeur a pu désactiver les remappeurs");
    }
    #[cfg(all(feature = "releve-i219", feature = "live-video-6a"))]
    crate::live_video::etape_dma(b"Relais VT-d dans 3 s", 3);
    match relayer() {
        Ok(n) if intacte() => log(format_args!("GARDE DMA active unites={n} politique=refus")),
        Ok(_) => panic!("Garde DMA : traduction perdue après le relais"),
        Err(Etape { unite: UNITES_MAX, refus }) => panic!("Garde DMA refusée : remise du chargeur, {refus:?}"),
        Err(Etape { unite, refus }) => panic!("Garde DMA refusée : unité {unite}, {refus:?}"),
    }
    #[cfg(all(feature = "releve-i219", feature = "live-video-6a"))]
    crate::live_video::etape_dma(b"Relais VT-d fait", 3);
    #[cfg(feature = "admission-i219")]
    isoler_interruptions();
    #[cfg(all(feature = "releve-i219", feature = "live-video-6a"))]
    crate::live_video::etape_dma(b"Relais VT-d et IRQ faits", 3);
}
