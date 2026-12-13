// SPDX-License-Identifier: MIT
//! Traduction VT-d legacy. Une racine neuve exige la maîtrise exclusive de toute
//! l’unité. Chaque groupe et son titulaire sont ensuite admis indépendamment.
//! Les pages de service restent épinglées après la première écriture dans RTADDR.
use super::{Error, Group, Result, Token, port_oem::acquits, tables};
use crate::hardware::block::io::{EMPTY, Frame, Region, barrier, wait};
use crate::sched::sync::Mutex;
use alloc::vec::Vec;
use core::cell::Cell;
use novaos_vtd_multi::{Perimetre, ProfilUnite};

const PAGE: usize = 4096;
const TES: u32 = 1 << 31;
const RTPS: u32 = 1 << 30;
const QIES: u32 = 1 << 26;
const IRES: u32 = 1 << 25;
const IRTPS: u32 = 1 << 24;
const ACTIF: u32 = TES | RTPS | QIES | IRES | IRTPS;

const PREMIERE_IRTE: usize = 5;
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
    let (u, k) = chercher(&mut unites, groupe)?;
    let r = u.registres;
    let fsts = r.r32(0x34);
    if fsts == 0 {
        return Ok(None);
    }
    u.disponible.set(false); // Faute commune ou multiple non réconciliée.
    u.domaines[k].quarantaine = true;
    lire_faute(r, u.profil, fsts).map(|(_, f)| Some(f))
}

fn lire_faute(r: Region, p: ProfilUnite, fsts: u32) -> Result<(usize, Faute)> {
    exige(profil_stable(r) == Some(p))?;
    let cap = p.cap;
    let index = ((fsts >> 8) & 255) as usize;
    let off = (((cap >> 24) & 1023) as usize + index) * 16;
    if fsts & !0xff00 != 2 || index > ((cap >> 40) & 255) as usize || off > PAGE - 16 {
        return Err(Error::Quarantined);
    }
    let hi = r.r64(off + 8);
    let lo = r.r64(off);
    if hi >> 63 != 1 || hi != r.r64(off + 8) || lo != r.r64(off) || fsts != r.r32(0x34) {
        return Err(Error::Quarantined);
    }
    Ok((
        off,
        Faute {
            rid: hi as u16,
            page: lo & !4095,
            cause: (hi >> 32) as u8,
        },
    ))
}

/// Sonde fermée de qualification. Une faute de file, un SID différent, un
/// overflow ou un deuxième événement laisse toute l'unité en quarantaine.
/// La fermeture du NIC ne vaut jamais reçu pour rendre ses pages.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn faute_confinee(
    token: Token,
    garde: u64,
    fermer: impl FnOnce() -> Result<()>,
) -> Result<Faute> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &u.domaines[k];
    exige(
        u.disponible.get()
            && !d.quarantaine
            && !d.emprunt
            && d.token == Some(token)
            && d.moteurs
            && d.route.is_none()
            && d.feuilles.iter().all(|f| f.iova != garde),
    )?;
    u.verifier()?;
    u.disponible.set(false);
    u.domaines[k].quarantaine = true;
    fermer()?;
    let r = u.registres;
    let (off, f) = lire_faute(r, u.profil, r.r32(0x34))?;
    exige(f.rid == u.domaines[k].sid && f.page == garde && f.cause == 6)?;
    r.w32(off + 12, 1 << 31);
    exige(r.r64(off + 8) >> 63 == 0 && r.r32(0x34) == 0)?;
    u.verifier()?;
    u.disponible.set(true);
    Ok(f)
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn preparer_sonde_de_garde(token: Token) -> Result<()> {
    let mut registre = UNITES.lock();
    let (u, k) = chercher(&mut registre, token.group)?;
    exige(u.domaines[k].token == Some(token))?;
    exige(
        u.disponible.get()
            && !u.domaines[k].quarantaine
            && !u.domaines[k].moteurs
            && u.domaines[k].did_present
            && u.domaines[k].route.is_none()
            && u.domaines[k].feuilles.len() == 2
            && u.domaines[k]
                .feuilles
                .iter()
                .zip([(0x1000, 1), (0x2000, 2)])
                .all(|(f, (i, d))| f.iova == i && f.droits == d),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    u.domaines[k].moteurs = true;
    u.domaines[k].quarantaine = false;
    Ok(())
}

// Enregistrement progressif des DRHD remises exclusivement au noyau. Le DID
// est local au remappeur. Les clients d'une unité déjà détenue partagent les pages de service
// et conservent leurs propres contextes, tables de traduction et routes.
static UNITES: Mutex<Vec<Unite>> = Mutex::new(Vec::new());

/// La sélection sans NIC ne possède même pas d'unité native inscrite.
/// Ce constat instantané ne remplace ni une réservation ni une garde.
#[cfg(feature = "nvme-titulaire-lab")]
pub(crate) fn registre_reseau_vide() -> bool {
    UNITES.lock().is_empty()
}

// Le fournisseur privilégié conserve le gel après EBS jusqu'au retour et
// indéfiniment en cas d'échec après publication. Il exclut tout autre auteur,
// y compris persistant, protège les pages depuis leur première dépendance,
// arrête et draine tous les maîtres et sources IRQ du périmètre complet.
// L'ancienne page est réservée indépendamment et jamais suivie. Aucun IPC.
// Aucun producteur physique tant que ces obligations ne sont pas établies.
pub(in crate::hardware) enum Origine<'a> {
    Froide,
    Dormante {
        ancienne: u64,
        maintien: &'a dyn Fn([u8; 16], u64, &Perimetre) -> bool,
    },
}

// Uniquement pour le scénario UDP4. Ce cadre de la plateforme reste
// réservé même en cas d'échec. Il précède le budget des domaines du courtier.
#[cfg(feature = "vtd-natif-q35")]
pub(super) unsafe fn preparer_heritage(
    r: Region,
    largeur: u8,
    gel: impl Fn() -> bool,
) -> Result<u64> {
    static TEMOIN: Mutex<Option<Frame>> = Mutex::new(None);
    let unites = UNITES.lock();
    let mut t = TEMOIN.lock();
    let p = profil_stable(r).ok_or(Error::Denied)?;
    exige(
        super::banc_q35::port_udp() && unites.is_empty() && t.is_none() && gel() && froide(r, p),
    )?;
    let ligne = ligne_cache(p.ecap)?;
    let f = epingler(largeur)?;
    *t = Some(f);
    publier(f, ligne);
    exige(gel() && froide(r, p))?;
    r.w64(0x20, f.pa);
    r.w32(0x18, RTPS);
    exige(
        novaos_vtd_multi::reprise_native::Registres::attendre_rtps(&PortRacine(r))
            && r.r64(0x20) == f.pa
            && gel(),
    )?;
    crate::hal::log(format_args!(
        "VTDM temoin dormant RTPS=1 TES=0 racine vide epinglee=1"
    ));
    Ok(f.pa)
}

struct PortRacine(Region);
impl novaos_vtd_multi::reprise_native::Registres for PortRacine {
    fn d(&self, o: usize) -> u32 {
        self.0.r32(o)
    }
    fn q(&self, o: usize) -> u64 {
        self.0.r64(o)
    }
    fn pointer(&mut self, n: u64) {
        self.0.w64(0x20, n)
    }
    fn charger(&mut self) {
        self.0.w32(0x18, RTPS)
    }
    fn attendre_rtps(&self) -> bool {
        wait(|| self.0.r32(0x34) != 0 || self.0.r32(0x1c) == RTPS).is_ok()
    }
}

pub(in crate::hardware) struct Transfert<'a> {
    pub(in crate::hardware) origine: Origine<'a>,
    pub(in crate::hardware) ponts: &'a [novaos_vtd_multi::PontIsole],
    pub(in crate::hardware) titulaire: u64,
    pub(in crate::hardware) slot_mmio: usize,
    pub(in crate::hardware) x2apic: bool,
    pub(in crate::hardware) budget_cadres: usize,
}

struct Remise {
    vecteur: u8,
    groupe: Group,
    rid: u16,
    segment: u16,
    titulaire: u64,
    registres: Region,
    largeur: u8,
    x2apic: bool,
    budget_cadres: usize,
}

struct Identite {
    rid: u16,
    vue: Region,
    id: u32,
    classe_revision: u32,
    commande: u16,
}
impl Identite {
    fn correspond(&self, ferme: bool) -> bool {
        let r = self.vue;
        r.r32(0) == self.id && r.r32(8) == self.classe_revision && (!ferme || r.r16(4) & 4 == 0)
    }
}

struct Domaine {
    identites: Vec<Identite>,
    vecteur: u8,
    groupe: Group,
    sid: u16,
    alias: Vec<u16>,
    titulaire: u64,
    budget_cadres: usize,
    did: u16,
    incarnation: u64,
    epoque: u64,
    token: Option<Token>,
    quarantaine: bool,
    pages: Vec<Frame>,
    arbre: Vec<Frame>,
    feuilles: Vec<tables::Feuille>,
    traductions_attendues: Vec<u64>,
    did_present: bool,
    route: Option<(u8, u32)>,
    // Conservés jusqu'à la purge du LAPIC du destinataire.
    irq: Option<(usize, u8)>,
    // Réservation privée : occupe l'index et le vecteur sans route.
    destination_privee: Option<u32>,
    moteurs: bool,
    emprunt: bool,
}

impl Domaine {
    fn nouveau(remise: &Remise, did: u16, alias: Vec<u16>, identites: Vec<Identite>) -> Self {
        Self {
            identites,
            vecteur: remise.vecteur,
            groupe: remise.groupe,
            sid: remise.rid,
            alias,
            titulaire: remise.titulaire,
            budget_cadres: remise.budget_cadres,
            did,
            incarnation: 1,
            epoque: 0,
            token: None,
            quarantaine: false,
            pages: Vec::new(),
            arbre: Vec::new(),
            feuilles: Vec::new(),
            traductions_attendues: Vec::new(),
            did_present: false,
            route: None,
            irq: None,
            destination_privee: None,
            moteurs: false,
            emprunt: false,
        }
    }
}

struct Unite {
    #[cfg(feature = "ethernet-oem-ram")]
    laboratoire: Option<reservation::invite::FileRam>,
    segment: u16,
    base: u64,
    registres: Region,
    largeur: u8,
    x2apic: bool,
    // racine, premier contexte, IRTA, QI, mot WAIT (isolés du DMA client).
    service: [Frame; 5],
    contextes: Vec<(u8, Frame)>,
    domaines: Vec<Domaine>,
    boot: [u8; 16],
    queue: usize,
    sequence: u32,
    ligne: usize,
    // Sous UNITES. Un contrôle commun en échec interdit toute nouvelle
    // utilisation, même si les registres retrouvent ensuite leur valeur.
    disponible: Cell<bool>,
    profil: ProfilUnite,
    perimetre: Perimetre,
}

fn chercher(unites: &mut [Unite], groupe: Group) -> Result<(&mut Unite, usize)> {
    let u = unites
        .iter_mut()
        .find(|u| u.base == groupe.unit)
        .ok_or(Error::Denied)?;
    let k = u
        .domaines
        .iter()
        .position(|d| d.groupe == groupe)
        .ok_or(Error::Denied)?;
    // Aucun appel historique, y compris avec l'ancien Token, ne peut
    // reprendre une traduction OEM exposée. Seule une future procédure
    // de drainage OEM dédiée pourra lever cette rétention.
    let d = &u.domaines[k];
    if d.destination_privee.is_some() && d.did_present {
        return Err(if d.quarantaine {
            Error::Quarantined
        } else {
            Error::Busy
        });
    }
    Ok((u, k))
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

// Observation du banc uniquement. Comparer les huit adresses avec le
// parcours indépendant des tables effectué AVANT la coupure du contexte.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn retenus_q35(t: Token) -> Result<[u64; 8]> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, t.group)?;
    let d = &u.domaines[k];
    exige(d.token == Some(t) && d.quarantaine && d.irq.is_some() && d.route.is_none()
        && d.arbre.len() == 4 && d.pages.len() == 4)?;
    let mut cadres = [0; 8];
    for (dst, f) in cadres.iter_mut().zip(d.arbre.iter().chain(&d.pages)) {
        *dst = f.pa;
    }
    Ok(cadres)
}

fn liberer_pages(d: &mut Domaine) {
    rendre(&mut d.pages);
    rendre(&mut d.arbre);
    d.feuilles.clear();
    d.traductions_attendues = Vec::new();
}

fn rendre(frames: &mut Vec<Frame>) {
    for f in frames.drain(..) {
        // Appel uniquement avant publication ou après le WAIT ciblé, source fermée.
        unsafe {
            crate::memory::release_dma(f.pa);
        }
    }
}

// Le banc hôte ARM ne fournit que des pages cohérentes. Toute tentative
// d'y demander CLFLUSH est une erreur, jamais une réussite simulée.
fn nettoyer_ligne(adresse: usize) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_clflush(adresse as *const u8);
    }
    #[cfg(not(target_arch = "x86_64"))]
    panic!("CLFLUSH hors x86: {adresse}");
}

pub(in crate::hardware) fn publier(f: Frame, ligne: usize) {
    if ligne != 0 {
        for off in (0..PAGE).step_by(ligne) {
            // Adresse d’une allocation noyau et instruction contrôlée par CPUID.
            nettoyer_ligne(f.mem.base() + off);
        }
    }
    barrier();
}

fn ligne_cache(ecap: u64) -> Result<usize> {
    if ecap & 1 != 0 {
        return Ok(0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    return Err(Error::Denied);
    #[cfg(target_arch = "x86_64")]
    {
        let id = core::arch::x86_64::__cpuid(1);
        let taille = ((id.ebx >> 8) & 255) as usize * 8;
        exige(id.edx & (1 << 19) != 0 && taille.is_power_of_two() && taille <= PAGE)?;
        Ok(taille)
    }
}

/// Une file, une racine ou une protection héritée impose de traiter avec
/// son propriétaire. Les registres ne sont jamais effacés pour ouvrir le bail.
pub(super) fn initialement_froide(r: Region) -> bool {
    profil_stable(r).is_some_and(|p| froide(r, p))
}

fn profil_stable(r: Region) -> Option<ProfilUnite> {
    ProfilUnite::stable(|| ProfilUnite {
        version: r.r32(0),
        cap: r.r64(8),
        ecap: r.r64(16),
    })
}

fn froide(r: Region, p: ProfilUnite) -> bool {
    profil_stable(r) == Some(p)
        && novaos_vtd_multi::vierge(p, |o| r.r32(o), |o| r.r64(o))
        && profil_stable(r) == Some(p)
        && r.r32(0x1c) == 0
}

/// Le fournisseur doit identifier le type de bus de chaque fonction avant de
/// remettre les SID. Un espace PCIe illisible reste une cause de refus.
pub(in crate::hardware) enum Configuration {
    Express(Region),
    PciConventionnel(Region),
}
impl Configuration {
    fn identite_fermee(&self, classe: u32) -> Option<(u32, u32, u16)> {
        let r = match *self {
            Self::Express(r) | Self::PciConventionnel(r) => r,
        };
        let id = r.r32(0);
        let revision = r.r32(8);
        let commande = r.r16(4);
        (!matches!(id & 65535, 0 | 65535) && revision >> 8 == classe && commande & 4 == 0)
            .then_some((id, revision, commande))
    }
    fn compatible(&self) -> bool {
        match *self {
            Self::Express(r) => novaos_vtd_multi::CapacitesEndpoint::lire(|o| Some(r.r32(o)))
                .is_ok_and(|c| c.compatible_sans_cache()),
            Self::PciConventionnel(r) => {
                novaos_vtd_multi::configuration_pci_conventionnelle(|off| r.r8(off))
            }
        }
    }
}

/// # Safety
/// Transfert exclusif depuis l'autorité de plateforme. Pour une unité neuve, la plateforme possède
/// l'aperture UC et a drainé toutes ses sources. Sur une unité déjà détenue,
/// seul le groupe entrant est drainé et fermé, ses voisins restent sous la même
/// autorité. Les vues ECAM et les preuves ACS sont actuelles, liées aux BDF
/// indiqués et protégées contre toute reconfiguration concurrente. Les vues
/// restent épinglées et attribuées aux mêmes fonctions tant que l'unité existe.
/// L'appelant a vérifié la couverture PCI, les alias, RMRR, ATS, PASID et les
/// sources IRQ. Aucun appelant Ring 3, aucune table empruntée au firmware.
pub(in crate::hardware) unsafe fn installer(
    inventaire: &novaos_vtd_multi::Inventaire<'_>,
    source: novaos_vtd_multi::Adresse,
    configurations: &[(novaos_vtd_multi::Adresse, Configuration)],
    transfert: Transfert<'_>,
) -> Result<Group> {
    let (unit, largeur, alias) = inventaire
        .groupe_avec_ponts(source, transfert.x2apic, transfert.ponts)
        .map_err(|_| Error::Denied)?;
    let classe = inventaire.classe(source).map_err(|_| Error::Denied)?;
    let mut identites = Vec::new();
    identites
        .try_reserve_exact(configurations.len())
        .map_err(|_| Error::Exhausted)?;
    for (a, c) in configurations {
        exige(inventaire.classe(*a) == Ok(classe))?;
        let (id, classe_revision, commande) = c.identite_fermee(classe).ok_or(Error::Denied)?;
        let vue = match *c {
            Configuration::Express(r) | Configuration::PciConventionnel(r) => r,
        };
        identites.push(Identite {
            rid: a.rid,
            vue,
            id,
            classe_revision,
            commande,
        });
    }
    identites.sort_unstable_by_key(|i| i.rid);
    let fermes = || {
        identites
            .iter()
            .all(|i| i.correspond(true) && i.vue.r16(4) == i.commande)
    };
    exige(
        transfert.titulaire != 0
            && transfert.budget_cadres >= 5
            && configurations.len() == alias.len()
            && alias.iter().all(|sid| {
                let mut correspondantes = configurations
                    .iter()
                    .filter(|(a, _)| a.segment == source.segment && a.rid == *sid);
                correspondantes.next().is_some_and(|(_, r)| r.compatible())
                    && correspondantes.next().is_none()
            }),
    )?;
    let groupe = Group {
        unit,
        group: (u32::from(source.segment) << 16) | u32::from(source.rid),
    };
    let mut slot = UNITES.lock();
    if slot.iter().any(|u| {
        u.segment == source.segment
            && u.domaines
                .iter()
                .filter(|d| d.groupe != groupe)
                .any(|d| d.alias.iter().any(|s| alias.contains(s)))
    }) {
        return Err(Error::Busy);
    }
    // map vérifie la feuille UC, son adresse physique et tout occupant du slot.
    let registres = Region::map(unit, transfert.slot_mmio, PAGE).map_err(|_| Error::Geometry)?;
    let vecteur = match classe {
        0x020000 => 0x56,
        0x010000 => 0x51,
        _ => return Err(Error::Denied),
    };
    let remise = Remise {
        vecteur,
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
    let perimetre = inventaire
        .perimetre_froid(source)
        .map_err(|_| Error::Denied)?;
    if let Some(u) = slot.iter_mut().find(|u| u.base == unit) {
        exige(matches!(transfert.origine, Origine::Froide))?;
        if u.perimetre != perimetre {
            u.disponible.set(false);
            return Err(Error::Quarantined);
        }
        exige(
            u.disponible.get()
                && u.segment == source.segment
                && u.x2apic == remise.x2apic
                && u.largeur == largeur
                && u.boot == boot
                && u.registres.base() == registres.base(),
        )?;
        u.verifier()?;
        exige(fermes())?;
        if let Some(k) = u.domaines.iter().position(|d| d.groupe == groupe) {
            let did = u.did_libre().unwrap_or(u.domaines[k].did);
            let d = &mut u.domaines[k];
            exige(
                !d.quarantaine
                    && !d.emprunt
                    && d.token.is_none()
                    && !d.moteurs
                    && !d.did_present
                    && d.vecteur == vecteur
                    && d.irq.is_none()
                    && d.route.is_none()
                    && d.alias == alias
                    && d.identites.len() == identites.len()
                    && d.identites.iter().zip(&identites).all(|(a, b)| {
                        a.rid == b.rid
                            && a.vue.base() == b.vue.base()
                            && a.id == b.id
                            && a.classe_revision == b.classe_revision
                    })
                    && d.pages.is_empty()
                    && d.arbre.is_empty(),
            )?;
            d.incarnation = d.incarnation.checked_add(1).ok_or(Error::Exhausted)?;
            d.did = did;
            d.titulaire = remise.titulaire;
            d.budget_cadres = remise.budget_cadres;
        } else {
            u.ajouter(&remise, alias, identites)?;
        }
        return Ok(groupe);
    }

    slot.try_reserve(1).map_err(|_| Error::Exhausted)?;
    let r = remise.registres;
    let profil = profil_stable(r).ok_or(Error::Denied)?;
    exige(unit != 0 && profil.compatible(largeur, remise.x2apic) && fermes())?;
    match &transfert.origine {
        Origine::Dormante { ancienne, maintien } => exige(
            *ancienne != 0
                && *ancienne < (1u64 << largeur)
                && *ancienne & 4095 == 0
                && maintien(boot, unit, &perimetre),
        )?,
        _ => exige(froide(r, profil))?,
    }
    let ligne = ligne_cache(profil.ecap)?;
    let mut domaines = Vec::new();
    domaines.try_reserve(1).map_err(|_| Error::Exhausted)?;
    let mut contextes = Vec::new();
    contextes.try_reserve(1).map_err(|_| Error::Exhausted)?;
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
    let bus = (source.rid >> 8) as u8;
    contextes.push((bus, service[1]));
    slot.push(Unite {
        #[cfg(feature = "ethernet-oem-ram")]
        laboratoire: None,
        base: unit,
        segment: source.segment,
        registres,
        largeur,
        x2apic: remise.x2apic,
        service,
        contextes,
        domaines,
        boot,
        queue: 0,
        sequence: 0,
        ligne,
        disponible: Cell::new(false),
        profil,
        perimetre,
    });
    let u = slot.last_mut().expect("unité réservée");
    u.service[0]
        .mem
        .w64(16 * usize::from(bus), u.service[1].pa | 1);
    for f in u.service {
        publier(f, ligne);
    }
    let perimetre_vivant = |u: &Unite| {
        crate::boot_id::current() == Some(boot)
            && fermes()
            && profil_stable(r) == Some(profil)
            && match &transfert.origine {
                Origine::Dormante { maintien, .. } => maintien(boot, unit, &u.perimetre),
                _ => true,
            }
    };
    let ancienne = match transfert.origine {
        Origine::Froide => None,
        Origine::Dormante { ancienne, .. } => Some(ancienne),
    };
    if let Some(pa) = ancienne {
        exige(u.service.iter().all(|f| f.pa != pa))?;
        novaos_vtd_multi::reprise_native::reprendre(
            &mut PortRacine(r),
            profil,
            pa,
            u.service[0].pa,
            || perimetre_vivant(u),
        )
        .map_err(|_| Error::Quarantined)?;
    } else {
        exige(perimetre_vivant(u) && froide(r, profil))?;
        exige(novaos_vtd_multi::remise_plateforme::installer_froide(
            || r.r32(0x1c),
            || r.r64(0x20),
            || {
                r.w64(0x20, u.service[0].pa);
                r.w32(0x18, RTPS);
            },
        ))?;
        u.attendre(RTPS)?;
    }
    exige(perimetre_vivant(u))?;
    r.w64(0xb8, u.irta()); // 256 IRTE, toutes absentes.
    r.w32(0x18, IRTPS);
    u.attendre(RTPS | IRTPS)?;
    exige(perimetre_vivant(u))?;
    r.w64(0x90, u.service[3].pa);
    r.w32(0x18, QIES);
    u.attendre(RTPS | IRTPS | QIES)?;
    // Intel VT-d §6.5 et §7.2.3. Les sources sont encore fermées.
    u.soumettre(&[0x11, 0xd2, 0x04])?;
    exige(perimetre_vivant(u))?;
    r.w32(0x18, QIES | IRES | TES);
    u.attendre(ACTIF)?;
    u.verifier()?;
    exige(perimetre_vivant(u))?;
    if ancienne.is_some() {
        crate::hal::log(format_args!(
            "VTDM reprise RTPS seul, nouvelle racine, CC IOTLB IEC WAIT, TES IRES verifies"
        ));
    }
    u.disponible.set(true);
    u.ajouter(&remise, alias, identites)?;
    Ok(groupe)
}

fn verifier_arbre(d: &Domaine) -> Result<()> {
    exige(d.arbre.len().checked_mul(512) == Some(d.traductions_attendues.len()))?;
    for (f, mots) in d
        .arbre
        .iter()
        .zip(d.traductions_attendues.chunks_exact(512))
    {
        exige(mots.iter().enumerate().all(|(i, v)| f.mem.r64(i * 8) == *v))?;
    }
    Ok(())
}

impl Unite {
    fn irta(&self) -> u64 {
        self.service[2].pa | 7 | (u64::from(self.x2apic) << 11)
    }
    fn contexte(&self, sid: u16) -> Result<Frame> {
        self.contextes
            .iter()
            .find(|(bus, _)| u16::from(*bus) == sid >> 8)
            .map(|(_, f)| *f)
            .ok_or(Error::Denied)
    }
    fn did_libre(&self) -> Option<u16> {
        let nd = self.profil.cap & 7;
        let limite = (1u32 << (4 + 2 * nd)).min(65536);
        (1..limite)
            .map(|d| d as u16)
            .find(|d| self.domaines.iter().all(|g| g.did != *d))
    }
    fn ajouter(
        &mut self,
        remise: &Remise,
        alias: Vec<u16>,
        identites: Vec<Identite>,
    ) -> Result<()> {
        let did = self.did_libre().ok_or(Error::Exhausted)?;
        self.domaines.try_reserve(1).map_err(|_| Error::Exhausted)?;
        for &sid in &alias {
            if self.contexte(sid).is_ok() {
                continue;
            }
            self.contextes
                .try_reserve(1)
                .map_err(|_| Error::Exhausted)?;
            let f = epingler(self.largeur)?;
            publier(f, self.ligne);
            let bus = (sid >> 8) as u8;
            self.contextes.push((bus, f));
            self.service[0].mem.w64(16 * usize::from(bus), f.pa | 1);
            publier(self.service[0], self.ligne);
        }
        self.domaines
            .push(Domaine::nouveau(remise, did, alias, identites));
        self.verifier()
    }
    fn irte(&self, d: &Domaine) -> (u64, u64) {
        d.route.map_or((0, 0), |(vecteur, dest)| {
            let decalage = if self.x2apic { 32 } else { 40 };
            (
                (u64::from(dest) << decalage) | (u64::from(vecteur) << 16) | 1,
                (1 << 18) | u64::from(d.sid),
            )
        })
    }

    fn attendre(&self, valeur: u32) -> Result<()> {
        let r = self.registres;
        wait(|| r.r32(0x34) != 0 || r.r32(0x1c) == valeur).map_err(|_| Error::Quarantined)?;
        exige(r.r32(0x34) == 0 && r.r32(0x1c) == valeur)
    }

    fn verifier(&self) -> Result<()> {
        if profil_stable(self.registres) != Some(self.profil)
            || self.verifier_tables().is_err()
            || profil_stable(self.registres) != Some(self.profil)
        {
            self.disponible.set(false);
            return Err(Error::Quarantined);
        }
        Ok(())
    }
    fn verifier_tables(&self) -> Result<()> {
        for d in &self.domaines {
            exige(d.identites.iter().all(|i| i.correspond(!d.moteurs)))?;
        }
        let r = self.registres;
        exige(
            r.r32(0x1c) == ACTIF
                && r.r32(0x34) == 0
                && r.r64(0x20) == self.service[0].pa
                && r.r64(0xb8) == self.irta()
                && r.r64(0x90) == self.service[3].pa
                && r.r64(0x80) == self.queue as u64
                && r.r64(0x88) == self.queue as u64,
        )?;
        for i in 0..256 {
            let racine = self.service[0].mem;
            let bus = self
                .contextes
                .iter()
                .find(|(bus, _)| usize::from(*bus) == i);
            exige(
                racine.r64(i * 16) == bus.map_or(0, |(_, f)| f.pa | 1)
                    && racine.r64(i * 16 + 8) == 0,
            )?;
            let route = self
                .domaines
                .iter()
                .find(|d| d.irq.is_some_and(|(index, _)| index == i));
            let (lo, hi) = route.map_or((0, 0), |d| self.irte(d));
            let ir = self.service[2].mem;
            exige(ir.r64(i * 16) == lo && ir.r64(i * 16 + 8) == hi)?;
        }
        for (bus, f) in &self.contextes {
            for df in 0..256 {
                let sid = (u16::from(*bus) << 8) | df as u16;
                let d = self
                    .domaines
                    .iter()
                    .find(|d| d.did_present && d.alias.contains(&sid));
                let (lo, hi) =
                    d.map_or((0, 0), |d| (d.arbre[0].pa | 1, (u64::from(d.did) << 8) | 2));
                exige(f.mem.r64(df * 16) == lo && f.mem.r64(df * 16 + 8) == hi)?;
            }
        }
        for d in self.domaines.iter().filter(|d| d.did_present) {
            verifier_arbre(d)?;
        }
        Ok(())
    }

    fn ecrire_contextes(&mut self, k: usize, present: bool) -> Result<()> {
        let d = &self.domaines[k];
        #[cfg(feature = "ethernet-oem-ferme-ram")]
        if d.sid == 8 {
            DEPOTS_RESEAU.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return Err(Error::Denied);
        }
        for &sid in &d.alias {
            let f = self.contexte(sid)?;
            let off = 16 * usize::from(sid as u8);
            if present {
                f.mem.w64(off + 8, (u64::from(d.did) << 8) | 2);
                barrier();
                f.mem.w64(off, d.arbre[0].pa | 1);
            } else {
                f.mem.w64(off, 0);
                barrier();
                f.mem.w64(off + 8, 0);
            }
            publier(f, self.ligne);
        }
        self.domaines[k].did_present = present;
        Ok(())
    }

    fn publier_contextes(&mut self, k: usize, present: bool) -> Result<()> {
        self.ecrire_contextes(k, present)?;
        self.invalider(k, present)
    }

    fn invalider(&mut self, k: usize, ajout: bool) -> Result<()> {
        self.verifier()?;
        let did = self.domaines[k].did;
        let cache = if ajout { 0 } else { did };
        for i in 0..self.domaines[k].alias.len() {
            let sid = self.domaines[k].alias[i];
            let cc = (u64::from(sid) << 32) | (u64::from(cache) << 16) | 0x31;
            // Une seule barrière après le dernier SID et l'IOTLB du domaine pour le singleton.
            if i + 1 == self.domaines[k].alias.len() {
                self.soumettre(&[cc, (u64::from(did) << 16) | 0xe2])?;
            } else {
                self.soumettre(&[cc])?;
            }
        }
        self.verifier()
    }
    fn service_qi(&self) -> [u64; 4] {
        [
            self.service[0].pa,
            self.irta(),
            self.service[3].pa,
            self.service[4].pa,
        ]
    }
    fn soumettre(&mut self, descripteurs: &[u64]) -> Result<acquits::Recu> {
        let resultat = self.soumettre_et_attendre(descripteurs);
        if resultat.is_err() {
            self.disponible.set(false);
        }
        resultat
    }
    fn soumettre_et_attendre(&mut self, descripteurs: &[u64]) -> Result<acquits::Recu> {
        let r = self.registres;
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
        #[cfg(feature = "ethernet-oem-ram")]
        if let Some(file) = &self.laboratoire {
            file.consommer(self)?;
        }
        acquits::achever(
            (self.base, self.service_qi()),
            descripteurs,
            self.sequence,
            self.queue as u64,
            || {
                let tete = r.r64(0x80);
                let queue = r.r64(0x88);
                if self.ligne != 0 {
                    nettoyer_ligne(statut.mem.base());
                    barrier();
                }
                acquits::Lecture {
                    tete,
                    queue,
                    statut: statut.mem.r32(0),
                    faute: r.r32(0x34),
                }
            },
            |pret| wait(pret).is_ok(),
        )
        .ok_or(Error::Quarantined)
    }
}

pub(super) fn ouvrir(groupe: Group, titulaire: u64) -> Result<Token> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, groupe)?;
    exige(groupe == u.domaines[k].groupe && titulaire == u.domaines[k].titulaire)?;
    if !u.disponible.get() || u.domaines[k].quarantaine {
        return Err(Error::Quarantined);
    }
    if u.domaines[k].token.is_some() {
        return Err(Error::Busy);
    }
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    u.domaines[k].epoque = u.domaines[k]
        .epoque
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    let token = Token {
        incarnation: u.domaines[k].incarnation,
        demarrage: u.boot,
        group: groupe,
        owner: titulaire,
        epoch: u.domaines[k].epoque,
    };
    u.domaines[k].token = Some(token);
    u.domaines[k].quarantaine = false;
    Ok(token)
}

/// Prépare une série de pages neuves, contiguës dans l'espace IOVA seulement.
/// Le périphérique reste désarmé. Toutes les adresses physiques viennent du noyau.
pub(crate) fn preparer(token: Token, droits: &[u8], iova: u64) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    exige(
        u.disponible.get()
            && !u.domaines[k].quarantaine
            && u.domaines[k].token == Some(token)
            && !u.domaines[k].did_present
            && u.domaines[k].destination_privee.is_none()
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
        .filter(|v| v >> u.largeur == 0)
        .ok_or(Error::Geometry)?;
    // Décompte exact des préfixes nécessaires aux quatre niveaux.
    let n = [21, 30, 39]
        .iter()
        .try_fold(1usize, |n, s| {
            n.checked_add(usize::try_from((fin >> s) - (iova >> s) + 1).ok()?)
        })
        .ok_or(Error::Geometry)?;
    construire_prive(
        u,
        k,
        n,
        droits
            .iter()
            .enumerate()
            .map(|(i, &d)| (iova + i as u64 * 4096, d)),
    )?;
    u.publier_contextes(k, true)?;
    u.domaines[k].quarantaine = false;
    Ok(())
}

// Sous UNITES, entrée vide, sortie encore en quarantaine. Le nettoyage
// du cache privé ne crée aucune référence depuis la racine matérielle.
fn construire_prive(
    u: &mut Unite,
    k: usize,
    n: usize,
    pages: impl ExactSizeIterator<Item = (u64, u8)>,
) -> Result<()> {
    let d = &u.domaines[k];
    exige(
        !d.did_present
            && d.route.is_none()
            && d.irq.is_none()
            && !d.emprunt
            && !d.moteurs
            && d.pages.is_empty()
            && d.feuilles.is_empty()
            && d.arbre.is_empty()
            && d.traductions_attendues.is_empty()
            && pages.len() != 0,
    )?;
    if pages
        .len()
        .checked_add(n)
        .and_then(|v| v.checked_add(u.service.len()))
        .is_none_or(|v| v > u.domaines[k].budget_cadres)
    {
        return Err(Error::Exhausted);
    }
    u.domaines[k]
        .pages
        .try_reserve_exact(pages.len())
        .map_err(|_| Error::Exhausted)?;
    u.domaines[k]
        .feuilles
        .try_reserve_exact(pages.len())
        .map_err(|_| Error::Exhausted)?;
    u.domaines[k]
        .arbre
        .try_reserve_exact(n)
        .map_err(|_| Error::Exhausted)?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    let construire = (|| {
        for (adresse, d) in pages {
            let f = epingler(u.largeur)?;
            u.domaines[k].pages.push(f);
            let did = u.domaines[k].did;
            u.domaines[k].feuilles.push(tables::Feuille {
                did,
                iova: adresse,
                cadre: f.pa,
                droits: d,
            });
            publier(f, u.ligne);
        }
        let mut cadres = Vec::new();
        cadres.try_reserve_exact(n).map_err(|_| Error::Exhausted)?;
        for _ in 0..n {
            let f = epingler(u.largeur)?;
            u.domaines[k].arbre.push(f);
            cadres.push(f.pa);
        }
        let mots = tables::construire_traductions(
            u.profil.cap,
            u.largeur,
            2,
            u.domaines[k].did,
            &cadres,
            &u.domaines[k].feuilles,
        )
        .map_err(|_| Error::Geometry)?;
        exige(mots.len() / 512 == n)?;
        for (f, bloc) in u.domaines[k].arbre.iter().zip(mots.chunks_exact(512)) {
            for (i, &v) in bloc.iter().enumerate() {
                f.mem.w64(i * 8, v);
            }
            publier(*f, u.ligne);
            for (i, &v) in bloc.iter().enumerate() {
                exige(f.mem.r64(i * 8) == v)?;
            }
        }
        u.domaines[k].traductions_attendues = mots;
        Ok(())
    })();
    if let Err(e) = construire {
        // Même sur épuisement, ne rendre que si les contextes sont restés fermés.
        u.verifier()?;
        rendre(&mut u.domaines[k].pages);
        rendre(&mut u.domaines[k].arbre);
        u.domaines[k].feuilles.clear();
        u.domaines[k].quarantaine = false;
        return Err(e);
    }
    Ok(())
}

#[cfg(feature = "ethernet-oem-ram")]
pub(crate) use reservation::invite;

pub(crate) use reservation::{
    BorneRetrait, Cycle, DemandeActive, Detention, Issue, Persistance, Phase, Proposition,
    Publication, Recu as RecuPrive,
};

// La réservation seule ne confère aucun droit de publication.
#[allow(dead_code)]
pub(in crate::hardware) mod reservation {
    use super::super::port_oem::lecture::{Mac, profil};
    use super::super::suivi_irq::files::anneaux::Bases;
    use super::*;
    use novaos_vtd_multi::{Droits, Mapping, Plage, Traduction};

    use super::super::port_oem::retrait::Autorite;

    mod sceau {
        pub trait Exclusif {}
    }
    #[cfg(feature = "ethernet-oem-ram")]
    pub(crate) mod invite {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vtd_natif/invite_oem.rs"));
    }
    #[cfg(all(
        feature = "ethernet-oem-froid-ram",
        target_os = "none",
        target_arch = "x86_64"
    ))]
    pub(super) fn laboratoire_froid(u: &Unite) -> bool {
        u.base == 0xfed9_1000
            && u.laboratoire.as_ref().is_some_and(|file| file.origine == u.base)
    }
    #[cfg(test)]
    pub(super) use sceau::Exclusif;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Phase {
        Avant,
        Contextes,
        Route,
        Reprise,
        Retrait(BorneRetrait),
        Programmation(BorneProgrammation),
    }

    // Le choix est définitif avant la première publication. Seule la
    // construction spécialisée sait associer le transport à son autorité.
    pub(crate) enum Cycle<K, A: Publication<K>> {
        PublicationSeule,
        Immediat,
        Anneaux(Programme<K, A>),
    }

    use super::super::port_oem::{CaptureCause, OrigineCause, Port};
    use super::super::suivi_irq::files::anneaux::{self, CanalAnneaux, PlanAnneaux};

    pub(crate) struct VuePubliee<'a> {
        pub canal: u64,
        pub cible: acquits::Cible,
        pub destination: u32,
        pub cartes: &'a [Mapping],
        pub bar: (u64, usize),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum BorneProgrammation {
        Plan,
        Prise,
        Detention,
        Acces(u8),
        Fin,
        Retour,
    }

    // Même exclusion que Publication, sans attente, allocation ni réentrée.
    // Le fournisseur épingle aussi la provenance du plan PORTAL, la garde
    // des agents, les pointeurs hérités drainés et les pages initialisées.
    // BME et moteurs fermés sur tout l'intervalle. La prise et SWFLAG
    // exigent leur titre propre. Aucun implémentant dans le noyau livré.
    pub(crate) trait ProgrammationAnneaux<K>: Publication<K> {
        fn bases(&self, cible: acquits::Cible) -> Option<Bases>;
        // Effets représentés du mot déjà déposé ou lu par le Port. Aucune
        // valeur de relecture ne peut être fournie par ces rappels.
        fn apres_depot(&self, cible: acquits::Cible, mot: anneaux::MotAnneau) -> Option<()>;
        fn apres_lecture(&self, cible: acquits::Cible, offset: u16, valeur: u32) -> Option<()>;
        fn charge_alx(&self, cible: acquits::Cible) -> Option<[u32; 9]>;
        fn verifier_programmation(
            &self,
            cle: &K,
            lot: &Self::Lot,
            vue: &VuePubliee<'_>,
            plan: &PlanAnneaux,
            borne: BorneProgrammation,
        ) -> Option<()>;
        fn verifier_prise(&self, cle: &K, lot: &Self::Lot, vue: &VuePubliee<'_>) -> Option<()>;
        // Port neuf, déjà borné par la délégation indépendante. Son
        // propriétaire conserve la prise et les mappings même sur refus.
        fn avec_port(&self, action: impl FnOnce(&mut Port<'_, K>) -> Option<()>) -> Option<()>;
        // Couverture UC/NX exclusive, même vue que le canal de transport.
        fn page_active(&self, bus: u64, virtuelle: usize) -> Option<()>;
        // Source distincte d'observation de l'image chargée, jamais l'écho.
        fn observation_charge_disponible(&self, cible: acquits::Cible) -> Option<()>;
    }

    /// Sous les mêmes emprunts depuis la publication. Le fournisseur doit
    /// garantir explicitement le droit de retrait, la provenance, la maîtrise
    /// continue des agents et l'absence historique de BME, moteurs, trafic et
    /// prêts. Vérifier l'image ALX réellement chargée, puis la neutralisation
    /// des pointeurs dès Drainage et jusqu'au rendu. Après RetourPort, seules
    /// les preuves épinglées sont consultables, sans reprise de la MAC/du PHY.
    /// Les contraintes de verrouillage de Publication s'appliquent partout.
    pub(crate) trait FinProgrammee<'p, K>: ProgrammationAnneaux<K> {
        // Transfert par valeur. La régie reste occupée et le port n'est
        // plus un sous-objet de la régie pendant tout le prêt. L'emprunt
        // 'p est celui des titres PCI immuables, sans emprunt de Self.
        fn extraire_port(&mut self) -> Option<Port<'p, K>>;
        // Ranger l'objet même sur refus. Ni réouverture, ni rendu des
        // ressources. Aucun droit d'accès au périphérique à cette borne.
        fn ranger_port(&mut self, port: Port<'p, K>) -> Option<()>;
        fn verifier_fin_programmee(
            &self,
            cle: &K,
            lot: &Self::Lot,
            vue: &VuePubliee<'_>,
            plan: &PlanAnneaux,
            borne: BorneRetrait,
        ) -> Option<()>;
    }

    pub(crate) struct Programme<K, A: Publication<K>> {
        origine: acquits::Cible,
        mots: PlanAnneaux,
        executer: fn(
            &Recu,
            &mut Unite,
            usize,
            &K,
            &mut A,
            &A::Lot,
            A::Alias,
            &VuePubliee<'_>,
            &Self,
            &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue>,
    }

    impl<K: Eq, A: ProgrammationAnneaux<K>> Cycle<K, A> {
        pub(crate) fn anneaux(origine: acquits::Cible, mots: PlanAnneaux) -> Self {
            Self::Anneaux(Programme {
                origine,
                mots,
                executer: programmer_lot::<K, A>,
            })
        }
    }

    impl<'p, K: Eq, A: FinProgrammee<'p, K>> Cycle<K, A> {
        pub(crate) fn anneaux_et_retrait(origine: acquits::Cible, mots: PlanAnneaux) -> Self {
            Self::Anneaux(Programme {
                origine,
                mots,
                executer: programmer_et_retirer::<K, A>,
            })
        }
    }

    // Les rôles correspondent à plan(), sans nouvelle allocation sous UNITES.
    fn bases_publiees(mac: Mac, cartes: &[Mapping]) -> Option<Bases> {
        use Droits::*;
        let alx = mac == Mac::Alx;
        let n = if alx { 3 } else { 2 };
        let tampons = 256usize.checked_mul(2048)?.div_ceil(PAGE);
        (cartes.len() == n + 2 * tampons).then_some(())?;
        for (i, m) in cartes.iter().enumerate() {
            let t = m.traduction;
            let droit = if i < n {
                if !alx {
                    LectureEcriture
                } else if i == 2 {
                    Ecriture
                } else {
                    Lecture
                }
            } else {
                let j = (i - n) % tampons;
                let premier = cartes[i - j].traduction.iova;
                (t.iova == premier.checked_add(u64::try_from(j.checked_mul(PAGE)?).ok()?)?)
                    .then_some(())?;
                if i < n + tampons { Lecture } else { Ecriture }
            };
            (t.droits == droit && t.ram.octets == PAGE as u64 && t.iova % PAGE as u64 == 0)
                .then_some(())?;
        }
        Some(Bases {
            tx: cartes[0].traduction.iova,
            rx: cartes[1].traduction.iova,
            retour: alx.then(|| cartes[2].traduction.iova),
        })
    }

    // Après la dernière borne du dépôt, ne plus appeler le fournisseur
    // pour recalculer une base avant l'accès. Les adresses effectives
    // proviennent des feuilles contrôlées et restent figées sous UNITES.
    struct CanalEpingle<'a, 'p, K, A> {
        regie: &'a A,
        cible: acquits::Cible,
        bases: Bases,
        mots: super::super::port_oem::RegistresAnneaux<'a, 'p, K>,
    }
    impl<K: Eq, A: ProgrammationAnneaux<K>> CanalAnneaux<acquits::Cible>
        for CanalEpingle<'_, '_, K, A>
    {
        fn bases(&self, c: acquits::Cible) -> Option<Bases> {
            (c == self.cible).then_some(self.bases)
        }
        fn deposer(&self, c: acquits::Cible, m: anneaux::MotAnneau) -> Option<()> {
            (c == self.cible).then_some(())?;
            self.mots.deposer(m)?;
            self.regie.apres_depot(c, m)
        }
        fn observer(&self, c: acquits::Cible, o: u16) -> Option<u32> {
            (c == self.cible).then_some(())?;
            let valeur = self.mots.observer(o)?;
            self.regie.apres_lecture(c, o, valeur)?;
            Some(valeur)
        }
        fn charge_alx(&self, c: acquits::Cible) -> Option<[u32; 9]> {
            (c == self.cible).then_some(())?;
            self.regie.charge_alx(c)
        }
    }

    fn verifier_programme<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        file: &FileRetrait<'_>,
        cle: &K,
        r: &A,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        plan: &PlanAnneaux,
        bases: Bases,
        b: BorneProgrammation,
        port: Option<&Port<'_, K>>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<()> {
        use BorneProgrammation::*;
        use acquits::File;
        let c = vue.cible;
        let k = file.k;
        let mac = profil(c.pci.0, c.pci.1)?;
        borne(Phase::Programmation(b)).then_some(())?;
        let d = &file.u.domaines[k];
        let v = file.vue()?;
        if !v.present
            || v.cible != c
            || v.alias != [c.sid]
            || v.destination != Some(vue.destination)
            || d.destination_privee != Some(vue.destination)
            || d.moteurs
            || d.emprunt
            || crate::boot_id::current() != Some(c.boot)
            || r.cible(cle, lot)? != c
        {
            return None;
        }
        verifier_pages(file.u.base, d, recu).ok()?;
        file.u.verifier().ok()?;
        r.garde(cle, lot, c.pci, vue.bar)?;
        r.verifier_prise(cle, lot, vue)?;
        r.verifier_programmation(cle, lot, vue, plan, b)?;
        if mac == Mac::Alx {
            r.observation_charge_disponible(c)?;
        }
        if let Some(port) = port {
            port.pages_anneaux(cle, c.pci, vue.bar, |bus, va| r.page_active(bus, va))?;
            port.detenu_au_repos()?;
        }
        let suivi = r.irq();
        let valide = if matches!(b, Plan | Prise) {
            suivi.disponible_pour_prise()
        } else {
            suivi.ouvert() && suivi.nombre() == 0
        };
        (valide && r.bases(c)? == bases && borne(Phase::Programmation(b))).then_some(())
    }

    fn valider_plan<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &A,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<()> {
        let c = vue.cible;
        (demande.origine == c).then_some(())?;
        let mac = profil(c.pci.0, c.pci.1)?;
        let famille = match mac {
            Mac::Tgp => anneaux::Mac::Tgp,
            Mac::Alx => anneaux::Mac::Alx,
        };
        let bases = bases_publiees(mac, vue.cartes)?;
        let plan = anneaux::prescription(famille, bases)?;
        (plan == demande.mots
            && plan
                .iter()
                .all(|&(o, l, _)| l == 32 && usize::from(o) + 4 <= vue.bar.1))
        .then_some(())?;
        let file = FileRetrait {
            u,
            k,
            token: recu.token,
        };
        verifier_programme(
            recu,
            &file,
            cle,
            r,
            lot,
            vue,
            &plan,
            bases,
            BorneProgrammation::Plan,
            None,
            borne,
        )
    }

    fn programmer_sur_port<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &A,
        port: &mut Port<'_, K>,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<()> {
        use BorneProgrammation::*;
        let c = vue.cible;
        let mac = profil(c.pci.0, c.pci.1)?;
        let famille = match mac {
            Mac::Tgp => anneaux::Mac::Tgp,
            Mac::Alx => anneaux::Mac::Alx,
        };
        let plan = demande.mots;
        let bases = bases_publiees(mac, vue.cartes)?;
        let file = FileRetrait {
            u,
            k,
            token: recu.token,
        };
        let mut controle = |b, port: Option<&Port<'_, K>>| {
            verifier_programme(recu, &file, cle, r, lot, vue, &plan, bases, b, port, borne)
        };
        port.pages_anneaux(cle, c.pci, vue.bar, |bus, va| r.page_active(bus, va))?;
        controle(Prise, None)?;
        port.prendre_sous_garde(cle, &mut || controle(Prise, None))?;
        r.irq().ouvrir_pour_prise().then_some(())?;
        controle(Detention, Some(port))?;
        let mut indice = 0u8;
        let canal = CanalEpingle {
            regie: r,
            cible: c,
            bases,
            mots: port.registres_anneaux(cle, c.pci, vue.bar, bases)?,
        };
        anneaux::programmer(famille, c, vue.bar.1, &canal, plan, || {
            indice = indice.checked_add(1)?;
            controle(Acces(indice), Some(port))
        })?;
        controle(Fin, Some(port))?;
        Some(())
    }

    fn retour<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &A,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<()> {
        let c = vue.cible;
        let bases = bases_publiees(profil(c.pci.0, c.pci.1)?, vue.cartes)?;
        verifier_programme(
            recu,
            &FileRetrait {
                u,
                k,
                token: recu.token,
            },
            cle,
            r,
            lot,
            vue,
            &demande.mots,
            bases,
            BorneProgrammation::Retour,
            None,
            borne,
        )
    }

    fn programmer_lot<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &mut A,
        lot: &A::Lot,
        _alias: A::Alias,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<Issue> {
        programmer_controle(recu, u, k, cle, r, lot, vue, demande, borne)
    }

    fn programmer_controle<K: Eq, A: ProgrammationAnneaux<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &A,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<Issue> {
        valider_plan(recu, u, k, cle, r, lot, vue, demande, borne)?;
        let mut termine = false;
        r.avec_port(|port| {
            programmer_sur_port(recu, u, k, cle, r, port, lot, vue, demande, borne)?;
            termine = true;
            Some(())
        })?;
        termine.then_some(())?;
        retour(recu, u, k, cle, r, lot, vue, demande, borne)?;
        Some(Issue::Programme)
    }

    fn programmer_et_retirer<'p, K: Eq, A: FinProgrammee<'p, K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &mut A,
        lot: &A::Lot,
        alias: A::Alias,
        vue: &VuePubliee<'_>,
        demande: &Programme<K, A>,
        borne: &mut dyn FnMut(Phase) -> bool,
    ) -> Option<Issue> {
        valider_plan(recu, u, k, cle, r, lot, vue, demande, borne)?;
        let mut port = r.extraire_port()?;
        if programmer_sur_port(recu, u, k, cle, r, &mut port, lot, vue, demande, borne)
            .and_then(|_| retour(recu, u, k, cle, r, lot, vue, demande, borne))
            .is_none()
        {
            r.ranger_port(port)?;
            return None;
        }
        terminer_port(recu, u, k, cle, r, lot, alias, vue, port, borne, |r, b| {
            verifier_fin(cle, r, lot, vue, &demande.mots, b)
        })
    }

    // Le port est déjà pris. Les deux parcours ont le même terminateur,
    // mais seul le parcours persistant couvre les intervalles entre appels.
    fn terminer_port<'p, K: Eq, A: FinProgrammee<'p, K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &mut A,
        lot: &A::Lot,
        alias: A::Alias,
        vue: &VuePubliee<'_>,
        port: Port<'p, K>,
        borne: &mut dyn FnMut(Phase) -> bool,
        fin: impl Fn(&A, BorneRetrait) -> Option<()>,
    ) -> Option<Issue> {
        clore_port(
            recu,
            u,
            k,
            cle,
            r,
            lot,
            alias,
            vue,
            port,
            borne,
            fin,
            |r, p| r.ranger_port(p),
            None,
        )
    }

    // Seules les obligations du terminateur sont communes. La branche
    // sans trafic n'a ni moteur modèle à arrêter ni crédit à rapprocher.
    struct FinFlux<'a, A> {
        flux: &'a mut Flux,
        alx: bool,
        constat: Constat<acquits::Cible>,
        immobiliser: fn(&mut A, acquits::Cible, Constat<acquits::Cible>) -> Option<()>,
    }

    fn clore_port<'p, K: Eq, A: Autorite<K>>(
        recu: &Recu,
        u: &mut Unite,
        k: usize,
        cle: &K,
        r: &mut A,
        lot: &A::Lot,
        alias: A::Alias,
        vue: &VuePubliee<'_>,
        mut port: Port<'p, K>,
        borne: &mut dyn FnMut(Phase) -> bool,
        fin: impl Fn(&A, BorneRetrait) -> Option<()>,
        ranger: impl FnOnce(&mut A, Port<'p, K>) -> Option<()>,
        activite: Option<FinFlux<'_, A>>,
    ) -> Option<Issue> {
        use super::super::port_oem::retrait;
        use BorneRetrait::*;
        use acquits::File;
        let c = vue.cible;
        let avis = activite.as_ref().map_or(Some(0), |a| a.flux.avis())?;
        let resultat = (|| {
            let file = FileRetrait {
                u,
                k,
                token: recu.token,
            };
            let v = file.vue()?;
            let route = (vue.destination, v.sequence);
            let chemin = ProgrammeSousGarde {
                file,
                recu,
                controle: |r: &A, b| {
                    borne(Phase::Retrait(b)).then_some(())?;
                    fin(r, b)?;
                    borne(Phase::Retrait(b)).then_some(())
                },
            };
            retrait::terminer(
                &mut port,
                cle,
                r,
                lot,
                c,
                alias,
                Some(route),
                activite.is_some(),
                chemin,
                // Vérifier la cible et le gel
                // avant le premier ordre de la séquence de repos.
                |_, regie, cle, lot, cible| {
                    regie.irq().gele_avec(avis).then_some(())?;
                    if let Some(a) = &activite {
                        (a.immobiliser)(regie, cible, a.constat)?;
                    }
                    (regie.cible(cle, lot)? == cible && regie.irq().gele_avec(avis)).then_some(())
                },
            )?;
            Some(())
        })();
        ranger(r, port)?;
        resultat?;
        fin(r, Rendre)?;
        let file = FileRetrait {
            u,
            k,
            token: recu.token,
        };
        let v = file.vue()?;
        let d = &file.u.domaines[k];
        (v.cible == c
            && v.alias == [c.sid]
            && !v.present
            && v.destination.is_none()
            && !d.moteurs
            && d.destination_privee == Some(vue.destination)
            && r.irq().scelle_avec(avis))
            .then_some(())?;
        verifier_pages(file.u.base, d, recu).ok()?;
        file.u.verifier().ok()?;
        if let Some(a) = activite {
            verifier_cases(d, a.alx, Some(a.flux))?;
            a.flux.observer(d, a.alx, false)?;
            a.flux.observer(d, a.alx, true)?;
        }
        // Après RetourPort, un simple gel ne vaut plus scellement, même
        // sans aucune IRQ. Vérifier phase, faute et compte dans le même mot.
        r.irq().scelle_avec(avis).then_some(())?;
        // Même index et vecteur réservés jusqu'ici. Le contrôle final
        // sérialise la décision avec la fermeture. Aucun rappel ensuite.
        borne(Phase::Retrait(Rendre)).then_some(Issue::Rendu)
    }

    fn verifier_fin<'p, K, A: FinProgrammee<'p, K>>(
        cle: &K,
        r: &A,
        lot: &A::Lot,
        vue: &VuePubliee<'_>,
        plan: &PlanAnneaux,
        b: BorneRetrait,
    ) -> Option<()> {
        let c = vue.cible;
        r.verifier_retrait_non_arme(
            cle,
            lot,
            vue.canal,
            c,
            vue.destination,
            vue.cartes,
            vue.bar,
            b,
        )?;
        r.verifier_fin_programmee(cle, lot, vue, plan, b)?;
        r.garde(cle, lot, c.pci, vue.bar)?;
        (r.cible(cle, lot)? == c
            && crate::boot_id::current() == Some(c.boot)
            && !r.irq().incident()
            && r.irq().nombre() == 0)
            .then_some(())
    }

    struct ProgrammeSousGarde<'a, F> {
        file: FileRetrait<'a>,
        recu: &'a Recu,
        controle: F,
    }
    impl<K, R: Autorite<K>, F: FnMut(&R, BorneRetrait) -> Option<()>>
        super::super::port_oem::retrait::Chemin<K, R> for ProgrammeSousGarde<'_, F>
    {
        fn file<'a>(&'a mut self, r: &'a mut R) -> impl acquits::File + 'a
        where
            K: 'a,
        {
            FileBornee {
                file: &mut self.file,
                avant_coupure: || (self.controle)(r, BorneRetrait::DmaAvant),
            }
        }
        fn verifier(&mut self, r: &R, b: BorneRetrait) -> Option<()> {
            (self.controle)(r, b)?;
            let d = &self.file.u.domaines[self.file.k];
            (!d.moteurs
                && !d.emprunt
                && d.quarantaine
                && d.token == Some(self.recu.token)
                && d.destination_privee == Some(self.recu.destination)
                && d.irq == Some((usize::from(self.recu.cible.index), self.recu.cible.vecteur)))
            .then_some(())?;
            verifier_pages(self.file.u.base, d, self.recu).ok()?;
            self.file.u.verifier().ok()
        }
    }

    pub(crate) use super::super::port_oem::retrait::BorneRetrait;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Issue {
        Refus,
        Prive,
        Annule,
        SoldeConcurrent,
        Conserve(Phase),
        Publie,
        Maintenu,
        Identifie(u32),
        Programme,
        Rendu,
    }

    /// Aucun implémentant natif. L'emprunt exclusif de la régie et de son
    /// lot doit épingler, jusqu'au retour, l'autorisation explicite de publier,
    /// la liaison authentifiée du démarrage court à la remise complète et la
    /// garde ininterrompue. Le veto de Protegee reste nécessaire et ne suffit
    /// pas. Ni égalité de champs ni titre passif ne confèrent cette autorité.
    ///
    /// Sous UNITES, toutes les consultations portent sur l'état déjà épinglé
    /// et sont bornées, sans allocation, IPC, verrou ni rappel au courtier.
    /// Vérifier aussi l'identité de la clé et du canal, les droits et chaque
    /// mapping dans l'ordre. Renvoyer le BAR couvert, jamais une délégation.
    pub(crate) trait Publication<K>: sceau::Exclusif + Autorite<K> {
        fn verifier_publication(
            &self,
            cle: &K,
            lot: &Self::Lot,
            canal: u64,
            cible: acquits::Cible,
            destination: u32,
            cartes: &[Mapping],
            phase: Phase,
        ) -> Option<(u64, usize)>;
        /// Sous les mêmes emprunts depuis la première exposition, prouver
        /// le droit de retirer le lot exact, l'origine et la continuité de
        /// garde, la maîtrise des agents et l'absence historique d'armement,
        /// trafic et prêts. Un bilan final nul ne suffit pas. Pour ce cycle,
        /// les opérations héritées doivent être bornées, sans IPC ni reprise
        /// de verrou, et maintenir l'exclusion des producteurs jusqu'au rendu.
        fn verifier_retrait_non_arme(
            &self,
            cle: &K,
            lot: &Self::Lot,
            canal: u64,
            cible: acquits::Cible,
            destination: u32,
            cartes: &[Mapping],
            bar: (u64, usize),
            borne: BorneRetrait,
        ) -> Option<()>;
    }

    // Le superviseur fournit une allocation déjà possédée, hors des deux
    // verrous. Le noyau ne fabrique ni l'autorité ni son témoin d'intervalle.
    use alloc::boxed::Box;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum BorneDetention {
        Publication(Phase),
        Programmation(BorneProgrammation),
        PortPris,
        Reprise,
        Annulation,
    }

    /// Contrat scellé par Publication. Seul le laboratoire l'implémente.
    /// Le fournisseur maintient sans interruption, y compris hors UNITES,
    /// l'origine authentifiée (liaison des identités de 16 et 32 octets),
    /// la garde initiale, les titres et l'exclusion des agents, du trafic,
    /// de BME et des moteurs. Il atteste depuis l'origine du témoin jusqu'à
    /// cette borne, pour le lot exact. Une perte même réparée est terminale.
    /// Ni un échantillon courant ni le verrou ne couvrent cet intervalle.
    /// Consultation bornée, sans IPC, allocation, verrou ou réentrée. Aucun
    /// destructeur ne peut retirer une protection ou rendre une ressource.
    pub(crate) trait Persistance<K>: Publication<K> {
        type Temoin;
        fn verifier_intervalle(
            &self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            borne: BorneDetention,
        ) -> Option<()>;
    }

    /// La régie détient depuis avec_port le même port et ses dépendances.
    /// Toute substitution, perte de SWFLAG, modification d'INTx ou rupture
    /// de l'image chargée doit invalider le témoin, même après rétablissement.
    /// Consultation bornée, sans mutation du port, I/O, allocation, verrou,
    /// réentrée ni IPC. Ni une adresse ni un état courant ne prouvent la durée.
    /// Les consultations de pages et d'intervalle utilisent des observations
    /// épinglées. L'isolation sur refus reste logicielle, hors UNITES.
    pub(crate) trait ProgrammationPersistante<K>:
        Persistance<K> + ProgrammationAnneaux<K>
    {
        fn consulter_port(&self, action: impl FnOnce(&Port<'_, K>) -> Option<()>) -> Option<()>;
    }

    /// Branche privée interceptée. Le fournisseur possède le même Port,
    /// moteur et mapping UC/NX exclusif avec droit de déposer/lire un mot
    /// de 32 bits ; le droit des anneaux ne les confère pas. Sa garde couvre
    /// la page standard, le sélecteur de variante, la maîtrise des agents et
    /// la fin des commandes héritées depuis la remise. Un retour porte la
    /// corrélation observée par le transport. Aucun accès PC ni constructeur
    /// depuis Lecture. Consultations et transport bornés, sans verrou, IPC,
    /// allocation ni réentrée sous UNITES.
    pub(crate) trait IdentificationPhy<K>: ProgrammationPersistante<K> {
        fn droit_identification(
            &self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            registre: (u64, usize),
        ) -> Option<()>;
        // Accès dédié après validation, sans emprunt échappé ni appel
        // au fournisseur depuis le rappel. Le canal détient le moteur
        // exclusivement, y compris entre les emprunts ponctuels du Port.
        fn avec_moteur(
            &self,
            action: impl FnOnce(super::super::port_oem::Moteur<'_, '_, K>) -> Option<()>,
        ) -> Option<()>;
        fn canal_identification(
            &self,
            cible: acquits::Cible,
            registre: (u64, usize),
        ) -> Option<impl super::super::port_oem::retrait::TransportIdentite + '_>;
    }

    /// Branche terminale choisie avant publication. Le profil de cette
    /// branche est exclusivement celui dont l'alias complet vaut [sid].
    /// L'autorité conserve le même port et ses dépendances, y compris si
    /// ranger_port signale une perte APRÈS rangement. Aucun retour en service.
    /// Histoire indépendante du bilan final : droit de retrait, origine,
    /// titres, agents, garde et absence historique de BME, armement, trafic
    /// et prêts depuis le témoin initial, y compris hors UNITES. Preuves
    /// épinglées après retour local. Ni IPC ni allocation ni réentrée.
    pub(crate) trait FinPersistante<'p, K>:
        ProgrammationPersistante<K> + FinProgrammee<'p, K> + Autorite<K, Alias = [u16; 1]>
    {
        fn extraire_port_pris(&mut self) -> Option<Port<'p, K>>;
        fn verifier_histoire(
            &self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            plan: &PlanAnneaux,
            borne: BorneRetrait,
        ) -> Option<()>;
    }

    use super::super::suivi_irq::files::{Action, Bilan, Constat, Journal, Sens};

    // Profil Ethernet sans VLAN, hors FCS. Le slot DMA reste de 2048 octets.
    pub(crate) const TRAME_MAX: usize = 1514;
    const TRAME_MIN: usize = 60;
    #[derive(Clone, Copy)]
    pub(crate) enum Geste<'a> {
        Armer,
        Deposer {
            descripteur: [u8; 16],
            largeur: u8,
            charge: &'a [u8],
        },
        Avis,
        Observer,
        Solder,
        Fermer,
    }
    #[derive(Clone, Copy)]
    pub(crate) struct DemandeActive<'a> {
        pub cible: acquits::Cible,
        pub rx: bool,
        pub rang: u64,
        pub index: u8,
        pub geste: Geste<'a>,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum BorneActive {
        Droit,
        Suivi,
        Fin(BorneRetrait),
    }
    // Profil historique, avec témoins absolus du contrôleur RAM.
    #[cfg(not(feature = "ethernet-oem-observe-ram"))]
    pub(crate) struct EtatCarte {
        pub cible: acquits::Cible,
        pub fins: [u64; 2],
        pub indices: [u8; 2],
        pub longueurs: [u16; 2],
        pub causes: u32,
    }

    // Échantillon non destructif du profil observé. La régie ne fournit
    // ni rang, ni taille transférée, ni interprétation des descripteurs.
    #[cfg(any(test, feature = "ethernet-oem-observe-ram"))]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) struct LectureCarte {
        pub cible: acquits::Cible,
        pub causes: u32,
        pub consommateur_tx_alx: Option<u16>,
    }
    #[cfg(feature = "ethernet-oem-observe-ram")]
    pub(crate) use LectureCarte as EtatCarte;

    /// Contrat scellé réservé au modèle. Ni Persistance ni le plan MAC
    /// n'autorisent la transition. La garde couvre les intervalles hors
    /// UNITES et lie le même port, lot, témoin et titre à chaque effet.
    /// Les matériels réels restent fermés. Aucun fournisseur natif.
    /// Tous les rappels sont bornés, sans allocation, verrou, attente ni
    /// réentrée. Extraire déplace le port une fois, ranger le conserve
    /// même sur erreur. Après retour local, observations épinglées seules.
    pub(crate) trait ActivitePersistante<'p, K>:
        ProgrammationPersistante<K> + Autorite<K, Alias = [u16; 1]>
    {
        fn verifier_activite(
            &self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            plan: &PlanAnneaux,
            borne: BorneActive,
            comptes: Bilan,
        ) -> Option<()>;
        fn armer_modele(&mut self, cible: acquits::Cible) -> Option<()>;
        fn exposer_case(&mut self, cible: acquits::Cible, rx: bool) -> Option<()>;
        fn carte(&self) -> Option<EtatCarte>;
        // La régie contrôle la queue du slot à la longueur relue par le
        // noyau. La notation suit la décision du journal, jamais l'inverse.
        #[cfg(feature = "ethernet-oem-observe-ram")]
        fn verifier_suffixe(&self, rx: bool, rang: u64, n: u16) -> Option<()>;
        #[cfg(feature = "ethernet-oem-observe-ram")]
        fn noter_recolte(
            &mut self,
            cible: acquits::Cible,
            rx: bool,
            rang: u64,
            solde: bool,
        ) -> Option<()>;
        // Histoire continue sans publication TX pour ce lot, y compris
        // entre les appels. Reste épinglée après retour du Port et jusqu'à
        // Rendre. Une file vide à la clôture ne démontre pas cette histoire.
        #[cfg(feature = "ethernet-oem-observe-ram")]
        fn verifier_sans_tx(
            &self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            plan: &PlanAnneaux,
            borne: BorneRetrait,
        ) -> Option<()>;
        fn acquitter_avis(
            &mut self,
            cle: &K,
            lot: &Self::Lot,
            temoin: &Self::Temoin,
            vue: &VuePubliee<'_>,
            origine: OrigineCause,
            capture: &mut Option<CaptureCause>,
            ouvert: &mut dyn FnMut() -> bool,
        ) -> Option<()>;
        fn prendre_actif(&mut self) -> Option<Port<'p, K>>;
        fn immobiliser(
            &mut self,
            cible: acquits::Cible,
            fin: Constat<acquits::Cible>,
        ) -> Option<()>;
        fn ranger_actif(&mut self, port: Port<'p, K>) -> Option<()>;
    }

    // Un seul encours par sens. Les rangs sont absolus dans le journal.
    // Aucun bit du descripteur n'encode un tour.
    struct Flux {
        journal: Journal<acquits::Cible>,
        capture: Option<CaptureCause>,
        // Une seule capture par traitement IRQ. Conserver séparément le
        // dernier rang annoncé et la preuve encore due dans chaque sens.
        #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
        doubles: u64,
        #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
        preuves: [Option<(CaptureCause, CaseLue)>; 2],
        annonces: [u64; 2],
        vues: [u64; 2],
        // Les longueurs des cases soldées sont remplacées uniquement au solde
        // du rang suivant de la même case, après contrôle du journal du lot.
        soldes: [[u16; 256]; 2],
        vues_longueurs: [u16; 2],
        tx: Trame,
        rx: Option<Trame>,
    }

    struct Trame {
        octets: [u8; TRAME_MAX],
        utile: usize,
        deposee: usize,
    }
    impl Trame {
        fn vide() -> Self {
            Self { octets: [0; TRAME_MAX], utile: 0, deposee: 0 }
        }
        fn donnees(&self) -> &[u8] {
            &self.octets[..self.deposee]
        }
        fn charger_tx(&mut self, charge: &[u8]) -> Option<()> {
            let utile = charge.len();
            (14..=TRAME_MAX).contains(&utile).then_some(())?;
            self.utile = utile;
            self.deposee = utile.max(TRAME_MIN);
            self.octets[..utile].copy_from_slice(charge);
            self.octets[utile..self.deposee].fill(0);
            Some(())
        }
        fn conforme(&self, p: Region, off: usize) -> bool {
            self.donnees().iter().enumerate().all(|(i, &v)| p.r8(off + i) == v)
        }
    }
    fn lire<const N: usize>(p: Region, off: usize) -> Option<[u8; N]> {
        (off.checked_add(N)? <= PAGE).then_some(())?;
        Some(core::array::from_fn(|i| p.r8(off + i)))
    }
    fn inscrire(p: Region, off: usize, v: &[u8]) -> Option<()> {
        (!v.is_empty() && off % 8 == 0 && v.len() % 8 == 0 && off.checked_add(v.len())? <= PAGE)
            .then_some(())?;
        for (i, mot) in v.chunks_exact(8).enumerate() {
            p.w64(off + i * 8, u64::from_le_bytes(mot.try_into().ok()?));
        }
        Some(())
    }
    fn indice(rang: u64) -> Option<u8> {
        u8::try_from(rang.checked_sub(1)? % 256).ok()
    }
    // Profil du lot validé par le registre : deux tampons de 2048 par page.
    fn tampon(d: &Domaine, alx: bool, rx: bool, index: u8) -> Option<(Region, usize, u64)> {
        let j = usize::from(index);
        let anneaux = if alx { 3 } else { 2 };
        let page = anneaux + usize::from(rx) * 128 + j / 2;
        let off = j % 2 * 2048;
        let base = d
            .feuilles
            .get(page)?
            .iova
            .checked_add(u64::try_from(off).ok()?)?;
        base.checked_add(2047)?;
        Some((d.pages.get(page)?.mem, off, base))
    }
    fn description(alx: bool, rx: bool, adresse: u64, n: u16) -> [u8; 16] {
        let mut mot = [0; 16];
        if alx && !rx {
            mot[..2].copy_from_slice(&n.to_le_bytes());
            mot[7] = 128;
            mot[8..].copy_from_slice(&adresse.to_le_bytes());
        } else {
            mot[..8].copy_from_slice(&adresse.to_le_bytes());
            if !rx {
                mot[8..10].copy_from_slice(&n.to_le_bytes());
                mot[11] = 11;
            }
        }
        mot
    }
    fn retour_rx(alx: bool, index: u8, n: u16) -> [u8; 16] {
        let mut mot = [0; 16];
        if alx {
            mot[2..4].copy_from_slice(&(1 + 16 * u16::from(index)).to_le_bytes());
            mot[12..].copy_from_slice(&(0x80000000u32 | (u32::from(n) + 4)).to_le_bytes());
        } else {
            mot[8] = 3;
            mot[12..14].copy_from_slice(&n.to_le_bytes());
        }
        mot
    }
    #[cfg(test)]
    #[test]
    fn longueurs_et_limites_des_trames_oem() {
        let motif = [0x73; TRAME_MAX + 1];
        for n in [14usize, 47, 60, 64, 129, 157, 256, 1501, TRAME_MAX] {
            let mut t = Trame::vide();
            t.octets.fill(0xcc);
            t.charger_tx(&motif[..n]).unwrap();
            let fil = n.max(60);
            assert_eq!(t.utile, n);
            assert_eq!(t.deposee, fil);
            assert_eq!(&t.octets[..n], &motif[..n]);
            assert!(t.octets[n..fil].iter().all(|v| *v == 0));
            assert!(t.octets[fil..].iter().all(|v| *v == 0xcc));
            for alx in [false, true] {
                let desc = description(alx, false, 0x1234, fil as u16);
                let d = if alx { 0 } else { 8 };
                assert_eq!(u16::from_le_bytes([desc[d],desc[d+1]]), fil as u16);
                let r = retour_rx(alx, 255, fil as u16);
                let brut = u16::from_le_bytes([r[12],r[13]]) as usize;
                assert_eq!(brut, fil + if alx { 4 } else { 0 });
            }
        }
        let mut t = Trame::vide();
        assert!(t.charger_tx(&motif[..13]).is_none() && t.charger_tx(&motif).is_none());
        assert_eq!(t.deposee, 0);
    }
    // Sans trou ni parallélisme, les indices < soldes ont tous été
    // soldés au moins une fois. Le seul encours possible reste contrôlé
    // à la récolte. Ne jamais écraser une case inattendue au retour.
    fn verifier_cases(d: &Domaine, alx: bool, flux: Option<&Flux>) -> Option<()> {
        let b = flux.map(|f| f.journal.comptes());
        for rx in [false, true] {
            let compte = b.map(|x| if rx { x.rx } else { x.tx }).unwrap_or_default();
            let page = d.pages.get(usize::from(rx))?.mem;
            let pas = if alx && rx { 8 } else { 16 };
            for j in 0..=u8::MAX {
                if compte.depots != compte.soldes && indice(compte.depots)? == j {
                    continue;
                }
                let off = usize::from(j) * pas;
                let n = u64::from(flux.map_or(0, |f| f.soldes[usize::from(rx)][usize::from(j)]));
                if u64::from(j) < compte.soldes {
                    (60..=TRAME_MAX as u64).contains(&n).then_some(())?;
                } else {
                    (n == 0).then_some(())?;
                }
                let (bas, haut) = if u64::from(j) >= compte.soldes {
                    (0, 0)
                } else if rx && !alx {
                    (0, 3 | (n << 32))
                } else {
                    let adresse = tampon(d, alx, rx, j)?.2;
                    match (alx, rx) {
                        (true, true) => (adresse, 0),
                        (true, false) => (n | (1u64 << 63), adresse),
                        _ => (adresse, n | (11 << 24) | (1u64 << 32)),
                    }
                };
                (page.r64(off) == bas && (pas == 8 || page.r64(off + 8) == haut)).then_some(())?;
                if alx && rx {
                    let rrd = d.pages.get(2)?.mem;
                    let p = usize::from(j) * 16;
                    (rrd.r64(p) == 0 && rrd.r64(p + 8) == 0).then_some(())?;
                }
            }
            if pas == 8 {
                (2048..PAGE)
                    .step_by(8)
                    .all(|o| page.r64(o) == 0)
                    .then_some(())?;
            }
        }
        Some(())
    }

    // Vue de la seule case encore due dans son sens. Les mots sont lus
    // sur les pages du domaine, sans adresse ou longueur venant du pilote.
    #[cfg(any(test, feature = "ethernet-oem-observe-ram"))]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct CaseLue {
        mot: [u8; 16],
        rfd: u64,
        cons: Option<u16>,
    }

    #[cfg(any(test, feature = "ethernet-oem-observe-ram"))]
    struct Progression {
        fins: [u64; 2],
        causes: u32,
        cases: [Option<CaseLue>; 2],
    }

    #[cfg(any(test, feature = "ethernet-oem-observe-ram"))]
    impl CaseLue {
        // None extérieur : lecture incohérente. Some(None) : offre intacte
        // sans fin. Une longueur présente est toujours hors FCS.
        fn fin(self, alx: bool, rx: bool, index: u8, adresse: u64, tx: u16) -> Option<Option<u16>> {
            (self.rfd == (if alx && rx { adresse } else { 0 })
                && self.cons.is_some() == (alx && !rx))
                .then_some(())?;
            if rx {
                let initial = if alx {
                    [0; 16]
                } else {
                    description(false, true, adresse, 0)
                };
                if self.mot == initial {
                    return Some(None);
                }
                // RRD ALX avec FCS, DD/EOP TGP sans FCS. Vérifier tout le
                // mot, y compris les réserves, l'index RFD et le statut.
                let brut = u16::from_le_bytes([self.mot[12], self.mot[13]]);
                let n = if alx { brut.checked_sub(4)? } else { brut };
                ((TRAME_MIN..=TRAME_MAX).contains(&usize::from(n))
                    && self.mot == retour_rx(alx, index, n))
                .then_some(Some(n))
            } else {
                let off = if alx { 0 } else { 8 };
                let n = u16::from_le_bytes([self.mot[off], self.mot[off + 1]]);
                (n == tx && (TRAME_MIN..=TRAME_MAX).contains(&usize::from(n))).then_some(())?;
                let mut attendu = description(alx, false, adresse, n);
                if let Some(tete) = self.cons {
                    // TPD inchangé. Le curseur doit quitter précisément la
                    // case offerte. Ne jamais tronquer une tête hors anneau.
                    (self.mot == attendu).then_some(())?;
                    if tete == u16::from(index) {
                        return Some(None);
                    }
                    (tete == u16::from(index.wrapping_add(1))).then_some(Some(n))
                } else {
                    if self.mot == attendu {
                        return Some(None);
                    }
                    attendu[12] = 1; // DD
                    (self.mot == attendu).then_some(Some(n))
                }
            }
        }
    }

    #[cfg(any(test, feature = "ethernet-oem-observe-ram"))]
    impl Flux {
        // Sous UNITES après validation du lot et de toutes les cases hors
        // encours. Un seul dépôt non soldé permet de lever le modulo. Ceci
        // n'authentifie pas une écriture ancienne physiquement indiscernable.
        fn mesurer(
            &mut self,
            c: acquits::Cible,
            d: &Domaine,
            alx: bool,
            mut echantillon: impl FnMut() -> Option<LectureCarte>,
        ) -> Option<Progression> {
            let avant = echantillon()?;
            (avant.cible == c && avant.consommateur_tx_alx.is_some() == alx).then_some(())?;
            barrier();
            let b = self.journal.comptes();
            let mut fins = [b.tx.soldes, b.rx.soldes];
            let mut longueurs = self.vues_longueurs;
            let mut cases = [None; 2];
            for (i, compte) in [b.tx, b.rx].iter().enumerate() {
                let rx = i == 1;
                if compte.depots != compte.soldes {
                    (compte.soldes.checked_add(1)? == compte.depots).then_some(())?;
                    let index = indice(compte.depots)?;
                    let j = usize::from(index);
                    let (_, _, adresse) = tampon(d, alx, rx, index)?;
                    let page = if rx && alx { 2 } else { i };
                    let case = CaseLue {
                        mot: lire(d.pages.get(page)?.mem, j * 16)?,
                        rfd: if rx && alx {
                            d.pages.get(1)?.mem.r64(j * 8)
                        } else {
                            0
                        },
                        cons: if rx { None } else { avant.consommateur_tx_alx },
                    };
                    let tx = if rx {
                        0
                    } else {
                        u16::try_from(self.tx.deposee).ok()?
                    };
                    if let Some(n) = case.fin(alx, rx, index, adresse, tx)? {
                        fins[i] = compte.depots;
                        longueurs[i] = n;
                        cases[i] = Some(case);
                    }
                }
                // Pas de recul, de longueur changeante ou de progression
                // visible sans dépôt, y compris entre avis et récolte.
                let fin = fins[i];
                (fin >= compte.termines
                    && fin >= self.vues[i]
                    && fin >= self.annonces[i]
                    && (fin != self.vues[i] || longueurs[i] == self.vues_longueurs[i]))
                    .then_some(())?;
            }
            if let Some(tete) = avant.consommateur_tx_alx {
                (u64::from(tete) == fins[0] % 256).then_some(())?;
            }
            self.verifier_causes::<{ cfg!(feature = "ethernet-oem-mixte-ram") }>(
                alx, avant.causes, fins, cases,
            )?;
            self.vues = fins;
            self.vues_longueurs = longueurs;
            barrier();
            self.encours(d, alx)?;
            barrier();
            (echantillon()? == avant).then_some(Progression {
                fins,
                cases,
                causes: avant.causes,
            })
        }

        fn fin_a_annoncer(&self, rx: bool, rang: u64) -> Option<()> {
            let b = self.journal.comptes();
            let compte = if rx { b.rx } else { b.tx };
            let i = usize::from(rx);
            #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
            self.preuves[i].is_none().then_some(())?;
            (compte.depots == rang
                && compte.termines == compte.soldes
                && compte.soldes.checked_add(1)? == rang
                && self.annonces[i].checked_add(1)? == rang)
                .then_some(())
        }

        // Une cause ne fournit jamais un rang. Chacun de ses bits doit
        // correspondre à une fin relue sur le seul dépôt dû dans son sens.
        fn verifier_causes<const MIXTE: bool>(
            &self,
            alx: bool,
            brut: u32,
            fins: [u64; 2],
            cases: [Option<CaseLue>; 2],
        ) -> Option<()> {
            let bits = if alx { [0x8000, 0x10000] } else { [1, 128] };
            let masque = bits[0] | bits[1];
            (brut & !masque == 0 && (MIXTE || brut != masque)).then_some(())?;
            for (i, bit) in bits.into_iter().enumerate() {
                if brut & bit != 0 {
                    cases[i]?;
                    self.fin_a_annoncer(i == 1, fins[i])?;
                }
            }
            Some(())
        }

        // Seulement après verifier_cases, au début du retrait puis avant
        // Rendre. La garantie d'histoire du fournisseur reste obligatoire.
        fn sans_depot_tx(&self) -> Option<()> {
            let b = self.journal.comptes();
            (b.tx == Default::default()
                && b.rx.soldes > 0
                && b.rx.depots == b.rx.soldes
                && b.rx.termines == b.rx.soldes
                && self.annonces == [0, b.rx.soldes]
                && self.vues == self.annonces
                && self.vues_longueurs[0] == 0
                && self.soldes[0].iter().all(|n| *n == 0)
                && self.tx.utile == 0
                && self.tx.deposee == 0)
                .then_some(())
        }
    }

    #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
    impl Flux {
        // Appelé après la capture du Port et la seconde lecture stable.
        // Un avis groupé est demandé par TX. Son second rang est celui du
        // dépôt RX déjà vérifié, jamais une valeur proposée par le pilote.
        fn annoncer(&mut self, capture: CaptureCause, apres: &Progression) -> Option<()> {
            let origine = capture.origine;
            let mut preuves = self.preuves;
            let mut annonces = self.annonces;
            let mut nombre = self.doubles;
            if origine.autre_rang.is_some() {
                (!origine.rx).then_some(())?;
                nombre = nombre.checked_add(1)?;
            }
            for rx in [false, true] {
                let Some(rang) = origine.rang_pour(rx) else { continue };
                let i = usize::from(rx);
                self.fin_a_annoncer(rx, rang)?;
                (apres.fins[i] == rang).then_some(())?;
                preuves[i] = Some((capture, apres.cases[i]?));
                annonces[i] = rang;
            }
            self.preuves = preuves;
            self.annonces = annonces;
            self.doubles = nombre;
            Some(())
        }

        // Une nouvelle capture de l'autre sens peut déjà avoir remplacé
        // le brut courant. Relire la case contre sa propre preuve épinglée.
        fn verifier_preuve(
            &self,
            cible: acquits::Cible,
            destination: u32,
            rx: bool,
            rang: u64,
            case: CaseLue,
        ) -> Option<()> {
            let (capture, lue) = self.preuves[usize::from(rx)]?;
            let origine = capture.origine;
            (origine.cible == cible
                && origine.destination == destination
                && origine.rang_pour(rx)? == rang
                && lue == case)
                .then_some(())
        }
    }

    #[cfg(test)]
    mod essais_fins_observees {
        use super::*;

        #[test]
        fn tx_dd_ou_tete_du_tpd_sans_troncature() {
            for j in [0u8, 254, 255] {
                let fin = u16::from(j.wrapping_add(1));
                let adresse = 0x100000 + u64::from(j) * 2048;
                let mut case = CaseLue {
                    mot: description(false, false, adresse, 95),
                    rfd: 0,
                    cons: None,
                };
                assert_eq!(case.fin(false, false, j, adresse, 95), Some(None));
                case.mot[12] = 1;
                assert_eq!(case.fin(false, false, j, adresse, 95), Some(Some(95)));
                case.mot[12] = 3;
                assert_eq!(case.fin(false, false, j, adresse, 95), None);
                case.mot = description(true, false, adresse, 95);
                for tete in [None, Some(fin + 256), Some(42)] {
                    case.cons = tete;
                    assert_eq!(case.fin(true, false, j, adresse, 95), None);
                }
                case.cons = Some(u16::from(j));
                assert_eq!(case.fin(true, false, j, adresse, 95), Some(None));
                case.cons = Some(fin);
                assert_eq!(case.fin(true, false, j, adresse, 95), Some(Some(95)));
                assert_eq!(case.fin(true, false, j, adresse, 96), None);
                case.mot[8] ^= 1;
                assert_eq!(case.fin(true, false, j, adresse, 95), None);
            }
        }

        #[test]
        fn rx_longueur_brute_statut_et_adresse() {
            for alx in [false, true] {
                for n in [
                    0u16,
                    3,
                    59,
                    60,
                    63,
                    64,
                    1514,
                    1515,
                    1518,
                    1519,
                    0x4000,
                    u16::MAX,
                ] {
                    let mut case = CaseLue {
                        mot: [0; 16],
                        rfd: if alx { 0x27f800 } else { 0 },
                        cons: None,
                    };
                    if alx {
                        case.mot[2..4].copy_from_slice(&0xff1u16.to_le_bytes());
                        case.mot[15] = 128;
                    } else {
                        case.mot[8] = 3;
                    }
                    case.mot[12..14].copy_from_slice(&n.to_le_bytes());
                    let attendu = n
                        .checked_sub(if alx { 4 } else { 0 })
                        .filter(|v| (60..=1514).contains(v))
                        .map(Some);
                    assert_eq!(case.fin(alx, true, 255, 0x27f800, 0), attendu);
                    case.mot[if alx { 2 } else { 8 }] ^= 2;
                    assert_eq!(case.fin(alx, true, 255, 0x27f800, 0), None);
                }
            }
        }

        // Attribution sur les pages du test. La pièce de capture injectée
        // ici ne qualifie ni l'accès du Port ni une interruption matérielle.
        fn deux_fins(
            c: acquits::Cible,
            d: &Domaine,
            alx: bool,
            f: &mut Flux,
            tx: LectureCarte,
            double: LectureCarte,
        ) {
            let (page, position, adresse) = tampon(d, alx, true, 1).unwrap();
            f.deposer(
                d,
                alx,
                DemandeActive {
                    cible: c,
                    rx: true,
                    rang: 514,
                    index: 1,
                    geste: Geste::Deposer {
                        descripteur: description(alx, true, adresse, 0),
                        largeur: if alx { 8 } else { 16 },
                        charge: &[],
                    },
                },
            )
            .unwrap();
            let attente = f.mesurer(c, d, alx, || Some(tx)).unwrap();
            let valide = |f: &Flux, e: &Progression, brut| {
                f.verifier_causes::<true>(alx, brut, e.fins, e.cases)
            };
            assert!(valide(f, &attente, double.causes).is_none());
            page.put(position, &[0x39; 61]);
            let retour = d.pages[if alx { 2 } else { 1 }].mem;
            inscrire(retour, 16, &retour_rx(alx, 1, 61)).unwrap();
            let lecture = f.mesurer(c, d, alx, || Some(tx)).unwrap();
            assert_eq!(lecture.fins, [1, 514]);
            assert_eq!(f.vues_longueurs, [95, 61]);
            assert!(valide(f, &lecture, double.causes | 4).is_none());
            assert!(f.verifier_causes::<false>(alx, double.causes, lecture.fins, lecture.cases).is_none());
            valide(f, &lecture, double.causes).unwrap();
            let apres = f.mesurer(c, d, alx, || Some(LectureCarte { causes: 0, ..tx })).unwrap();
            assert!(apres.cases == lecture.cases);
            let mut capture = CaptureCause {
                origine: OrigineCause {
                    cible: c,
                    destination: 3,
                    rang: 1,
                    rx: false,
                    autre_rang: Some(513),
                },
                masque: double.causes,
                brut: double.causes,
                avant_w1c: alx.then_some(double.causes),
                w1c: alx.then_some(double.causes),
                residu: Some(0),
                terminee: true,
            };
            let initial = f.journal.comptes();
            assert!(f.annoncer(capture, &apres).is_none());
            assert_eq!(f.annonces, [0, 513]);
            assert!(f.preuves.iter().all(Option::is_none));
            capture.origine.autre_rang = Some(514);
            f.annoncer(capture, &apres).unwrap();
            assert_eq!(f.avis(), Some(514));
            assert_eq!(f.annonces, [1, 514]);
            assert!(f.annoncer(capture, &apres).is_none());
            assert!(valide(f, &lecture, double.causes).is_none());
            assert!(f.journal.comptes() == initial);
            let mut perime = c;
            perime.incarnation -= 1;
            // TX puis RX pour TGP et l'ordre inverse pour ALX.
            for rx in [alx, !alx] {
                let i = usize::from(rx);
                let rang = apres.fins[i];
                let j = indice(rang).unwrap();
                let case = apres.cases[i].unwrap();
                assert!(f.verifier_preuve(perime, 3, rx, rang, case).is_none());
                assert!(f.verifier_preuve(c, 4, rx, rang, case).is_none());
                assert!(f.verifier_preuve(c, 3, rx, rang + 256, case).is_none());
                assert!(f.verifier_preuve(c, 3, rx, rang, apres.cases[1 - i].unwrap()).is_none());
                for action in [Action::Completer, Action::Solder] {
                    let relu = f.mesurer(c, d, alx, || Some(LectureCarte { causes: 0, ..tx })).unwrap();
                    f.verifier_preuve(c, 3, rx, rang, relu.cases[i].unwrap()).unwrap();
                    let sens = if rx { Sens::Rx } else { Sens::Tx };
                    f.journal.noter(&c, sens, action, rang, j).unwrap();
                }
                if alx && rx {
                    inscrire(retour, 16, &[0; 16]).unwrap();
                }
                f.soldes[i][usize::from(j)] = f.vues_longueurs[i];
                f.preuves[i] = None;
                assert!(f.verifier_preuve(c, 3, rx, rang, case).is_none());
                let b = f.journal.comptes();
                assert_eq!([b.tx.soldes, b.rx.soldes][i], rang);
                if rx == alx {
                    assert_eq!([b.tx.soldes, b.rx.soldes][1 - i], apres.fins[1 - i] - 1);
                    assert!(f.preuves[1 - i].is_some());
                }
            }
            assert!(f.preuves.iter().all(Option::is_none));
            assert_eq!(f.avis(), Some(514));
            verifier_cases(d, alx, Some(f)).unwrap();
        }

        // Les pages isolées viennent du banc de réservation hôte. Cet
        // essai ne construit ni autorité ni acquittement de retrait.
        #[test]
        fn rx_autonome_offre_due_cause_et_relecture() {
            for alx in [false, true] {
                let c = acquits::Cible {
                    boot: [13; 16],
                    titulaire: 8,
                    incarnation: 2,
                    epoque: 2,
                    unite: 4096,
                    segment: 0,
                    sid: 8,
                    did: 1,
                    index: 6,
                    vecteur: VECTEUR,
                    service: [0; 4],
                    pci: if alx {
                        (0xe0a11969, 0x02000010)
                    } else {
                        (0x15fc8086, 0x02000020)
                    },
                };
                let mut d = Domaine::nouveau(
                    &Remise {
                        vecteur: VECTEUR,
                        groupe: Group {
                            unit: c.unite,
                            group: 8,
                        },
                        rid: c.sid,
                        segment: 0,
                        titulaire: c.titulaire,
                        registres: Frame::allocate().unwrap().mem,
                        largeur: 48,
                        x2apic: false,
                        budget_cadres: 269,
                    },
                    c.did,
                    vec![c.sid],
                    Vec::new(),
                );
                let (lot, _) = plan(
                    profil(c.pci.0, c.pci.1).unwrap(),
                    Bases {
                        tx: 4096,
                        rx: 8192,
                        retour: alx.then_some(12288),
                    },
                    0x100000,
                    0x200000,
                    48,
                    novaos_vtd_multi::Domaine {
                        unite: c.unite,
                        did: c.did,
                    },
                )
                .unwrap();
                for m in lot {
                    let page = Frame::allocate().unwrap();
                    d.feuilles.push(tables::Feuille {
                        did: c.did,
                        iova: m.traduction.iova,
                        cadre: page.pa,
                        droits: bits(m.traduction.droits),
                    });
                    d.pages.push(page);
                }
                let mut f = Flux::neuf(c);
                let repos = LectureCarte {
                    cible: c,
                    causes: 0,
                    consommateur_tx_alx: alx.then_some(0),
                };
                let fin = LectureCarte {
                    causes: if alx { 0x10000 } else { 128 },
                    ..repos
                };
                assert!(f.sans_depot_tx().is_none());
                let mut autre = repos;
                autre.cible.incarnation = 1;
                assert!(f.mesurer(c, &d, alx, || Some(autre)).is_none());
                for rang in 1..=513 {
                    let j = indice(rang).unwrap();
                    let n = [95u16, 96, 97, 1514][usize::from(j) % 4];
                    let (p, off, adresse) = tampon(&d, alx, true, j).unwrap();
                    let retour = d.pages[if alx { 2 } else { 1 }].mem;
                    let loc = usize::from(j) * 16;
                    f.deposer(
                        &d,
                        alx,
                        DemandeActive {
                            cible: c,
                            rx: true,
                            rang,
                            index: j,
                            geste: Geste::Deposer {
                                descripteur: description(alx, true, adresse, 0),
                                largeur: if alx { 8 } else { 16 },
                                charge: &[],
                            },
                        },
                    )
                    .unwrap();
                    assert!(f.sans_depot_tx().is_none());
                    assert!(f.mesurer(c, &d, alx, || Some(fin)).is_none());
                    let vue = f.mesurer(c, &d, alx, || Some(repos)).unwrap();
                    assert_eq!(vue.fins, [0, rang - 1]);
                    p.put(off, &rang.to_le_bytes());
                    inscrire(retour, loc, &retour_rx(alx, j, n)).unwrap();
                    if alx {
                        let rfd = d.pages[1].mem;
                        rfd.w64(usize::from(j) * 8, adresse + 1);
                        assert!(f.mesurer(c, &d, alx, || Some(fin)).is_none());
                        rfd.w64(usize::from(j) * 8, adresse);
                    }
                    let e = f.mesurer(c, &d, alx, || Some(fin)).unwrap();
                    assert_eq!((e.fins, f.vues_longueurs), ([0, rang], [0, n]));
                    assert_eq!(f.journal.comptes().rx.termines, rang - 1);
                    f.annonces[1] = rang;
                    let v = f.mesurer(c, &d, alx, || Some(repos)).unwrap();
                    assert!(e.cases == v.cases && v.causes == 0);
                    f.journal
                        .noter(&c, Sens::Rx, Action::Completer, rang, j)
                        .unwrap();
                    if alx {
                        inscrire(retour, loc, &[0; 16]).unwrap();
                    }
                    f.journal
                        .noter(&c, Sens::Rx, Action::Solder, rang, j)
                        .unwrap();
                    f.soldes[1][usize::from(j)] = n;
                }
                verifier_cases(&d, alx, Some(&f)).unwrap();
                f.sans_depot_tx().unwrap();
                assert!(f.mesurer(c, &d, alx, || Some(fin)).is_none());
                let mut lectures = [repos, autre].into_iter();
                assert!(f.mesurer(c, &d, alx, || lectures.next()).is_none());

                // Au premier TX le retrait RX seul est définitivement exclu.
                f.deposer(
                    &d,
                    alx,
                    DemandeActive {
                        cible: c,
                        rx: false,
                        rang: 1,
                        index: 0,
                        geste: Geste::Deposer {
                            descripteur: description(alx, false, 0x100000, 95),
                            largeur: 16,
                            charge: &[7; 95],
                        },
                    },
                )
                .unwrap();
                assert!(f.sans_depot_tx().is_none());
                let tx = LectureCarte {
                    causes: if alx { 0x8000 } else { 1 },
                    ..repos
                };
                assert!(f.mesurer(c, &d, alx, || Some(tx)).is_none());
                assert_eq!(
                    f.mesurer(c, &d, alx, || Some(repos)).unwrap().fins,
                    [0, 513]
                );
                if !alx {
                    d.pages[0].mem.put(12, &[1]);
                }
                let tx = LectureCarte {
                    consommateur_tx_alx: alx.then_some(1),
                    ..tx
                };
                let e = f.mesurer(c, &d, alx, || Some(tx)).unwrap();
                assert_eq!(e.fins, [1, 513]);
                assert_eq!(f.journal.comptes().tx.termines, 0);
                assert_eq!(f.journal.comptes().tx.soldes, 0);
                let double = LectureCarte {
                    causes: tx.causes | fin.causes,
                    ..tx
                };
                assert!(f.mesurer(c, &d, alx, || Some(double)).is_none());
                // Le TX 1 est achevé mais pas encore annoncé. Poursuivre
                // sur le même lot avec un prêt RX au rang 514, index 1.
                deux_fins(c, &d, alx, &mut f, tx, double);
                d.pages[0].mem.w64(4088, 1);
                assert!(verifier_cases(&d, alx, Some(&f)).is_none());
            }
        }
    }

    impl Flux {
        fn neuf(c: acquits::Cible) -> Self {
            Self {
                journal: Journal::neuf(c),
                capture: None,
                #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
                doubles: 0,
                #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
                preuves: [None; 2],
                annonces: [0; 2],
                vues: [0; 2],
                soldes: [[0; 256]; 2],
                vues_longueurs: [0; 2],
                tx: Trame::vide(),
                rx: None,
            }
        }

        fn avis(&self) -> Option<u64> {
            let total = self.annonces[0].checked_add(self.annonces[1])?;
            #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
            let total = total.checked_sub(self.doubles)?;
            Some(total)
        }
        #[cfg(not(feature = "ethernet-oem-observe-ram"))]
        fn carte(&mut self, c: acquits::Cible, etat: EtatCarte) -> Option<EtatCarte> {
            let b = self.journal.comptes();
            (etat.cible == c).then_some(())?;
            for (i, compte) in [b.tx, b.rx].iter().enumerate() {
                let fin = etat.fins[i];
                let n = usize::from(etat.longueurs[i]);
                (if fin == 0 { n == 0 } else { (TRAME_MIN..=TRAME_MAX).contains(&n) }).then_some(())?;
                (fin != self.vues[i] || etat.longueurs[i] == self.vues_longueurs[i]).then_some(())?;
                (fin >= compte.termines
                    && fin >= self.vues[i]
                    && fin >= self.annonces[i]
                    && fin <= compte.depots
                    && u64::from(etat.indices[i]) == fin % 256)
                    .then_some(())?;
            }
            self.vues = etat.fins;
            self.vues_longueurs = etat.longueurs;
            Some(etat)
        }
        // Avant progression, une fin visible au même index est ambiguë.
        // Après progression, la case et les octets sont contrôlés même
        // lorsqu'une opération de l'autre sens a déclenché la lecture.
        fn encours(&mut self, d: &Domaine, alx: bool) -> Option<()> {
            let b = self.journal.comptes();
            for (i, compte) in [b.tx, b.rx].iter().enumerate() {
                if compte.depots == compte.soldes {
                    continue;
                }
                let rx = i == 1;
                if self.vues[i] == compte.depots {
                    self.observer(d, alx, rx)?;
                    continue;
                }
                let index = indice(compte.depots)?;
                let (p, off, adresse) = tampon(d, alx, rx, index)?;
                let j = usize::from(index);
                let anneau = d.pages.get(i)?.mem;
                if alx && rx {
                    (anneau.r64(j * 8) == adresse
                        && lire::<16>(d.pages.get(2)?.mem, j * 16)? == [0; 16])
                        .then_some(())?;
                } else {
                    (lire::<16>(anneau, j * 16)? == description(alx, rx, adresse, self.tx.deposee as u16)).then_some(())?;
                }
                if !rx {
                    self.tx.conforme(p, off).then_some(())?;
                }
            }
            Some(())
        }
        fn observer(&mut self, d: &Domaine, alx: bool, rx: bool) -> Option<()> {
            let b = self.journal.comptes();
            let compte = if rx { b.rx } else { b.tx };
            #[cfg(feature = "ethernet-oem-observe-ram")]
            if !rx && compte.depots == 0 {
                return self.sans_depot_tx();
            }
            let index = indice(compte.depots)?;
            let off = usize::from(index) * 16;
            let (page, position, adresse) = tampon(d, alx, rx, index)?;
            let n = self.vues_longueurs[usize::from(rx)];
            let longueur = usize::from(n);
            (TRAME_MIN..=TRAME_MAX).contains(&longueur).then_some(())?;
            if rx {
                let attendu = if alx && compte.depots == compte.soldes {
                    [0; 16]
                } else {
                    retour_rx(alx, index, n)
                };
                if alx {
                    (d.pages.get(1)?.mem.r64(usize::from(index) * 8) == adresse).then_some(())?;
                }
                (lire::<16>(d.pages.get(if alx { 2 } else { 1 })?.mem, off)? == attendu)
                    .then_some(())?;
                if let Some(ancienne) = &self.rx {
                    (ancienne.deposee == longueur && ancienne.conforme(page, position)).then_some(())?;
                } else {
                    let mut trame = Trame::vide();
                    trame.utile = longueur;
                    trame.deposee = longueur;
                    page.bytes(position, &mut trame.octets[..longueur]);
                    self.rx = Some(trame);
                }
            } else {
                (longueur == self.tx.deposee).then_some(())?;
                let mut attendu = description(alx, false, adresse, n);
                if !alx {
                    attendu[12] = 1;
                }
                (lire::<16>(d.pages.first()?.mem, off)? == attendu && self.tx.conforme(page, position)).then_some(())?;
            }
            Some(())
        }
        fn deposer(&mut self, d: &Domaine, alx: bool, q: DemandeActive) -> Option<()> {
            let Geste::Deposer {
                descripteur: desc,
                largeur,
                charge,
            } = q.geste
            else {
                return None;
            };
            let (page, position, adresse) = tampon(d, alx, q.rx, q.index)?;
            let taille = if alx && q.rx { 8 } else { 16 };
            let off = usize::from(q.index) * taille;
            let anneau = d.pages.get(usize::from(q.rx))?.mem;
            let utile = charge.len();
            (if q.rx { utile == 0 } else { (14..=TRAME_MAX).contains(&utile) }).then_some(())?;
            let deposee = if q.rx { 0 } else { utile.max(TRAME_MIN) };
            (desc == description(alx, q.rx, adresse, u16::try_from(deposee).ok()?)
                && usize::from(largeur) == taille)
                .then_some(())?;
            self.journal.noter(
                &q.cible,
                if q.rx { Sens::Rx } else { Sens::Tx },
                Action::Deposer,
                q.rang,
                q.index,
            )?;
            if q.rx {
                self.rx = None;
            } else {
                self.tx.charger_tx(charge)?;
                page.put(position, self.tx.donnees());
                self.tx.conforme(page, position).then_some(())?;
            }
            inscrire(anneau, off, &desc[..taille])?;
            (lire::<8>(anneau, off)? == desc[..8]
                && (taille == 8 || lire::<8>(anneau, off + 8)? == desc[8..]))
                .then_some(())
        }
    }

    #[derive(Clone, Copy)]
    enum Operation<'a> {
        #[cfg(feature = "ethernet-oem-ram")]
        Lien(invite::CommandeLien<'a>),
        Active(DemandeActive<'a>),
        Identifier,
        Controle,
        Programmer(Proposition),
        Retirer,
    }

    // Données du plan uniquement. L'origine attendue vient toujours du registre.
    #[derive(Clone, Copy)]
    pub(crate) struct Proposition(pub acquits::Cible, pub PlanAnneaux);

    // Le type concret est effacé seulement après le choix du parcours.
    // Le dépôt possède l'allocation entière, sans pointeur vers lui-même.
    pub(crate) struct Detention<K, A: Persistance<K>> {
        cle: K,
        autorite: A,
        lot: A::Lot,
        temoin: A::Temoin,
        // Seule suite permise par la transition initiale. Un chemin
        // exposé ne retrouve jamais le droit d'annulation privée.
        origine: Option<(u64, (u64, usize), BorneDetention)>,
        suite: Option<
            fn(
                &mut Self,
                &Recu,
                &mut Unite,
                usize,
                Operation,
                &mut dyn FnMut(Phase) -> bool,
            ) -> Option<Issue>,
        >,
        programme: Option<Proposition>,
        flux: Option<Flux>,
    }

    impl<K, A: Persistance<K>> Detention<K, A> {
        pub(crate) fn nouvelle(cle: K, autorite: A, lot: A::Lot, temoin: A::Temoin) -> Self {
            Self {
                cle,
                autorite,
                lot,
                temoin,
                origine: None,
                suite: None,
                programme: None,
                flux: None,
            }
        }
    }

    impl<K: Eq, A: ProgrammationPersistante<K>> Detention<K, A> {
        pub(crate) fn avec_anneaux(cle: K, autorite: A, lot: A::Lot, temoin: A::Temoin) -> Self {
            Self {
                suite: Some(Self::anneaux),
                ..Self::nouvelle(cle, autorite, lot, temoin)
            }
        }

        // Ni extraction ni reconstruction du port. L'emprunt partagé ne
        // consulte que l'état logiciel, les titres et les observations épinglées.
        fn constater(&self, vue: &VuePubliee<'_>, plan: Proposition) -> Option<()> {
            self.constater_avec_avis(vue, plan, 0)
        }

        fn constater_avec_avis(
            &self,
            vue: &VuePubliee<'_>,
            plan: Proposition,
            avis: u64,
        ) -> Option<()> {
            let a = &self.autorite;
            let c = vue.cible;
            let mac = profil(c.pci.0, c.pci.1)?;
            let bases = bases_publiees(mac, vue.cartes)?;
            let famille = match mac {
                Mac::Tgp => anneaux::Mac::Tgp,
                Mac::Alx => anneaux::Mac::Alx,
            };
            (plan.0 == c
                && anneaux::prescription(famille, bases)? == plan.1
                && a.bases(c)? == bases
                && a.irq().ouvert()
                && a.irq().nombre() == avis)
                .then_some(())?;
            a.verifier_prise(&self.cle, &self.lot, vue)?;
            a.verifier_intervalle(
                &self.cle,
                &self.lot,
                &self.temoin,
                vue,
                BorneDetention::PortPris,
            )?;
            // Le profil TGP couvre deux pages MAC et ALX une seule.
            // Ne pas rappeler le fournisseur pendant son prêt partagé.
            let mut pages = [None; 2];
            let mut cible = pages.iter_mut();
            let mut constate = false;
            a.consulter_port(|port| {
                port.prise_initiale()?;
                port.pages_anneaux(&self.cle, c.pci, vue.bar, |bus, va| {
                    *cible.next()? = Some((bus, va));
                    Some(())
                })?;
                constate = true;
                Some(())
            })?;
            (constate && pages[0].is_some() && pages[1].is_some() == (mac == Mac::Tgp))
                .then_some(())?;
            for (bus, va) in pages.into_iter().flatten() {
                a.page_active(bus, va)?;
            }
            (a.irq().ouvert() && a.irq().nombre() == avis).then_some(())?;
            a.verifier_intervalle(
                &self.cle,
                &self.lot,
                &self.temoin,
                vue,
                BorneDetention::PortPris,
            )
        }

        fn anneaux(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue> {
            let (canal, bar, _) = self.origine?;
            let vue = VuePubliee {
                canal,
                bar,
                cible: recu.cible,
                destination: recu.destination,
                cartes: &recu.lot,
            };
            if let Some(plan) = self.programme {
                self.constater(&vue, plan)?;
                return Some(if !matches!(demande, Operation::Controle) {
                    Issue::Refus
                } else {
                    Issue::Maintenu
                });
            }
            if matches!(
                demande,
                Operation::Identifier | Operation::Retirer | Operation::Active(_)
            ) {
                return Some(Issue::Refus);
            }
            let Operation::Programmer(plan) = demande else {
                return Some(Issue::Maintenu);
            };
            let Cycle::Anneaux(p) = Cycle::<K, A>::anneaux(plan.0, plan.1) else {
                return None;
            };
            let a = &self.autorite;
            // Même exclusion transitoire que la publication sous UNITES.
            // Seule la fin vérifiée de cette opération permet de la lever.
            u.domaines[k].quarantaine = true;
            programmer_controle(
                recu,
                u,
                k,
                &self.cle,
                a,
                &self.lot,
                &vue,
                &p,
                &mut |phase| {
                    let Phase::Programmation(b) = phase else {
                        return false;
                    };
                    borne(phase)
                        && a.verifier_intervalle(
                            &self.cle,
                            &self.lot,
                            &self.temoin,
                            &vue,
                            BorneDetention::Programmation(b),
                        )
                        .is_some()
                        && borne(phase)
                },
            )?;
            self.constater(&vue, plan)?;
            self.programme = Some(plan);
            Some(Issue::Programme)
        }
    }

    impl<K: Eq, A: IdentificationPhy<K>> Detention<K, A> {
        pub(crate) fn avec_identification(
            cle: K,
            autorite: A,
            lot: A::Lot,
            temoin: A::Temoin,
        ) -> Self {
            Self {
                suite: Some(Self::identification),
                ..Self::nouvelle(cle, autorite, lot, temoin)
            }
        }

        fn identification(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue> {
            if !matches!(demande, Operation::Identifier) {
                return self.anneaux(recu, u, k, demande, borne);
            }
            let Some(plan) = self.programme else {
                return Some(Issue::Refus);
            };
            let (canal, bar, _) = self.origine?;
            let c = recu.cible;
            let vue = VuePubliee {
                canal,
                bar,
                cible: c,
                destination: recu.destination,
                cartes: &recu.lot,
            };
            let a = &self.autorite;
            let registre_pris = || {
                let mut adresse = None;
                a.consulter_port(|port| {
                    adresse = Some(port.registre_identification(&self.cle, c.pci, bar)?);
                    Some(())
                })?;
                adresse
            };
            let registre = registre_pris()?;
            let mut verifier = || {
                let d = &u.domaines[k];
                (d.token == Some(recu.token)
                    && !d.moteurs
                    && !d.emprunt
                    && !d.quarantaine
                    && d.destination_privee == Some(vue.destination)
                    && identite_etat(
                        u,
                        k,
                        recu.token,
                        usize::from(c.index),
                        Some(vue.destination),
                    )
                    .ok()
                        == Some(c))
                .then_some(())?;
                verifier_pages(u.base, d, recu).ok()?;
                u.verifier().ok()?;
                self.constater(&vue, plan)?;
                (registre_pris()? == registre).then_some(())?;
                a.garde(&self.cle, &self.lot, c.pci, bar)?;
                a.droit_identification(&self.cle, &self.lot, &self.temoin, &vue, registre)?;
                borne(Phase::Reprise).then_some(())
            };
            verifier()?;
            let id = {
                let mut transport = a.canal_identification(c, registre)?;
                super::super::port_oem::retrait::identifier_phy(
                    &mut transport,
                    &self.cle,
                    c,
                    bar,
                    registre,
                    verifier,
                    |action| a.avec_moteur(action),
                )?
            };
            // Deux mots lus. Cette incarnation ne peut plus redéposer de
            // commande PHY. Toute erreur ultérieure conserve le reçu publié.
            self.suite = Some(Self::anneaux);
            Some(Issue::Identifie(id))
        }
    }

    impl<K: Eq, A: ProgrammationPersistante<K>> Detention<K, A> {
        pub(crate) fn avec_fin<'p>(cle: K, autorite: A, lot: A::Lot, temoin: A::Temoin) -> Self
        where
            A: FinPersistante<'p, K>,
        {
            Self {
                suite: Some(Self::operation_avec_fin),
                ..Self::nouvelle(cle, autorite, lot, temoin)
            }
        }

        fn operation_avec_fin<'p>(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue>
        where
            A: FinPersistante<'p, K>,
        {
            if !matches!(demande, Operation::Retirer) || self.programme.is_none() {
                return self.anneaux(recu, u, k, demande, borne);
            }
            let plan = self.programme?;
            let (canal, bar, _) = self.origine?;
            let vue = VuePubliee {
                canal,
                bar,
                cible: recu.cible,
                destination: recu.destination,
                cartes: &recu.lot,
            };
            self.constater(&vue, plan)?;
            let Self {
                cle,
                autorite,
                lot,
                temoin,
                ..
            } = self;
            let entree = Phase::Retrait(BorneRetrait::Entree);
            borne(entree).then_some(())?;
            autorite.verifier_histoire(cle, lot, temoin, &vue, &plan.1, BorneRetrait::Entree)?;
            borne(entree).then_some(())?;
            // alias_unique a comparé la tranche entière avant UNITES.
            // La vue privilégiée et la continuité lient encore ce même SID.
            let alias = [vue.cible.sid];
            u.domaines[k].quarantaine = true;
            let port = autorite.extraire_port_pris()?;
            terminer_port(
                recu,
                u,
                k,
                cle,
                autorite,
                lot,
                alias,
                &vue,
                port,
                borne,
                |r, b| {
                    r.verifier_histoire(cle, lot, temoin, &vue, &plan.1, b)?;
                    verifier_fin(cle, r, lot, &vue, &plan.1, b)?;
                    r.verifier_histoire(cle, lot, temoin, &vue, &plan.1, b)
                },
            )
        }
    }

    impl<K: Eq, A: ProgrammationPersistante<K>> Detention<K, A> {
        pub(crate) fn avec_activite<'p>(cle: K, autorite: A, lot: A::Lot, temoin: A::Temoin) -> Self
        where
            A: ActivitePersistante<'p, K>,
        {
            Self {
                suite: Some(Self::operation_active),
                ..Self::nouvelle(cle, autorite, lot, temoin)
            }
        }

        fn operation_active<'p>(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue>
        where
            A: ActivitePersistante<'p, K>,
        {
            use Geste::*;
            let refus = Some(Issue::Refus);
            let Operation::Active(q) = demande else {
                if self.flux.is_some() || matches!(demande, Operation::Retirer) {
                    return refus;
                }
                return self.anneaux(recu, u, k, demande, borne);
            };
            let Some(plan) = self.programme else {
                return refus;
            };
            let c = recu.cible;
            if q.cible != c
                || (if matches!(q.geste, Armer | Fermer) {
                    q.rang != 0 || q.rx || q.index != 0
                } else {
                    indice(q.rang) != Some(q.index)
                })
            {
                return refus;
            }
            let (canal, bar, _) = self.origine?;
            let vue = VuePubliee {
                canal,
                bar,
                cible: c,
                destination: recu.destination,
                cartes: &recu.lot,
            };
            let alx = profil(c.pci.0, c.pci.1)? == Mac::Alx;
            let avis = self.flux.as_ref().map_or(Some(0), Flux::avis)?;
            self.constater_avec_avis(&vue, plan, avis)?;
            let Self {
                cle,
                lot,
                temoin,
                autorite: r,
                flux,
                ..
            } = self;
            let valider = |r: &A, etape, b| {
                (crate::boot_id::current() == Some(c.boot)
                    && !r.irq().incident()
                    && r.cible(cle, lot)? == c)
                    .then_some(())?;
                r.garde(cle, lot, c.pci, vue.bar)?;
                r.verifier_activite(cle, lot, temoin, &vue, &plan.1, etape, b)
            };
            let d = &u.domaines[k];
            verifier_cases(d, alx, flux.as_ref())?;
            #[cfg(feature = "ethernet-oem-observe-ram")]
            let mut lectures_avis = [None; 2];
            if matches!(q.geste, Armer) {
                if flux.is_some() {
                    return refus;
                }
                let mut f = Flux::neuf(c);
                valider(r, BorneActive::Droit, f.journal.comptes())?;
                #[cfg(feature = "ethernet-oem-observe-ram")]
                let e = f.mesurer(c, d, alx, || r.carte())?;
                #[cfg(not(feature = "ethernet-oem-observe-ram"))]
                let e = f.carte(c, r.carte()?)?;
                (e.causes == 0).then_some(())?;
                borne(Phase::Reprise).then_some(())?;
                // Jamais d'effacement du droit consommé, même si le premier
                // effet du modèle est suivi d'un refus ou d'une fermeture.
                *flux = Some(f);
                r.armer_modele(c)?;
            } else {
                let Some(f) = flux.as_mut() else { return refus };
                let b = f.journal.comptes();
                valider(r, BorneActive::Suivi, b)?;
                #[cfg(feature = "ethernet-oem-observe-ram")]
                let e = f.mesurer(c, d, alx, || r.carte())?;
                #[cfg(not(feature = "ethernet-oem-observe-ram"))]
                let e = {
                    let e = f.carte(c, r.carte()?)?;
                    f.encours(d, alx)?;
                    e
                };
                let i = usize::from(q.rx);
                let sens = if q.rx { Sens::Rx } else { Sens::Tx };
                let compte = if q.rx { b.rx } else { b.tx };
                let cause = match (alx, q.rx) {
                    (false, false) => 1,
                    (false, true) => 128,
                    (true, false) => 0x8000,
                    (true, true) => 0x10000,
                };
                borne(Phase::Reprise).then_some(())?;
                match q.geste {
                    Armer => return None,
                    Deposer { .. } => {
                        if f.journal.place(&c, sens) != Some(q.rang) {
                            return refus;
                        }
                        // La case du tour précédent est soldée, relue et
                        // disponible. Aucun avis résiduel pour ce sens.
                        (e.fins[i] == compte.soldes
                            && f.annonces[i] == compte.soldes
                            && e.causes & cause == 0)
                            .then_some(())?;
                        f.deposer(d, alx, q)?;
                        borne(Phase::Reprise).then_some(())?;
                        r.exposer_case(c, q.rx)?;
                    }
                    Avis => {
                        if compte.depots != q.rang || f.annonces[i].checked_add(1) != Some(q.rang) {
                            return refus;
                        }
                        let double = cfg!(feature = "ethernet-oem-mixte-ram")
                            && !q.rx
                            && e.causes == if alx { 0x18000 } else { 0x81 };
                        ((e.causes == cause || double) && e.fins[i] == q.rang).then_some(())?;
                        let origine = OrigineCause {
                            cible: c,
                            destination: vue.destination,
                            rang: q.rang,
                            rx: q.rx,
                            #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
                            autre_rang: double.then_some(b.rx.depots),
                        };
                        let mut ouvert = || {
                            borne(Phase::Reprise)
                                && d.token == Some(recu.token)
                                && d.alias.as_slice() == [c.sid]
                                && d.did_present
                                && d.irq == Some((usize::from(c.index), c.vecteur))
                                && d.route == Some((c.vecteur, vue.destination))
                                && crate::boot_id::current() == Some(c.boot)
                                && u.verifier().is_ok()
                        };
                        r.acquitter_avis(
                            cle,
                            lot,
                            temoin,
                            &vue,
                            origine,
                            &mut f.capture,
                            &mut ouvert,
                        )?;
                        ouvert().then_some(())?;
                        #[cfg(not(feature = "ethernet-oem-observe-ram"))]
                        {
                            (f.carte(c, r.carte()?)?.causes == 0).then_some(())?;
                            f.encours(d, alx)?;
                        }
                        #[cfg(feature = "ethernet-oem-observe-ram")]
                        {
                            // Le Port a mémorisé le mot lu, y compris si
                            // l'ICR a été consommé. Aucun second ICR ici.
                            let capture = f.capture?;
                            (capture.terminee
                                && capture.origine == origine
                                && capture.masque == (if alx { 0x18000 } else { 0x81 })
                                && capture.brut == e.causes
                                && capture.w1c == alx.then_some(capture.brut)
                                && capture.residu == Some(0))
                            .then_some(())?;
                            let apres = f.mesurer(c, d, alx, || r.carte())?;
                            (apres.causes == 0 && apres.fins == e.fins && apres.cases == e.cases)
                                .then_some(())?;
                            #[cfg(feature = "ethernet-oem-mixte-ram")]
                            {
                                (capture.avant_w1c == alx.then_some(capture.brut)).then_some(())?;
                                f.annoncer(capture, &apres)?;
                            }
                            for (j, lecture) in lectures_avis.iter_mut().enumerate() {
                                if i == j || double {
                                    *lecture = Some((apres.cases[j]?, f.vues_longueurs[j], capture.brut));
                                }
                            }
                        }
                        r.irq().signaler((e.causes == cause || double) && e.fins[i] == q.rang);
                        #[cfg(not(feature = "ethernet-oem-mixte-ram"))]
                        {
                            f.annonces[i] = q.rang;
                        }
                    }
                    Observer | Solder => {
                        let observer = matches!(q.geste, Observer);
                        if compte.depots != q.rang
                            || f.annonces[i] != q.rang
                            || compte.soldes.checked_add(1) != Some(q.rang)
                            || (observer && compte.termines != compte.soldes)
                            || (!observer && compte.termines != q.rang)
                        {
                            return refus;
                        }
                        (e.fins[i] == q.rang && e.causes & cause == 0).then_some(())?;
                        #[cfg(feature = "ethernet-oem-mixte-ram")]
                        f.verifier_preuve(c, vue.destination, q.rx, q.rang, e.cases[i]?)?;
                        // encours a relu la case et le tampon pour ce rang.
                        #[cfg(feature = "ethernet-oem-observe-ram")]
                        r.verifier_suffixe(q.rx, q.rang, f.vues_longueurs[i])?;
                        if !observer && alx && q.rx {
                            // Le pilote a récolté le RRD. Le relire avant
                            // consommation et vérifier son retour à zéro.
                            let rrd = d.pages.get(2)?.mem;
                            let off = usize::from(q.index) * 16;
                            inscrire(rrd, off, &[0; 16])?;
                            (lire::<16>(rrd, off)? == [0; 16]).then_some(())?;
                        }
                        f.journal.noter(
                            &c,
                            sens,
                            if observer {
                                Action::Completer
                            } else {
                                Action::Solder
                            },
                            q.rang,
                            q.index,
                        )?;
                        if !observer {
                            f.soldes[i][usize::from(q.index)] = f.vues_longueurs[i];
                        }
                        #[cfg(feature = "ethernet-oem-observe-ram")]
                        r.noter_recolte(c, q.rx, q.rang, !observer)?;
                        #[cfg(feature = "ethernet-oem-mixte-ram")]
                        if !observer {
                            f.preuves[i] = None;
                        }
                    }
                    Fermer => {
                        #[cfg(not(feature = "ethernet-oem-observe-ram"))]
                        (b.tx.soldes > 0).then_some(())?;
                        (b.rx.soldes > 0
                            && b.tx.depots == b.tx.soldes
                            && b.rx.depots == b.rx.soldes
                            && e.causes == 0
                            && e.fins == [b.tx.soldes, b.rx.soldes]
                            && f.annonces == e.fins)
                            .then_some(())?;
                        #[cfg(feature = "ethernet-oem-mixte-ram")]
                        f.preuves.iter().all(Option::is_none).then_some(())?;
                        f.observer(d, alx, false)?;
                        f.observer(d, alx, true)?;
                        let fin = f
                            .journal
                            .rapprocher(&c, e.fins[0], e.fins[1], b.rx.depots)?;
                        let n = f.avis()?;
                        let verifier = |a: &A, etape| {
                            valider(a, BorneActive::Fin(etape), b)?;
                            #[cfg(feature = "ethernet-oem-observe-ram")]
                            if b.tx.soldes == 0 {
                                a.verifier_sans_tx(cle, lot, temoin, &vue, &plan.1, etape)?;
                            }
                            // Avant le retour du Port, le constat de la régie doit
                            // décrire les deux mêmes soldes que le journal du dépôt.
                            if matches!(
                                etape,
                                BorneRetrait::Sources
                                    | BorneRetrait::Prets
                                    | BorneRetrait::AvantRetour
                            ) {
                                (a.files(cle, c)?.pour(&c)? == b).then_some(())?;
                            }
                            (a.irq().nombre() == n).then_some(())
                        };
                        verifier(r, BorneRetrait::Entree)?;
                        borne(Phase::Retrait(BorneRetrait::Entree)).then_some(())?;
                        u.domaines[k].quarantaine = true;
                        let port = r.prendre_actif()?;
                        return clore_port(
                            recu,
                            u,
                            k,
                            cle,
                            r,
                            lot,
                            [c.sid],
                            &vue,
                            port,
                            borne,
                            verifier,
                            A::ranger_actif,
                            Some(FinFlux {
                                flux: f,
                                alx,
                                constat: fin,
                                immobiliser: A::immobiliser,
                            }),
                        );
                    }
                }
            }
            let f = flux.as_ref()?;
            valider(r, BorneActive::Suivi, f.journal.comptes())?;
            (r.irq().ouvert() && r.irq().nombre() == f.avis()?).then_some(())?;
            #[cfg(feature = "ethernet-oem-observe-ram")]
            for (j, lecture) in lectures_avis.into_iter().enumerate() {
                let Some((case, n, cause)) = lecture else { continue };
                let rang = f.annonces[j];
                crate::hal::log(format_args!(
                    "OBS fin incarnation={} rx={} rang={} index={} mot={:032x} rfd={:016x} cons={:?} n={} cause={:08x}",
                    c.incarnation,
                    j == 1,
                    rang,
                    indice(rang)?,
                    u128::from_be_bytes(case.mot),
                    case.rfd,
                    case.cons,
                    n,
                    cause,
                ));
            }
            Some(Issue::Maintenu)
        }
    }

    trait Continue: Send {
        #[cfg(all(feature="ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-auto-ram"))))]
        fn comptes_tx_ram(&self) -> Option<[u64; 6]>;
        #[cfg(feature = "ethernet-oem-ram")]
        fn recolte(&self, rx: bool, rang: u64) -> Option<&Trame>;
        fn agir(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue>;
        fn bloquer(&mut self);
        fn alias_unique(&self, sid: u16) -> bool;
        fn verifier(&self, recu: &Recu, canal: Option<u64>, borne: BorneDetention) -> Option<()>;
    }

    impl<K: Send, A: Persistance<K> + Send> Continue for Detention<K, A>
    where
        A::Lot: Send,
        A::Temoin: Send,
    {
        fn agir(
            &mut self,
            recu: &Recu,
            u: &mut Unite,
            k: usize,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Option<Issue> {
            match self.suite {
                Some(f) => f(self, recu, u, k, demande, borne),
                None => Some(if !matches!(demande, Operation::Controle) {
                    Issue::Refus
                } else {
                    Issue::Maintenu
                }),
            }
        }
        #[cfg(all(feature="ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-auto-ram"))))]
        fn comptes_tx_ram(&self) -> Option<[u64; 6]> {
            let b = self.flux.as_ref()?.journal.comptes();
            Some([b.tx.depots, b.tx.termines, b.tx.soldes, b.rx.depots, b.rx.termines, b.rx.soldes])
        }
        #[cfg(feature = "ethernet-oem-ram")]
        fn recolte(&self, rx: bool, rang: u64) -> Option<&Trame> {
            let flux = self.flux.as_ref()?;
            let b = flux.journal.comptes();
            let c = if rx { b.rx } else { b.tx };
            (c.termines == rang && c.depots == rang && c.soldes.checked_add(1)? == rang).then_some(())?;
            if rx { flux.rx.as_ref() } else { Some(&flux.tx) }
        }
        fn bloquer(&mut self) {
            self.autorite.irq().bloquer();
            self.autorite.isoler(&self.cle);
        }
        fn alias_unique(&self, sid: u16) -> bool {
            self.autorite
                .alias(&self.cle, &self.lot)
                .is_some_and(|v| v.as_ref() == [sid])
        }
        fn verifier(&self, recu: &Recu, canal: Option<u64>, borne: BorneDetention) -> Option<()> {
            let (initial, bar, suite) = self.origine?;
            if borne != suite {
                return None;
            }
            let a = &self.autorite;
            let c = recu.cible;
            if canal.is_some_and(|v| v != initial)
                || a.cible(&self.cle, &self.lot)? != c
                || (self.programme.is_none() && !a.irq().disponible_pour_prise())
            {
                return None;
            }
            a.garde(&self.cle, &self.lot, c.pci, bar)?;
            let vue = VuePubliee {
                canal: initial,
                cible: c,
                destination: recu.destination,
                cartes: &recu.lot,
                bar,
            };
            a.verifier_intervalle(&self.cle, &self.lot, &self.temoin, &vue, borne)
        }
    }

    impl Recu {
        pub(crate) fn installer<K, A>(
            &mut self,
            canal: u64,
            mut objet: Box<Detention<K, A>>,
            borne: impl FnMut(Phase) -> bool,
        ) -> Issue
        where
            K: Send + 'static,
            A: Persistance<K> + Send + 'static,
            A::Lot: Send + 'static,
            A::Temoin: Send + 'static,
        {
            if self.detention.is_some() {
                return Issue::Refus;
            }
            let Detention {
                cle,
                autorite,
                lot,
                temoin,
                origine,
                ..
            } = &mut *objet;
            let mut initial = None;
            let issue = self.publier_controle(
                canal,
                cle,
                autorite,
                lot,
                Cycle::PublicationSeule,
                borne,
                Some(&mut |a, l, vue, phase| {
                    a.verifier_intervalle(cle, l, temoin, vue, BorneDetention::Publication(phase))?;
                    if phase == Phase::Avant {
                        initial = Some(vue.bar);
                    }
                    Some(())
                }),
            );
            // Un refus avant la première borne vérifiée ne donne aucune
            // permission d'annulation. Le reçu reste comptabilisé.
            *origine = match (initial, issue) {
                (Some(bar), Issue::Prive) => Some((canal, bar, BorneDetention::Annulation)),
                (Some(bar), Issue::Publie) => Some((canal, bar, BorneDetention::Reprise)),
                _ => None,
            };
            let inconnu = issue == Issue::Prive && origine.is_none();
            self.detention = Some(objet);
            if inconnu {
                Issue::Conserve(Phase::Avant)
            } else {
                issue
            }
        }

        // Reprise sans commande. Ne pas ouvrir chercher(), qui
        // refuse ce domaine à tous les consommateurs historiques. Le dépôt
        // sélectionne les opérations seulement depuis l'état Detenu.
        pub(crate) fn reprendre_detention(
            &mut self,
            canal: u64,
            mut borne: impl FnMut(Phase) -> bool,
        ) -> Issue {
            self.continuer(canal, Operation::Controle, &mut borne)
        }

        pub(crate) fn programmer_detention(
            &mut self,
            canal: u64,
            plan: Proposition,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            self.continuer(canal, Operation::Programmer(plan), borne)
        }

        pub(crate) fn identifier_detention(
            &mut self,
            canal: u64,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            self.continuer(canal, Operation::Identifier, borne)
        }

        pub(crate) fn activite_detention(
            &mut self,
            canal: u64,
            q: DemandeActive,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            self.continuer(canal, Operation::Active(q), borne)
        }

        pub(crate) fn retirer_detention(
            &mut self,
            canal: u64,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            self.continuer(canal, Operation::Retirer, borne)
        }

        fn continuer(
            &mut self,
            canal: u64,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            let Some(mut garde) = self.detention.take() else {
                return Issue::Conserve(Phase::Reprise);
            };
            let issue = self.sous_garde(&mut *garde, canal, demande, borne);
            if matches!(issue, Issue::Conserve(_)) {
                // Sans le verrou d'unité, le dépôt reste en cours d'opération.
                // Blocage logiciel uniquement, jamais de restitution ici.
                garde.bloquer();
            }
            self.detention = Some(garde);
            issue
        }

        fn sous_garde(
            &self,
            garde: &mut dyn Continue,
            canal: u64,
            demande: Operation,
            borne: &mut dyn FnMut(Phase) -> bool,
        ) -> Issue {
            let echec = Issue::Conserve(Phase::Reprise);
            // alias() peut allouer. L'autorité couvre aussi cette fenêtre.
            if !garde.alias_unique(self.cible.sid) {
                return echec;
            }
            let mut slot = UNITES.lock();
            let unique = slot
                .iter()
                .flat_map(|u| &u.domaines)
                .filter(|d| d.irq.is_some_and(|(_, v)| v == VECTEUR))
                .count()
                == 1;
            let Some(u) = slot.iter_mut().find(|u| u.base == self.token.group.unit) else {
                return echec;
            };
            let Some(k) = u.domaines.iter().position(|d| d.groupe == self.token.group) else {
                return echec;
            };
            let d = &u.domaines[k];
            let index = usize::from(self.cible.index);
            let valide = unique
                && index < 256
                && destination_valide(u, self.destination)
                && d.irq == Some((index, VECTEUR))
                && d.destination_privee == Some(self.destination)
                && !u
                    .domaines
                    .iter()
                    .enumerate()
                    .any(|(i, autre)| i != k && autre.irq.is_some_and(|(j, _)| j == index))
                && identite_etat(u, k, self.token, index, Some(self.destination)).ok()
                    == Some(self.cible)
                && verifier_pages(u.base, d, self).is_ok()
                && u.verifier().is_ok()
                && garde
                    .verifier(self, Some(canal), BorneDetention::Reprise)
                    .is_some()
                && borne(Phase::Reprise);
            if !valide {
                if u.domaines[k].token == Some(self.token) {
                    u.domaines[k].quarantaine = true;
                }
                return echec;
            }
            let mut etape = Phase::Reprise;
            let issue = garde.agir(self, u, k, demande, &mut |phase| {
                etape = phase;
                borne(phase)
            });
            // Retrait(Rendre) a déjà sérialisé la décision avec la fermeture.
            // Aucune validation faillible ni rappel entre décision et rendu.
            if let Some(Issue::Rendu) = issue {
                return self.rendre_apres_controle(u, k);
            }
            if let Some(resultat) = issue
                && verifier_pages(u.base, &u.domaines[k], self).is_ok()
                && u.verifier().is_ok()
                && (matches!(demande, Operation::Controle) || borne(Phase::Reprise))
            {
                if resultat == Issue::Programme {
                    u.domaines[k].quarantaine = false;
                }
                return resultat;
            }
            u.domaines[k].quarantaine = true;
            Issue::Conserve(etape)
        }
    }

    impl Recu {
        /// Seul le dépôt noyau arbitre le signal de fin. La borne est une
        /// section courte sous la garde de l'ordonnanceur, sans attente.
        pub(crate) fn publier<K, A: Publication<K>>(
            &mut self,
            canal: u64,
            cle: &K,
            regie: &mut A,
            lot: &mut A::Lot,
            cycle: Cycle<K, A>,
            borne: impl FnMut(Phase) -> bool,
        ) -> Issue {
            if self.detention.is_some() {
                return Issue::Refus;
            }
            self.publier_controle(canal, cle, regie, lot, cycle, borne, None)
        }

        // Même précondition de registre pour le constat de remise et la
        // publication. Aucun contexte ou IRTE du lot n'est encore présent.
        fn domaine_ferme<'s>(
            &self,
            slot: &'s mut [Unite],
            token: Token,
        ) -> Result<(&'s mut Unite, usize)> {
            let index = usize::from(self.cible.index);
            let mut vecteurs = slot
                .iter()
                .flat_map(|u| &u.domaines)
                .filter(|d| d.irq.is_some_and(|(_, v)| v == VECTEUR));
            let seul = vecteurs.next().is_some() && vecteurs.next().is_none();
            let (u, k) = chercher(slot, token.group)?;
            verifier_sous_verrou(u, k, token, self)?;
            if !seul
                || index >= 256
                || !destination_valide(u, self.destination)
                || u.domaines
                    .iter()
                    .enumerate()
                    .any(|(i, d)| i != k && d.irq.is_some_and(|(j, _)| j == index))
            {
                u.domaines[k].quarantaine = true;
                return Err(Error::Quarantined);
            }
            Ok((u, k))
        }

        fn verifier_accord<K, A: Publication<K>>(
            &self,
            canal: u64,
            cle: &K,
            regie: &A,
            lot: &A::Lot,
            phase: Phase,
            initial: &mut Option<(u64, usize)>,
        ) -> Option<(u64, usize)> {
            let c = self.cible;
            let bar = regie.verifier_publication(
                cle,
                lot,
                canal,
                c,
                self.destination,
                &self.lot,
                phase,
            )?;
            if bar.0 == 0
                || bar.1 == 0
                || bar.0.checked_add(u64::try_from(bar.1).ok()?).is_none()
                || *initial.get_or_insert(bar) != bar
                || regie.cible(cle, lot)? != c
                || !regie.irq().disponible_pour_prise()
            {
                return None;
            }
            regie.garde(cle, lot, c.pci, bar)?;
            Some(bar)
        }

        fn publier_controle<K, A: Publication<K>>(
            &mut self,
            canal: u64,
            cle: &K,
            regie: &mut A,
            lot: &mut A::Lot,
            cycle: Cycle<K, A>,
            mut borne: impl FnMut(Phase) -> bool,
            mut continuite: Option<
                &mut dyn FnMut(&A, &A::Lot, &VuePubliee<'_>, Phase) -> Option<()>,
            >,
        ) -> Issue {
            use Phase::*;
            // Prélever hors UNITES la vue épinglée des alias (potentiellement
            // allouée). Le profil de réservation n'accepte qu'un seul RID.
            let Some(alias) = regie.alias(cle, lot) else {
                return Issue::Prive;
            };
            if alias.as_ref() != [self.cible.sid] {
                return Issue::Prive;
            }
            let mut slot = UNITES.lock();
            let c = self.cible;
            let Ok((u, k)) = self.domaine_ferme(&mut slot, self.token) else {
                return Issue::Conserve(Avant);
            };
            let mut initial = None;
            let mut accord = |phase| {
                let bar = self.verifier_accord(canal, cle, regie, lot, phase, &mut initial)?;
                if let Some(verifier) = &mut continuite {
                    let vue = VuePubliee {
                        canal,
                        cible: c,
                        destination: self.destination,
                        cartes: &self.lot,
                        bar,
                    };
                    verifier(regie, lot, &vue, phase)?;
                }
                Some(())
            };
            if accord(Avant).is_none() {
                return Issue::Prive;
            }
            // Relecture sous le même verrou avant la décision irréversible.
            if verifier_sous_verrou(u, k, self.token, self).is_err() {
                return Issue::Conserve(Avant);
            }
            if !borne(Avant) {
                return Issue::Prive;
            }
            // Même un échec au premier mot reste une exposition possible.
            u.domaines[k].quarantaine = true;
            if u.publier_contextes(k, true).is_err()
                || accord(Contextes).is_none()
                || u.verifier().is_err()
                || !borne(Contextes)
            {
                return Issue::Conserve(Contextes);
            }
            if publier_route(u, k, Some(self.destination)).is_err()
                || accord(Route).is_none()
                || u.verifier().is_err()
                || !borne(Route)
            {
                return Issue::Conserve(Route);
            }
            if let Cycle::Anneaux(demande) = cycle {
                // Aucune reprise, même après une prise ou un dépôt partiel.
                // Seule la variante supervisée peut conclure ici le retrait.
                let Some(bar) = initial else {
                    return Issue::Conserve(Route);
                };
                let vue = VuePubliee {
                    canal,
                    cible: c,
                    destination: self.destination,
                    cartes: &self.lot,
                    bar,
                };
                let mut etape = Programmation(BorneProgrammation::Plan);
                let resultat = (demande.executer)(
                    self,
                    u,
                    k,
                    cle,
                    regie,
                    lot,
                    alias,
                    &vue,
                    &demande,
                    &mut |p| {
                        etape = p;
                        borne(p)
                    },
                );
                return match resultat {
                    Some(Issue::Programme) => Issue::Programme,
                    Some(Issue::Rendu) => self.rendre_apres_controle(u, k),
                    _ => {
                        regie.irq().bloquer();
                        regie.isoler(cle);
                        Issue::Conserve(etape)
                    }
                };
            }
            if let Cycle::Immediat = cycle {
                let Some(bar) = initial else {
                    return Issue::Conserve(Route);
                };
                return self.retirer_immediat(u, k, canal, cle, regie, lot, alias, bar, borne);
            }
            // Le marqueur OEM reste attaché au domaine, même publié. Aucun
            // consommateur historique ne peut emprunter ses pages ou sa route.
            u.domaines[k].quarantaine = false;
            Issue::Publie
        }
    }

    // Le contrôle intermédiaire précède la disparition du contexte.
    // Le moteur d'acquittement commun garde la maîtrise des deux WAIT DMA.
    struct FileBornee<'a, 'u, F> {
        file: &'a mut FileRetrait<'u>,
        avant_coupure: F,
    }
    impl<F: FnMut() -> Option<()>> acquits::File for FileBornee<'_, '_, F> {
        fn vue(&self) -> Option<acquits::Vue<'_>> {
            self.file.vue()
        }
        fn enlever_route(&mut self) -> Option<()> {
            self.file.enlever_route()
        }
        fn enlever_contextes(&mut self) -> Option<()> {
            (self.avant_coupure)()?;
            self.file.enlever_contextes()
        }
        fn soumettre(&mut self, cmd: &[u64]) -> Option<acquits::Recu> {
            self.file.soumettre(cmd)
        }
    }

    impl Recu {
        // Appel unique sous UNITES dans publier. Aucun rattachement ultérieur.
        fn retirer_immediat<K, A: Publication<K>>(
            &self,
            u: &mut Unite,
            k: usize,
            canal: u64,
            cle: &K,
            r: &mut A,
            lot: &mut A::Lot,
            alias: A::Alias,
            bar: (u64, usize),
            mut borne: impl FnMut(Phase) -> bool,
        ) -> Issue {
            use BorneRetrait::*;
            use acquits::File;
            let c = self.cible;
            let mut etape = Entree;
            let mut controle = |r: &A, b| {
                r.verifier_retrait_non_arme(
                    cle,
                    lot,
                    canal,
                    c,
                    self.destination,
                    &self.lot,
                    bar,
                    b,
                )?;
                r.garde(cle, lot, c.pci, bar)?;
                (r.cible(cle, lot)? == c
                    && r.irq().disponible_pour_prise()
                    && borne(Phase::Retrait(b)))
                .then_some(())
            };
            let resultat = (|| {
                let d = &u.domaines[k];
                if !d.quarantaine
                    || d.moteurs
                    || d.emprunt
                    || d.destination_privee != Some(self.destination)
                    || d.route != Some((c.vecteur, self.destination))
                    || d.irq != Some((usize::from(c.index), c.vecteur))
                    || crate::boot_id::current() != Some(c.boot)
                {
                    return None;
                }
                verifier_pages(u.base, d, self).ok()?;
                u.verifier().ok()?;
                let mut file = FileRetrait {
                    u,
                    k,
                    token: self.token,
                };
                let vue = file.vue()?;
                if !vue.present
                    || vue.cible != c
                    || vue.alias != [c.sid]
                    || vue.destination != Some(self.destination)
                {
                    return None;
                }
                controle(r, Entree)?;
                etape = Revocation;
                r.revoquer(cle)?;
                controle(r, etape)?;
                etape = Masque;
                r.masquer_irq(cle)?;
                controle(r, etape)?;
                etape = Drainage;
                r.drainer(cle)?;
                controle(r, etape)?;
                etape = PurgeAvant;
                r.purger_irq(cle)?;
                controle(r, etape)?;
                etape = Iec;
                let irq = acquits::retirer_irq(&mut file, c, alias)?;
                controle(r, etape)?;
                // IEC ne solde pas une livraison qui aurait déjà quitté l'unité.
                etape = PurgeApres;
                r.purger_irq(cle)?;
                controle(r, etape)?;
                etape = DmaAvant;
                let fin = acquits::retirer_dma(
                    &mut FileBornee {
                        file: &mut file,
                        avant_coupure: || {
                            controle(r, DmaAvant)?;
                            etape = DmaApres;
                            Some(())
                        },
                    },
                    c,
                    irq,
                )?;
                controle(r, DmaApres)?;
                etape = Sources;
                let avant = r.corroborer(cle)?;
                r.fermer_sources(cle)?;
                controle(r, etape)?;
                // Le suivi n'a jamais été ouvert. L'exclusion réelle des
                // producteurs relève du fournisseur et de sa garde continue.
                r.confirme_scellement(cle, &avant)?;
                fin.verifier(&file, c)?;
                etape = Prets;
                r.solder_prets(cle, &avant, &fin)?;
                controle(r, etape)?;
                etape = Rendre;
                if r.corroborer(cle)? != avant {
                    return None;
                }
                r.confirme_scellement(cle, &avant)?;
                fin.verifier(&file, c)?;
                u.verifier().ok()?;
                let d = &u.domaines[k];
                if d.moteurs
                    || d.emprunt
                    || d.did_present
                    || d.route.is_some()
                    || d.destination_privee != Some(self.destination)
                    || crate::boot_id::current() != Some(c.boot)
                {
                    return None;
                }
                verifier_pages(u.base, d, self).ok()?;
                // Dernière borne atomique avec la fermeture du titulaire.
                // Plus aucun appel faillible ni observation déléguée ensuite.
                controle(r, Rendre)?;
                Some(())
            })();
            if resultat.is_none() {
                r.irq().bloquer();
                r.isoler(cle);
                return Issue::Conserve(Phase::Retrait(etape));
            }
            self.rendre_apres_controle(u, k)
        }
        fn rendre_apres_controle(&self, u: &mut Unite, k: usize) -> Issue {
            let d = &mut u.domaines[k];
            liberer_pages(d);
            d.irq = None;
            d.destination_privee = None;
            d.token = None;
            d.quarantaine = false;
            Issue::Rendu
        }
    }

    /// Cliché descriptif pour le contrôle de remise. Aucune adresse de
    /// contexte ni capacité de publication. Sa validité exige revalidation.
    pub(crate) struct Recu {
        token: Token,
        cible: acquits::Cible,
        destination: u32,
        lot: Vec<Mapping>,
        detention: Option<Box<dyn Continue>>,
    }

    impl Recu {
        // Ces opérations ne révèlent aucune adresse et ne permettent
        // aucune construction. Le superviseur fournit le PID issu du noyau.
        #[cfg(all(feature="ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-auto-ram"))))]
        pub(crate) fn journal_tx_ram(&self, pid: u64, id: [u64; 4]) -> Option<[u64; 6]> {
            let c = self.cible;
            (c.titulaire == pid && c.incarnation == id[0] && c.epoque == id[1]
                && c.boot[..8] == id[2].to_le_bytes() && c.boot[8..] == id[3].to_le_bytes())
                .then_some(())?;
            self.detention.as_ref()?.comptes_tx_ram()
        }
        pub(crate) fn pages_du_lot(&self) -> usize {
            self.lot.len()
        }

        pub(crate) fn confirme(&self, numero: u64) -> bool {
            numero == self.token.owner && verifier(self.token, self).is_ok()
        }

        pub(crate) fn annuler_pour(&mut self, numero: u64) -> bool {
            numero == self.token.owner && annuler(self.token, self).is_ok()
        }

        pub(in crate::hardware) fn vue(
            &self,
            token: Token,
        ) -> Result<(acquits::Cible, u32, &[Mapping])> {
            verifier(token, self)?;
            Ok((self.cible, self.destination, &self.lot))
        }
    }

    // Profil privé actuel : 256 tampons de 2 Kio par sens. Une page
    // réservée par anneau, y compris les 2048 octets inutilisés du RFD.
    fn plan(
        mac: Mac,
        bases: Bases,
        tx: u64,
        rx: u64,
        largeur: u8,
        domaine: novaos_vtd_multi::Domaine,
    ) -> Result<(Vec<Mapping>, usize)> {
        use Droits::*;
        let mixte = match (mac, bases.retour) {
            (Mac::Tgp, None) => LectureEcriture,
            (Mac::Alx, Some(r))
                if bases.tx >> 32 == bases.rx >> 32 && r >> 32 == bases.tx >> 32 =>
            {
                Lecture
            }
            _ => return Err(Error::Geometry),
        };
        let tampons = 256usize
            .checked_mul(2048)
            .ok_or(Error::Geometry)?
            .div_ceil(PAGE);
        let zones = [
            (bases.tx, 1, mixte),
            (bases.rx, 1, mixte),
            (
                bases.retour.unwrap_or(0),
                usize::from(bases.retour.is_some()),
                Ecriture,
            ),
            (tx, tampons, Lecture),
            (rx, tampons, Ecriture),
        ];
        let mut lot = Vec::new();
        let mut tables = 1usize;
        for (i, &(base, pages, droits)) in zones.iter().enumerate() {
            if pages == 0 {
                continue;
            }
            let taille = u64::try_from(pages)
                .ok()
                .and_then(|n| n.checked_mul(PAGE as u64))
                .ok_or(Error::Geometry)?;
            let fin = base.checked_add(taille - 1).ok_or(Error::Geometry)?;
            if base == 0 || base % PAGE as u64 != 0 || fin >> largeur != 0 {
                return Err(Error::Geometry);
            }
            // Les plages peuvent être discontinues et dans un ordre quelconque.
            // Les fins des plages précédentes ont déjà été contrôlées.
            let avant = &zones[..i];
            if avant
                .iter()
                .any(|&(p, n, _)| n != 0 && p <= fin && base <= p + (n * PAGE - 1) as u64)
            {
                return Err(Error::Geometry);
            }
            for s in [21, 30, 39] {
                for prefixe in (base >> s)..=(fin >> s) {
                    if !avant.iter().any(|&(p, n, _)| {
                        n != 0
                            && (p >> s) <= prefixe
                            && prefixe <= ((p + (n * PAGE - 1) as u64) >> s)
                    }) {
                        tables = tables.checked_add(1).ok_or(Error::Geometry)?;
                    }
                }
            }
            lot.try_reserve_exact(pages).map_err(|_| Error::Exhausted)?;
            for j in 0..pages {
                lot.push(Mapping {
                    domaine,
                    traduction: Traduction {
                        iova: base + (j * PAGE) as u64,
                        ram: Plage {
                            debut: 0,
                            octets: PAGE as u64,
                        },
                        droits,
                    },
                });
            }
        }
        Ok((lot, tables))
    }

    fn bits(droits: Droits) -> u8 {
        match droits {
            Droits::Lecture => 1,
            Droits::Ecriture => 2,
            Droits::LectureEcriture => 3,
        }
    }

    fn identite(u: &Unite, k: usize, token: Token, index: usize) -> Result<acquits::Cible> {
        identite_etat(u, k, token, index, None)
    }

    fn identite_etat(
        u: &Unite,
        k: usize,
        token: Token,
        index: usize,
        destination: Option<u32>,
    ) -> Result<acquits::Cible> {
        let d = &u.domaines[k];
        exige(
            u.disponible.get()
                && !d.quarantaine
                && !d.emprunt
                && !d.moteurs
                && d.did_present == destination.is_some()
                && d.route == destination.map(|v| (VECTEUR, v))
                && d.token == Some(token)
                && token.group == d.groupe
                && token.group.unit == u.base
                && token.group.group == (u32::from(u.segment) << 16 | u32::from(d.sid))
                && d.titulaire == token.owner
                && token.owner != 0
                && token.incarnation != 0
                && d.incarnation == token.incarnation
                && token.epoch != 0
                && d.epoque == token.epoch
                && u.boot == token.demarrage
                && u.boot != [0; 16]
                && crate::boot_id::current() == Some(u.boot)
                && d.vecteur == VECTEUR
                && d.did != 0
                && d.alias.as_slice() == [d.sid]
                && d.identites.len() == 1
                && d.identites[0].rid == d.sid,
        )?;
        let nic = &d.identites[0];
        Ok(acquits::Cible {
            boot: u.boot,
            titulaire: d.titulaire,
            incarnation: d.incarnation,
            epoque: d.epoque,
            unite: u.base,
            segment: u.segment,
            sid: d.sid,
            pci: (nic.id, nic.classe_revision),
            did: d.did,
            index: u16::try_from(index).map_err(|_| Error::Geometry)?,
            vecteur: d.vecteur,
            service: u.service_qi(),
        })
    }

    /// # Safety
    /// L'autorité d'installation maintient sa garde sur l'unité, le
    /// groupe et les cadres depuis leur première exposition et jusqu'au
    /// retour certain. Ni le Token ni ce reçu ne prouvent cette garde.
    /// Aucun appel de pilote, attente IPC ou délégation sous UNITES.
    pub(in crate::hardware) unsafe fn reserver(
        token: Token,
        bases: Bases,
        tx: u64,
        rx: u64,
        destination: u32,
    ) -> Result<Recu> {
        let mut slot = UNITES.lock();
        if vecteur_occupe(&slot, VECTEUR) {
            return Err(Error::Busy);
        }
        let (u, k) = chercher(&mut slot, token.group)?;
        let index = index_libre(u)?;
        let cible = identite(u, k, token, index)?;
        let d = &u.domaines[k];
        exige(
            d.irq.is_none() && d.destination_privee.is_none() && destination_valide(u, destination),
        )?;
        let mac = profil(cible.pci.0, cible.pci.1).ok_or(Error::Denied)?;
        let domaine = novaos_vtd_multi::Domaine {
            unite: u.base,
            did: d.did,
        };
        let (mut lot, n) = plan(mac, bases, tx, rx, u.largeur, domaine)?;
        construire_prive(
            u,
            k,
            n,
            lot.iter()
                .map(|m| (m.traduction.iova, bits(m.traduction.droits))),
        )?;
        let d = &mut u.domaines[k];
        d.irq = Some((index, VECTEUR));
        d.destination_privee = Some(destination);
        for (m, f) in lot.iter_mut().zip(&d.pages) {
            m.traduction.ram.debut = f.pa;
        }
        let recu = Recu {
            token,
            cible,
            destination,
            lot,
            detention: None,
        };
        // Avant de quitter la section critique, relire également les
        // structures publiées : contexte et IRTE de la réservation nuls.
        d.quarantaine = false;
        verifier_sous_verrou(u, k, token, &recu)?;
        Ok(recu)
    }

    fn verifier_sous_verrou(u: &mut Unite, k: usize, token: Token, r: &Recu) -> Result<()> {
        exige(token == r.token && u.domaines[k].token == Some(token))?;
        let index = usize::from(r.cible.index);
        // Une demande étrangère ne modifie rien. Pour le vrai reçu, toute
        // divergence du registre conserve le lot, même après retour à la normale.
        let cible = identite(u, k, token, index);
        u.domaines[k].quarantaine = true;
        let d = &u.domaines[k];
        exige(
            cible? == r.cible
                && d.irq == Some((index, VECTEUR))
                && d.destination_privee == Some(r.destination),
        )?;
        u.verifier()?;
        verifier_pages(u.base, &u.domaines[k], r)?;
        u.domaines[k].quarantaine = false;
        Ok(())
    }

    fn verifier_pages(base: u64, d: &Domaine, r: &Recu) -> Result<()> {
        exige(
            !d.arbre.is_empty()
                && d.pages.len() == r.lot.len()
                && d.feuilles.len() == r.lot.len()
                && !r.lot.is_empty(),
        )?;
        verifier_arbre(d)?;
        for ((m, f), p) in r.lot.iter().zip(&d.feuilles).zip(&d.pages) {
            let t = m.traduction;
            exige(
                m.domaine.unite == base
                    && m.domaine.did == d.did
                    && f.did == d.did
                    && t.ram.debut == f.cadre
                    && f.cadre == p.pa
                    && t.ram.octets == PAGE as u64
                    && t.iova == f.iova
                    && bits(t.droits) == f.droits,
            )?;
        }
        Ok(())
    }

    /// Projection de l'enfant PI/GCD retenu dans le gel du gestionnaire.
    /// Le superviseur vérifie séparément, sous le même emprunt, la liaison
    /// de ce démarrage court à l'époque EFI complète et sa continuité.
    /// Ce constat ne porte aucun droit et ne se substitue pas à la régie.
    pub(in crate::hardware) struct RemiseFermee {
        pub boot: [u8; 16],
        pub unite: u64,
        pub adresse: (u16, u8, u8),
        pub pci: (u32, u32),
        pub bar: (u64, u64),
    }

    impl RemiseFermee {
        fn rapprocher(&self, cible: acquits::Cible) -> Option<(u64, usize)> {
            self.rapprocher_enfant(cible.boot, cible.unite, cible.segment, cible.sid, cible.pci)
        }

        // Même identité et géométrie à froid, sans inventer un lot ou une IRTE.
        pub(super) fn rapprocher_enfant(
            &self,
            boot: [u8; 16],
            unite: u64,
            segment_unite: u16,
            sid: u16,
            pci: (u32, u32),
        ) -> Option<(u64, usize)> {
            let (segment, bus, devfn) = self.adresse;
            let (base, taille) = self.bar;
            let mac = profil(self.pci.0, self.pci.1)?;
            let n = usize::try_from(taille).ok()?;
            let fin = base.checked_add(taille)?;
            (self.boot == boot
                && self.unite == unite
                && self.unite != 0
                && self.unite % PAGE as u64 == 0
                && segment == segment_unite
                && u16::from_be_bytes([bus, devfn]) == sid
                && self.pci == pci
                && base != 0
                && n.is_power_of_two()
                && n >= mac.minimum()
                && base % taille == 0
                && !(base..fin).contains(&self.unite))
            .then_some((base, n))
        }
    }

    /// Contrôle d'éligibilité uniquement, avant tout effet. Le superviseur
    /// conserve le titulaire et le gel pendant l'appel et son contrôle de
    /// sortie. Aucune attestation réutilisable ne sort de ce contrôle.
    /// La publication éventuelle repasse par toutes ses propres bornes.
    pub(in crate::hardware) fn verifier_remise_fermee<K, A: Publication<K>>(
        token: Token,
        recu: &Recu,
        remise: &RemiseFermee,
        canal: u64,
        cle: &K,
        regie: &mut A,
        lot: &mut A::Lot,
        conclure: impl FnOnce(ProfilUnite, u16) -> bool,
    ) -> Result<()> {
        exige(token == recu.token && recu.detention.is_none())?;
        let bar = remise.rapprocher(recu.cible).ok_or(Error::Denied)?;
        // Comme à la publication, acquérir la vue d'alias avant UNITES
        // (allocation possible) et la conserver jusqu'à la sortie.
        let alias = regie.alias(cle, lot).ok_or(Error::Denied)?;
        exige(alias.as_ref() == [recu.cible.sid])?;
        let mut slot = UNITES.lock();
        let (u, k) = recu.domaine_ferme(&mut slot, token)?;
        recu.verifier_accord(canal, cle, regie, lot, Phase::Avant, &mut Some(bar))
            .ok_or(Error::Denied)?;
        verifier_sous_verrou(u, k, token, recu)?;
        // Dernier veto sur l'état épinglé, sous UNITES. Aucune allocation,
        // reprise de verrou, réentrée, attente IPC ou délégation.
        let accord = conclure(u.profil, u.domaines[k].identites[0].commande);
        drop(slot);
        exige(accord)
    }

    #[test]
    fn remise_fermee_fonction_et_etendue_exactes() {
        for pci in [(0x15fc8086, 0x02000020), (0xe0a11969, 0x02000010)] {
            let cible = acquits::Cible {
                boot: [17; 16],
                titulaire: 9,
                incarnation: 2,
                epoque: 3,
                unite: 0x1000,
                segment: 7,
                sid: 0xab05,
                pci,
                did: 1,
                index: 6,
                vecteur: VECTEUR,
                service: [0; 4],
            };
            let mut r = RemiseFermee {
                boot: cible.boot,
                unite: cible.unite,
                adresse: (7, 0xab, 5),
                pci,
                bar: (0x80000000, 0x20000),
            };
            assert_eq!(r.rapprocher(cible), Some((0x80000000, 0x20000)));
            for adresse in [(8, 0xab, 5), (7, 0xba, 5), (7, 0xab, 4)] {
                r.adresse = adresse;
                assert_eq!(r.rapprocher(cible), None);
            }
            r.adresse = (7, 0xab, 5);
            for bar in [
                (0, 0x20000),
                (0x80000000, 0),
                (0x80000000, 0x1000),
                (0x80000000, 0x30000),
                (0x80001000, 0x20000),
                (u64::MAX - 0x1ffff, 0x20000),
            ] {
                r.bar = bar;
                assert_eq!(r.rapprocher(cible), None);
            }
            r.bar = (0x80000000, 0x20000);
            r.unite = 0x80001000;
            let mut meme_unite = cible;
            meme_unite.unite = r.unite;
            assert_eq!(r.rapprocher(meme_unite), None);
        }
    }

    pub(in crate::hardware) fn verifier(token: Token, r: &Recu) -> Result<()> {
        let mut slot = UNITES.lock();
        let (u, k) = chercher(&mut slot, token.group)?;
        verifier_sous_verrou(u, k, token, r)
    }

    // L'emprunt exclusif empêche l'annulation tant que la vue du lot sert.
    pub(in crate::hardware) fn annuler(token: Token, r: &mut Recu) -> Result<()> {
        let mut slot = UNITES.lock();
        let (u, k) = chercher(&mut slot, token.group)?;
        verifier_sous_verrou(u, k, token, r)?;
        if let Some(garde) = &r.detention
            && garde
                .verifier(r, None, BorneDetention::Annulation)
                .is_none()
        {
            u.domaines[k].quarantaine = true;
            return Err(Error::Quarantined);
        }
        let d = &mut u.domaines[k];
        liberer_pages(d);
        d.irq = None;
        d.destination_privee = None;
        d.token = None;
        Ok(())
    }
}

/// Retrait d'une seule feuille d'un groupe fermé. Le reste de la hiérarchie
/// continue de servir les autres pages. ATS/PRI/PASID ont été exclus à la remise.
#[cfg(feature = "vtd-natif-q35")]
pub(in crate::hardware) fn retirer_page_fermee(token: Token, iova: u64) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &u.domaines[k];
    exige(
        u.disponible.get()
            && !d.quarantaine
            && d.token == Some(token)
            && d.did_present
            && !d.emprunt
            && !d.moteurs
            && d.irq.is_none()
            && d.route.is_none(),
    )?;
    let feuille = d
        .feuilles
        .iter()
        .position(|f| f.iova == iova)
        .ok_or(Error::Denied)?;
    u.verifier()?;
    let d = &mut u.domaines[k];
    let mut table = 0;
    for shift in [39, 30, 21] {
        let index = ((iova >> shift) & 511) as usize;
        let ptr = d.traductions_attendues[table * 512 + index];
        exige(ptr & 4095 == 3)?;
        table = d
            .arbre
            .iter()
            .position(|f| f.pa == ptr & !4095)
            .ok_or(Error::Denied)?;
    }
    let index = ((iova >> 12) & 511) as usize;
    let entree = table * 512 + index;
    let cadre = d.pages[feuille];
    exige(d.traductions_attendues[entree] == cadre.pa | u64::from(d.feuilles[feuille].droits))?;
    d.quarantaine = true;
    d.traductions_attendues[entree] = 0;
    d.arbre[table].mem.w64(index * 8, 0);
    publier(d.arbre[table], u.ligne);
    let descripteur = (u64::from(d.did) << 16) | 0xe2;
    u.verifier()?;
    u.soumettre(&[descripteur])?;
    u.verifier()?;
    let d = &mut u.domaines[k];
    d.feuilles.remove(feuille);
    d.pages.remove(feuille);
    // Aucune demande encore en vol, moteurs fermés, WAIT matériel courant.
    unsafe {
        crate::memory::release_dma(cadre.pa);
    }
    d.quarantaine = false;
    Ok(())
}

/// Cette interface ne peut activer ni BME ni une IRQ. La remise garantit une
/// source fermée sans transactions héritées et le courtier en conserve la garde.
pub(crate) fn retirer_ferme(token: Token) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    exige(
        u.disponible.get()
            && !u.domaines[k].quarantaine
            && u.domaines[k].token == Some(token)
            && !u.domaines[k].emprunt
            && !u.domaines[k].moteurs
            && u.domaines[k].irq.is_none()
            && u.domaines[k].route.is_none(),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    if u.domaines[k].did_present {
        u.publier_contextes(k, false)?;
        liberer_pages(&mut u.domaines[k]);
    }
    u.domaines[k].token = None;
    u.domaines[k].quarantaine = false;
    Ok(())
}

fn vecteur_occupe(slot: &[Unite], vecteur: u8) -> bool {
    slot.iter().any(|u| {
        u.domaines
            .iter()
            .any(|d| d.irq.is_some_and(|(_, v)| v == vecteur))
    })
}

fn index_libre(u: &Unite) -> Result<usize> {
    (PREMIERE_IRTE..256)
        .chain(0..PREMIERE_IRTE)
        .find(|&i| u.domaines.iter().all(|d| d.irq.is_none_or(|(j, _)| i != j)))
        .ok_or(Error::Exhausted)
}

fn destination_valide(u: &Unite, d: u32) -> bool {
    d != u32::MAX && (u.x2apic || d < 255)
}

/// L'index est propre au domaine, le vecteur à la classe de service. L'appelant
/// maintient MSI et MSI-X masqués pendant la publication ou la suppression.
pub(in crate::hardware) fn router(
    token: Token,
    vecteur: u8,
    destination: Option<u32>,
) -> Result<usize> {
    let mut slot = UNITES.lock();
    if destination.is_some() && vecteur_occupe(&slot, vecteur) {
        return Err(Error::Busy);
    }
    let (u, k) = chercher(&mut slot, token.group)?;
    exige(
        u.disponible.get()
            && !u.domaines[k].quarantaine
            && u.domaines[k].token == Some(token)
            && u.domaines[k].did_present
            && !u.domaines[k].emprunt
            && vecteur == u.domaines[k].vecteur
            && (destination.is_none() || u.domaines[k].irq.is_none())
            && u.domaines[k].route.is_none() == destination.is_some()
            && destination.is_none_or(|d| destination_valide(u, d)),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    if destination.is_some() {
        let index = index_libre(u)?;
        u.domaines[k].irq = Some((index, vecteur));
    }
    let (index, v) = u.domaines[k].irq.ok_or(Error::Denied)?;
    exige(vecteur == v)?;
    publier_route(u, k, destination)?;
    u.domaines[k].quarantaine = false;
    Ok(index)
}

// Contre-épreuve du seul profil fermé. Un appel vers l'une des deux
// écritures de la fonction réseau suffit à faire échouer le bilan.
// Le témoin préexistant du stockage simulé (SID 24) reste indépendant.
#[cfg(feature = "ethernet-oem-ferme-ram")]
static DEPOTS_RESEAU: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn ecrire_route(u: &mut Unite, k: usize, destination: Option<u32>) -> Result<()> {
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    if u.domaines[k].sid == 8 {
        DEPOTS_RESEAU.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return Err(Error::Denied);
    }
    let (index, vecteur) = u.domaines[k].irq.ok_or(Error::Denied)?;
    u.domaines[k].route = destination.map(|d| (vecteur, d));
    let (lo, hi) = u.irte(&u.domaines[k]);
    let t = u.service[2];
    let o = index * 16;
    if lo == 0 {
        t.mem.w64(o, 0);
        barrier();
    }
    t.mem.w64(o + 8, hi);
    barrier();
    t.mem.w64(o, lo);
    publier(t, u.ligne);
    Ok(())
}

fn publier_route(u: &mut Unite, k: usize, destination: Option<u32>) -> Result<()> {
    let (index, _) = u.domaines[k].irq.ok_or(Error::Denied)?;
    ecrire_route(u, k, destination)?;
    u.verifier()?;
    u.soumettre(&[(index as u64) << 32 | 0x14])?;
    u.verifier()?;
    Ok(())
}

/// Une invalidation d'IRQ confirmée ne suffit pas à rendre les pages DMA.
/// L'index et le vecteur restent réservés au titulaire en quarantaine.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn couper_irq_quarantaine(token: Token) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    exige(u.domaines[k].token == Some(token))?;
    exige(
        u.domaines[k].quarantaine && u.domaines[k].irq.is_some() && u.domaines[k].route.is_some(),
    )?;
    u.verifier()?;
    publier_route(u, k, None)
}

/// Dernier contrôle sous UNITES, après programmation du port et avant le
/// premier accès bus. Aucun droit issu du seul emprunt de pages. L'écriture
/// appartient au courtier de plateforme, jamais au demandeur Ring 3.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn ouvrir_bme_ethernet(
    token: Token,
    rid: u16,
    index: usize,
    commande: u16,
    ecrire: impl FnOnce(u16) -> Result<()>,
) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &u.domaines[k];
    exige(
        u.disponible.get()
            && !d.quarantaine
            && d.token == Some(token)
            && d.sid == rid
            && d.emprunt
            && d.moteurs
            && d.did_present
            && !d.feuilles.is_empty()
            && d.irq == Some((index, VECTEUR))
            && d.route.is_some_and(|(v, _)| v == VECTEUR),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    let ids = &u.domaines[k].identites;
    let source = ids.iter().find(|i| i.rid == rid).ok_or(Error::Denied)?;
    exige(source.classe_revision >> 8 == 0x020000 && ids.iter().all(|i| i.correspond(true)))?;
    let nouveau =
        novaos_vtd_multi::commande_emission(commande, source.vue.r16(4), source.vue.r16(4))
            .ok_or(Error::Quarantined)?;
    ecrire(nouveau)?;
    u.verifier()?;
    exige(source.vue.r16(4) == nouveau && ids.iter().all(|i| i.correspond(i.rid != rid)))?;
    u.domaines[k].quarantaine = false;
    Ok(())
}

/// Le bail garde les cadres épinglés pendant le travail du courtier. La file
/// de l'unité reste disponible aux autres domaines pendant les transactions.
#[cfg(feature = "vtd-natif-q35")]
pub(in crate::hardware) fn avec_pages<const N: usize, T>(
    token: Token,
    armer: bool,
    iova: u64,
    droits: [u8; N],
    action: impl FnOnce([Frame; N], usize) -> Result<T>,
) -> Result<T> {
    let (pages, ligne) = {
        let mut slot = UNITES.lock();
        let (u, k) = chercher(&mut slot, token.group)?;
        let d = &u.domaines[k];
        exige(
            u.disponible.get()
                && !d.quarantaine
                && !d.emprunt
                && d.did_present
                && d.token == Some(token)
                && d.route.is_some()
                && (!armer || !d.moteurs)
                && d.feuilles.len() == N
                && d.feuilles
                    .iter()
                    .zip(droits)
                    .enumerate()
                    .all(|(i, (f, v))| {
                        f.droits == v
                            && iova.checked_add(i as u64 * 4096) == Some(f.iova)
                            && f.cadre == d.pages[i].pa
                    }),
        )?;
        u.verifier()?;
        let pages = d.pages.as_slice().try_into().map_err(|_| Error::Geometry)?;
        u.domaines[k].emprunt = true;
        if armer {
            u.domaines[k].moteurs = true;
        }
        (pages, u.ligne)
    };
    let resultat = action(pages, ligne);
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &mut u.domaines[k];
    exige(d.emprunt && d.token == Some(token))?;
    d.emprunt = false;
    if resultat.is_err() || !u.disponible.get() || d.quarantaine || u.verifier().is_err() {
        u.domaines[k].quarantaine = true;
        return Err(Error::Quarantined);
    }
    resultat
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn avec_buffers<T>(
    token: Token,
    armer: bool,
    action: impl FnOnce([Frame; 4], usize) -> Result<T>,
) -> Result<T> {
    avec_pages(token, armer, 0x1000, [3, 3, 1, 2], action)
}

// Seul le propriétaire de UNITES peut construire cette vue. Aucun accès
// Ring 3, aucun titre issu d'une observation tardive ou d'une autre famille.
struct FileRetrait<'a> {
    u: &'a mut Unite,
    k: usize,
    token: Token,
}
impl acquits::File for FileRetrait<'_> {
    fn vue(&self) -> Option<acquits::Vue<'_>> {
        let u = &self.u;
        let d = u.domaines.get(self.k)?;
        let (index, vecteur) = d.irq?;
        let nic = d.identites.iter().find(|i| i.rid == d.sid)?;
        if !u.disponible.get()
            || !d.quarantaine
            || d.emprunt
            || d.token != Some(self.token)
            || d.groupe != self.token.group
            || d.titulaire != self.token.owner
            || u.boot != self.token.demarrage
            || d.incarnation != self.token.incarnation
            || d.epoque != self.token.epoch
            || vecteur != d.vecteur
            || d.route.is_some_and(|(v, _)| v != vecteur)
        {
            return None;
        }
        Some(acquits::Vue {
            cible: acquits::Cible {
                boot: u.boot,
                titulaire: d.titulaire,
                incarnation: d.incarnation,
                epoque: d.epoque,
                unite: u.base,
                segment: u.segment,
                sid: d.sid,
                pci: (nic.id, nic.classe_revision),
                did: d.did,
                index: u16::try_from(index).ok()?,
                vecteur,
                service: u.service_qi(),
            },
            alias: &d.alias,
            destination: d.route.map(|(_, dest)| dest),
            present: d.did_present,
            sequence: u.sequence,
        })
    }
    fn enlever_route(&mut self) -> Option<()> {
        self.u.verifier().ok()?;
        ecrire_route(self.u, self.k, None).ok()
    }
    fn enlever_contextes(&mut self) -> Option<()> {
        self.u.verifier().ok()?;
        self.u.ecrire_contextes(self.k, false).ok()
    }
    fn soumettre(&mut self, commandes: &[u64]) -> Option<acquits::Recu> {
        self.u.verifier().ok()?;
        let recu = self.u.soumettre(commandes).ok()?;
        self.u.verifier().ok()?;
        Some(recu)
    }
}

// Conserver l'index, le vecteur et tous les cadres pendant la purge locale.
// La preuve IEC revient uniquement au chemin de fermeture du même titulaire.
#[cfg(feature = "vtd-natif-q35")]
pub(super) fn retirer_route_ethernet(token: Token) -> Result<acquits::Irq<Vec<u16>>> {
    use acquits::File;
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &u.domaines[k];
    exige(
        u.disponible.get()
            && !d.quarantaine
            && d.token == Some(token)
            && !d.emprunt
            && d.did_present
            && d.moteurs
            && d.vecteur == VECTEUR
            && d.route.is_some(),
    )?;
    u.domaines[k].quarantaine = true;
    let mut file = FileRetrait { u, k, token };
    let cible = file.vue().ok_or(Error::Quarantined)?.cible;
    let source = file.vue().ok_or(Error::Quarantined)?.alias;
    let mut alias = Vec::new();
    alias
        .try_reserve_exact(source.len())
        .map_err(|_| Error::Exhausted)?;
    alias.extend_from_slice(source);
    let preuve = acquits::retirer_irq(&mut file, cible, alias).ok_or(Error::Quarantined)?;
    // Comme auparavant, l'absence de route interdit les accès et l'index
    // réservé interdit le réarmement. Une faute pendant la purge doit
    // rester distinguable et bloquera confirme_drainage.
    u.domaines[k].quarantaine = false;
    Ok(preuve)
}

#[cfg(feature = "vtd-natif-q35")]
pub(super) fn confirme_drainage(
    token: Token,
    _: super::port_82574::Drainage,
    irq: acquits::Irq<Vec<u16>>,
    sceller: impl FnOnce() -> bool,
) -> Result<acquits::Fin<Vec<u16>>> {
    use acquits::File;
    // Conserver le vecteur et les cadres sous le même verrou jusqu'au WAIT
    // final. Toute sortie anticipée après fermeture conserve la quarantaine.
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    let d = &u.domaines[k];
    exige(
        u.disponible.get()
            && !d.quarantaine
            && d.token == Some(token)
            && !d.emprunt
            && d.moteurs
            && d.did_present
            && d.route.is_none()
            && d.irq.is_some_and(|(_, v)| v == VECTEUR),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    let mut file = FileRetrait { u, k, token };
    let cible = file.vue().ok_or(Error::Quarantined)?.cible;
    let fin = acquits::retirer_dma(&mut file, cible, irq).ok_or(Error::Quarantined)?;
    u.domaines[k].moteurs = false;
    u.verifier()?;
    if !sceller() {
        return Err(Error::Quarantined);
    }
    fin.verifier(&FileRetrait { u, k, token }, cible)
        .ok_or(Error::Quarantined)?;
    let d = &mut u.domaines[k];
    d.irq = None;
    liberer_pages(d);
    d.token = None;
    d.quarantaine = false;
    Ok(fin)
}

#[cfg(feature = "vtd-natif-q35")]
pub(in crate::hardware) fn drainage_stockage(
    token: Token,
    _: crate::hardware::block::temoin_vtd::Drainage,
) -> Result<()> {
    terminer_drainage(token)
}

#[cfg(feature = "vtd-natif-q35")]
fn terminer_drainage(token: Token) -> Result<()> {
    let mut slot = UNITES.lock();
    let (u, k) = chercher(&mut slot, token.group)?;
    exige(
        u.disponible.get()
            && !u.domaines[k].quarantaine
            && u.domaines[k].token == Some(token)
            && !u.domaines[k].emprunt
            && u.domaines[k].moteurs
            && u.domaines[k].route.is_none(),
    )?;
    u.domaines[k].quarantaine = true;
    u.verifier()?;
    u.invalider(k, false)?;
    u.domaines[k].irq = None;
    u.domaines[k].moteurs = false;
    u.verifier()?;
    u.domaines[k].quarantaine = false;
    Ok(())
}

#[cfg(feature = "vtd-natif-q35")]
pub(in crate::hardware) fn quarantaine(token: Token) {
    if let Ok((u, k)) = chercher(&mut UNITES.lock(), token.group)
        && u.domaines[k].token == Some(token)
    {
        u.domaines[k].quarantaine = true;
    }
}

// Sous UNITES, avant la prise ou pendant sa quarantaine locale. Seul
// l'appelant qui vient d'établir cette quarantaine peut poursuivre le cycle.
enum BorneFroide {
    AvantPrise,
    PendantPrise,
}

// Champs de l'unité nécessaires au seul contrôle du domaine. Les pages
// de service et le remappeur restent sous la responsabilité de l'appelant.
struct PorteeFroide {
    disponible: bool,
    boot: [u8; 16],
    base: u64,
    segment: u16,
}

fn verifier_domaine_oem_vide(u: &Unite, k: usize, token: Token, borne: BorneFroide) -> Result<()> {
    let portee = PorteeFroide {
        disponible: u.disponible.get(),
        boot: u.boot,
        base: u.base,
        segment: u.segment,
    };
    verifier_etat_oem_vide(&portee, &u.domaines[k], token, borne)
}

fn verifier_etat_oem_vide(
    u: &PorteeFroide,
    d: &Domaine,
    token: Token,
    borne: BorneFroide,
) -> Result<()> {
    exige(
        u.disponible
            && d.quarantaine == matches!(borne, BorneFroide::PendantPrise)
            && u.boot == token.demarrage
            && u.boot != [0; 16]
            && crate::boot_id::current() == Some(u.boot)
            && u.base == token.group.unit
            && d.groupe == token.group
            && d.groupe.group == (u32::from(u.segment) << 16 | u32::from(d.sid))
            && d.titulaire == token.owner
            && token.owner != 0
            && d.incarnation == token.incarnation
            && token.incarnation != 0
            && d.epoque == token.epoch
            && token.epoch != 0
            && d.token == Some(token)
            && d.vecteur == VECTEUR
            && d.did != 0
            && d.identites.len() == 1
            && d.identites[0].rid == d.sid
            && d.alias.as_slice() == [d.sid],
    )?;
    // Une réservation privée sans contexte publié, une table résiduelle
    // ou une destination non purgée ne constituent pas un domaine vide.
    exige(
        !d.emprunt
            && !d.moteurs
            && !d.did_present
            && d.feuilles.is_empty()
            && d.pages.is_empty()
            && d.arbre.is_empty()
            && d.traductions_attendues.is_empty()
            && d.route.is_none()
            && d.irq.is_none()
            && d.destination_privee.is_none(),
    )
}

fn domaine_oem_vide(slot: &mut [Unite], token: Token) -> Result<(&mut Unite, usize)> {
    let (u, k) = chercher(slot, token.group)?;
    verifier_domaine_oem_vide(u, k, token, BorneFroide::AvantPrise)?;
    Ok((u, k))
}

/// Projection hôte et invité froid. Comparer la désignation indépendante aux seules
/// identités enregistrées, sans lire les registres ni créer de titre.
/// Sous UNITES, le rappel confronte le profil mémorisé et confirme la
/// garde, sans autre verrou, attente ou E/S. Aucun état matériel courant
/// (GSTS notamment) ne se déduit de ces trois champs.
/// Toute prise ultérieure repart du registre et refait ses propres contrôles.
#[cfg(any(
    all(test, not(any(target_os = "none", target_os = "uefi"))),
    all(
        feature = "ethernet-oem-froid-ram",
        target_os = "none",
        target_arch = "x86_64"
    )
))]
pub(in crate::hardware) fn precontroler_oem_ferme(
    token: Token,
    segment: u16,
    sid: u16,
    id: u32,
    classe_revision: u32,
    did: u16,
    conclure: impl FnOnce((u32, u64, u64)) -> bool,
) -> Result<()> {
    let mut slot = UNITES.lock();
    #[cfg(feature = "ethernet-oem-froid-ram")]
    exige(
        matches!(slot.as_slice(), [u] if reservation::laboratoire_froid(u))
            && DEPOTS_RESEAU.load(core::sync::atomic::Ordering::SeqCst) == 0,
    )?;
    let (u, k) = domaine_oem_vide(&mut slot, token)?;
    let d = &u.domaines[k];
    let nic = &d.identites[0];
    exige(
        u.segment == segment
            && d.sid == sid
            && d.did == did
            && nic.id == id
            && nic.classe_revision == classe_revision
            && super::port_oem::lecture::profil(id, classe_revision).is_some(),
    )?;
    exige(conclure((u.profil.version, u.profil.cap, u.profil.ecap)))
}

// Géométrie du seul enfant Ethernet de laboratoire. L'appelant a d'abord
// soumis l'état du domaine et son jeton au contrôle commun.
#[cfg(any(
    all(target_arch = "x86_64", target_os = "none", feature = "ethernet-oem-froid-ram"),
    all(
        feature = "nvme-domaine-lab",
        any(all(target_arch = "x86_64", target_os = "none"), all(test, target_os = "macos"))
    )
))]
fn identite_oem_vide(
    d: &Domaine,
    did: u16,
    incarnation: u64,
    epoque: u64,
) -> Option<(&Identite, super::port_oem::lecture::Mac)> {
    let [nic] = d.identites.as_slice() else { return None };
    (d.sid == 8
        && d.did == did
        && d.incarnation == incarnation
        && d.epoque == epoque
        && nic.commande == 0x402)
        .then_some(())?;
    Some((nic, super::port_oem::lecture::profil(nic.id, nic.classe_revision)?))
}

// Relevé du banc, sans référence au registre ni titre capable de l'ouvrir.
// Les seules pages accessibles ici appartiennent à l'unité de laboratoire.
#[cfg(all(
    feature = "ethernet-oem-froid-ram",
    target_os = "none",
    target_arch = "x86_64"
))]
#[derive(PartialEq, Eq)]
pub(crate) struct EtatFroid {
    unite: u64,
    sid: u16,
    did: u16,
    titulaire: u64,
    incarnation: u64,
    epoque: u64,
    pci: (u32, u32),
    registres: [u64; 8],
    service: [u64; 5],
    voisin: [u64; 5],
    bilan: (usize, usize, Option<(usize, u8)>, bool, bool, u32, usize),
}

#[cfg(all(
    feature = "ethernet-oem-froid-ram",
    target_os = "none",
    target_arch = "x86_64"
))]
impl EtatFroid {
    pub(crate) fn unite(&self) -> u64 {
        self.unite
    }
    pub(crate) fn sid(&self) -> u16 {
        self.sid
    }
    pub(crate) fn did(&self) -> u16 {
        self.did
    }
    pub(crate) fn incarnation(&self) -> u64 {
        self.incarnation
    }
    pub(crate) fn epoque(&self) -> u64 {
        self.epoque
    }
    pub(crate) fn registres(&self) -> [u64; 8] {
        self.registres
    }
    pub(crate) fn bilan(&self) -> (usize, usize, Option<(usize, u8)>, bool, bool, u32, usize) {
        self.bilan
    }
}

#[cfg(all(
    feature = "ethernet-oem-froid-ram",
    target_os = "none",
    target_arch = "x86_64"
))]
pub(crate) fn relever_froid(token: Token) -> Option<EtatFroid> {
    let slot = UNITES.lock();
    let [u] = slot.as_slice() else { return None };
    reservation::laboratoire_froid(u).then_some(())?;
    let [d, v] = u.domaines.as_slice() else {
        return None;
    };
    verifier_domaine_oem_vide(u, 0, token, BorneFroide::AvantPrise).ok()?;
    let nic = &d.identites[0];
    let [disque] = v.identites.as_slice() else {
        return None;
    };
    let [page] = v.pages.as_slice() else {
        return None;
    };
    let [f] = v.feuilles.as_slice() else {
        return None;
    };
    let [a, b, c, e] = v.arbre.as_slice() else {
        return None;
    };
    let [(0, contexte)] = u.contextes.as_slice() else {
        return None;
    };
    let depots = DEPOTS_RESEAU.load(core::sync::atomic::Ordering::SeqCst);
    (u.segment == 0
        && u.largeur == 48
        && !u.x2apic
        && identite_oem_vide(d, 1, 1, 1).is_some()
        && contexte.pa == u.service[1].pa
        && contexte.mem.base() == u.service[1].mem.base()
        && u.queue == 0
        && u.sequence == 0
        && depots == 0
        && v.groupe.unit == u.base
        && v.groupe.group == 24
        && v.sid == 24
        && v.alias.as_slice() == [24]
        && v.titulaire == 24
        && v.incarnation == 1
        && v.epoque == 0
        && v.token.is_none()
        && !v.emprunt
        && !v.quarantaine
        && v.did == 3
        && v.did_present
        && v.moteurs
        && v.destination_privee.is_none()
        && v.irq == Some((5, 0x51))
        && v.route == Some((0x51, 3))
        && disque.rid == 24
        && disque.id == 0x29228086
        && disque.classe_revision == 0x01060100
        && f.did == v.did
        && f.cadre == page.pa
        && f.iova == 0x100000
        && f.droits == 1)
        .then_some(())?;
    // Contrôle commun des identités PCI, du profil simulé, de chaque
    // contexte, de l'IRTA et de l'arbre de traduction du voisin actif.
    u.verifier().ok()?;
    (nic.vue.r16(4) == nic.commande
        && page.mem.r64(0) == 0xabc123
        && (8..PAGE).step_by(8).all(|i| page.mem.r64(i) == 0)
        && (0..PAGE)
            .step_by(8)
            .all(|i| u.service[3].mem.r64(i) == 0 && u.service[4].mem.r64(i) == 0))
    .then_some(())?;
    Some(EtatFroid {
        unite: u.base,
        sid: d.sid,
        did: d.did,
        titulaire: d.titulaire,
        incarnation: d.incarnation,
        epoque: d.epoque,
        pci: (nic.id, nic.classe_revision),
        registres: [0, 8, 16, 24, 32, 48, 0x90, 0xb8].map(|i| u.registres.r64(i)),
        service: u.service.map(|f| f.pa),
        voisin: [a.pa, b.pa, c.pa, e.pa, page.pa],
        bilan: (
            d.pages.len(),
            d.arbre.len(),
            d.irq,
            d.did_present,
            d.route.is_some(),
            u.sequence,
            depots,
        ),
    })
}

/// Un seul domaine en RAM. La garde est l'emprunt exclusif de cet objet,
/// sans lien avec le registre natif ni avec le domaine du stockage.
#[cfg(all(
    feature = "nvme-domaine-lab",
    any(all(target_arch = "x86_64", target_os = "none"), all(test, target_os = "macos"))
))]
pub(crate) mod domaine_vide {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    // Identifiant symbolique hors des bases de remappeur alignées.
    const UNITE_RAM: u64 = 0x5241_4d5f_0000_0001;
    const DID_RAM: u16 = 0x45;
    const SID_RAM: u16 = 8;
    static EPOQUES: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct DomaineRam {
        portee: PorteeFroide,
        domaines: Vec<Domaine>,
        jeton: Option<Token>,
    }

    // Le domaine et ses listes sont hors de la pile du superviseur.
    const _: () = assert!(core::mem::size_of::<DomaineRam>() <= 128);

    pub(crate) struct Constat<'a> {
        d: &'a Domaine,
        nic: &'a Identite,
    }

    /// Utilisable une fois, seulement pour éprouver le rejet sur le suivant.
    pub(crate) struct AncienneIdentite(Token);

    impl AncienneIdentite {
        pub(crate) fn titulaire(&self) -> u64 {
            self.0.owner
        }
        pub(crate) fn incarnation(&self) -> u64 {
            self.0.incarnation
        }
        pub(crate) fn epoque(&self) -> u64 {
            self.0.epoch
        }
    }

    fn epoque_suivante(compteur: &AtomicU64) -> Option<u64> {
        compteur
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?
            .checked_add(1)
    }

    fn unique<T>(valeur: T) -> Option<Vec<T>> {
        let mut v = Vec::new();
        v.try_reserve_exact(1).ok()?;
        v.push(valeur);
        Some(v)
    }

    fn examiner<'a>(
        unite: &PorteeFroide,
        domaines: &'a [Domaine],
        t: Token,
    ) -> Option<Constat<'a>> {
        let [d] = domaines else { return None };
        verifier_etat_oem_vide(unite, d, t, BorneFroide::AvantPrise).ok()?;
        let (nic, mac) = identite_oem_vide(d, DID_RAM, t.incarnation, t.epoch)?;
        (unite.base == UNITE_RAM
            && unite.segment == 0
            && d.budget_cadres == 0
            && mac == super::super::port_oem::lecture::Mac::Tgp)
            .then_some(Constat { d, nic })
    }

    impl DomaineRam {
        pub(crate) fn constituer(
            titulaire: u64,
            incarnation: u64,
            id: u32,
            classe_revision: u32,
        ) -> Option<Self> {
            use super::super::port_oem::lecture::{Mac, profil};
            let boot = crate::boot_id::current()?;
            if titulaire == 0
                || incarnation == 0
                || boot == [0; 16]
                || profil(id, classe_revision) != Some(Mac::Tgp)
            {
                return None;
            }
            let groupe = Group {
                unit: UNITE_RAM,
                group: u32::from(SID_RAM),
            };
            // Aucun octet de registre n'est accessible. La commande PCI
            // est la valeur du modèle Ethernet fermé, sans lecture de carte.
            let remise = Remise {
                vecteur: VECTEUR,
                groupe,
                rid: SID_RAM,
                segment: 0,
                titulaire,
                registres: EMPTY.mem,
                largeur: 0,
                x2apic: false,
                budget_cadres: 0,
            };
            let nic = Identite {
                rid: SID_RAM,
                vue: EMPTY.mem,
                id,
                classe_revision,
                commande: 0x402,
            };
            let mut d = Domaine::nouveau(&remise, DID_RAM, unique(SID_RAM)?, unique(nic)?);
            let epoch = epoque_suivante(&EPOQUES)?;
            let t = Token {
                incarnation,
                demarrage: boot,
                group: groupe,
                owner: titulaire,
                epoch,
            };
            d.incarnation = incarnation;
            d.epoque = epoch;
            d.token = Some(t);
            Some(Self {
                portee: PorteeFroide {
                    disponible: true,
                    boot,
                    base: UNITE_RAM,
                    segment: 0,
                },
                domaines: unique(d)?,
                jeton: Some(t),
            })
        }

        // Hors de Core. Aucune nouvelle observation pendant la durée du
        // constat prêté à la décision sérialisée.
        pub(crate) fn controler(
            &mut self,
            titulaire: u64,
            incarnation: u64,
            id: u32,
            classe_revision: u32,
        ) -> Option<Constat<'_>> {
            let constat = self
                .jeton
                .and_then(|t| examiner(&self.portee, &self.domaines, t))
                .filter(|c| c.correspond(titulaire, incarnation, id, classe_revision));
            if constat.is_none() {
                self.portee.disponible = false;
            }
            constat
        }

        pub(crate) fn invalider(&mut self) {
            self.portee.disponible = false;
        }

        /// Clôture de la désignation de test, sans restitution de ressource.
        pub(crate) fn retirer(&mut self) -> Option<AncienneIdentite> {
            self.invalider();
            self.jeton.take().map(AncienneIdentite)
        }

        pub(crate) fn rejeter_ancien(&self, ancien: AncienneIdentite) -> bool {
            let Some(t) = self.jeton else { return false };
            // Un domaine courant déjà refusé ne prouve aucun rejet sélectif.
            examiner(&self.portee, &self.domaines, t).is_some()
                && examiner(&self.portee, &self.domaines, ancien.0).is_none()
                && ancien.0.demarrage == t.demarrage
                && ancien.0.group == t.group
                && ancien.0.epoch < t.epoch
        }
    }

    impl Constat<'_> {
        pub(crate) fn correspond(
            &self,
            titulaire: u64,
            incarnation: u64,
            id: u32,
            classe_revision: u32,
        ) -> bool {
            self.d.titulaire == titulaire
                && self.d.incarnation == incarnation
                && self.nic.id == id
                && self.nic.classe_revision == classe_revision
        }

        pub(crate) fn titulaire(&self) -> u64 {
            self.d.titulaire
        }
        pub(crate) fn incarnation(&self) -> u64 {
            self.d.incarnation
        }
        pub(crate) fn epoque(&self) -> u64 {
            self.d.epoque
        }
        pub(crate) fn unite(&self) -> u64 {
            self.d.groupe.unit
        }
        pub(crate) fn did(&self) -> u16 {
            self.d.did
        }
        pub(crate) fn sid(&self) -> u16 {
            self.d.sid
        }
        pub(crate) fn bilan(
            &self,
        ) -> (usize, usize, usize, usize, bool, bool, bool, bool, bool, bool) {
            let d = self.d;
            (
                d.pages.len(),
                d.arbre.len(),
                d.feuilles.len(),
                d.traductions_attendues.len(),
                d.emprunt,
                d.moteurs,
                d.did_present,
                d.route.is_some(),
                d.irq.is_some(),
                d.destination_privee.is_some(),
            )
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    mod tests {
        use super::*;

        const PID: u64 = 419;
        const GENERATION: u64 = 71;
        const ID: u32 = 0x15fc_8086;
        const CLASSE: u32 = 0x0200_0020;

        fn nouveau() -> DomaineRam {
            DomaineRam::constituer(PID, GENERATION, ID, CLASSE).unwrap()
        }

        fn relever(d: &mut DomaineRam) -> Option<Constat<'_>> {
            d.controler(PID, GENERATION, ID, CLASSE)
        }

        #[test]
        fn domaine_seul_jeton_precedent_et_fin_unique() {
            let mut premier = nouveau();
            let c = relever(&mut premier).unwrap();
            assert!(c.correspond(PID, GENERATION, ID, CLASSE));
            assert_eq!((c.titulaire(), c.incarnation()), (PID, GENERATION));
            assert_eq!((c.unite(), c.did(), c.sid()), (UNITE_RAM, DID_RAM, SID_RAM));
            assert_eq!(c.bilan(), (0, 0, 0, 0, false, false, false, false, false, false));
            let epoque = c.epoque();
            assert_eq!(relever(&mut premier).unwrap().epoque(), epoque);
            premier.invalider();
            assert!(relever(&mut premier).is_none());
            let ancien = premier.retirer().unwrap();
            assert_eq!((ancien.titulaire(), ancien.incarnation()), (PID, GENERATION));
            assert_eq!(ancien.epoque(), epoque);
            assert!(premier.retirer().is_none());
            assert!(relever(&mut premier).is_none());

            // Même PID, même génération SEND et même modèle. Seule l'époque
            // locale change afin d'isoler le rejet du premier jeton complet.
            let mut suivant = nouveau();
            assert!(suivant.rejeter_ancien(ancien));
            assert!(relever(&mut suivant).unwrap().epoque() > epoque);
            let mut indisponible = nouveau();
            indisponible.invalider();
            assert!(!indisponible.rejeter_ancien(suivant.retirer().unwrap()));
        }

        #[test]
        fn refus_a_la_constitution_et_epoque_sans_bouclage() {
            assert!(DomaineRam::constituer(0, GENERATION, ID, CLASSE).is_none());
            assert!(DomaineRam::constituer(PID, 0, ID, CLASSE).is_none());
            assert!(DomaineRam::constituer(PID, GENERATION, ID, CLASSE ^ 1).is_none());
            assert!(DomaineRam::constituer(PID, GENERATION, 0xe0a1_1969, 0x0200_0010).is_none());
            let compteur = AtomicU64::new(u64::MAX - 1);
            assert_eq!(epoque_suivante(&compteur), Some(u64::MAX));
            assert_eq!(epoque_suivante(&compteur), None);
            assert_eq!(epoque_suivante(&compteur), None);
        }

        #[test]
        fn appelant_etranger_et_perte_memorisee_aux_deux_bornes() {
            for retour in [false, true] {
                for (p, g, id, cr) in [
                    (PID - 1, GENERATION, ID, CLASSE),
                    (PID, GENERATION - 1, ID, CLASSE),
                    (PID, GENERATION, ID ^ 1, CLASSE),
                    (PID, GENERATION, ID, CLASSE ^ 1),
                ] {
                    let mut r = nouveau();
                    if retour {
                        assert!(relever(&mut r).is_some());
                    }
                    assert!(r.controler(p, g, id, cr).is_none());
                    assert!(relever(&mut r).is_none());
                }
                // Un autre profil connu ne peut reprendre le domaine TGP
                // même si le demandeur reproduit la nouvelle identité PCI.
                let mut r = nouveau();
                if retour {
                    assert!(relever(&mut r).is_some());
                }
                let nic = &mut r.domaines[0].identites[0];
                nic.id = 0xe0a1_1969;
                nic.classe_revision = 0x0200_0010;
                assert!(r.controler(PID, GENERATION, 0xe0a1_1969, 0x0200_0010).is_none());
                let ancien = nouveau().retirer().unwrap();
                let mut r = nouveau();
                if retour {
                    assert!(relever(&mut r).is_some());
                }
                r.domaines[0].token = Some(ancien.0);
                assert!(relever(&mut r).is_none());
                let mut r = nouveau();
                if retour {
                    assert!(relever(&mut r).is_some());
                }
                r.domaines[0].route = Some((VECTEUR, 1));
                assert!(relever(&mut r).is_none());
                r.domaines[0].route = None;
                assert!(relever(&mut r).is_none());
                assert!(r.retirer().is_some() && r.retirer().is_none());
            }
        }

        #[test]
        fn vetos_du_domaine_avant_constat_et_au_retour() {
            let defauts: &[(&str, fn(&mut DomaineRam))] = &[
                ("indisponible", |r| r.invalider()),
                ("unite", |r| r.portee.base ^= 0x1000),
                ("segment", |r| r.portee.segment ^= 1),
                ("demarrage", |r| r.portee.boot[0] ^= 1),
                ("epoque concordante mais etrangere au BSP", |r| {
                    r.portee.boot[0] ^= 1;
                    r.jeton.as_mut().unwrap().demarrage = r.portee.boot;
                    r.domaines[0].token = r.jeton;
                }),
                ("absent", |r| r.domaines.clear()),
                ("domaine surnumeraire", |r| r.domaines.append(&mut nouveau().domaines)),
                ("jeton absent", |r| r.jeton = None),
                ("jeton retire", |r| r.domaines[0].token = None),
                ("epoque du jeton alteree", |r| r.domaines[0].token.as_mut().unwrap().epoch -= 1),
                ("groupe", |r| r.domaines[0].groupe.group ^= 1),
                ("titulaire", |r| r.domaines[0].titulaire -= 1),
                ("incarnation", |r| r.domaines[0].incarnation -= 1),
                ("epoque", |r| r.domaines[0].epoque -= 1),
                ("quarantaine", |r| r.domaines[0].quarantaine = true),
                ("vecteur", |r| r.domaines[0].vecteur ^= 1),
                ("did nul", |r| r.domaines[0].did = 0),
                ("did etranger", |r| r.domaines[0].did = 1),
                ("sid", |r| r.domaines[0].sid ^= 1),
                ("alias", |r| r.domaines[0].alias.push(SID_RAM)),
                ("identite absente", |r| r.domaines[0].identites.clear()),
                ("identite du sid", |r| r.domaines[0].identites[0].rid ^= 1),
                ("commande", |r| r.domaines[0].identites[0].commande |= 4),
                ("profil", |r| r.domaines[0].identites[0].id = 0),
                ("budget", |r| r.domaines[0].budget_cadres = 1),
                ("emprunt", |r| r.domaines[0].emprunt = true),
                ("moteurs", |r| r.domaines[0].moteurs = true),
                ("contexte", |r| r.domaines[0].did_present = true),
                ("page", |r| r.domaines[0].pages.push(EMPTY)),
                ("table", |r| r.domaines[0].arbre.push(EMPTY)),
                ("traduction", |r| r.domaines[0].traductions_attendues.push(0x1000)),
                ("feuille", |r| {
                    r.domaines[0].feuilles.push(tables::Feuille {
                        did: DID_RAM,
                        iova: 0x1000,
                        cadre: 0x2000,
                        droits: 1,
                    });
                }),
                ("route", |r| r.domaines[0].route = Some((VECTEUR, 1))),
                ("irq", |r| r.domaines[0].irq = Some((5, VECTEUR))),
                ("destination", |r| r.domaines[0].destination_privee = Some(1)),
            ];
            for retour in [false, true] {
                for &(nom, fausser) in defauts {
                    let mut r = nouveau();
                    if retour {
                        assert!(relever(&mut r).is_some());
                    }
                    fausser(&mut r);
                    assert!(relever(&mut r).is_none(), "{nom}, retour={retour}");
                    assert!(!r.portee.disponible, "{nom}, retour={retour}");
                }
            }
        }
    }
}

/// Emprunt d'une seule période du détenteur. Aucun constructeur natif.
/// Le responsable doit déjà garantir le stepping applicable, l'historique
/// de puissance sans reset concurrent, la garde MAC/PHY, les écritures
/// terminées et le silence IRQ. Il épingle ses faits indépendants avant
/// UNITES et signale irréversiblement une perte avant de céder la garde.
/// Les échantillons ne peuvent pas établir cette histoire.
pub(in crate::hardware) struct GardeTgp {
    titulaire: Token,
    did: u16,
    enfant: reservation::RemiseFermee,
    veille: super::port_oem::VeilleTgp,
    // Observations du détenteur sans instruction MDIO ni lecture E4 ici.
    phy: [u32; 2],
    mdic: u32,
    anneaux: u16,
}

impl GardeTgp {
    #[allow(dead_code)]
    pub(in crate::hardware) fn rompre(&self) {
        self.veille.rompre();
    }

    fn confronter(&self, u: &Unite, k: usize, token: Token, bar: (u64, usize)) -> Option<()> {
        use super::port_oem::{lecture, retrait::ReposActif};
        self.veille.verifier()?;
        let d = u.domaines.get(k)?;
        let [nic] = d.identites.as_slice() else {
            return None;
        };
        if self.titulaire != token
            || self.did != d.did
            || self.enfant.rapprocher_enfant(
                u.boot,
                u.base,
                u.segment,
                d.sid,
                (nic.id, nic.classe_revision),
            )? != bar
        {
            return None;
        }
        let v = &self.veille;
        let indices = lecture::indices_tgp(v.mots)?;
        if nic.commande != v.commande_statut as u16
            || v.pmcsr & 3 != 0
            || v.commande_statut & (0x407 | (1 << 19)) != 0x402
            || indices.gestion
            || indices.verrou
            || !indices.irq_masquees
            || !indices.rx_tx_arretes
            || !indices.vidange_observee
            || self.phy[0] != self.phy[1]
            || matches!(self.phy[0] >> 4, 0 | 0x0fff_ffff)
        {
            return None;
        }
        ReposActif::Tgp {
            anneaux: self.anneaux,
            mdic: self.mdic,
        }
        .conforme(lecture::Mac::Tgp)?;
        self.veille.verifier()
    }
}

// Le premier emprunt consomme la période même si le domaine est refusé.
// La sortie ne remet jamais le signal à disposition. Seul l'échange atomique
// final ordonne le retour par rapport à une révocation concurrente.
struct PassageTgp<'a>(&'a GardeTgp);

impl Drop for PassageTgp<'_> {
    fn drop(&mut self) {
        self.0.rompre();
    }
}

/// Prise et arrêt à froid par le courtier matériel. Aucune nouvelle racine, aucune
/// programmation DMA, aucune route IRQ et aucun octet émis. Ne rend aucun
/// cadre. Le détenteur ne peut invoquer cette opération depuis Ring 3.
///
/// # Safety
/// Réservé à l'autorité de plateforme, après décision physique distincte.
/// Elle conserve sous exclusion le titre CPU exact de BAR0 (UC, D0, taille
/// et adresse bus corroborées), la garde du MAC, du PHY et des agents de
/// gestion, les sources masquées (y compris INTx), les alias et les purges.
/// Le domaine livré est déjà drainé, sans référence héritée ni prêt client.
/// Maintenir la garde même sur erreur. Aucun fournisseur OEM dans le Live.
/// Sur TGP, fournir la période épinglée avant l'appel. La révocation
/// empêche la poursuite dès qu'elle est constatée. Elle ne remplace pas
/// l'exclusion matérielle entre le contrôle logiciel et le geste suivant.
#[allow(dead_code)]
pub(in crate::hardware) unsafe fn prendre_et_rendre_oem_ferme(
    token: Token,
    pages_bar: &[(usize, Region)],
    taille: usize,
    bus: u64,
    titres: &[(u16, u32)],
    garde: Option<&GardeTgp>,
) -> Result<()> {
    use super::port_oem::{Port, lecture::Mac};
    let passage = match garde {
        Some(g) => {
            g.veille.commencer().ok_or(Error::Denied)?;
            Some(PassageTgp(g))
        }
        None => None,
    };
    let mut slot = UNITES.lock();
    let (u, k) = domaine_oem_vide(&mut slot, token)?;
    u.domaines[k].quarantaine = true;
    let nic = &u.domaines[k].identites[0];
    let mac =
        super::port_oem::lecture::profil(nic.id, nic.classe_revision).ok_or(Error::Quarantined)?;
    let veille = match (mac, passage.as_ref()) {
        (Mac::Tgp, Some(p)) => Some(p.0),
        (Mac::Alx, None) => None,
        _ => return Err(Error::Quarantined),
    };
    let maintenir = || {
        if let Some(g) = veille {
            g.confronter(u, k, token, (bus, taille))?;
        }
        Some(())
    };
    maintenir().ok_or(Error::Quarantined)?;
    u.verifier()?;
    let cfg = nic.vue.sub(0, PAGE).map_err(|_| Error::Quarantined)?.base();
    if pages_bar.len() != mac.pages().len() {
        return Err(Error::Quarantined);
    }
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(pages_bar.len())
        .map_err(|_| Error::Quarantined)?;
    for &(delta, r) in pages_bar {
        pages.push((
            delta,
            r.sub(0, PAGE).map_err(|_| Error::Quarantined)?.base(),
        ));
    }
    let verifier = || {
        mac.vue(bus, taille, &pages, crate::memory::vue_io_exacte)
            .ok_or(Error::Quarantined)
    };
    let vue = verifier()?;
    maintenir().ok_or(Error::Quarantined)?;
    let port = unsafe {
        Port::lier_surveille(
            token,
            cfg,
            vue,
            taille,
            bus,
            nic.id,
            nic.classe_revision,
            titres,
            veille.map(|g| &g.veille),
        )
    }
    .ok_or(Error::Quarantined)?;
    port.cycle_ferme(&token, || {
        maintenir()?;
        verifier_domaine_oem_vide(u, k, token, BorneFroide::PendantPrise).ok()?;
        u.verifier().ok()?;
        (verifier().ok()? == vue).then_some(())?;
        maintenir()
    })
    .ok_or(Error::Quarantined)?;
    if let Some(g) = veille {
        g.veille.conclure().ok_or(Error::Quarantined)?;
    }
    u.domaines[k].quarantaine = false;
    Ok(())
}
