//! Protection DMA permanente du noyau ordinaire.
//!
//! À chaque démarrage, sur le BSP seul : toutes les cartes perdent le bus
//! mastering, puis toutes les unités VT-d reçoivent une racine NovaOS vide et
//! une table d'interruptions vide. Seul l'écran intégré garde sa plage
//! réservée. Une carte n'obtient ensuite que les pages posées par son pilote.
//!
//! Deux issues seulement. Un refus constaté avant toute écriture dans une
//! unité laisse NovaOS démarrer sans aucun DMA : les pilotes ne reçoivent pas
//! de titre. Une panne pendant la pose arrête la machine.
use super::*;
use crate::sched::sync::Mutex;
use novaos_vtd_multi::domaine::{Domaine, PREMIER_NUMERO};
use regles::{Table, adresse_vide, fin_naturelle};

pub(crate) mod broches;
#[cfg(pose_ecran)]
pub(crate) mod refus;

struct Etat {
    base: u64,
    table: Table,
    places: Vec<Place>,
    etrangers: u64,
}
/// Domaine d'une carte, jamais détruit, et ce que VT-d lui a refusé depuis sa
/// prise. Les refus restent attribués à leur auteur, quel que soit le pilote
/// qui a lu le journal de l'unité.
struct Place {
    d: Domaine,
    unite: usize,
    pris: bool,
    refus: usize,
    perdu: bool,
}
impl Etat {
    /// Vide le journal d'une unité et range chaque refus. Un débordement peut
    /// venir de n'importe qui : il rend fausses toutes les sessions de l'unité.
    fn recolter(&mut self, i: &Installee, unite: usize) -> Option<()> {
        let mut r = Unites(core::slice::from_ref(&i.regs));
        let (places, etrangers) = (&mut self.places, &mut self.etrangers);
        let perdus = irq_carte::recolter_brut(&mut r, 0, i.irq.as_ref()?, |_r, _o, haut| {
            let rid = haut as u16;
            #[cfg(pose_ecran)]
            refus::noter(unite, _r.lire64(0, _o), haut);
            if let Some(p) = places.iter_mut().find(|p| p.pris && p.d.rid() == rid) {
                p.refus += 1;
            } else {
                *etrangers += 1;
                if *etrangers <= 16 {
                    log(format_args!("GARDE DMA acces refuse a {rid:04x}, sans pilote (total {etrangers})"));
                }
            }
        })?;
        #[cfg(pose_ecran)]
        if perdus {
            refus::deborder(unite);
        }
        if perdus {
            places.iter_mut().filter(|p| p.unite == unite).for_each(|p| p.perdu = true);
        }
        Some(())
    }
    /// Rang du domaine de `rid`, construit fermé et vide au premier appel. Il
    /// reste au noyau jusqu'à l'arrêt : seul son usage passe d'un pilote à l'autre.
    fn inscrire(&mut self, t: &mut Tables, i: &Installee, unite: usize, rid: u16) -> Result<usize, Refus> {
        if let Some(n) = self.places.iter().position(|p| p.d.rid() == rid) {
            return Ok(n);
        }
        self.places.try_reserve(1).map_err(|_| Refus::Memoire)?;
        let numero = u16::try_from(self.places.len()).map_err(|_| Refus::Capacite)? + PREMIER_NUMERO;
        let d = Domaine::nouveau(t, i.regs.r64(regles::CAP), rid, numero, self.base)?;
        self.places.push(Place { d, unite, pris: false, refus: 0, perdu: false });
        Ok(self.places.len() - 1)
    }
}
static ETAT: Reserve<Option<Etat>> = Reserve::new(None);
static TABLES: Reserve<Tables> = Reserve::new(Tables(Vec::new()));
/// Sérialise les pilotes entre processeurs. Les cellules exclusives ci-dessus
/// arrêtent le noyau si un chemin l'oublie.
static VERROU: Mutex<()> = Mutex::new(());

/// Issue du démarrage, pour l'écran et le journal du diagnostic.
#[cfg(pose_ecran)]
static ISSUE: Reserve<Option<Result<(usize, usize, bool), Etape>>> = Reserve::new(None);

/// Vrai si la protection posée au démarrage est encore en vigueur maintenant,
/// relue dans chaque unité ; avec une ligne lisible dans les deux cas.
#[cfg(pose_ecran)]
pub(crate) fn constat() -> (bool, alloc::string::String) {
    use alloc::format;
    let issue = ISSUE.avec(|i| match i {
        Some(Ok(v)) => Ok(*v),
        Some(Err(e)) => Err(format!("{e:?}")),
        None => Err("jamais posee".into()),
    });
    match issue {
        Err(e) => (false, format!("Protection DMA ABSENTE | {e} | toutes les cartes restent coupees")),
        Ok((unites, ecrans, continu)) => {
            let _v = VERROU.lock();
            let active = intacte() && INSTALLEES.avec(|v| ETAT.avec(|e| {
                e.as_mut().is_some_and(|e| v.iter().enumerate().all(|(n, i)| e.recolter(i, n).is_some()))
            }));
            let etrangers = ETAT.avec(|e| e.as_ref().map_or(0, |e| e.etrangers));
            (active, format!(
                "Protection DMA {} | VT-d {unites} unite(s), refus par defaut | ecran {ecrans} | des le chargeur : {} | refus d'autres cartes {etrangers}",
                if active { "ACTIVE" } else { "PERDUE" }, if continu { "oui" } else { "non" }
            ))
        }
    }
}

/// Avant chaque opération, pour situer un gel sur une photo.
fn etape(_sur_place: bool, _args: core::fmt::Arguments<'_>) {
    #[cfg(pose_ecran)]
    crate::pas_a_pas::pose(_sur_place, _args);
}

struct Prete {
    regs: Vec<Region>,
    attendus: Vec<Attendu>,
    ram: Vec<Plage>,
    tables: Tables,
    table: Table,
    base: u64,
    ecrans: Vec<u16>,
    x2: bool,
}

/// Mémoire, cartes et fenêtres de ponts : tout ce qu'une adresse pourrait
/// désigner si VT-d était contourné. Lectures seulement.
///
/// Seul le bus 0 est lu : juste après la sortie du firmware, lire derrière un
/// port Thunderbolt fige un vrai PC. Les fenêtres d'un pont contiennent toutes
/// les adresses de son aval. L'unité « toutes les autres fonctions » traduit les
/// cartes que l'on ne voit pas ici. Si la table n'en a pas, chaque carte et chaque
/// pont du bus 0 doit être nommé, et les bus qu'aucun pont n'annonce sont lus :
/// une carte sans unité fait refuser la table.
/// Rend aussi le nombre de premières plages qui sont de la mémoire.
fn occupations(table: &Table) -> Result<(Vec<Plage>, usize), Refus> {
    let mut v = Vec::new();
    let ajouter = |v: &mut Vec<Plage>, debut: u64, fin: u64| {
        v.try_reserve(1).map_err(|_| Refus::Memoire)?;
        v.push(Plage { debut, fin });
        Ok(())
    };
    for e in boot::memory().map_err(|_| Refus::Table)?.entries {
        ajouter(&mut v, e.base, e.base.checked_add(e.length).ok_or(Refus::Table)?)?;
    }
    let memoire = v.len();
    for u in &table.unites {
        ajouter(&mut v, u.0, u.0.checked_add(4096).ok_or(Refus::Table)?)?;
    }
    let lire = |rid: u16, o: usize| pci_ports::port(rid, o, 4, None);
    let defaut = table.unites.iter().any(|u| u.1);
    let mut aval = [false; 256];
    // Lu en entier : une fonction 1 à 7 sans fonction 0 y est possible.
    for rid in 0..256u16 {
        if rid & 7 == 0 {
            etape(true, format_args!("Lecture de la carte 00:{:02x}", rid >> 3));
        }
        if lire(rid, 0) as u16 == 0xffff {
            continue;
        }
        let entete = lire(rid, 0xc) >> 16 & 0x7f;
        let traduite = if entete == 1 { table.ports.iter().any(|p| p.0 == rid) } else { table.unite(rid).is_some() };
        if !defaut && !traduite {
            return Err(Refus::Table);
        }
        let n = match entete { 0 => 6, 1 => 2, _ => 0 };
        let mut i = 0;
        while i < n {
            let b = lire(rid, 0x10 + 4 * i);
            if b & 1 == 0 {
                let mut base = u64::from(b & !15);
                if b & 6 == 4 {
                    i += 1;
                    base |= u64::from(lire(rid, 0x10 + 4 * i)) << 32;
                }
                if base != 0 {
                    ajouter(&mut v, base, fin_naturelle(base))?;
                }
            }
            i += 1;
        }
        if entete == 1 {
            let b = lire(rid, 0x18);
            let (premier, dernier) = ((b >> 8 & 0xff) as usize, (b >> 16 & 0xff) as usize);
            aval[premier..=dernier.max(premier)].fill(true);
            let (m, p) = (lire(rid, 0x20), lire(rid, 0x24));
            let haut = |o| if p & 15 == 1 { u64::from(lire(rid, o)) << 32 } else { 0 };
            for (a, b) in [
                (u64::from(m & 0xfff0) << 16, u64::from(m >> 16 & 0xfff0) << 16 | 0xf_ffff),
                (haut(0x28) | u64::from(p & 0xfff0) << 16, haut(0x2c) | u64::from(p >> 16 & 0xfff0) << 16 | 0xf_ffff),
            ] {
                if a <= b {
                    ajouter(&mut v, a, b.saturating_add(1))?;
                }
            }
        }
    }
    for bus in (1..256u16).filter(|&b| !defaut && !aval[usize::from(b)]) {
        etape(true, format_args!("Lecture du bus {bus:02x}, sans pont connu"));
        for rid in bus << 8..=bus << 8 | 0xff {
            if rid & 7 != 0 && lire(rid & !7, 0xc) & 0x80_0000 == 0 || lire(rid, 0) as u16 == 0xffff {
                continue;
            }
            if table.unite(rid).is_none() {
                return Err(Refus::Table);
            }
        }
    }
    Ok((v, memoire))
}

/// Tout ce qui peut faire renoncer. Aucune écriture dans une unité VT-d.
fn preparer() -> Result<Prete, Etape> {
    let general = |refus| Etape { unite: UNITES_MAX, refus };
    etape(false, format_args!("Lecture de la table VT-d"));
    let table = dmar_par(regles::lire_dmar_enumeree).map_err(general)?;
    let ram = memoire_vive().map_err(general)?;
    etape(false, format_args!("Lecture des cartes, {} unites VT-d", table.unites.len()));
    let (occupes, memoire) = occupations(&table).map_err(general)?;
    etape(false, format_args!("Mode des interruptions"));
    let x2 = crate::arch::mode_irq_ethernet().ok_or(general(Refus::Capacite))?;
    let mut tables = Tables(Vec::new());
    let (mut regs, mut attendus): (Vec<Region>, Vec<Attendu>) = (Vec::new(), Vec::new());
    let mut base = None;
    for (unite, &(adresse, _)) in table.unites.iter().enumerate() {
        let ici = |refus| Etape { unite, refus };
        etape(false, format_args!("VT-d {unite} {adresse:x} lecture"));
        for (port, _) in table.ports.iter().filter(|p| p.1 == unite) {
            etape(false, format_args!("VT-d {unite} couvre le port {:02x}:{:02x}.{}", port >> 8, port >> 3 & 31, port & 7));
            log(format_args!("GARDE DMA unite={unite} base={adresse:x} couvre le port {port:04x} et tout son aval"));
        }
        let r = Region::map(adresse, SLOT + unite, 4096).map_err(|_| ici(Refus::Memoire))?;
        let (cap, ecap) = (r.r64(regles::CAP), r.r64(regles::ECAP));
        log(format_args!(
            "GARDE DMA unite={unite} base={adresse:x} ver={:x} cap={cap:x} ecap={ecap:x} gsts={:x} pmen={:x} fsts={:x}",
            r.r32(regles::VER), r.r32(regles::GSTS), r.r32(regles::PMEN), r.r32(regles::FSTS)
        ));
        let seule = [r];
        let mut u = Unites(&seule);
        // Quatre niveaux, sans tampon d'écriture à vider à part, et accès en
        // cours menés à leur terme par un vidage : sans cela, aucun retrait
        // n'est prouvé. Une file déjà en erreur ne le confirmerait pas non plus.
        const VOULU: u64 = 1 << 10 | 3 << 54;
        if cap & (VOULU | 1 << 4) != VOULU || !irq_carte::capacite(ecap, x2) || !irq_carte::journal_lisible(&mut u, 0) || r.r32(regles::FSTS) & 0x70 != 0 {
            return Err(ici(Refus::Capacite));
        }
        // Même étendue libre pour toutes : la plus étroite décide.
        let ici_base = adresse_vide(cap, &occupes).ok_or(ici(Refus::Reservation))?;
        base = Some(base.map_or(ici_base, |b: u64| b.min(ici_base)));
        attendus.push(Attendu {
            masque_bas: 0, masque_haut: 0, plafond: u64::MAX, exempte: false, libre: true,
            racine: tables.nouveau().ok_or(ici(Refus::Memoire))?,
        });
        regs.push(r);
    }
    let base = base.ok_or(general(Refus::Table))?;
    // L'étendue retenue doit convenir à chacune, pas seulement à la plus étroite.
    if occupes.iter().any(|o| o.recouvre(Plage { debut: base, fin: base + regles::ETENDUE })) {
        return Err(general(Refus::Reservation));
    }
    // La plage de l'écran ne doit toucher ni la mémoire vive, ni un registre
    // VT-d, ni la fenêtre d'une carte.
    let mut interdites = occupes;
    interdites.drain(..memoire);
    interdites.try_reserve(ram.len()).map_err(|_| general(Refus::Memoire))?;
    interdites.extend(ram.iter().map(|p| Plage { debut: p.debut, fin: p.fin }));
    etape(false, format_args!("Plage de l'ecran"));
    let ecrans = ouvrir_ecrans(&table, &regs, &mut attendus, &mut tables, &interdites)?;
    tables.vider();
    etape(false, format_args!("Examen des unites VT-d"));
    regles::examiner(&mut Unites(&regs), &attendus, &ram)?;
    Ok(Prete { regs, attendus, ram, tables, table, base, ecrans, x2 })
}

/// Vrai si le chargeur NovaOS a coupé les cartes et armé toutes les unités dès
/// la sortie du firmware, et si elles le sont encore. Sert au journal : la
/// suite est la même.
fn continuite(regs: &[Region]) -> bool {
    let mut r = [0u8; RAPPORT];
    boot::remise_garde(&mut r)
        && &r[..8] == b"NVPMR002"
        && r[16..20] == [0; 4]
        && r[24..28] == [2, 0, 0, 0]
        && r[58..60] == [0; 2]
        && regs.iter().all(|r| r.r32(regles::PMEN) & 0x8000_0001 == 0x8000_0001)
}

/// Appelé interruptions masquées depuis l'entrée du noyau, avant
/// l'ordonnanceur et les autres processeurs. Le tas du noyau existe déjà : sans
/// le chargeur NovaOS, une carte restée active a pu y écrire jusqu'ici.
pub(crate) fn demarrer() {
    let mut r = [0u8; RAPPORT];
    if boot::remise_garde(&mut r) {
        let n = |o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
        etape(false, format_args!("Chargeur : etat {} coupees {} restees {} ponts {}", n(24), n(56), n(58), n(60)));
    } else {
        etape(false, format_args!("Chargeur : aucun compte rendu"));
    }
    let p = match preparer() {
        Ok(p) => p,
        Err(e) => {
            etape(false, format_args!("VT-d refuse {e:?}"));
            // L'écran intégré va être coupé aussi : laisser le temps de lire.
            #[cfg(pose_ecran)]
            crate::pas_a_pas::pause_pose(15_000_000_000);
            super::super::dma_ferme::fermer(&[], false);
            #[cfg(pose_ecran)]
            ISSUE.avec(|i| *i = Some(Err(Etape { unite: e.unite, refus: e.refus })));
            log(format_args!(
                "GARDE DMA absente {e:?} : VT-d inutilisable, cartes PCI trouvees toutes coupees, ni disque ni USB"
            ));
            return;
        }
    };
    // Les cartes d'abord : les unités ne protègent encore rien. L'écran intégré
    // garde son balayage, que sa seule plage réservée bornera juste après.
    etape(false, format_args!("Coupure des cartes, ecrans gardes {}", p.ecrans.len()));
    super::super::dma_ferme::fermer(&p.ecrans, true);
    broches::fermer(&p.ram, &p.table);
    etape(false, format_args!("Relecture des unites VT-d"));
    let continu = continuite(&p.regs);
    let unites = p.regs.len();
    #[cfg(pose_ecran)]
    refus::ouvrir(&p.regs);
    // Désormais référencées par le matériel : jamais rendues.
    TABLES.avec(|t| *t = p.tables);
    if let Err(e) = regles::relayer(&mut Unites(&p.regs), &p.attendus, &p.ram) {
        panic!("Garde DMA : pose interrompue, {e:?}");
    }
    INSTALLEES.avec(|v| {
        for (regs, a) in p.regs.into_iter().zip(p.attendus) {
            v.push(Installee { irq: None, regs, racine: a.racine });
        }
    });
    if let Err(e) = fermer_interruptions(p.x2) {
        panic!("Garde DMA : interruptions non fermées, {e:?}");
    }
    etape(false, format_args!("Journal des refus"));
    INSTALLEES.avec(|v| for i in v {
        if let Err(e) = irq_carte::masquer_fautes(&mut Unites(core::slice::from_ref(&i.regs)), 0) {
            panic!("Garde DMA : journal des refus, {e:?}");
        }
    });
    etape(false, format_args!("Interruptions en attente"));
    let Some(jetees) = crate::arch::solder_interruptions() else {
        panic!("Garde DMA : interruption forgée avant la fermeture");
    };
    etape(false, format_args!("Controle final"));
    assert!(intacte(), "Garde DMA : traduction perdue après la pose");
    etape(false, format_args!("Protection DMA posee"));
    // Les refus déjà lus pendant la pose restent comptés.
    #[cfg(pose_ecran)]
    let etrangers = refus::fin_pose();
    #[cfg(not(pose_ecran))]
    let etrangers = 0;
    ETAT.avec(|e| *e = Some(Etat { base: p.base, table: p.table, places: Vec::new(), etrangers }));
    #[cfg(pose_ecran)]
    ISSUE.avec(|i| *i = Some(Ok((unites, p.ecrans.len(), continu))));
    log(format_args!(
        "GARDE DMA permanente unites={unites} politique=refus x2apic={} ecrans={} protegee_des_le_chargeur={continu} irq_jetees={jetees} adresses={:x}",
        p.x2, p.ecrans.len(), p.base
    ));
}

/// Adresse des pages vues par les cartes, ou zéro sans garde.
pub(crate) fn base() -> u64 {
    let _v = VERROU.lock();
    ETAT.avec(|e| e.as_ref().map_or(0, |e| e.base))
}

/// Droit d'un pilote sur le domaine d'une seule carte. Ni copiable ni clonable.
/// Abandonné sans `rendre`, il condamne la carte jusqu'au redémarrage.
pub(crate) struct Titre {
    rid: u16,
    unite: usize,
    rang: usize,
    voie: Option<irq_carte::Route>,
    irq_a_vider: bool,
    rendu: bool,
}
impl Drop for Titre {
    /// Abandon : la carte perd tout accès, ses cadres restent épinglés.
    fn drop(&mut self) {
        if !self.rendu {
            let r = self.fermer();
            log(format_args!("GARDE DMA titre de {:04x} abandonne, carte condamnee : {r:?}", self.rid));
        }
    }
}

struct Acces<'a> {
    r: Unites<'a>,
    x: &'a mut irq_carte::Unite,
    racine: u64,
    d: &'a mut Domaine,
    t: &'a mut Tables,
    q: &'a mut Tables,
}
impl Acces<'_> {
    /// Tables écrites en mémoire, puis caches de l'unité vidés et confirmés.
    fn vider(&mut self) -> Result<(), Refus> {
        self.t.vider();
        irq_carte::vider_traductions(&mut self.r, self.q, 0, self.x)
    }
}

fn maitre(rid: u16) -> bool {
    let c = pci_ports::port(rid, 4, 2, None);
    // Une carte retirée répond 0xffff : elle n'est plus maître de rien.
    c != 0xffff && c & 4 != 0
}

/// Rouvre les seuls ponts entre la racine et `rid`, coupés au démarrage. Les
/// unités refusent déjà tout ce qui n'est pas accordé. Descend de pont en pont :
/// aucun bus étranger au chemin n'est lu.
fn ouvrir_chemin(rid: u16) -> Result<(), Refus> {
    let but = rid >> 8;
    let mut bus = 0;
    while bus != but {
        if bus != 0 {
            log(format_args!("GARDE DMA lecture du bus {bus:02x}, vers {rid:04x}"));
        }
        let lire = |r: u16, o| pci_ports::port(r, o, 4, None);
        let aval = |r: u16| (lire(r, 0x18) >> 8) as u8;
        let Some(pont) = (bus << 8..=bus << 8 | 0xff).find(|&r| {
            // Une fonction 1 à 7 n'existe que si la fonction 0 l'annonce.
            (r & 7 == 0 || lire(r & !7, 0xc) & 0x80_0000 != 0)
                && lire(r, 0) as u16 != 0xffff
                && lire(r, 0xc) >> 16 & 0x7f == 1
                && u16::from(aval(r)) > bus
                && (u16::from(aval(r))..=(lire(r, 0x18) >> 16) as u16 & 0xff).contains(&but)
        }) else {
            log(format_args!("GARDE DMA {rid:04x} : aucun chemin depuis le bus 0, carte refusee"));
            return Err(Refus::Table);
        };
        if !maitre(pont) {
            let c = pci_ports::port(pont, 4, 2, None);
            pci_ports::port(pont, 4, 2, Some(c | 4));
            if !maitre(pont) {
                return Err(Refus::Protection);
            }
        }
        bus = u16::from(aval(pont));
    }
    Ok(())
}

/// Construit au démarrage le domaine d'une carte que le noyau prêtera plus
/// tard. Sa mémoire, gardée jusqu'à l'arrêt, compte alors dans l'état de repos
/// et non dans la première session, qui rend ainsi tout ce qu'elle a pris. La
/// carte reste coupée et son domaine fermé : aucun droit n'est accordé ici.
/// Sans effet si la garde est absente.
pub(crate) fn reserver(rid: u16) -> Result<(), Refus> {
    let _v = VERROU.lock();
    INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| {
        let Some(e) = e.as_mut() else { return Ok(()) };
        let unite = e.table.unite(rid).ok_or(Refus::Table)?;
        let i = v.get(unite).ok_or(Refus::Table)?;
        let rang = e.inscrire(t, i, unite, rid)?;
        // Avant comme après ces écritures, l'unité refuse tout à cette carte.
        // `Titre::ouvrir` vide ses caches avant le premier accès permis.
        let r = e.places[rang].d.preparer(t, i.racine);
        t.vider();
        r
    })))
}

/// Prend le domaine de `rid`, vide et fermé. Une carte placée derrière un pont
/// n'a pas été coupée par le noyau au démarrage : elle l'est ici.
pub(crate) fn prendre(rid: u16) -> Result<Titre, Refus> {
    let _v = VERROU.lock();
    let prise = ETAT.avec(|e| e.as_ref().is_some_and(|e| e.places.iter().any(|p| p.pris && p.d.rid() == rid)));
    if rid >> 8 != 0 && !prise && maitre(rid) {
        let c = pci_ports::port(rid, 4, 2, None);
        pci_ports::port(rid, 4, 2, Some(c & !4));
    }
    if maitre(rid) || pci_ports::port(rid, 0, 2, None) == 0xffff {
        return Err(Refus::Protection);
    }
    let titre = INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| {
        let e = e.as_mut().ok_or(Refus::Protection)?;
        let unite = e.table.unite(rid).ok_or(Refus::Table)?;
        let i = v.get_mut(unite).ok_or(Refus::Table)?;
        // Les refus antérieurs sont rangés avant la prise : ceux de la session
        // à venir ne doivent pas s'y confondre.
        e.recolter(i, unite).ok_or(Refus::Protection)?;
        let rang = e.inscrire(t, i, unite, rid)?;
        let p = &mut e.places[rang];
        if p.pris || p.d.posees() != 0 || p.d.ouvert(t, i.racine) {
            return Err(Refus::Reservation);
        }
        (p.pris, p.refus, p.perdu) = (true, 0, false);
        Ok(Titre { rid, unite, rang, voie: None, irq_a_vider: false, rendu: false })
    })))?;
    Ok(titre)
}

impl Titre {
    fn sur<R>(&self, f: impl FnOnce(Acces) -> R) -> R {
        let _v = VERROU.lock();
        INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| TABLES_IRQ.avec(|q| {
            let i = &mut v[self.unite];
            f(Acces {
                r: Unites(core::slice::from_ref(&i.regs)),
                x: i.irq.as_mut().expect("garde sans interruptions fermées"),
                racine: i.racine,
                d: &mut e.as_mut().expect("titre sans garde").places[self.rang].d,
                t,
                q,
            })
        }))))
    }

    /// Pose la page `n` et rend l'adresse vue par la carte.
    pub(crate) fn poser(&mut self, n: usize, pa: u64, droits: u64) -> Result<u64, Refus> {
        self.sur(|mut a| {
            let adresse = a.d.poser(a.t, n, pa, droits)?;
            a.vider().map(|()| adresse)
        })
    }
    /// Retire la page `n`. Au retour, plus aucun accès n'est en cours vers elle.
    pub(crate) fn oter(&mut self, n: usize) -> Result<(), Refus> {
        self.sur(|mut a| {
            a.d.oter(a.t, n);
            a.vider()
        })
    }
    /// Ouvre le domaine. Le pilote n'autorise le bus mastering qu'ensuite.
    pub(crate) fn ouvrir(&mut self) -> Result<(), Refus> {
        ouvrir_chemin(self.rid)?;
        self.sur(|mut a| {
            if !a.d.ouvert(a.t, a.racine) {
                a.d.ouvrir(a.t, a.racine)?;
            }
            a.vider()
        })
    }

    /// À appeler avant de croire une réponse de la carte. Un accès refusé, ou
    /// un refus perdu, rend la session fausse jusqu'à sa fermeture.
    pub(crate) fn saine(&self) -> bool {
        matches!(self.compte(), Some((0, false)))
    }

    /// Refus de VT-d à cette carte depuis sa prise, et compte perdu.
    fn compte(&self) -> Option<(usize, bool)> {
        let _v = VERROU.lock();
        INSTALLEES.avec(|v| ETAT.avec(|e| {
            let e = e.as_mut().expect("titre sans garde");
            e.recolter(&v[self.unite], self.unite)?;
            Some((e.places[self.rang].refus, e.places[self.rang].perdu))
        }))
    }

    /// Retire le domaine et attend la fin des accès. Les pages restent posées
    /// dans les tables, désormais hors d'atteinte.
    fn isoler(&mut self) -> Result<(), Refus> {
        self.sur(|mut a| {
            a.d.fermer(a.t, a.racine)?;
            a.vider()
        })
    }

    /// Retire toujours le domaine, même si la carte refuse d'être coupée ou a
    /// disparu, puis attend la fin des accès et retire toutes les pages. Les
    /// cadres ne sont rendus au noyau que sur `Ok`, qui dit aussi si VT-d n'a
    /// rien refusé de toute la session.
    pub(crate) fn fermer(&mut self) -> Result<bool, Refus> {
        let coupee = !maitre(self.rid);
        self.isoler()?;
        let voie = self.derouter();
        self.sur(|mut a| {
            a.d.tout_oter(a.t);
            a.vider()
        })?;
        let (refus, perdu) = self.compte().ok_or(Refus::Protection)?;
        if refus != 0 || perdu {
            log(format_args!("GARDE DMA fermeture de {:04x} : refus={refus} compte_perdu={perdu}", self.rid));
        }
        voie?;
        if coupee { Ok(refus == 0 && !perdu) } else { Err(Refus::Protection) }
    }

    /// Route l'unique interruption de la carte vers un vecteur du BSP.
    pub(crate) fn router(&mut self, vecteur: u8) -> Result<irq_carte::Message, Refus> {
        if self.voie.is_some() || self.irq_a_vider {
            return Err(Refus::Reservation);
        }
        let (rid, cpu) = (self.rid, crate::smp::hardware(0) as u32);
        let (route, m) = self.sur(|mut a| irq_carte::ouvrir(&mut a.r, a.q, 0, a.x, rid, vecteur, cpu))?;
        self.voie = Some(route);
        Ok(m)
    }
    pub(crate) fn derouter(&mut self) -> Result<(), Refus> {
        if let Some(route) = self.voie.take() {
            self.irq_a_vider = true;
            self.sur(|mut a| irq_carte::fermer_route(&mut a.r, a.q, a.x, route))?;
        } else if self.irq_a_vider {
            // Une reprise : l'entrée est déjà retirée, seul le vidage manquait.
            self.sur(|mut a| irq_carte::invalider(&mut a.r, a.q, 0, a.x))?;
        }
        self.irq_a_vider = false;
        Ok(())
    }

    /// Rend le domaine fermé. Un autre pilote pourra le prendre.
    pub(crate) fn rendre(mut self) {
        assert!(self.voie.is_none() && !self.irq_a_vider);
        let _v = VERROU.lock();
        INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| {
            let p = &mut e.as_mut().expect("titre sans garde").places[self.rang];
            assert!(p.d.posees() == 0 && !p.d.ouvert(t, v[self.unite].racine), "domaine rendu ouvert");
            p.pris = false;
        })));
        self.rendu = true;
    }

    /// Cadres des tables, pour les témoins de qualification.
    pub(crate) fn tables(&self, out: &mut [u64]) {
        let _v = VERROU.lock();
        TABLES.avec(|t| out.iter_mut().zip(&t.0).for_each(|(o, f)| *o = f.pa));
    }
}
