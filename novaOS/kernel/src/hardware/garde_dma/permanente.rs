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

struct Etat {
    base: u64,
    table: Table,
    /// Domaine d'une carte et s'il est tenu par un pilote. Jamais détruit.
    domaines: Vec<(Domaine, bool)>,
    etrangers: u64,
}
static ETAT: Reserve<Option<Etat>> = Reserve::new(None);
static TABLES: Reserve<Tables> = Reserve::new(Tables(Vec::new()));
/// Sérialise les pilotes entre processeurs. Les cellules exclusives ci-dessus
/// arrêtent le noyau si un chemin l'oublie.
static VERROU: Mutex<()> = Mutex::new(());

/// Issue du démarrage, pour l'écran et le journal du diagnostic.
#[cfg(feature = "novalogs-usb-ecriture")]
static ISSUE: Reserve<Option<Result<(usize, usize, bool), Etape>>> = Reserve::new(None);

/// Vrai si la protection posée au démarrage est encore en vigueur maintenant,
/// relue dans chaque unité ; avec une ligne lisible dans les deux cas.
#[cfg(feature = "novalogs-usb-ecriture")]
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
            let active = intacte();
            let etrangers = ETAT.avec(|e| e.as_ref().map_or(0, |e| e.etrangers));
            (active, format!(
                "Protection DMA {} | VT-d {unites} unite(s), refus par defaut | ecran {ecrans} | des le chargeur : {} | refus d'autres cartes {etrangers}",
                if active { "ACTIVE" } else { "PERDUE" }, if continu { "oui" } else { "non" }
            ))
        }
    }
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
/// désigner si VT-d était contourné. Refuse une carte présente qu'aucune unité
/// ne traduit. Lectures seulement.
fn occupations(table: &Table) -> Result<Vec<Plage>, Refus> {
    let mut v = Vec::new();
    let mut ajouter = |debut: u64, fin: u64| {
        v.try_reserve(1).map_err(|_| Refus::Memoire)?;
        v.push(Plage { debut, fin });
        Ok(())
    };
    for e in boot::memory().map_err(|_| Refus::Table)?.entries {
        ajouter(e.base, e.base.checked_add(e.length).ok_or(Refus::Table)?)?;
    }
    for u in &table.unites {
        ajouter(u.0, u.0 + 4096)?;
    }
    let lire = |rid: u16, o: usize| pci_ports::port(rid, o, 4, None);
    for bus in 0..256u16 {
        for dev in 0..32u16 {
            for f in 0..8u16 {
                let rid = bus << 8 | dev << 3 | f;
                if lire(rid, 0) as u16 == 0xffff {
                    if f == 0 {
                        break;
                    }
                    continue;
                }
                let entete = lire(rid, 0xc) >> 16;
                if entete & 0x7f != 1 && table.unite(rid).is_none() {
                    return Err(Refus::Table);
                }
                let n = match entete & 0x7f { 0 => 6, 1 => 2, _ => 0 };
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
                            ajouter(base, fin_naturelle(base))?;
                        }
                    }
                    i += 1;
                }
                if entete & 0x7f == 1 {
                    let p = lire(rid, 0x24);
                    let haut = |o| if p & 15 == 1 { u64::from(lire(rid, o)) << 32 } else { 0 };
                    let (a, b) = (
                        haut(0x28) | u64::from(p & 0xfff0) << 16,
                        haut(0x2c) | u64::from(p >> 16 & 0xfff0) << 16 | 0xf_ffff,
                    );
                    if a <= b {
                        ajouter(a, b + 1)?;
                    }
                }
                if f == 0 && entete & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    Ok(v)
}

/// Tout ce qui peut faire renoncer. Aucune écriture dans une unité VT-d.
fn preparer() -> Result<Prete, Etape> {
    let general = |refus| Etape { unite: UNITES_MAX, refus };
    let table = dmar_par(regles::lire_dmar_enumeree).map_err(general)?;
    let ram = memoire_vive().map_err(general)?;
    let occupes = occupations(&table).map_err(general)?;
    let x2 = crate::arch::mode_irq_ethernet().ok_or(general(Refus::Capacite))?;
    let mut tables = Tables(Vec::new());
    let (mut regs, mut attendus): (Vec<Region>, Vec<Attendu>) = (Vec::new(), Vec::new());
    let mut base = None;
    for (unite, &(adresse, _)) in table.unites.iter().enumerate() {
        let ici = |refus| Etape { unite, refus };
        let r = Region::map(adresse, SLOT + unite, 4096).map_err(|_| ici(Refus::Memoire))?;
        let (cap, ecap) = (r.r64(regles::CAP), r.r64(regles::ECAP));
        log(format_args!(
            "GARDE DMA unite={unite} base={adresse:x} ver={:x} cap={cap:x} ecap={ecap:x} gsts={:x} pmen={:x} fsts={:x}",
            r.r32(regles::VER), r.r32(regles::GSTS), r.r32(regles::PMEN), r.r32(regles::FSTS)
        ));
        let seule = [r];
        let mut u = Unites(&seule);
        // Une file déjà en erreur ne pourrait pas confirmer un retrait.
        if !irq_carte::capacite(ecap, x2) || !irq_carte::journal_lisible(&mut u, 0) || r.r32(regles::FSTS) & 0x70 != 0 {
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
    let ecrans = ouvrir_ecrans(&table, &regs, &mut attendus, &mut tables, &ram)?;
    tables.vider();
    regles::examiner(&mut Unites(&regs), &attendus, &ram)?;
    Ok(Prete { regs, attendus, ram, tables, table, base, ecrans, x2 })
}

/// Vrai si le chargeur NovaOS a coupé les cartes et armé toutes les unités dès
/// la sortie du firmware. Sert au journal : la suite est la même.
fn continuite() -> bool {
    let mut r = [0u8; RAPPORT];
    boot::remise_garde(&mut r)
        && &r[..8] == b"NVPMR002"
        && r[16..20] == [0; 4]
        && r[24..28] == [2, 0, 0, 0]
        && r[58..60] == [0; 2]
}

/// Appelé interruptions masquées depuis l'entrée du noyau, avant
/// l'ordonnanceur, les autres processeurs et le réemploi de la mémoire.
pub(crate) fn demarrer() {
    let p = match preparer() {
        Ok(p) => p,
        Err(e) => {
            super::super::dma_ferme::fermer(&[], false);
            #[cfg(feature = "novalogs-usb-ecriture")]
            ISSUE.avec(|i| *i = Some(Err(Etape { unite: e.unite, refus: e.refus })));
            log(format_args!(
                "GARDE DMA absente {e:?} : VT-d inutilisable, cartes PCI trouvees toutes coupees, ni disque ni USB"
            ));
            return;
        }
    };
    // Les cartes d'abord : les unités ne protègent encore rien. L'écran intégré
    // garde son balayage, que sa seule plage réservée bornera juste après.
    super::super::dma_ferme::fermer(&p.ecrans, true);
    let continu = continuite();
    let unites = p.regs.len();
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
    INSTALLEES.avec(|v| for i in v {
        if let Err(e) = irq_carte::masquer_fautes(&mut Unites(core::slice::from_ref(&i.regs)), 0) {
            panic!("Garde DMA : journal des refus, {e:?}");
        }
    });
    let Some(jetees) = crate::arch::solder_interruptions() else {
        panic!("Garde DMA : interruption forgée avant la fermeture");
    };
    assert!(intacte(), "Garde DMA : traduction perdue après la pose");
    ETAT.avec(|e| *e = Some(Etat { base: p.base, table: p.table, domaines: Vec::new(), etrangers: 0 }));
    #[cfg(feature = "novalogs-usb-ecriture")]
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
    pci_ports::port(rid, 4, 2, None) & 4 != 0
}

/// Rouvre les seuls ponts entre la racine et `rid`, que le chargeur a coupés.
/// Les unités refusent déjà tout ce qui n'est pas accordé.
fn ouvrir_chemin(rid: u16) -> Result<(), Refus> {
    let but = u32::from(rid >> 8);
    for pont in 0..rid & 0xff00 {
        if pont & 7 != 0 && pci_ports::port(pont & !7, 0xc, 4, None) & 0x80_0000 == 0
            || pci_ports::port(pont, 0, 2, None) == 0xffff
            || pci_ports::port(pont, 0xc, 4, None) >> 16 & 0x7f != 1
        {
            continue;
        }
        let bus = pci_ports::port(pont, 0x18, 4, None);
        if !(bus >> 8 & 0xff..=bus >> 16 & 0xff).contains(&but) || maitre(pont) {
            continue;
        }
        let c = pci_ports::port(pont, 4, 2, None);
        pci_ports::port(pont, 4, 2, Some(c | 4));
        if !maitre(pont) {
            return Err(Refus::Protection);
        }
    }
    Ok(())
}

/// Prend le domaine de `rid`, vide et fermé. La carte doit être coupée.
pub(crate) fn prendre(rid: u16) -> Result<Titre, Refus> {
    let _v = VERROU.lock();
    if maitre(rid) {
        return Err(Refus::Protection);
    }
    let (titre, b) = INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| {
        let e = e.as_mut().ok_or(Refus::Protection)?;
        let unite = e.table.unite(rid).ok_or(Refus::Table)?;
        let i = v.get_mut(unite).ok_or(Refus::Table)?;
        let x = i.irq.as_ref().ok_or(Refus::Protection)?;
        let mut r = Unites(core::slice::from_ref(&i.regs));
        // Les refus antérieurs sont comptés puis effacés : ceux de la session
        // à venir ne doivent pas s'y confondre.
        let b = irq_carte::relever(&mut r, 0, x, rid, true).ok_or(Refus::Protection)?;
        let rang = match e.domaines.iter().position(|d| d.0.rid() == rid) {
            Some(n) => n,
            None => {
                e.domaines.try_reserve(1).map_err(|_| Refus::Memoire)?;
                let numero = u16::try_from(e.domaines.len()).map_err(|_| Refus::Capacite)? + PREMIER_NUMERO;
                let d = Domaine::nouveau(t, i.regs.r64(regles::CAP), rid, numero, e.base)?;
                e.domaines.push((d, false));
                e.domaines.len() - 1
            }
        };
        let (d, pris) = &mut e.domaines[rang];
        if *pris || d.posees() != 0 || d.ouvert(t, i.racine) {
            return Err(Refus::Reservation);
        }
        *pris = true;
        Ok((Titre { rid, unite, rang, voie: None, irq_a_vider: false }, b))
    })))?;
    if b != Default::default() {
        log(format_args!("GARDE DMA avant la prise de {rid:04x} : {b:?}"));
    }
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
                d: &mut e.as_mut().expect("titre sans garde").domaines[self.rang].0,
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
        let (b, total) = {
            let _v = VERROU.lock();
            INSTALLEES.avec(|v| ETAT.avec(|e| {
                let i = &mut v[self.unite];
                let mut r = Unites(core::slice::from_ref(&i.regs));
                let b = i.irq.as_ref().and_then(|x| irq_carte::relever(&mut r, 0, x, self.rid, false));
                let e = e.as_mut().expect("titre sans garde");
                e.etrangers += b.map_or(0, |b| b.etrangers as u64);
                (b, e.etrangers)
            }))
        };
        let Some(b) = b else { return false };
        if b.etrangers != 0 && total <= 16 {
            log(format_args!("GARDE DMA acces refuse a {:04x}, etranger a {:04x} (total {total})", b.emetteur, self.rid));
        }
        b.propres == 0 && !b.perdus
    }

    /// Carte coupée d'abord. Ferme le domaine, attend la fin des accès, retire
    /// toutes les pages. Les cadres ne sont rendus au noyau que sur `Ok`.
    pub(crate) fn fermer(&mut self) -> Result<(), Refus> {
        if maitre(self.rid) {
            return Err(Refus::Protection);
        }
        self.derouter()?;
        let rid = self.rid;
        let b = self.sur(|mut a| {
            a.d.fermer(a.t, a.racine)?;
            a.vider()?;
            a.d.tout_oter(a.t);
            a.t.vider();
            irq_carte::relever(&mut a.r, 0, a.x, rid, true).ok_or(Refus::Protection)
        })?;
        if b != Default::default() {
            log(format_args!("GARDE DMA fermeture de {rid:04x} : {b:?}"));
        }
        Ok(())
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
    pub(crate) fn rendre(self) {
        assert!(self.voie.is_none() && !self.irq_a_vider);
        let _v = VERROU.lock();
        INSTALLEES.avec(|v| ETAT.avec(|e| TABLES.avec(|t| {
            let (d, pris) = &mut e.as_mut().expect("titre sans garde").domaines[self.rang];
            assert!(d.posees() == 0 && !d.ouvert(t, v[self.unite].racine), "domaine rendu ouvert");
            *pris = false;
        })));
    }

    /// Cadres des tables, pour les témoins de qualification.
    pub(crate) fn tables(&self, out: &mut [u64]) {
        let _v = VERROU.lock();
        TABLES.avec(|t| out.iter_mut().zip(&t.0).for_each(|(o, f)| *o = f.pa));
    }
}
