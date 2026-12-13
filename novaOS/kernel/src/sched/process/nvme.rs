//! Supervision du profil expérimental NVMe. Aucun accès disque classique ici.
use super::*;
use crate::{
    abi,
    hardware::{
        nvme::Controller,
        nvme_domain::{Admission, Domain, Origine},
        physical_dma::superviseur_nvme::observer,
    },
};
mod broker;
#[cfg(feature = "nvme-titulaire-lab")]
mod coexistence {
    use super::*;
    #[cfg(feature = "nvme-domaine-lab")]
    pub(super) use crate::hardware::physical_dma::natif::domaine_vide::AncienneIdentite;
    #[cfg(feature = "nvme-domaine-lab")]
    use crate::hardware::physical_dma::natif::domaine_vide::{Constat, DomaineRam};
    use crate::hardware::physical_dma::natif::registre_reseau_vide;
    use core::cell::Cell;
    use ipc::depot_prive::{controler_froid, generation_froide, titre_froid};

    pub(super) const PERTES: u64 = u64::MAX;
    type Bail = (u64, u64);
    type Verdict<T> = Result<T, &'static str>;

    // Même fonction TGP représentée que dans le plan des vues voisines.
    // L'identité de son unité RAM ne provient jamais du moteur NVMe.
    #[cfg(feature = "nvme-domaine-lab")]
    const TGP: (u32, u32) = (0x15fc_8086, 0x0200_0020);

    #[cfg(feature = "nvme-domaine-lab")]
    struct Periode {
        domaine: DomaineRam,
        prochaine: &'static str,
        epoque: Option<u64>,
        caduque: bool,
    }

    // N'emporte ni titre ni référence Ethernet. Le propriétaire du Domain
    // en garde l'accès exclusif en dehors de chaque emprunt partagé.
    pub(super) struct Controle<'a> {
        enfant: Child,
        canal: u64,
        generation: u64,
        pilote: &'a Child,
        canal_nvme: u64,
        precedent: Option<Bail>,
        ancienne_generation: Option<u64>,
        bail: Cell<Option<Bail>>,
        racine_nvme: u64,
        perte: &'static str,
        collecte: Cell<bool>,
        #[cfg(feature = "nvme-domaine-lab")]
        ram: Cell<Option<Periode>>,
        #[cfg(feature = "nvme-domaine-lab")]
        ancienne: &'a Cell<Option<AncienneIdentite>>,
    }

    fn disponible(d: &Domain, bail: Bail) -> bool {
        d.emprunter_voisin().is_some_and(|v| v.bail() == bail)
            && d.registre_nvme().is_some_and(|r| r.bail() == bail)
    }

    #[cfg(feature = "nvme-domaine-lab")]
    impl Controle<'_> {
        // La seule pièce qui traverse la collecte ne sert qu'au rejet.
        // Le PID et la génération de SEND ne reconstituent pas ce jeton.
        fn refuser_ancien(&self, domaine: &DomaineRam) -> Verdict<Option<u64>> {
            match (
                self.precedent,
                self.ancienne_generation,
                self.ancienne.take(),
            ) {
                (None, None, None) => Ok(None),
                (Some(_), Some(generation), Some(ancienne)) => {
                    let eth = ancienne.titulaire();
                    let periode = ancienne.epoque();
                    if ancienne.incarnation() != generation
                        || eth == self.pid().number
                        || generation == self.generation
                        || !domaine.rejeter_ancien(ancienne)
                    {
                        return Err("ancien jeton RAM non écarté");
                    }
                    hal::log(format_args!(
                        "DOMAINE RAM ancien eth={eth} generation={generation} periode={periode} refuse=true"
                    ));
                    Ok(Some(periode))
                }
                _ => Err("identité RAM précédente incomplète"),
            }
        }

        // Hors de Core et après libération d'UNITES. Le seul emprunt
        // conservé pour la décision est immuable, sans garde de verrou.
        #[inline(never)]
        fn controler_ram<'r>(
            &self,
            ram: &'r mut Periode,
            voisin: &crate::hardware::nvme_domain::Emprunt<'_>,
            borne: &str,
            issue: Option<(bool, bool)>,
        ) -> Verdict<Option<Constat<'r>>> {
            let eth = self.pid().number;
            let generation = self.generation;
            let (pilote, epoque) = voisin.bail();
            let unite_nvme = voisin.unite().0;
            let sid_nvme = voisin.identite().1;
            let did_nvme = voisin.did().ok_or("contexte NVMe absent")?;
            let mut precedente = None;
            if issue.is_none() {
                if borne != ram.prochaine {
                    return Err("ordre des contrôles du domaine RAM");
                }
                ram.prochaine = match borne {
                    "prepare" => {
                        precedente = self.refuser_ancien(&ram.domaine)?;
                        "actif"
                    }
                    "actif" => "avant_fin",
                    "avant_fin" => "fin",
                    _ => return Err("borne RAM inconnue"),
                };
            } else if issue.is_some_and(|(_, retour)| !retour) && !ram.caduque {
                ram.domaine.invalider();
                ram.caduque = true;
            }
            let constat = ram.domaine.controler(eth, generation, TGP.0, TGP.1);
            if constat.is_none() != ram.caduque
                || issue.is_some_and(|(_, retour)| retour != constat.is_some())
            {
                return Err("validité du domaine RAM discordante");
            }
            let tracer = |detail: core::fmt::Arguments<'_>| {
                if let Some((decision, retour)) = issue {
                    hal::log(format_args!(
                        "DOMAINE RAM {borne} retour eth={eth} generation={generation} pilote={pilote} epoque={epoque} unite_nvme={unite_nvme:#x} did_nvme={did_nvme} sid_nvme={sid_nvme} natif_vide=true decision={decision} retour={retour} {detail}"
                    ));
                } else {
                    hal::log(format_args!(
                        "DOMAINE RAM {borne} avant eth={eth} generation={generation} pilote={pilote} epoque={epoque} unite_nvme={unite_nvme:#x} did_nvme={did_nvme} sid_nvme={sid_nvme} natif_vide=true {detail}"
                    ));
                }
            };
            if let Some(c) = &constat {
                let periode = c.epoque();
                if !c.correspond(eth, generation, TGP.0, TGP.1)
                    || c.titulaire() != eth
                    || c.incarnation() != generation
                    || precedente.is_some_and(|p| p >= periode)
                    || ram.epoque.is_some_and(|p| p != periode)
                    || c.unite() == unite_nvme
                    || c.did() == did_nvme
                    || c.sid() == sid_nvme
                {
                    return Err("identité du domaine RAM discordante");
                }
                ram.epoque = Some(periode);
                let (
                    pages,
                    arbre,
                    feuilles,
                    traductions,
                    emprunt,
                    moteurs,
                    did_present,
                    route,
                    irq,
                    destination,
                ) = c.bilan();
                tracer(format_args!(
                    "disponible=true unite={:#x} did={} sid={} periode={periode} pages={pages} arbre={arbre} feuilles={feuilles} traductions={traductions} emprunt={emprunt} moteurs={moteurs} did_present={did_present} route={route} irq={irq} destination={destination}",
                    c.unite(),
                    c.did(),
                    c.sid()
                ));
            } else {
                tracer(format_args!("disponible=false"));
            }
            Ok(constat)
        }

        #[inline(never)]
        fn terminer_ram(&self, mut ram: Periode, bail: Bail, quarantaine: bool) -> Verdict<()> {
            let eth = self.pid().number;
            let generation = self.generation;
            let periode = ram.epoque.ok_or("période RAM absente à la fin")?;
            if !ram.caduque {
                ram.domaine.invalider();
            }
            let disponible = ram
                .domaine
                .controler(eth, generation, TGP.0, TGP.1)
                .is_some();
            let ancienne = ram
                .domaine
                .retirer()
                .ok_or("identité RAM absente à la fin")?;
            let reemploi = ram.domaine.retirer().is_some();
            if disponible
                || reemploi
                || ancienne.titulaire() != eth
                || ancienne.incarnation() != generation
                || ancienne.epoque() != periode
                || ram
                    .domaine
                    .controler(eth, generation, TGP.0, TGP.1)
                    .is_some()
            {
                return Err("fin du domaine RAM non confirmée");
            }
            // Une annulation précoce doit également fermer ce témoin,
            // mais ne valide ni le parcours ni un prochain titulaire.
            if ram.prochaine != "fin" {
                return Err("séquence RAM interrompue avant la fin");
            }
            if !quarantaine && self.ancienne.replace(Some(ancienne)).is_some() {
                return Err("identité RAM précédente encore retenue");
            }
            let (pilote, epoque) = bail;
            let etat = if quarantaine { "quarantaine" } else { "retire" };
            hal::log(format_args!(
                "DOMAINE RAM fin eth={eth} generation={generation} pilote={pilote} epoque={epoque} periode={periode} etat={etat} disponible={disponible} reemploi={reemploi}"
            ));
            Ok(())
        }
    }

    impl<'a> Controle<'a> {
        pub(super) fn creer(
            pilote: &'a Child,
            canal_nvme: u64,
            pertes: bool,
            precedent: Option<Bail>,
            ancienne_generation: Option<u64>,
            #[cfg(feature = "nvme-domaine-lab")] ancienne: &'a Cell<Option<AncienneIdentite>>,
        ) -> Verdict<Self> {
            let racine_nvme =
                generation_froide(pilote, canal_nvme).ok_or("pilote sans racine SEND")?;
            let (enfant, canal) = {
                let _g = Guard::new();
                let c = create_image(
                    include_bytes!(concat!(env!("OUT_DIR"), "/nvme_titulaire.bin")),
                    &[],
                    None,
                    None,
                )
                .map_err(|_| "création du titulaire à froid")?;
                match ipc::canal_titulaire(c.0) {
                    Ok(k) => (c, k),
                    Err(_) => {
                        ipc::retire_unpublished(c);
                        return Err("création de SEND à froid");
                    }
                }
            };
            let generation = generation_froide(&enfant, canal).unwrap_or(0);
            let perte = match (pertes, precedent) {
                (false, _) => "aucune",
                (true, None) => "decision",
                (true, Some(_)) => "retour",
            };
            let c = Self {
                enfant,
                canal,
                generation,
                pilote,
                canal_nvme,
                precedent,
                ancienne_generation,
                bail: Cell::new(None),
                racine_nvme,
                perte,
                collecte: Cell::new(false),
                #[cfg(feature = "nvme-domaine-lab")]
                ram: Cell::new(None),
                #[cfg(feature = "nvme-domaine-lab")]
                ancienne,
            };
            let depuis = ticks();
            while generation != 0 && ticks().wrapping_sub(depuis) < u64::from(HZ) * 4 {
                match with(|s| s.ipc.lab_pop(c.pid(), canal)) {
                    Ok(Some((1, p, 3))) if p == c.pid().number => {
                        #[cfg(feature = "nvme-domaine-lab")]
                        {
                            let Some(domaine) = DomaineRam::constituer(p, generation, TGP.0, TGP.1)
                            else {
                                if !c.fermer() {
                                    return Err("collecte après refus du domaine RAM");
                                }
                                return Err("constitution du domaine RAM");
                            };
                            c.ram.set(Some(Periode {
                                domaine,
                                prochaine: "prepare",
                                epoque: None,
                                caduque: false,
                            }));
                        }
                        hal::log(format_args!(
                            "COEX creation eth={p} generation={generation} pilote={} cpl=3 envoi=ok receive=refuse perte={perte}",
                            pilote.0.number
                        ));
                        return Ok(c);
                    }
                    Ok(None) => sleep(1),
                    _ => break,
                }
            }
            if !c.fermer() {
                return Err("collecte après échec du contact");
            }
            Err("contact du titulaire à froid")
        }

        pub(super) fn pid(&self) -> Pid {
            self.enfant.0
        }

        fn revoquer(&self) -> bool {
            with(|s| {
                if s.processes.get(self.pid()).outcome.is_some()
                    || !s.ipc.lab_can_submit(self.pid(), self.canal)
                {
                    return false;
                }
                s.ipc.lab_close_sender(self.pid(), self.canal);
                s.flush_ipc();
                !s.ipc.nvme_live(self.pid(), self.canal, abi::SEND)
                    && s.processes.get(self.pid()).outcome.is_none()
            })
        }

        fn collecter(&self) -> bool {
            if self.collecte.get() {
                return true;
            }
            self.revoquer();
            let depuis = ticks();
            while ticks().wrapping_sub(depuis) < u64::from(HZ) * 4 {
                if let Some(issue) = self.enfant.try_result() {
                    if issue != Outcome::Exit(0)
                        || with(|s| s.ipc.nvme_live(self.pid(), self.canal, abi::SEND))
                    {
                        return false;
                    }
                    self.collecte.set(true);
                    hal::log(format_args!(
                        "COEX collecte eth={} send=false sortie=0",
                        self.pid().number
                    ));
                    return true;
                }
                sleep(1);
            }
            false
        }

        pub(super) fn generation(&self) -> u64 {
            self.generation
        }

        pub(super) fn fermer(self) -> bool {
            #[cfg(feature = "nvme-domaine-lab")]
            if let Some(mut ram) = self.ram.take() {
                ram.domaine.invalider();
            }
            self.collecter()
        }

        pub(super) fn verifier(&self, d: &Domain, bail: Bail, borne: &str) -> Verdict<()> {
            // Une erreur sort sans replacer la période dans le superviseur.
            #[cfg(feature = "nvme-domaine-lab")]
            let mut ram = self.ram.take().ok_or("période RAM absente")?;
            let (pid, epoque) = bail;
            let constat = observer(d).ok_or("voisin indisponible")?;
            let voisin = constat.vue();
            let completude = constat.completude();
            let reference = completude.is_ok();
            if completude
                != Err(crate::hardware::physical_dma::superviseur_nvme::Motif::TitresAbsents)
            {
                return Err("verdict du dossier Ethernet inattendu");
            }
            let registre = d.registre_nvme().ok_or("réservation indisponible")?;
            let meme_domaine = || voisin.bail() == bail && registre.bail() == bail;
            if !meme_domaine()
                || pid != self.pilote.0.number
                || epoque == 0
                || !registre_reseau_vide()
                || self.collecte.get()
            {
                return Err("domaine ou titulaire étranger");
            }
            if borne == "prepare" {
                if self.bail.replace(Some(bail)).is_some() {
                    return Err("double préparation");
                }
                if let Some(ancien) = self.precedent {
                    let ancienne = self
                        .ancienne_generation
                        .ok_or("génération précédente absente")?;
                    if ancien.0 == pid
                        || ancien.1 == epoque
                        || disponible(d, ancien)
                        || titre_froid(
                            &self.enfant,
                            self.canal,
                            ancienne,
                            self.pilote,
                            self.canal_nvme,
                            epoque,
                        )
                        .is_some()
                    {
                        return Err("ancien constat encore disponible");
                    }
                    hal::log(format_args!(
                        "COEX ancien pilote={} epoque={} generation={ancienne} disponible=false",
                        ancien.0, ancien.1
                    ));
                }
            } else if self.bail.get() != Some(bail) {
                return Err("changement de bail");
            }

            // Les deux racines sont lues dans une même section Core.
            // Le retour de registre_reseau_vide libère UNITES. Sous Core,
            // la garde n'interroge ensuite que les emprunts immuables.
            let prendre = |generation| {
                titre_froid(
                    &self.enfant,
                    self.canal,
                    generation,
                    self.pilote,
                    self.canal_nvme,
                    epoque,
                )
            };
            let decision = Cell::new(false);
            let retire = Cell::new(false);
            let perte = if borne == "actif" {
                self.perte
            } else {
                "aucune"
            };
            if prendre(self.generation ^ 1).is_some() {
                return Err("génération SEND étrangère");
            }
            #[cfg(feature = "nvme-domaine-lab")]
            let avant = self.controler_ram(&mut ram, voisin, borne, None)?;
            #[cfg(feature = "nvme-domaine-lab")]
            let meme_domaine = || {
                meme_domaine()
                    && avant.as_ref().is_some_and(|c| {
                        c.correspond(self.pid().number, self.generation, TGP.0, TGP.1)
                    })
            };
            let retour = if let Some(t) = prendre(self.generation) {
                let eth = t.titre();
                let nvme = t.titre_nvme();
                if nvme.titulaire != pid
                    || nvme.incarnation != epoque
                    || generation_froide(self.pilote, self.canal_nvme) != Some(self.racine_nvme)
                {
                    return Err("racine de stockage remplacée");
                }
                controler_froid(
                    &self.enfant,
                    t,
                    |courant| {
                        if courant != Some(eth) || !registre_reseau_vide() {
                            return false;
                        }
                        #[cfg(feature = "nvme-domaine-lab")]
                        if !meme_domaine()
                            || eth.titulaire != self.pid().number
                            || eth.incarnation != self.generation
                        {
                            return false;
                        }
                        if perte == "decision" {
                            retire.set(self.revoquer());
                        }
                        true
                    },
                    meme_domaine,
                    || {
                        decision.set(true);
                        if perte == "retour" {
                            retire.set(self.revoquer());
                        }
                    },
                )
            } else {
                false
            };
            let decision = decision.get();
            let send_eth = generation_froide(&self.enfant, self.canal) == Some(self.generation);
            let send_nvme =
                generation_froide(self.pilote, self.canal_nvme) == Some(self.racine_nvme);
            if !disponible(d, bail)
                || !registre_reseau_vide()
                || retour != (send_eth && send_nvme)
                || (borne != "avant_fin" && !send_nvme)
                || (perte != "aucune") != retire.get()
                || send_eth != (self.perte == "aucune" || borne == "prepare")
                || decision != (retour || perte == "retour")
            {
                return Err("revalidation des titulaires");
            }
            #[cfg(feature = "nvme-domaine-lab")]
            {
                let _ = self.controler_ram(&mut ram, voisin, borne, Some((decision, retour)))?;
                self.ram.set(Some(ram));
            }
            hal::log(format_args!(
                "COEX {borne} eth={} generation={} pilote={pid} epoque={epoque} domaine=true vide=true send_eth={send_eth} send_nvme={send_nvme} decision={decision} retour={retour} reference={reference} retrait_vivant={}",
                self.pid().number,
                self.generation,
                retire.get()
            ));
            Ok(())
        }

        pub(super) fn terminer(&self, d: &Domain, bail: Bail, quarantaine: bool) -> Verdict<()> {
            #[cfg(feature = "nvme-domaine-lab")]
            let ram = self.ram.take().ok_or("fin sans période RAM")?;
            if self.bail.take() != Some(bail)
                || disponible(d, bail)
                || d.emprunter_voisin().is_some()
                || d.registre_nvme().is_some()
                || !registre_reseau_vide()
            {
                return Err("constat survivant à la fin du bail");
            }
            let etat = if quarantaine { "quarantaine" } else { "retire" };
            #[cfg(feature = "nvme-domaine-lab")]
            self.terminer_ram(ram, bail, quarantaine)?;
            hal::log(format_args!(
                "COEX fin eth={} generation={} pilote={} epoque={} etat={etat} domaine=false constat=false vide=true",
                self.pid().number,
                self.generation,
                bail.0,
                bail.1
            ));
            self.collecter()
                .then_some(())
                .ok_or("fin du titulaire Ethernet")
        }
    }
}
pub(in crate::sched::process) mod profile;
#[allow(dead_code)]
#[path = "../../../../user/nvme_protocol.rs"]
pub(super) mod wire;
use broker::{Broker, Suivi};

const IMAGES: [&[u8]; 3] = [
    include_bytes!(concat!(env!("OUT_DIR"), "/nvme_driver.bin")),
    include_bytes!(concat!(env!("OUT_DIR"), "/nvme_block.bin")),
    include_bytes!(concat!(env!("OUT_DIR"), "/nvme_client.bin")),
];
pub(super) struct Peers {
    pub(super) pids: [Pid; 3],
    pub(super) cfg: [[u64; 11]; 3],
    pub(super) app: Option<Pid>,
    pub(super) app_notice: u64,
    // Canaux client↔NovaFS et extrémité de la page IPC détenue par NovaFS.
    pub(super) file_links: [u64; 5],
}
impl Peers {
    fn file_authorized(&self, s: &Core) -> bool {
        use abi::{RECEIVE, SEND};
        let Some(app) = self.app else { return true };
        let media = self.pids[2];
        let [request, response, input, output, page] = self.file_links;
        s.processes.get(app).outcome.is_none()
            && [
                (app, request, SEND),
                (app, response, RECEIVE),
                (media, input, RECEIVE),
                (media, output, SEND),
                (media, page, SEND | RECEIVE),
                (self.pids[1], self.cfg[1][wire::PAGE_LANE], SEND | RECEIVE),
            ]
            .iter()
            .all(|&(p, cap, rights)| s.ipc.nvme_live(p, cap, rights))
    }
    // Contrôle sous la même garde que l'écriture du doorbell et la copie de
    // résultat. Une mort ou fermeture de n'importe quelle extrémité le précède ou le suit.
    fn authorized(&self, s: &Core) -> bool {
        use abi::{RECEIVE, SEND};
        use wire::*;
        let paths = [
            (0, BROKER_SEND, SEND),
            (0, BROKER_REPLY, RECEIVE),
            (1, BROKER_SEND, SEND),
            (1, BROKER_REPLY, RECEIVE),
            (0, DRIVER_REQUEST, RECEIVE),
            (1, DRIVER_REQUEST, SEND),
            (0, DRIVER_REPLY, SEND),
            (1, DRIVER_REPLY, RECEIVE),
            (1, FRONT_REQUEST, RECEIVE),
            (2, FRONT_REQUEST, SEND),
            (1, FRONT_REPLY, SEND),
            (2, FRONT_REPLY, RECEIVE),
        ];
        self.pids
            .iter()
            .all(|&p| s.processes.get(p).outcome.is_none())
            && paths
                .iter()
                .all(|&(r, k, rights)| s.ipc.nvme_live(self.pids[r], self.cfg[r][k], rights))
    }
}
const PERMISSION_TEST: u64 = 5;
const READ_PERMISSION_TEST: u64 = 6;
pub(crate) fn mode(s: &[u8]) -> Option<u64> {
    #[cfg(feature = "nvme-titulaire-lab")]
    if s == b"nvme-lecture-pertes" {
        return Some(coexistence::PERTES);
    }
    #[cfg(feature = "nvme-registre-lab")]
    if !matches!(s, b"nvme-lecture" | b"nvme-client" | b"nvme-retrait") {
        return None;
    }
    match s {
        b"nvme-permission" => Some(PERMISSION_TEST),
        b"nvme-permission-read" => Some(READ_PERMISSION_TEST),
        b"nvme-lecture" => Some(wire::NORMAL),
        b"nvme-mort" => Some(wire::DRIVER_DEATH),
        b"nvme-client" => Some(wire::CLIENT_DEATH),
        b"nvme-retrait" => Some(wire::REVOKE),
        b"nvme-delai" => Some(wire::TIMEOUT_TEST),
        _ => profile::parse(s),
    }
}
fn now_ms() -> u64 {
    ticks().saturating_mul(1000) / u64::from(HZ)
}

/// La demande postérieure au retrait vient du véritable pair Ring 3. Le
/// résultat est lu dans la même réponse que celle effectivement notifiée.
fn verify_withdrawn(
    peers: &Peers,
    b: &mut Broker,
    domain: &Domain,
    role: usize,
    op: u64,
    ticket: u64,
) -> Result<u64, &'static str> {
    let pid = peers.pids[role];
    let start = ticks();
    while ticks().wrapping_sub(start) < u64::from(HZ) * 3 {
        let reply = with(|s| {
            let Some(front) = s.ipc.nvme_front(pid, peers.cfg[role][wire::BROKER_SEND])? else {
                return Ok(None);
            };
            if front != (op, ticket) || !b.step(s, peers, domain, role, now_ms())? {
                return Err(abi::BAD_ARGUMENT);
            }
            let space = s.processes.get(pid).space.as_ref().ok_or(abi::DENIED)?;
            let mut bytes = [0; 24];
            let copied =
                heap::with_pages(|m| Ok(space.copy_from_user(m, wire::RESPONSE_VA, &mut bytes)))
                    .unwrap();
            if !copied || wire::word(&bytes, 0) != peers.cfg[role][wire::EPOCH] {
                return Err(abi::BAD_ARGUMENT);
            }
            Ok(Some(wire::word(&bytes, 2)))
        })
        .map_err(|_: u64| "demande apres retrait incorrecte")?;
        if let Some(status) = reply {
            return Ok(status);
        }
        sleep(1);
    }
    Err("absence de demande apres retrait")
}

fn supervise(
    peers: &Peers,
    b: &mut Broker,
    mode: u64,
    domain: &mut Domain,
) -> Result<(), &'static str> {
    let mut last_progress = ticks();
    let mut last_completed = 0;
    let mut deny_read = mode == READ_PERMISSION_TEST;
    let mut migrated = false;
    let mut migration_witness = false;
    let mut await_client = false;
    let mut identify_seen = false;
    loop {
        if ticks().wrapping_sub(last_progress) > u64::from(HZ) * 35 {
            return Err("echeance supervision");
        }
        if deny_read && b.active {
            if domain.deny_read_data(&b.controller).is_err() {
                b.failure = Some(crate::hardware::nvme::Error::Fault);
                return Err("retrait experimental de la traduction DATA");
            }
            deny_read = false;
        }
        let mut progress = false;
        let admitted = with(|s| {
            if await_client {
                let live = peers
                    .app
                    .is_some_and(|a| s.processes.get(a).outcome.is_none());
                return Ok(live);
            }
            if !peers.authorized(s) {
                return Ok(false);
            }
            if mode == profile::RACE && b.active && crate::smp::count() > 1 {
                if let Some(t) = s
                    .slots
                    .iter_mut()
                    .flatten()
                    .find(|t| t.owner == Some(peers.pids[0]))
                {
                    if !migrated
                        && t.last_cpu != 0
                        && matches!(t.state, State::Blocked(Wait::Ipc(_)))
                    {
                        t.cpu_mask = 1;
                        migrated = true;
                    } else if migrated && !migration_witness && t.last_cpu == 0 {
                        migration_witness = true;
                        hal::log(format_args!(
                            "NVME RW migration pilote cpu_origine={} cpu_final=0",
                            crate::smp::count() - 1
                        ));
                    }
                }
            }
            for role in [0, 1] {
                progress |= b.step(s, peers, domain, role, now_ms())?;
                if !identify_seen
                    && matches!(mode, profile::REUSE | profile::RECOVER)
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::IdentifyController)
                    )
                {
                    let cid = b.controller.inflight_cid().ok_or(abi::REFUSED)?;
                    hal::log(format_args!(
                        "NVME P3 identify epoque={} cid={cid}",
                        peers.cfg[0][wire::EPOCH]
                    ));
                    identify_seen = true;
                }
                if mode == profile::CLIENT_DEATH
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::Write { .. })
                    )
                {
                    let app = peers.app.ok_or(abi::DENIED)?;
                    if !s.ipc.lab_notify(app, peers.app_notice, 1) {
                        return Err(abi::DENIED);
                    }
                    s.flush_ipc();
                    await_client = true;
                    hal::log(format_args!("NVME RW client notifie apres doorbell WRITE"));
                    break;
                }
                if b.failure.is_some() || b.stopped || b.revoked {
                    break;
                }
                if mode == wire::REVOKE && b.submitted == 1 {
                    s.ipc
                        .lab_close_sender(peers.pids[0], peers.cfg[0][wire::BROKER_SEND]);
                    s.flush_ipc();
                    b.revoked = true;
                    hal::log(format_args!(
                        "NVME capacite retiree apres doorbell avant collecte"
                    ));
                    break;
                }
            }
            Ok::<_, u64>(true)
        })
        .map_err(|_| "trame ou reponse IPC invalide")?;
        let point = if matches!(mode, profile::REVOKE_BEFORE | profile::REVOKE_AFTER) {
            b.withdrawal_point(mode)
        } else {
            None
        };
        let revoke = match (mode, b.flight()) {
            _ if point.is_some() => Some(wire::WRITE_CAP),
            (profile::REVOKE_WRITE, Some(crate::hardware::nvme::Command::Write { .. })) => {
                Some(wire::WRITE_CAP)
            }
            (profile::REVOKE_FLUSH, Some(crate::hardware::nvme::Command::Flush { .. }))
                if b.writes > 0 =>
            {
                Some(wire::FLUSH_CAP)
            }
            _ => None,
        };
        if let Some(slot) = revoke {
            let target = crate::smp::count() - 1;
            set_affinity(1 << target).map_err(|_| "migration pour revocation")?;
            let cpu = crate::smp::index();
            let withdrawn = with(|s| {
                let holder = peers.pids[1];
                let cap = peers.cfg[1][slot];
                s.ipc.nvme_withdraw(holder, cap);
                s.flush_ipc();
                !s.ipc.nvme_live(holder, cap, abi::SEND)
            });
            set_affinity(1).map_err(|_| "retour apres revocation")?;
            if !withdrawn || cpu != target {
                return Err("revocation non confirmee");
            }
            if let Some(ticket) = point {
                let before = mode == profile::REVOKE_BEFORE;
                let (label, role, op) = if before {
                    ("avant", 0, wire::SUBMIT_WRITE)
                } else {
                    ("apres", 1, wire::RELEASE)
                };
                let counts = (b.submitted, b.completed);
                let status = verify_withdrawn(peers, b, domain, role, op, ticket)?;
                if status != abi::DENIED
                    || counts != (b.submitted, b.completed)
                    || b.flight().is_some()
                {
                    return Err("retrait sans refus verifie");
                }
                hal::log(format_args!(
                    "NVME P3 retrait point={label} cpu={cpu} ticket={ticket} operation={op} statut={status} soumises={} terminees={}",
                    b.submitted, b.completed
                ));
            } else {
                hal::log(format_args!(
                    "NVME RW revocation slot={slot} cpu={cpu} en_vol=true"
                ));
            }
            b.revoked = true;
        }
        if b.stopped {
            if mode == profile::RACE && crate::smp::count() > 1 && !migration_witness {
                return Err("migration sans temoin");
            }
            return Ok(());
        }
        if b.failure.is_some() {
            return Err("erreur controleur");
        }
        if b.revoked || !admitted {
            return Err("retrait ou mort du titulaire");
        }
        // La création P9 lit tout le bail. Seule une E/S effectivement
        // achevée renouvelle son délai ; des appels POLL vides ne le prolongent pas.
        if mode >= profile::INIT && b.completed != last_completed {
            last_completed = b.completed;
            last_progress = ticks();
        }
        if !progress {
            sleep(1);
        }
    }
}

struct Actors {
    children: [Child; 3],
    peers: Peers,
    app: Option<Child>,
}
impl Actors {
    fn all(&self) -> impl Iterator<Item = &Child> {
        self.children.iter().chain(self.app.iter())
    }
    fn wait(&self, limit: u64) -> bool {
        let start = ticks();
        while self.all().any(|c| c.try_result().is_none()) {
            if ticks().wrapping_sub(start) >= limit {
                return false;
            }
            sleep(1);
        }
        true
    }
    fn close(&self) -> bool {
        ipc::close_block_channels(&self.peers.pids);
        if let Some(app) = self.peers.app {
            ipc::close_block_channels(&[app]);
        }
        self.wait(u64::from(HZ) * 4)
    }
}

fn session(
    domain: &mut Domain,
    origine: &Origine,
    mode: u64,
    #[cfg(feature = "nvme-vues-lab")] precedent: &mut Option<(u64, u64)>,
    #[cfg(feature = "nvme-titulaire-lab")] pertes: bool,
    #[cfg(feature = "nvme-titulaire-lab")] generation: &mut Option<u64>,
    #[cfg(feature = "nvme-domaine-lab")] ancienne: &core::cell::Cell<
        Option<coexistence::AncienneIdentite>,
    >,
) -> Result<(), &'static str> {
    let base = crate::memory::pinned_dma_frames()
        .checked_sub(domain.witness_pages() as u64)
        .ok_or("bilan initial des temoins")?;
    let (children, peers, app) = ipc::nvme_group(IMAGES, mode).map_err(|code| {
        hal::log(format_args!("NVME lancement refuse statut={code}"));
        "creation des acteurs"
    })?;
    let actors = Actors {
        children,
        peers,
        app,
    };
    measure("nvme_session");
    #[cfg(not(feature = "nvme-titulaire-lab"))]
    let result = exercise(
        &actors,
        domain,
        origine,
        mode,
        base,
        #[cfg(feature = "nvme-vues-lab")]
        precedent,
    );
    // Le quatrième Child reste distinct du groupe de stockage. En cas
    // d'échec, fermer aussi ses canaux avant la collecte commune.
    #[cfg(feature = "nvme-titulaire-lab")]
    let result = coexistence::Controle::creer(
        &actors.children[0],
        actors.peers.cfg[0][wire::BROKER_SEND],
        pertes,
        *precedent,
        *generation,
        #[cfg(feature = "nvme-domaine-lab")]
        ancienne,
    )
    .and_then(|controle| {
        *generation = Some(controle.generation());
        let resultat = exercise(&actors, domain, origine, mode, base, precedent, &controle);
        let collecte = controle
            .fermer()
            .then_some(())
            .ok_or("collecte du titulaire Ethernet non confirmée");
        resultat.and(collecte)
    });
    if !actors.close() {
        return Err("collecte des processus non confirmee");
    }
    drop(actors);
    reap();
    measure("nvme_apres_retrait");
    if with(|s| s.ipc.pages()) != 0 {
        return Err("pages IPC non restituees");
    }
    result
}

/// Diagnostic du voisin aux seules bornes du suivi READ. Chaque constat
/// reste emprunté au domaine de stockage jusqu'à la fin de cet appel.
/// Le refus de référence Ethernet ne décide d'aucune opération NVMe.
fn tracer_voisin(
    borne: &str,
    domaine: &Domain,
    admission: &Origine,
    pilote: u64,
    ressources: &crate::hardware::nvme::Memory,
) {
    let Some(constat) = observer(domaine) else {
        hal::log(format_args!("NVME voisin {borne} disponible=false"));
        return;
    };
    let vue = constat.vue();
    let ((sans_titres, sans_affectation, sans_origine, sans_route), decision) = constat.examiner();
    let reference = decision.is_ok();
    let Err(motif) = decision else {
        hal::log(format_args!("NVME voisin {borne} reference={reference}"));
        return;
    };
    let Some(did) = vue
        .did()
        .filter(|_| vue.concorde(admission, pilote, ressources))
    else {
        hal::log(format_args!(
            "NVME voisin {borne} concordance=false motif={motif:?}"
        ));
        return;
    };
    let (pid, epoque) = vue.bail();
    let (segment, sid, id, classe) = vue.identite();
    let (bar, etendue) = vue.bar_pci();
    let mapping = vue.mapping().1;
    let (unite, largeur) = vue.unite();
    // L'étendue PCI et le préfixe CPU ne prouvent aucun titre. Le
    // masquage et la scrutation ne fournissent pas de route d'IRQ.
    let locale = matches!(vue.titres(), Ok(Some(_)));
    hal::log(format_args!(
        "ATTRIBUTION {borne} pid={pid} epoque={epoque} sid={sid} did={did} octets={etendue} locale={locale} titres={} motif={motif:?}",
        !sans_titres
    ));
    hal::log(format_args!(
        "NVME voisin {borne} pid={pid} epoque={epoque} segment={segment} sid={sid} id={id:08x} classe={classe:06x} bar={bar:#x} etendue={etendue} mapping={mapping} unite={unite:#x} largeur={largeur} did={did} titres={} affectation={} origine={} route={} motif={motif:?} reference={reference}",
        !sans_titres, !sans_affectation, !sans_origine, !sans_route
    ));
}

fn fin_suivi(
    domaine: &Domain,
    suivi: Option<Suivi<'_>>,
    pid: u64,
    epoque: u64,
    quarantaine: bool,
) -> Result<(), &'static str> {
    if let Some(suivi) = suivi {
        if !suivi.ferme(domaine, quarantaine) {
            return Err("emprunt terminal discordant");
        }
        let etat = if quarantaine { "quarantaine" } else { "retire" };
        hal::log(format_args!(
            "ATTRIBUTION fin pid={pid} epoque={epoque} etat={etat} emprunt=ferme"
        ));
        hal::log(format_args!(
            "NVME emprunt fin pid={pid} epoque={epoque} etat={etat} disponible=false"
        ));
        if observer(domaine).is_none() {
            hal::log(format_args!(
                "NVME voisin fin pid={pid} epoque={epoque} etat={etat} disponible=false reference=false"
            ));
        } else {
            hal::log(format_args!(
                "NVME voisin fin pid={pid} epoque={epoque} etat={etat} disponible=true"
            ));
        }
    }
    Ok(())
}

// Seul le superviseur présente la demande de test au nom du second
// acteur. Le PID du service bloc ne reçoit ni capacité ni mapping.
// Ne garder entre les bornes que des coordonnées, jamais un emprunt.
#[cfg(feature = "nvme-registre-lab")]
struct EpreuveRegistre {
    pid: u64,
    epoque: u64,
    demandeur: u64,
    plage: (u64, u64),
}

#[cfg(feature = "nvme-registre-lab")]
impl EpreuveRegistre {
    fn conflit(&self, domaine: &mut Domain, octets: u64) -> Result<u64, &'static str> {
        use crate::hardware::nvme_domain::ErreurRegistre;
        let (base, etendue) = self.plage;
        let debut = etendue
            .checked_sub(octets)
            .and_then(|decalage| base.checked_add(decalage))
            .ok_or("limite du BAR PCI")?;
        match domaine.demander_bar(self.demandeur, debut, octets) {
            Err(ErreurRegistre::Bar) => Ok(debut),
            Err(_) => Err("demande du second acteur non arbitrée"),
            Ok(()) => Err("conflit de réservation PCI non détecté"),
        }
    }

    fn verifier(&self, domaine: &mut Domain, borne: &str, octets: u64) -> Result<(), &'static str> {
        let reservation = domaine.registre_nvme().ok_or("réservation NVMe absente")?;
        let (base, etendue) = reservation.plage();
        let (pid, epoque) = reservation.bail();
        if self.plage != (base, etendue) || (self.pid, self.epoque) != (pid, epoque) {
            return Err("réservation NVMe discordante");
        }
        let adresse = reservation.adresse();
        let sid = u16::from_be_bytes([adresse.bus, (adresse.device << 3) | adresse.function]);
        let index = reservation.index();
        let debut = self.conflit(domaine, octets)?;
        if !domaine.registre_nvme().is_some_and(|apres| {
            apres.bail() == (pid, epoque)
                && apres.plage() == self.plage
                && apres.adresse() == adresse
                && apres.index() == index
        }) {
            return Err("réservation NVMe perdue");
        }
        hal::log(format_args!(
            "NVME registre {borne} pid={pid} epoque={epoque} sid={sid} index={index} base={base:#x} etendue={etendue} demandeur={} debut={debut:#x} octets={octets} conflit=true maintien=true",
            self.demandeur
        ));
        #[cfg(feature = "nvme-vues-lab")]
        self.verifier_vues(domaine, borne, sid, index)?;
        Ok(())
    }

    // Un nouvel emprunt par borne. Le succès de la proposition TGP
    // exige aussi les refus des deux collisions, sans pose Ethernet.
    #[cfg(feature = "nvme-vues-lab")]
    #[inline(never)]
    fn verifier_vues(
        &self,
        domaine: &Domain,
        borne: &str,
        sid: u16,
        index: usize,
    ) -> Result<(), &'static str> {
        let (pid, epoque) = (self.pid, self.epoque);
        let v = domaine
            .verifier_vues((pid, epoque))?
            .ok_or("vues NVMe absentes sur le bail courant")?;
        if (v.sid, v.index) != (sid, index) || (v.base, v.octets) != self.plage {
            return Err("vues NVMe étrangères à la réservation");
        }
        hal::log(format_args!(
            "VUES NVME {borne} pid={pid} epoque={epoque} sid={sid} index={index} base={:#x} etendue={} mapping={} feuilles={} tgp={:#x} tiers={:#x} plan=TGP-propose offsets={},{:#x} ethernet_feuilles=0 disjoint=ok alias={:?} suffixe={:?}",
            v.base,
            v.octets,
            v.mapping,
            v.feuilles,
            v.tgp,
            v.tiers,
            v.offsets[0],
            v.offsets[1],
            v.alias,
            v.suffixe
        ));
        Ok(())
    }

    fn terminer(&self, domaine: &mut Domain, quarantaine: bool) -> Result<(), &'static str> {
        let octets = crate::memory::PAGE;
        if domaine.registre_nvme().is_some() {
            return Err("réservation NVMe périmée encore visible");
        }
        let debut = self.conflit(domaine, octets)?;
        let etat = if quarantaine { "quarantaine" } else { "retire" };
        hal::log(format_args!(
            "NVME registre fin pid={} epoque={} etat={etat} disponible=false demandeur={} debut={debut:#x} octets={octets} conflit=true",
            self.pid, self.epoque, self.demandeur
        ));
        #[cfg(feature = "nvme-vues-lab")]
        {
            let (pid, epoque) = (self.pid, self.epoque);
            if domaine.verifier_vues((pid, epoque))?.is_some() {
                return Err("vues NVMe encore disponibles après fermeture");
            }
            hal::log(format_args!(
                "VUES NVME fin pid={pid} epoque={epoque} etat={etat} disponible=false"
            ));
        }
        Ok(())
    }
}

fn exercise(
    actors: &Actors,
    domain: &mut Domain,
    origine: &Origine,
    mode: u64,
    base: u64,
    #[cfg(feature = "nvme-vues-lab")] precedent: &mut Option<(u64, u64)>,
    #[cfg(feature = "nvme-titulaire-lab")] controle: &coexistence::Controle<'_>,
) -> Result<(), &'static str> {
    let peers = &actors.peers;
    #[cfg(feature = "nvme-titulaire-lab")]
    let ethernet = controle.pid();
    #[cfg(feature = "nvme-titulaire-lab")]
    if ethernet.number == 0
        || peers
            .pids
            .iter()
            .chain(peers.app.iter())
            .any(|p| p.number == ethernet.number || p.slot == ethernet.slot)
    {
        return Err("titulaire Ethernet confondu avec le stockage");
    }
    let pid = peers.pids[0].number;
    let resources = domain.prepare(pid).map_err(|_| "preparation VT-d")?;
    let epoque = resources.epoch;
    // Le profil en lecture seule place le numéro du pilote dans l'époque
    // IPC. L'époque du domaine, elle, est délivrée par le moteur VT-d.
    let suivi = if mode < profile::INIT {
        let identique = actors.children[0].0 == peers.pids[0]
            && peers.cfg.iter().all(|c| c[wire::EPOCH] == pid)
            && with(|s| peers.authorized(s));
        let Some(suivi) = Suivi::ouvrir(domain, origine, pid, &resources).filter(|_| identique)
        else {
            // Le chemin d'échec de run met le domaine en quarantaine.
            return Err("titulaire ou ressources du domaine discordants");
        };
        let vue = domain
            .emprunter_voisin()
            .ok_or("emprunt prepare indisponible")?;
        let (segment, sid, id, classe) = vue.identite();
        let (bar, etendue) = vue.bar_pci();
        let (unite, largeur) = vue.unite();
        let mapping = vue.mapping().1;
        let did = vue.did().ok_or("contexte du domaine absent")?;
        let route = if vue.route().is_none() {
            "inconnue"
        } else {
            "declaree"
        };
        hal::log(format_args!(
            "NVME emprunt prepare pid={pid} epoque={epoque} segment={segment} sid={sid} id={id:08x} classe={classe:06x} bar={bar:#x} etendue={etendue} mapping={mapping} unite={unite:#x} largeur={largeur} did={did} route={route}"
        ));
        tracer_voisin("prepare", domain, origine, pid, &resources);
        Some(suivi)
    } else {
        None
    };
    #[cfg(feature = "nvme-registre-lab")]
    let epreuve = {
        let demandeur = peers.pids[1].number;
        if actors.children[1].0 != peers.pids[1] || demandeur == pid {
            return Err("second acteur du registre NVMe");
        }
        let plage = domain
            .emprunter_voisin()
            .ok_or("géométrie PCI absente")?
            .bar_pci();
        let test = EpreuveRegistre {
            pid,
            epoque,
            demandeur,
            plage,
        };
        test.verifier(domain, "prepare", plage.1)?;
        #[cfg(feature = "nvme-vues-lab")]
        if let Some((ancien, generation)) = *precedent {
            if ancien == pid || generation >= epoque {
                return Err("renouvellement du bail NVMe non confirmé");
            }
            // L'ancien couple puis chaque substitution isolée doivent
            // être rejetés avant toute interrogation de feuille.
            for bail in [(ancien, generation), (ancien, epoque), (pid, generation)] {
                if domain.verifier_vues(bail)?.is_some() {
                    return Err("ancienne vue NVMe réutilisable");
                }
            }
            hal::log(format_args!(
                "VUES NVME ancien pid={ancien} epoque={generation} nouveau_pid={pid} nouvelle_epoque={epoque} disponible=false ancien_pid_seul=false ancienne_epoque_seule=false"
            ));
        }
        test
    };
    #[cfg(feature = "nvme-titulaire-lab")]
    controle.verifier(domain, (pid, epoque), "prepare")?;
    let clore = |d: &mut Domain, suivi: Option<Suivi<'_>>, quarantaine| {
        fin_suivi(d, suivi, pid, epoque, quarantaine)?;
        #[cfg(feature = "nvme-registre-lab")]
        epreuve.terminer(d, quarantaine)?;
        #[cfg(feature = "nvme-titulaire-lab")]
        controle.terminer(d, (pid, epoque), quarantaine)?;
        Ok::<(), &'static str>(())
    };
    if matches!(
        mode,
        profile::REVOKE_BEFORE | profile::REVOKE_AFTER | profile::TIMEOUT_FLUSH | profile::REUSE
    ) {
        domain.trace_owners().map_err(|_| "propriete des cadres")?;
    }
    let denied = domain.private_frames().ok_or("comptabilite des cadres")?;
    let isolated = with(|s| {
        heap::with_pages(|m| {
            let acteurs = peers.pids.iter().chain(peers.app.iter());
            #[cfg(feature = "nvme-titulaire-lab")]
            let acteurs = acteurs.chain(core::iter::once(&ethernet));
            let mut tables = acteurs;
            Ok(tables.try_for_each(|p| {
                let space = s
                    .processes
                    .get(*p)
                    .space
                    .as_ref()
                    .ok_or("acteur termine avant l'audit")?;
                space
                    .audit_driver(m, &denied)
                    .then_some(())
                    .ok_or("projection utilisateur de cadres prives")
            }))
        })
        .unwrap()
    });
    if let Err(reason) = isolated {
        domain
            .cancel_prepared()
            .map_err(|_| "retrait du bail avant soumission")?;
        clore(domain, suivi, false)?;
        return Err(reason);
    }
    let frames = domain.pinned();
    hal::log(format_args!(
        "NVME isolation tables_usager={} cadres_interdits={} alias=0",
        actors.all().count(),
        denied.iter().filter(|&&pa| pa != 0).count()
    ));
    #[cfg(feature = "nvme-titulaire-lab")]
    hal::log(format_args!(
        "COEX isolation eth={} tables=1 alias=0",
        ethernet.number
    ));
    // Sûreté : le domaine conserve l'exclusivité, les pages et la BAR UC
    // pendant toute l'incarnation, y compris en cas de mise en quarantaine.
    let controller = match unsafe { Controller::prepare(resources) } {
        Ok(c) => c,
        Err(_) => {
            domain
                .cancel_prepared()
                .map_err(|_| "retrait de la preparation non confirme")?;
            clore(domain, suivi, false)?;
            return Err("registres initiaux");
        }
    };
    {
        let guard = Guard::new();
        if !with_guard(&guard, |s| peers.authorized(s)) {
            domain
                .cancel_prepared()
                .map_err(|_| "retrait de la preparation non confirme")?;
            #[cfg(feature = "nvme-titulaire-lab")]
            drop(guard);
            clore(domain, suivi, false)?;
            return Err("titulaire revoque avant ouverture PCI");
        }
        domain.enable().map_err(|_| "ouverture PCI")?;
    }
    if let Some(s) = &suivi {
        if !s.actif(domain) {
            return Err("emprunt actif discordant");
        }
        hal::log(format_args!("NVME emprunt actif pid={pid} epoque={epoque}"));
        tracer_voisin("actif", domain, origine, pid, &resources);
        #[cfg(feature = "nvme-registre-lab")]
        epreuve.verifier(domain, "actif", crate::memory::PAGE)?;
        #[cfg(feature = "nvme-titulaire-lab")]
        controle.verifier(domain, (pid, epoque), "actif")?;
    }
    let mut b = Broker::new(controller, mode);
    hal::log(format_args!(
        "NVME acteurs pilote={pid} bloc={} client={} cpu_pilote={} cpu_bsp={} mode={mode}",
        peers.pids[1].number,
        peers.pids[2].number,
        crate::smp::count() - 1,
        crate::smp::index()
    ));
    let resultat = supervise(peers, &mut b, mode, domain);
    // Après une fermeture de canal ou la mort d'un processus, c'est
    // toujours ce domaine qui conserve les ressources jusqu'au retrait.
    if let Some(s) = &suivi {
        if !s.actif(domain) {
            return Err("bail discordant avant fermeture");
        }
        hal::log(format_args!(
            "NVME emprunt avant_fin pid={pid} epoque={epoque}"
        ));
        tracer_voisin("avant_fin", domain, origine, pid, &resources);
        #[cfg(feature = "nvme-registre-lab")]
        epreuve.verifier(domain, "avant_fin", 2 * crate::memory::PAGE)?;
        #[cfg(feature = "nvme-titulaire-lab")]
        controle.verifier(domain, (pid, epoque), "avant_fin")?;
    }
    if let Err(reason) = resultat {
        // Plus aucune admission utilisateur ne sera examinée. Seules les
        // suppressions de files d'une incarnation sans DMA en cours sont permises.
        let idle = b.close_idle(domain);
        let safe = if idle {
            let proof = b
                .controller
                .drained()
                .ok_or("absence de preuve de fin apres mort")?;
            domain
                .retire(&proof)
                .map_err(|_| "retrait apres mort non confirme")?;
            domain.pinned() == 0 && crate::memory::pinned_dma_frames() == base
        } else {
            domain.quarantine();
            domain.pinned() == frames
                && crate::memory::pinned_dma_frames() == base + frames as u64
                && domain.prepare(pid).is_err()
        };
        clore(domain, suivi, !idle)?;
        if b.failure.is_some() || matches!(mode, profile::REVOKE_BEFORE | profile::REVOKE_AFTER) {
            actors.wait(u64::from(HZ) * 2);
        } else if mode == wire::REVOKE {
            // Laisser le statut déjà émis traverser les canaux utilisateur,
            // même après la fermeture de toute admission matérielle.
            let start = ticks();
            while actors.children[0].try_result().is_none()
                && ticks().wrapping_sub(start) < u64::from(HZ) * 2
            {
                sleep(1);
            }
        }
        if !actors.close() {
            return Err("collecte des acteurs apres incident");
        }
        let expired = b.failure == Some(crate::hardware::nvme::Error::Timeout);
        hal::log(format_args!(
            "NVME fermeture motif={reason} erreur={:?} soumises={} terminees={} expiration={expired} quarantaine={} retrait_confirme={idle}",
            b.failure,
            b.submitted,
            b.completed,
            !idle && safe
        ));
        let expected = match mode {
            profile::DMA_FAULT => {
                let intact = b
                    .frozen_source()
                    .is_some_and(|src| domain.refused_write_source(src));
                hal::log(format_args!(
                    "NVME RW faute source_verifiee={intact} ack=false"
                ));
                intact
                    && b.failure == Some(crate::hardware::nvme::Error::DmaFault)
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::Write { .. })
                    )
            }
            profile::REVOKE_BEFORE | profile::REVOKE_AFTER => {
                b.revoked
                    && idle
                    && b.flight().is_none()
                    && b.writes == usize::from(mode == profile::REVOKE_AFTER)
                    && actors
                        .app
                        .as_ref()
                        .is_some_and(|a| a.try_result() == Some(Outcome::Exit(abi::DENIED)))
            }
            profile::TIMEOUT_FLUSH => {
                expired
                    && !idle
                    && b.writes > 0
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::Flush { .. })
                    )
                    && actors
                        .app
                        .as_ref()
                        .is_some_and(|a| a.try_result() == Some(Outcome::Exit(abi::TIMED_OUT)))
            }
            profile::TIMEOUT => {
                expired
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::Write { .. })
                    )
            }
            profile::REVOKE_WRITE | profile::REVOKE_FLUSH => b.revoked && b.flight().is_some(),
            profile::DRIVER_DEATH => {
                actors.children[0].try_result() == Some(Outcome::Exit(0))
                    && matches!(
                        b.flight(),
                        Some(crate::hardware::nvme::Command::Write { .. })
                    )
            }
            profile::CLIENT_DEATH => actors
                .app
                .as_ref()
                .is_some_and(|a| a.try_result() == Some(Outcome::Exit(abi::CANCELLED))),
            wire::DRIVER_DEATH => {
                b.submitted == 1 && actors.children[0].try_result() == Some(Outcome::Exit(0))
            }
            wire::CLIENT_DEATH => actors.children[2].try_result() == Some(Outcome::Exit(0)),
            wire::REVOKE => {
                b.revoked
                    && b.submitted == 1
                    && actors.children[0].try_result() == Some(Outcome::Exit(0))
            }
            PERMISSION_TEST | READ_PERMISSION_TEST => {
                let (operation, expected_reads) = if mode == PERMISSION_TEST {
                    ("Identify", 0)
                } else {
                    ("READ", 1)
                };
                let intact = domain.refused_data_intact();
                hal::log(format_args!(
                    "NVME isolation {operation} destination_absente={intact} donnees_client=0"
                ));
                !idle
                    && intact
                    && b.failure == Some(crate::hardware::nvme::Error::DmaFault)
                    && b.submitted == expected_reads
            }
            wire::TIMEOUT_TEST => {
                expired
                    && b.submitted == 1
                    && actors
                        .children
                        .iter()
                        .zip([abi::TIMED_OUT, abi::TIMED_OUT, abi::OK])
                        .all(|(c, status)| c.try_result() == Some(Outcome::Exit(status)))
            }
            _ => false,
        };
        return if expected
            && safe
            && (if mode >= profile::INIT {
                b.submitted == b.completed + usize::from(b.flight().is_some())
            } else {
                b.completed == 0
            }) {
            Ok(())
        } else {
            Err(reason)
        };
    }
    let proof = b.controller.drained().ok_or("absence de preuve de fin")?;
    if domain.witness_pages() > 0 && mode == profile::RECOVER {
        domain
            .observe_readback(&proof)
            .map_err(|_| "observation des lectures du second bail")?;
    }
    let retirement = domain.retire(&proof);
    if matches!(mode, profile::QI_ERROR | profile::QI_DELAY) {
        domain.quarantine();
        let held = retirement.is_err()
            && domain.failed_invalidation()
            && domain.pinned() == frames
            && crate::memory::pinned_dma_frames() == base + frames as u64
            && domain.prepare(pid).is_err();
        hal::log(format_args!(
            "NVME RW invalidation incertaine quarantaine={held} cadres={frames}"
        ));
        return if held
            && actors.wait(u64::from(HZ) * 5)
            && actors
                .all()
                .all(|c| c.try_result() == Some(Outcome::Exit(0)))
        {
            Ok(())
        } else {
            Err("preuve de retention QI")
        };
    }
    retirement.map_err(|_| "retrait non confirme")?;
    clore(domain, suivi, false)?;
    if !actors.wait(u64::from(HZ) * 5)
        || actors
            .all()
            .any(|c| c.try_result() != Some(Outcome::Exit(0)))
    {
        return Err("statut des acteurs");
    }
    let pages = crate::memory::pinned_dma_frames();
    let ipc_pages = with(|s| s.ipc.pages());
    if mode >= profile::INIT {
        hal::log(format_args!(
            "NVME RW bilan mode={mode} write={} flush={} completions={} pages_ipc={ipc_pages}",
            b.writes, b.flushes, b.completed
        ));
        if profile::writable(mode) != (b.writes > 0 && b.flushes > 0)
            || (!profile::writable(mode) && (b.writes != 0 || b.flushes != 0))
        {
            return Err("comptage des droits de publication");
        }
    }
    hal::log(format_args!(
        "NVME fin incarnation pid={pid} soumises={} terminees={} epingles={pages} ipc_pages={ipc_pages}",
        b.submitted, b.completed
    ));
    let expected = base
        .checked_add(domain.witness_pages() as u64)
        .ok_or("bilan des temoins")?;
    if pages != expected
        || ipc_pages != 0
        || b.submitted != b.completed
        || b.submitted == 0
        || (mode < profile::INIT && b.submitted != 3)
    {
        return Err("comptabilite finale");
    }
    // Après retrait confirmé, ne retenir que les coordonnées du bail
    // précédent pour les refus de la session suivante.
    #[cfg(feature = "nvme-vues-lab")]
    {
        *precedent = Some((pid, epoque));
    }
    Ok(())
}

pub(crate) fn run(mode: u64, admission: Admission) -> bool {
    #[cfg(feature = "nvme-titulaire-lab")]
    let (mode, pertes) = if mode == coexistence::PERTES {
        (wire::NORMAL, true)
    } else {
        (mode, false)
    };
    if set_affinity(1).is_err() {
        return false;
    }
    let before = crate::memory::pinned_dma_frames();
    let origine = admission.origine();
    let [rid, id, class, _bar] = admission.identity();
    let manager = include_bytes!(concat!(env!("OUT_DIR"), "/nvme_manager.bin"));
    for (allowed, expected) in [(rid + 1, abi::DENIED), (0x30, abi::OK)] {
        let words = [
            rid,
            id & 0xffff,
            id >> 16,
            class,
            allowed,
            if mode >= profile::INIT {
                wire::DRIVER_IMAGE_RW
            } else {
                wire::DRIVER_IMAGE
            } as u64,
            if mode >= profile::INIT {
                wire::DRIVER_INTENTS_RW
            } else {
                wire::DRIVER_INTENTS_RO
            } as u64,
        ];
        let mut cfg = [0u8; 56];
        for (i, v) in words.into_iter().enumerate() {
            wire::put(&mut cfg, i, v);
        }
        let Ok(actor) = spawn_image(manager, &cfg, None, None) else {
            return false;
        };
        if actor.join() != Outcome::Exit(expected) {
            return false;
        }
    }
    let mut domain = match Domain::new(admission) {
        Ok(v) => v,
        Err(e) => {
            hal::log(format_args!("NVME domaine refuse {e:?}"));
            return false;
        }
    };
    let service_pages = crate::memory::pinned_dma_frames();
    #[cfg(feature = "nvme-vues-lab")]
    let mut precedent = None;
    #[cfg(feature = "nvme-titulaire-lab")]
    let mut generation = None;
    #[cfg(feature = "nvme-domaine-lab")]
    let ancienne = core::cell::Cell::new(None);
    #[cfg(feature = "nvme-vues-lab")]
    let mut session = |domain: &mut Domain, origine: &Origine, mode| {
        session(
            domain,
            origine,
            mode,
            &mut precedent,
            #[cfg(feature = "nvme-titulaire-lab")]
            pertes,
            #[cfg(feature = "nvme-titulaire-lab")]
            &mut generation,
            #[cfg(feature = "nvme-domaine-lab")]
            &ancienne,
        )
    };
    let result = (|| {
        if mode == profile::REUSE {
            domain
                .arm_reuse_probe()
                .map_err(|_| "armement du temoin de reattribution")?;
        }
        session(&mut domain, &origine, mode)?;
        if mode == profile::REUSE {
            domain
                .observe_parked_witnesses()
                .map_err(|_| "observation entre les incarnations")?;
            session(&mut domain, &origine, profile::RECOVER)?;
        }
        if mode == wire::NORMAL {
            session(&mut domain, &origine, mode)?;
        }
        if domain.pinned() == 0 {
            domain.finish().map_err(|_| "fermeture du domaine")?;
        }
        if mode == profile::REUSE {
            if domain.witness_pages() != 0 || crate::memory::pinned_dma_frames() != service_pages {
                return Err("restitution incomplete des temoins");
            }
            hal::log(format_args!("NVME P3 bilan temoins=0 dma={service_pages}"));
        }
        Ok::<_, &'static str>(())
    })();
    if let Err(reason) = result {
        domain.quarantine();
        hal::log(format_args!("NVME echec {reason}"));
    }
    hal::log(format_args!(
        "NVME ressources initial={} final={} vcpus={}",
        before,
        crate::memory::pinned_dma_frames(),
        crate::smp::count()
    ));
    result.is_ok()
}
