//! Domaine de sérialisation IPC du BSP. Aucun emprunt du domaine ni d’une
//! traduction utilisateur ne traverse dispatch. Les pages des slabs sont RW/NX.
use super::*;
use crate::abi::*;
pub(crate) mod lifecycle;
pub(super) use bulk::features;
mod spawn;
pub(super) mod exec;
#[cfg(feature="novaauth-sessions-lab")]
pub(super) mod session_relay;
#[cfg(feature="novaauth-sessions-lab")]
pub(in crate::sched) fn expire_pipeline(s:&mut Core) {session_relay::timer(s);}
pub(super) mod service;
pub(crate) mod instance_probe;
pub(crate) mod tmp_probe;
#[cfg(feature = "thread-probe")]
pub(crate) mod thread_probe;
pub(super) use spawn::{spawn_program, instance_call};
pub(crate) mod metrics;
mod pool;
use pool::{Bits, Pool};
mod bulk;
#[cfg(feature = "novafs-transactions-t3-probe")]
mod t3_fixture;
mod probes;
mod traffic;
#[cfg(feature = "input-6d-lab")]
pub(crate) mod input;
#[cfg(any(feature="ethernet-v1-port", feature="vtd-natif-q35"))]
pub(super) mod liaison_ethernet;
#[cfg(feature="novaauth-sessions-lab")]
mod administration_output_probe;
mod pipe;
mod pipe_admission;
pub(super) use pipe_admission::{PendingReader, ReaderReceipt};
#[cfg(any(feature = "materiel-lab", all(target_arch = "aarch64", feature = "net-arm-lab")))]
mod lab_command;
pub(super) use bulk::transfer;
pub(crate) use probes::{quiet, run};
#[cfg(feature = "ethernet-2b-course")]
pub(crate) use probes::course;
#[cfg(feature = "ethernet-2b-lab")]
pub(super) use probes::phase2b::{mediation_measured, timed_transfer};

pub(crate) use probes::smp_roundtrip;
#[cfg(feature = "ipc-smp-lab")]
pub(crate) use probes::multicore;


#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
mod nvme_port;
#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
pub(super) use nvme_port::nvme_group;

type Res<T> = core::result::Result<T, u64>;
const ALL: u32 = SEND | RECEIVE | GRANT | MANAGE;
const ABSENT: u8 = u8::MAX;

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
struct Reference(u64);

/// Références générationnelles privées du lanceur. Une fermeture locale ou
/// un déplacement ne supprime pas le lien avec la durée de vie du bénéficiaire.
#[derive(Default)]
pub(super) struct LaunchGrants([Reference; 2]);

fn bind_grants(s: &mut Core, pid: Pid, handles: [u64; 2]) -> Res<()> {
    let [a, b] = handles;
    s.processes.get_mut(pid).launch_grants = LaunchGrants([
        s.ipc.lookup(pid, a, 0)?.id,
        s.ipc.lookup(pid, b, 0)?.id,
    ]);
    Ok(())
}

pub(super) fn withdraw_grants(s: &mut Core, pid: Pid) {
    let roots = core::mem::take(&mut s.processes.get_mut(pid).launch_grants);
    for id in roots.0 {
        if let Some(node) = s.ipc.node(id) {
            s.ipc.revoke(node);
            if let Some(root) = s.ipc.node(id) {
                s.ipc.close(root);
            }
        }
    }
}

impl Reference {
    fn slot(self) -> usize {
        self.0 as u8 as usize
    }
}
#[derive(Clone, Copy, Default)]
struct Entry {
    key: u64,
    node: Reference,
}
#[derive(Clone, Copy)]
struct LocalCaps {
    owner: u64,
    entries: [Entry; 32],
    bootstrap: u64,
}
#[derive(Clone, Copy)]
struct Node {
    id: Reference,
    parent: Reference,
    endpoint: Reference,
    key: u64,
    holder: u8,
    depth: u8,
    rights: u32,
    reserved: bool,
}
#[derive(Clone, Copy)]
struct Message {
    tag: u64,
    len: u32,
    bytes: [u8; 128],
}
impl Message {
    const EMPTY: Self = Self {
        tag: 0,
        len: 0,
        bytes: [0; 128],
    };
}
#[derive(Clone, Copy)]
struct Deposit {
    admitted: u64,
    rank: u64,
    msg: Message,
}
#[derive(Clone, Copy)]
struct Endpoint {
    id: Reference,
    root: Reference,
    owner: u64,
    sequence: u64,
    head: usize,
    len: usize,
    deposits: [Deposit; 8],
    pipe: Option<pipe::Pipe>,
    bulk: Option<bulk::Lane>,
    bits: u64,
    notified: u64,
    notified_at: u64,
}

#[derive(Clone, Copy)]
enum Operation {
    Send(Message),
    Give {
        source: Entry,
        child: Reference,
        tag: u64,
        rights: u32,
    },
    Receive {
        address: u64,
        options: u32,
        timeout: u64,
    },
}
#[derive(Clone, Copy)]
struct Pending {
    thread: Id,
    cookie: u64,
    pid: Pid,
    channel: Entry,
    ep: Reference,
    deadline: u64,
    rank: u64,
    op: Operation,
    done: Option<Res<u64>>,
}
const _: () = assert!(
    size_of::<Node>() <= 64
        && size_of::<Entry>() <= 32
        && size_of::<Pending>() <= 256
        && size_of::<Domain>() <= 4096
);

// Les fenêtres et les trois tables neuves restent dans le budget IPC de 128 pages.
type Endpoints = Pool<Endpoint, 64, 0, 1>;
type Nodes = Pool<Node, 256, 64, 64>;
type Locals = Pool<LocalCaps, MAX, 72, 7>;
const _: () = assert!(MAX <= u32::BITS as usize); // Un bit de locals_to_check par slot de PID.
// Deux cadres au maximum. Aucun alias transitoire à invalider à chaque rendez-vous.
type Waits = Pool<Pending, 32, 80, 16, 2>;
const _: () = assert!(
    Endpoints::FIRST + Endpoints::MAX_PAGES <= Nodes::FIRST
        && Nodes::FIRST + Nodes::MAX_PAGES <= Locals::FIRST
        && Locals::FIRST + Locals::MAX_PAGES <= Waits::FIRST
        && Waits::FIRST + Waits::MAX_PAGES <= bulk::Buffers::FIRST
        && bulk::Buffers::FIRST + bulk::Buffers::MAX_PAGES <= 512
        && (Endpoints::MAX_PAGES
            + Nodes::MAX_PAGES
            + Locals::MAX_PAGES
            + Waits::MAX_PAGES
            + bulk::Buffers::MAX_PAGES
            + 3)
            * 4096
            <= 512 * 1024
);
// Deux sorties incertaines par carte et une place réservée pour le bail
// actif. NET3 conserve aussi les deux altérations après fermeture.
#[cfg(feature = "ethernet-net3-ram")]
const RESTES: usize = if cfg!(feature = "ethernet-net4-ram") { 5 } else { 4 };

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), feature = "ethernet-net4-ram"))]
#[allow(dead_code)]
pub(super) mod depot_prive {
    use super::*;
    // Un dossier par réservation. Le numéro de processus ne se répète pas au
    // recyclage du slot. La référence du noeud contient sa propre génération.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) struct Titulaire {
        pub(super) pid: Pid,
        cle: u64,
        noeud: Reference,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum FinPrivee {
        Demande,
        Sortie,
        Revocation,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum EtatPrive {
        Ouvert,
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        Verification,
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        Exposition,
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        Publie,
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        Detenu,
        // Dans le profil fermé, le reçu reste privé avant et après le
        // constat. Aucune de ces étapes ne permet l'annulation ou l'exposition.
        #[cfg(feature = "ethernet-oem-ferme-ram")]
        Remise,
        #[cfg(feature = "ethernet-oem-ferme-ram")]
        Examine,
        Attente(FinPrivee),
        Controle,
        Conserve,
    }

    #[derive(Clone, Copy)]
    pub(super) enum SignalPrive {
        Fermeture(Titulaire),
        Mort(Pid),
        Retrait(Reference),
    }

    pub(super) struct Depot<R> {
        titre: Titulaire,
        pub(super) etat: EtatPrive,
        recu: Option<R>,
    }

    impl<R> Depot<R> {
        pub(super) fn nouveau(titre: Titulaire, recu: R) -> Self {
            Self {
                titre,
                etat: EtatPrive::Ouvert,
                recu: Some(recu),
            }
        }
        pub(super) fn courant(&self, titre: Titulaire) -> Option<&R> {
            (self.titre == titre && self.etat == EtatPrive::Ouvert).then_some(())?;
            self.recu.as_ref()
        }
        // Première cause irréversible. L'invalidation du noeud qui suit une
        // sortie ou un IPC_CLOSE ne remplace jamais le motif initial.
        fn fermer(&mut self, fin: FinPrivee) {
            use EtatPrive::*;
            self.etat = match self.etat {
                Ouvert => Attente(fin),
                #[cfg(all(target_os = "none", target_arch = "x86_64"))]
                Verification => Attente(fin),
                #[cfg(all(target_os = "none", target_arch = "x86_64"))]
                Exposition | Publie | Detenu => Conserve,
                #[cfg(feature = "ethernet-oem-ferme-ram")]
                Remise | Examine => Conserve,
                e => e,
            };
        }
        fn demande(&mut self, titre: Titulaire) {
            if self.titre == titre {
                self.fermer(FinPrivee::Demande);
            }
        }
        fn sortie(&mut self, pid: Pid) {
            if self.titre.pid == pid {
                self.fermer(FinPrivee::Sortie);
            }
        }
        fn retrait(&mut self, id: Reference) {
            if self.titre.noeud == id {
                self.fermer(FinPrivee::Revocation);
            }
        }
        pub(super) fn signal(&mut self, signal: SignalPrive) {
            match signal {
                SignalPrive::Fermeture(t) => {
                    self.demande(t);
                }
                SignalPrive::Mort(p) => self.sortie(p),
                SignalPrive::Retrait(n) => self.retrait(n),
            }
        }
        pub(super) fn reprendre(&mut self) -> Option<(FinPrivee, R)> {
            let EtatPrive::Attente(fin) = self.etat else {
                return None;
            };
            let recu = self.recu.take()?;
            self.etat = EtatPrive::Controle;
            Some((fin, recu))
        }
        pub(super) fn conserver(&mut self, recu: R) {
            assert!(self.etat == EtatPrive::Controle && self.recu.is_none());
            self.etat = EtatPrive::Conserve;
            self.recu = Some(recu);
        }
    }

    // Le titulaire vient de la table des capacités du noyau. Aucun mot du
    // message utilisateur ne fournit un numéro de processus ou de noeud.
    impl Domain {
        pub(super) fn titre_prive(&self, pid: Pid, cle: u64) -> Option<Titulaire> {
            let n = self.lookup(pid, cle, SEND).ok()?;
            if !self.ends.has(n.endpoint.slot()) {
                return None;
            }
            let ep = self.ends.get(n.endpoint.slot());
            (n.rights == SEND
                && !n.reserved
                && ep.id == n.endpoint
                && ep.root == n.id
                && ep.owner == pid.number)
                .then_some(Titulaire {
                    pid,
                    cle,
                    noeud: n.id,
                })
        }

        pub(super) fn clore_prive(&mut self, signal: SignalPrive) {
            #[cfg(feature = "ethernet-oem-ram")]
            thread_probe::ethernet::fermer_livraison(self, signal);
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            if let Some(d) = &mut self.oem {
                d.signal(signal);
            }
            #[cfg(feature = "ethernet-net4-ram")]
            if let Some(b) = &mut self.bail {
                b.signal_prive(signal);
            }
        }
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(super) use crate::hardware::physical_dma::natif::{
        BorneRetrait, Cycle, DemandeActive, Detention, Issue, Persistance, Phase, Proposition,
        Publication, RecuPrive,
    };
    #[cfg(feature = "ethernet-oem-ram")]
    pub(super) fn detenu_ram(s: &Core, t: Titulaire) -> bool {
        s.ipc
            .oem
            .as_ref()
            .is_some_and(|d| d.titre == t && d.etat == EtatPrive::Detenu && d.recu.is_some())
            && s.processes.get(t.pid).outcome.is_none()
            && s.processes.get(t.pid).space.is_some()
    }
    #[cfg(feature = "ethernet-oem-ram")]
    pub(super) fn lier_ram(enfant: &Child, cle: u64,
        commande: crate::hardware::physical_dma::natif::invite::CommandeLien<'_>) -> Issue {
        conduire_oem(enfant, cle, Mode::Reprise, |r, borne| r.lien_ram(cle, commande, borne))
    }
    #[cfg(feature = "ethernet-oem-ram")]
    pub(super) fn appliquer_ram(
        enfant: &Child,
        canal: u64,
        plan: Option<[(u16, u8, u32); 10]>,
        geste: Option<crate::hardware::physical_dma::natif::invite::ActionRam>,
        rx: bool,
        w: &mut [u8; 128],
        sortie: &mut [u8],
    ) -> Issue {
        use crate::hardware::physical_dma::natif::invite::ActionRam;
        // Le reçu est extrait du dépôt existant après revalidation du titre.
        // La cible de la requête est toujours celle de ce reçu.
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            match (plan, geste) {
                (Some(m), None) => r.programmer_detention(canal, r.plan_ram(m), borne),
                (None, Some(g)) => {
                    let (rang, index) = if matches!(g, ActionRam::Armer | ActionRam::Fermer) {
                        (0, 0)
                    } else {
                        (u64::from_le_bytes(w[24..32].try_into().unwrap()), w[2])
                    };
                    let issue = r.activite_detention(canal, r.geste_ram(g, rx, rang, index), borne);
                    if matches!(g, ActionRam::Observer)
                        && issue == Issue::Maintenu
                        && (!borne(Phase::Reprise) || r.lire_ram(rx, w, sortie).is_none())
                    {
                        return Issue::Conserve(Phase::Reprise);
                    }
                    issue
                }
                _ => Issue::Refus,
            }
        })
    }

    // Seul le superviseur noyau qui détient l'enfant et le reçu non clonable
    // peut les associer. En cas de refus, la responsabilité lui reste entière.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn confier_oem(
        enfant: &Child,
        cle: u64,
        recu: RecuPrive,
    ) -> core::result::Result<(), RecuPrive> {
        let pid = enfant.0;
        if !recu.confirme(pid.number) {
            return Err(recu);
        }
        with(|s| {
            let vivant = s
                .processes
                .slots
                .get(pid.slot)
                .and_then(Option::as_ref)
                .is_some_and(|p| p.pid == pid && p.outcome.is_none() && p.space.is_some());
            if vivant
                && s.ipc.oem.is_none()
                && let Some(titre) = s.ipc.titre_prive(pid, cle)
            {
                let depot = Depot::nouveau(titre, recu);
                #[cfg(feature = "ethernet-oem-ferme-ram")]
                let depot = Depot {
                    etat: EtatPrive::Remise,
                    ..depot
                };
                s.ipc.oem = Some(depot);
                Ok(())
            } else {
                Err(recu)
            }
        })
    }

    #[cfg(all(
        any(feature = "ethernet-oem-froid-ram", feature = "nvme-titulaire-lab"),
        target_os = "none",
        target_arch = "x86_64"
    ))]
    pub(in crate::sched::process) use froid::{controler_froid, titre_froid};
    #[cfg(all(feature = "nvme-titulaire-lab", target_os = "none", target_arch = "x86_64"))]
    pub(in crate::sched::process) use froid::generation_froide;

    #[cfg(all(
        any(feature = "ethernet-oem-froid-ram", feature = "nvme-titulaire-lab"),
        target_os = "none",
        target_arch = "x86_64"
    ))]
    mod froid {
        use super::*;
        #[cfg(feature = "ethernet-oem-froid-ram")]
        use crate::hardware::physical_dma::remise_froide::TitreTardif;

        // Le profil NVMe n'importe ni la remise OEM ni son fournisseur.
        // Le constat vient exclusivement de lire. Les clés restent privées.
        #[cfg(not(feature = "ethernet-oem-froid-ram"))]
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(in crate::sched::process) struct TitreTardif {
            pub titulaire: u64,
            pub incarnation: u64,
            pub canal: u64,
            pub noeud: u64,
            pub endpoint: u64,
            _table: (),
        }

        // Une désignation de contrôle, jamais un bail. L'emprunt du Child
        // empêche la collecte du PID avant le dernier examen sous Core.
        pub(in crate::sched::process) struct TemoinFroid<'a> {
            enfant: &'a Child,
            titre: TitreTardif,
            #[cfg(feature = "nvme-titulaire-lab")]
            voisin: (&'a Child, TitreTardif),
        }

        impl TemoinFroid<'_> {
            pub(in crate::sched::process) fn titre(&self) -> TitreTardif {
                self.titre
            }

            #[cfg(feature = "nvme-titulaire-lab")]
            pub(in crate::sched::process) fn titre_nvme(&self) -> TitreTardif {
                self.voisin.1
            }
        }

        fn racine(s: &Core, pid: Pid, canal: u64) -> Option<Node> {
            let p = s.processes.slots.get(pid.slot)?.as_ref()?;
            if p.pid != pid || p.outcome.is_some() || p.space.is_none() || s.ipc.oem.is_some() {
                return None;
            }
            #[cfg(feature = "ethernet-oem-ram")]
            if s.ipc.epingle_oem.is_some() || s.ipc.livraison_oem.is_some() {
                return None;
            }
            // titre_prive vérifie la racine, son propriétaire et le seul droit SEND.
            // Le même verrou protège la lecture de la génération de l'endpoint.
            let titre = s.ipc.titre_prive(pid, canal)?;
            let n = s.ipc.lookup(pid, canal, SEND).ok()?;
            (n.id == titre.noeud && n.endpoint.0 != 0).then_some(n)
        }

        // Domain::reference réserve les huit bits faibles à Reference::slot.
        #[cfg(feature = "nvme-titulaire-lab")]
        fn generation(noeud: u64) -> Option<u64> {
            let compteur = noeud >> 8;
            (compteur != 0).then_some(compteur)
        }

        #[cfg(feature = "nvme-titulaire-lab")]
        pub(in crate::sched::process) fn generation_froide(
            enfant: &Child,
            canal: u64,
        ) -> Option<u64> {
            with(|s| generation(racine(s, enfant.0, canal)?.id.0))
        }

        fn lire(s: &Core, pid: Pid, canal: u64, incarnation: u64) -> Option<TitreTardif> {
            if incarnation == 0 {
                return None;
            }
            let n = racine(s, pid, canal)?;
            Some(TitreTardif {
                titulaire: pid.number,
                incarnation,
                canal,
                noeud: n.id.0,
                endpoint: n.endpoint.0,
                #[cfg(not(feature = "ethernet-oem-froid-ram"))]
                _table: (),
            })
        }

        pub(in crate::sched::process) fn titre_froid<'a>(
            enfant: &'a Child,
            canal: u64,
            incarnation: u64,
            #[cfg(feature = "nvme-titulaire-lab")] pilote_nvme: &'a Child,
            #[cfg(feature = "nvme-titulaire-lab")] canal_nvme: u64,
            #[cfg(feature = "nvme-titulaire-lab")] epoque_nvme: u64,
        ) -> Option<TemoinFroid<'a>> {
            with(|s| {
                let titre = lire(s, enfant.0, canal, incarnation)?;
                #[cfg(feature = "nvme-titulaire-lab")]
                let voisin = {
                    // Seul le NVMe apporte une époque de domaine. Le second
                    // Child est identifié par la génération de sa racine SEND.
                    if generation(titre.noeud)? != incarnation {
                        return None;
                    }
                    let nvme = lire(s, pilote_nvme.0, canal_nvme, epoque_nvme)?;
                    if nvme.titulaire == titre.titulaire
                        || nvme.canal == titre.canal
                        || nvme.noeud == titre.noeud
                        || nvme.endpoint == titre.endpoint
                    {
                        return None;
                    }
                    (pilote_nvme, nvme)
                };
                Some(TemoinFroid {
                    enfant,
                    titre,
                    #[cfg(feature = "nvme-titulaire-lab")]
                    voisin,
                })
            })
        }

        // Le superviseur appelle hors verrous. Sous Core, garde ne consulte
        // que la continuité locale, sans attente, verrou ou réentrée.
        pub(in crate::sched::process) fn controler_froid(
            enfant: &Child,
            temoin: TemoinFroid<'_>,
            verifier: impl FnOnce(Option<TitreTardif>) -> bool,
            garde: impl Fn() -> bool,
            apres_decision: impl FnOnce(),
        ) -> bool {
            let t = temoin.titre;
            let meme_titre = |s: &Core| {
                let courant = enfant.0 == temoin.enfant.0
                    && lire(s, enfant.0, t.canal, t.incarnation) == Some(t);
                #[cfg(feature = "nvme-titulaire-lab")]
                let courant = {
                    let (pilote, nvme) = temoin.voisin;
                    lire(s, pilote.0, nvme.canal, nvme.incarnation) == Some(nvme) && courant
                };
                courant
            };
            // Même sans titre valide, le superviseur consomme sa pièce une fois.
            // La décision sous Core suit la libération d'UNITES par verifier.
            let courant = with(|s| meme_titre(s)).then_some(t);
            if !verifier(courant) || courant.is_none() {
                return false;
            }
            let confirmer = || with(|s| meme_titre(s) && garde());
            if !confirmer() {
                return false;
            }
            apres_decision();
            confirmer()
        }
    }

    // Le superviseur possède les deux emprunts pendant toute la transition.
    // Contrôle court sous la garde, relâchée AVANT de prendre UNITES.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn publier_oem<K, A: Publication<K>>(
        enfant: &Child,
        canal: u64,
        cle: &K,
        autorite: Option<(&mut A, &mut A::Lot)>,
        cycle: Cycle<K, A>,
    ) -> Issue {
        let Some((regie, lot)) = autorite else {
            return Issue::Refus;
        };
        conduire_oem(enfant, canal, Mode::Historique, |r, borne| {
            r.publier(canal, cle, regie, lot, cycle, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[derive(PartialEq, Eq)]
    enum Mode {
        Historique,
        Debut,
        Reprise,
        #[cfg(feature = "ethernet-oem-ferme-ram")]
        RemiseFermee,
    }

    // Constat terminal sans droit de publication. Le rappel ne reçoit
    // qu'un emprunt partagé du reçu et ne rend ni preuve ni autorité.
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    pub(in crate::sched::process) fn controler_remise_oem(
        enfant: &Child,
        canal: u64,
        verifier: impl FnOnce(&RecuPrive) -> bool,
        apres_decision: impl FnOnce(),
    ) -> bool {
        let pid = enfant.0.number;
        conduire_oem(enfant, canal, Mode::RemiseFermee, |r, borne| {
            // Le gel et le veto de provenance sont vérifiés dans le rappel.
            // Chaque confirme reprend puis libère UNITES. La décision sur
            // le titulaire intervient ensuite, jamais dans conclure.
            if !r.confirme(pid) || !verifier(r) || !r.confirme(pid) || !borne(Phase::Avant) {
                return Issue::Conserve(Phase::Avant);
            }
            // Le superviseur peut ordonner ici la fin de l'enfant ou la
            // révocation réelle du titre. Aucune garde n'est conservée.
            apres_decision();
            if r.confirme(pid) {
                Issue::Prive
            } else {
                Issue::Conserve(Phase::Avant)
            }
        }) == Issue::Prive
    }

    // Le superviseur fournit les objets par valeur, avant toute publication.
    // Le reçu reste leur seul propriétaire après l'installation.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[cfg(not(feature = "ethernet-oem-ferme-ram"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn installer_oem<K, A>(
        enfant: &Child,
        canal: u64,
        objet: alloc::boxed::Box<Detention<K, A>>,
    ) -> Issue
    where
        K: Send + 'static,
        A: Persistance<K> + Send + 'static,
        A::Lot: Send + 'static,
        A::Temoin: Send + 'static,
    {
        conduire_oem(enfant, canal, Mode::Debut, |r, borne| {
            r.installer(canal, objet, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn reprendre_oem(enfant: &Child, canal: u64) -> Issue {
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            r.reprendre_detention(canal, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn identifier_phy_oem(enfant: &Child, canal: u64) -> Issue {
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            r.identifier_detention(canal, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(in crate::sched::process) fn programmer_oem(
        enfant: &Child,
        canal: u64,
        plan: Proposition,
    ) -> Issue {
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            r.programmer_detention(canal, plan, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn retirer_programme_oem(enfant: &Child, canal: u64) -> Issue {
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            r.retirer_detention(canal, borne)
        })
    }

    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn activite_oem(
        enfant: &Child,
        canal: u64,
        demande: DemandeActive,
    ) -> Issue {
        conduire_oem(enfant, canal, Mode::Reprise, |r, borne| {
            r.activite_detention(canal, demande, borne)
        })
    }

    // Observation interne après retour du reçu. Aucun emprunt de table,
    // droit de reprise ou dépendance à la survie du processus.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    #[allow(dead_code)]
    pub(in crate::sched::process) fn retenu_oem() -> Option<(Pid, usize)> {
        with(|s| {
            let d = s.ipc.oem.as_ref()?;
            (d.etat == EtatPrive::Conserve).then_some(())?;
            Some((d.titre.pid, d.recu.as_ref()?.pages_du_lot()))
        })
    }

    // Lecture seule du journal après la collecte du Child. Ne sort ni
    // référence ni reçu du dépôt, ne consulte ni fournisseur ni UNITES.
    #[cfg(all(feature="ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-auto-ram"))))]
    pub(super) fn journal_conserve_ram(t: Titulaire, id: [u64; 4]) -> Option<[u64; 6]> {
        with(|s| {
            let d = s.ipc.oem.as_ref()?;
            (d.titre == t && d.etat == EtatPrive::Conserve).then_some(())?;
            d.recu.as_ref()?.journal_tx_ram(t.pid.number, id)
        })
    }

    // Garde ordonnanceur brève -> relâchement -> UNITES -> garde brève
    // de décision -> relâchement des deux -> retour au dépôt. L'emplacement
    // reste occupé même pendant le déplacement exclusif du reçu.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    fn conduire_oem(
        enfant: &Child,
        canal: u64,
        mode: Mode,
        operation: impl FnOnce(&mut RecuPrive, &mut dyn FnMut(Phase) -> bool) -> Issue,
    ) -> Issue {
        use EtatPrive::*;
        let irq = hal::interrupts::Guard::new();
        let disponible = irq.was_enabled();
        drop(irq);
        if !disponible {
            return Issue::Refus;
        }
        let pid = enfant.0;
        let retenu = with(|s| {
            let titre = s.ipc.titre_prive(pid, canal);
            let d = s.ipc.oem.as_mut()?;
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            if mode == Mode::RemiseFermee {
                (d.etat == Remise && d.titre.pid == pid && d.titre.cle == canal).then_some(())?;
                if titre != Some(d.titre)
                    || !s.processes
                        .slots
                        .get(pid.slot)
                        .and_then(Option::as_ref)
                        .is_some_and(|p| p.pid == pid && p.outcome.is_none() && p.space.is_some())
                {
                    d.etat = Conserve;
                    return None;
                }
                // Une seconde demande ne peut ni déplacer le reçu absent
                // ni changer l'état du dépôt pendant le contrôle.
                return Some((d.titre, d.recu.take()?));
            }
            let t = titre?;
            let etat = if mode == Mode::Reprise {
                (d.etat == Detenu && d.titre == t).then_some(())?;
                if !s.processes
                    .slots
                    .get(pid.slot)
                    .and_then(Option::as_ref)
                    .is_some_and(|p| p.pid == pid && p.outcome.is_none() && p.space.is_some())
                {
                    d.fermer(FinPrivee::Sortie);
                    return None;
                }
                Exposition
            } else {
                d.courant(t)?;
                Verification
            };
            let recu = d.recu.take()?;
            d.etat = etat;
            Some((t, recu))
        });
        let Some((t, mut recu)) = retenu else {
            return Issue::Refus;
        };
        let issue = operation(&mut recu, &mut |phase| {
            // Garde très brève. Pour la remise fermée, UNITES est déjà
            // libéré. Pour les cycles historiques, ordre UNITES puis Core.
            with(|s| {
                let valide = s.ipc.titre_prive(pid, canal) == Some(t)
                    && s.processes
                        .slots
                        .get(pid.slot)
                        .and_then(Option::as_ref)
                        .is_some_and(|p| p.pid == pid && p.outcome.is_none() && p.space.is_some());
                let d = s.ipc.oem.as_mut().expect("dépôt épinglé");
                assert!(d.titre == t && d.recu.is_none());
                if !valide {
                    d.fermer(FinPrivee::Revocation);
                }
                match (phase, d.etat) {
                    #[cfg(feature = "ethernet-oem-ferme-ram")]
                    (Phase::Avant, Remise) if mode == Mode::RemiseFermee => {
                        d.etat = Examine;
                        true
                    }
                    (Phase::Avant, Verification) => {
                        // Point de sérialisation contre fermeture, révocation et mort.
                        d.etat = Exposition;
                        true
                    }
                    (Phase::Retrait(BorneRetrait::Rendre), Exposition) => {
                        // Point de décision final. Toute fermeture antérieure
                        // a déjà imposé Conserve. Le reçu reste inaccessible.
                        d.etat = Controle;
                        true
                    }
                    (
                        Phase::Contextes
                        | Phase::Reprise
                        | Phase::Route
                        | Phase::Retrait(_)
                        | Phase::Programmation(_),
                        Exposition,
                    ) => true,
                    _ => false,
                }
            })
        });
        // Le superviseur peut avoir déjà tenté le solde pendant l'emprunt.
        // Reprendre alors son travail uniquement si aucune exposition n'a eu lieu.
        let (issue, terminer) = with(|s| {
            let valide = mode == Mode::Historique
                || (s.ipc.titre_prive(pid, canal) == Some(t)
                    && s.processes
                        .slots
                        .get(pid.slot)
                        .and_then(Option::as_ref)
                        .is_some_and(|p| p.pid == pid && p.outcome.is_none() && p.space.is_some()));
            let d = s.ipc.oem.as_mut().expect("dépôt épinglé");
            assert!(d.titre == t && d.recu.is_none());
            if !valide {
                d.fermer(FinPrivee::Revocation);
            }
            #[cfg(feature = "ethernet-oem-ferme-ram")]
            if mode == Mode::RemiseFermee {
                // Une fermeture avant le retour a déjà imposé Conserve.
                // Même en cas de succès, aucun chemin vers Ouvert ou Attente.
                let accord = valide && d.etat == Examine && issue == Issue::Prive;
                d.recu = Some(recu);
                d.etat = Conserve;
                let resultat = if accord {
                    Issue::Prive
                } else {
                    Issue::Conserve(Phase::Avant)
                };
                return (resultat, false);
            }
            if issue == Issue::Rendu {
                assert!(d.etat == Controle);
                s.ipc.oem = None;
                return (issue, false);
            }
            d.recu = Some(recu);
            match (issue, d.etat) {
                (Issue::Prive, Verification) => d.etat = Ouvert,
                (Issue::Prive, Attente(_)) => return (issue, true),
                (Issue::Programme | Issue::Refus, Exposition) if mode == Mode::Reprise => {
                    d.etat = Detenu
                }
                (Issue::Refus, Conserve) => return (Issue::Conserve(Phase::Reprise), false),
                (Issue::Programme, Exposition) => d.etat = Publie,
                (Issue::Programme, Conserve) => return (Issue::Conserve(Phase::Route), false),
                (Issue::Publie, Exposition) if mode == Mode::Debut => d.etat = Detenu,
                (Issue::Identifie(_), Exposition) if mode == Mode::Reprise => d.etat = Detenu,
                (Issue::Identifie(_), Conserve) => return (Issue::Conserve(Phase::Reprise), false),
                (Issue::Maintenu, Exposition) => d.etat = Detenu,
                (Issue::Maintenu, Conserve) => return (Issue::Conserve(Phase::Reprise), false),
                (Issue::Publie, Exposition) => d.etat = Publie,
                (Issue::Publie, Conserve) => return (Issue::Conserve(Phase::Route), false),
                (Issue::Conserve(_), _) => d.etat = Conserve,
                _ => unreachable!("transition de publication"),
            }
            (issue, false)
        });
        if terminer {
            return match solder_oem(enfant) {
                Some(true) => Issue::Annule,
                Some(false) => Issue::Conserve(Phase::Avant),
                None => Issue::SoldeConcurrent,
            };
        }
        issue
    }

    // Appelé par le superviseur en contexte de thread, IRQ ouvertes. Le mutex
    // UNITES peut dormir. Aucun emprunt de Core, aucune attente IPC sous UNITES.
    // Même si le processus a été collecté, le domaine reste occupé jusqu'au solde.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(in crate::sched::process) fn solder_oem(enfant: &Child) -> Option<bool> {
        let (titre, mut r) = with(|s| {
            let d = s.ipc.oem.as_mut()?;
            if d.titre.pid != enfant.0 {
                return None;
            }
            Some((d.titre, d.reprendre()?.1))
        })?;
        // Même un appel atypique sous garde reste terminal. Le reçu
        // revient alors au registre intact, sans tenter de prendre UNITES.
        let irq = hal::interrupts::Guard::new();
        let disponible = irq.was_enabled();
        drop(irq);
        let rendu = disponible && r.annuler_pour(titre.pid.number);
        with(|s| {
            let d = s.ipc.oem.as_mut().expect("contrôle exclusif");
            assert!(d.titre == titre && d.etat == EtatPrive::Controle);
            if rendu {
                s.ipc.oem = None;
            } else {
                d.conserver(r);
            }
        });
        Some(rendu)
    }
}
#[cfg(any(all(target_os = "none", target_arch = "x86_64"), feature = "ethernet-net4-ram"))]
use depot_prive::*;

pub(crate) struct Domain {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    // Le vecteur Ethernet exclusif ne permet qu'un reçu OEM simultané.
    oem: Option<Depot<RecuPrive>>,
    #[cfg(feature = "ethernet-oem-ram")]
    epingle_oem: Option<alloc::sync::Arc<thread_probe::ethernet::Epingle>>,
    #[cfg(feature = "ethernet-oem-ram")]
    livraison_oem: Option<thread_probe::ethernet::LivraisonOem>,
    #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
    avis: Option<liaison_ethernet::avis::Avis>,
    #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
    ancien_82574: Option<u64>,
    #[cfg(feature = "ethernet-bail-ram")]
    bail: Option<thread_probe::ethernet::Bail>,
    #[cfg(feature = "ethernet-bail-ram")]
    retenus: [Option<crate::memory::KernelFrame>; 7],
    #[cfg(feature = "ethernet-net3-ram")]
    restes: [Option<alloc::boxed::Box<thread_probe::ethernet::Bail>>; RESTES],
    #[cfg(feature = "ethernet-net4-ram")]
    derniere_admission: u64,
    // Après la séquence NET4 seulement. Une place terminale par injection
    // (treize par famille et une charge ALX). Jamais prêtées au parcours normal.
    #[cfg(feature = "ethernet-net4-ram")]
    echecs: [Option<alloc::boxed::Box<thread_probe::ethernet::Bail>>; 27],
    ends: Endpoints,
    nodes: Nodes,
    locals: Locals,
    // Une table peut devenir vide après sa création ou le retrait d'un handle.
    // Le contrôle a lieu après la transaction, y compris après un échec.
    locals_to_check: u32,
    waits: Waits,
    pages_bulk: bulk::Buffers,
    incarnation: u64,
    issued: u64,
    wakes: u32,
    wake_version: [u64; 32],
    operations: u64,
    probe_clock: Option<u64>,
    metrics: metrics::Metrics,
    #[cfg(feature="novaauth-sessions-lab")]
    output_probe: administration_output_probe::Probe,
    #[cfg(feature="novaauth-sessions-lab")]
    root_trace: bool,
}
impl Domain {
    pub const fn new() -> Self {
        Self {
            #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
            avis: None,
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            oem: None,
            #[cfg(feature = "ethernet-oem-ram")]
            epingle_oem: None,
            #[cfg(feature = "ethernet-oem-ram")]
            livraison_oem: None,
            #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
            ancien_82574: None,
            #[cfg(feature = "ethernet-bail-ram")]
            bail: None,
            #[cfg(feature = "ethernet-bail-ram")]
            retenus: [const { None }; 7],
            #[cfg(feature = "ethernet-net3-ram")]
            restes: [const { None }; RESTES],
            #[cfg(feature = "ethernet-net4-ram")]
            derniere_admission: 0,
            #[cfg(feature = "ethernet-net4-ram")]
            echecs: [const { None }; 27],
            ends: Pool::new(),
            nodes: Pool::new(),
            locals: Pool::new(),
            locals_to_check: 0,
            waits: Pool::new(),
            pages_bulk: bulk::Buffers::new(),
            incarnation: 0,
            issued: 0,
            wakes: 0,
            wake_version: [0; 32],
            operations: 0,
            probe_clock: None,
            metrics: metrics::Metrics::new(),
            #[cfg(feature="novaauth-sessions-lab")]
            output_probe: administration_output_probe::Probe::new(),
            #[cfg(feature="novaauth-sessions-lab")]
            root_trace: false,
        }
    }
    #[cfg(any(feature = "net-arm-lab", feature = "net-q35-lab"))]
    pub(super) fn racines_pilotes(&self, pid: Pid) -> usize {
        self.ends.ids().filter(|&i| self.ends.get(i).owner == pid.number).count()
    }
    #[cfg(feature="ethernet-v1-port")]
    pub(super) fn pages_bulk_count(&self)->usize{self.pages_bulk.ids().count()}
    #[cfg(feature="ethernet-v1-port")]
    pub(super) fn endpoint_count(&self)->usize{self.ends.ids().count()}
    #[cfg(gestionnaire_dynamique)]
    pub(super) fn detail_pages(&self)->[usize;5] {
        [self.ends.pages(),self.nodes.pages(),self.locals.pages(),self.waits.pages(),self.pages_bulk.pages()].map(|n|n as usize)
    }
    pub(super) fn pages(&self) -> usize {
        (self.ends.pages()
            + self.nodes.pages()
            + self.locals.pages()
            + self.waits.pages()
            + self.pages_bulk.pages()) as usize
    }
    pub(super) fn collect(&mut self) {
        self.ends.collect();
        self.nodes.collect();
        self.locals.collect();
        self.waits.collect();
        self.pages_bulk.collect();
    }
    pub(in crate::sched) fn measured_peer(&self, pid: Option<Pid>) -> bool {
        pid.is_some_and(|p| self.metrics.includes(p))
    }
    pub(crate) fn finish_masked(&mut self, start: u64) {
        self.metrics.sample(0, start, metrics::stamp());
    }
    pub(crate) fn wake_cookie(&self, i: usize) -> u64 {
        self.wake_version[i]
    }
    fn wake_slot(&mut self, i: usize) {
        if self.metrics.woken[i] == 0 {
            self.metrics.woken[i] = metrics::stamp();
        }
        self.wake_version[i] = self.waits.get(i).cookie;
        self.wakes |= 1 << i;
    }
    pub(crate) fn take_wakes(&mut self) -> u32 {
        core::mem::take(&mut self.wakes)
    }
    pub(crate) fn waiter_generation(&self, i: usize) -> Option<u64> {
        self.waits
            .has(i)
            .then(|| self.waits.get(i).thread.generation)
    }
    fn reference(&mut self, i: usize) -> Res<Reference> {
        if self.incarnation >= u64::MAX >> 8 {
            return Err(LIMIT);
        }
        self.incarnation += 1;
        Ok(Reference((self.incarnation << 8) | i as u64))
    }
    fn key(&mut self) -> Res<u64> {
        if self.issued == (1 << 62) - 1 {
            return Err(LIMIT);
        }
        self.issued += 1;
        Ok((1 << 62) | self.issued)
    }
    fn caps(&self, p: Pid) -> Option<&LocalCaps> {
        self.locals
            .has(p.slot)
            .then(|| self.locals.get(p.slot))
            .filter(|t| t.owner == p.number)
    }
    fn lookup(&self, p: Pid, key: u64, need: u32) -> Res<Node> {
        if key == 0 {
            return Err(DENIED);
        }
        let entry = self
            .caps(p)
            .and_then(|t| t.entries.iter().find(|e| e.key == key))
            .ok_or(DENIED)?;
        let n = self
            .node(entry.node)
            .filter(|n| n.key == key && n.holder as usize == p.slot && n.rights & need == need)
            .ok_or(DENIED)?;
        Ok(n)
    }
    fn node(&self, id: Reference) -> Option<Node> {
        if id.0 == 0 || !self.nodes.has(id.slot()) {
            return None;
        }
        let n = *self.nodes.get(id.slot());
        (n.id == id).then_some(n)
    }
    fn free_local(&self, p: Pid) -> Res<usize> {
        match self.caps(p) {
            None => Ok(0),
            Some(t) => t.entries.iter().position(|e| e.key == 0).ok_or(LIMIT),
        }
    }
    fn provision(&mut self, p: Pid) -> Res<()> {
        if self.caps(p).is_none() {
            self.locals.insert(
                p.slot,
                LocalCaps {
                    owner: p.number,
                    entries: [Entry::default(); 32],
                    bootstrap: 0,
                },
            )?;
            self.locals_to_check |= 1 << p.slot;
        }
        Ok(())
    }
    fn install(&mut self, p: Pid, slot: usize, id: Reference, key: u64) {
        let n = self.nodes.get_mut(id.slot());
        assert_eq!(n.id, id);
        n.holder = p.slot as u8;
        n.key = key;
        n.reserved = false;
        let e = &mut self.locals.get_mut(p.slot).entries[slot];
        assert_eq!(e.key, 0);
        *e = Entry { key, node: id };
        #[cfg(feature="novaauth-sessions-lab")]
        {
        let (ep,n,h,w) = self.budget_usage(p);
        hal::log(format_args!("NAUTH install pid={} roots={} handles={h} endpoints={ep} nodes={n} waits={w}",p.number,self.root_count(p.number)));
        }
    }
    fn unlink(&mut self, id: Reference) {
        #[cfg(any(all(target_os = "none", target_arch = "x86_64"), feature = "ethernet-net4-ram"))]
        self.clore_prive(SignalPrive::Retrait(id));
        let n = self.nodes.get_mut(id.slot());
        if n.holder == ABSENT {
            return;
        }
        self.locals_to_check |= 1 << n.holder;
        let t = self.locals.get_mut(n.holder as usize);
        let slot = t
            .entries
            .iter_mut()
            .find(|e| e.key == n.key)
            .expect("handle installé");
        *slot = Entry::default();
        if t.bootstrap == n.key {
            t.bootstrap = 0;
        }
        let ep = n.endpoint;
        n.holder = ABSENT;
        n.key = 0;
        if self
            .ends
            .get(ep.slot())
            .bulk
            .is_some_and(|lane| lane.nodes.contains(&id))
        {
            self.release_lane(ep);
        }
    }
    fn empty_locals(&mut self) {
        let mut dirty = core::mem::take(&mut self.locals_to_check);
        while dirty != 0 {
            let i = dirty.trailing_zeros() as usize;
            dirty &= dirty - 1;
            if self.locals.has(i) && self.locals.get(i).entries.iter().all(|e| e.key == 0) {
                self.locals.remove(i);
            }
        }
    }
    #[cfg(feature="novaauth-sessions-lab")]
    pub(super) fn tls_snapshot(&self, p: Pid) -> (usize,usize,usize,usize) {
        (self.root_count(p.number),self.budget_usage(p).2,
         self.waits.ids().filter(|&id| self.waits.get(id).pid==p).count(), self.pages())
    }
    #[cfg(feature="novaauth-sessions-lab")]
    fn budget_usage(&self, p: Pid) -> (usize,usize,usize,usize) {
        (self.ends.ids().count(), self.nodes.ids().count(),
         self.caps(p).map_or(0, |t| t.entries.iter().filter(|v| v.key!=0).count()),
         self.waits.ids().count())
    }
    #[cfg(feature="novaauth-sessions-lab")]
    fn root_count(&self, owner:u64)->usize {
        self.ends.ids().filter(|&i|self.ends.get(i).owner==owner).count()
    }
    fn create(&mut self, p: Pid) -> Res<u64> {
        // Trace de budget du laboratoire, activée à la compilation par NOVA_ROOT_TRACE=1.
        #[cfg(feature="novaauth-sessions-lab")]
        if option_env!("NOVA_ROOT_TRACE") == Some("1") && !core::mem::replace(&mut self.root_trace, true) {
            let usage=|s:&Self| (s.ends.ids().count(),s.nodes.ids().count(),
                s.caps(p).map_or(0,|l|l.entries.iter().filter(|v|v.key!=0).count()));
            let before=usage(self);
            let result=self.create(p);
            self.root_trace=false;
            hal::log(format_args!("BUDGET create pid={} roots={} err={} before={:?} after={:?}",
                p.number,self.root_count(p.number),result.err().unwrap_or(0),before,usage(self)));
            return result;
        }
        if self
            .ends
            .ids()
            .filter(|&i| self.ends.get(i).owner == p.number)
            .count()
            >= 4
        {
            return Err(LIMIT);
        }
        let ei = self.ends.vacant()?;
        let ni = self.nodes.vacant()?;
        let slot = self.free_local(p)?;
        let ep = self.reference(ei)?;
        let root = self.reference(ni)?;
        let key = self.key()?;
        self.provision(p)?;
        self.ends.insert(
            ei,
            Endpoint {
                id: ep,
                root,
                owner: p.number,
                sequence: 0,
                head: 0,
                len: 0,
                deposits: [Deposit {
                    admitted: 0,
                    rank: 0,
                    msg: Message::EMPTY,
                }; 8],
                pipe: None,
                bulk: None,
                bits: 0,
                notified: 0,
                notified_at: 0,
            },
        )?;
        if let Err(e) = self.nodes.insert(
            ni,
            Node {
                id: root,
                parent: Reference(0),
                endpoint: ep,
                key: 0,
                holder: ABSENT,
                depth: 0,
                rights: ALL,
                reserved: false,
            },
        ) {
            self.ends.remove(ei);
            return Err(e);
        }
        self.install(p, slot, root, key);
        Ok(key)
    }
    /// Racine privée, uniquement RECEIVE dès sa première publication à ce PID.
    #[cfg(any(feature = "materiel-lab", gestionnaire_reprise, all(target_arch = "x86_64", feature = "vtd-natif-q35")))]
    pub(super) fn lab_receiver(&mut self, pid: Pid) -> Res<u64> {
        let key = self.create(pid)?;
        let node = self.lookup(pid, key, ALL).expect("racine à peine créée");
        self.nodes.get_mut(node.id.slot()).rights = RECEIVE;
        Ok(key)
    }

    #[cfg(feature = "materiel-lab")]
    pub(super) fn lab_close(&mut self, pid: Pid, key: u64) {
        if let Ok(node) = self.lookup(pid, key, RECEIVE) {
            let ep = self.ends.get(node.endpoint.slot());
            if node.rights == RECEIVE && ep.root == node.id && ep.owner == pid.number {
                self.close(node);
                self.signal_heads();
                self.collect();
            }
        }
    }

    fn check_mask(n: Node, mask: u64) -> Res<u32> {
        if mask == 0 || mask & !u64::from(ALL) != 0 {
            return Err(BAD_ARGUMENT);
        }
        let rights = mask as u32;
        if rights & !n.rights != 0 {
            return Err(DENIED);
        }
        Ok(rights)
    }
    fn reserve_child(&mut self, parent: Node, rights: u32) -> Res<Reference> {
        if parent.depth >= 8
            || self
                .nodes
                .ids()
                .filter(|&i| self.nodes.get(i).endpoint == parent.endpoint)
                .count()
                >= 32
        {
            return Err(LIMIT);
        }
        let i = self.nodes.vacant()?;
        let id = self.reference(i)?;
        self.nodes.insert(
            i,
            Node {
                id,
                parent: parent.id,
                endpoint: parent.endpoint,
                key: 0,
                holder: ABSENT,
                rights,
                depth: parent.depth + 1,
                reserved: true,
            },
        )?;
        Ok(id)
    }
    fn derive(&mut self, from: Pid, parent_key: u64, to: Pid, mask: u64) -> Res<u64> {
        let parent = self.lookup(from, parent_key, GRANT)?;
        let rights = Self::check_mask(parent, mask)?;
        self.install_child(parent, to, rights)
    }
    fn install_child(&mut self, parent: Node, to: Pid, rights: u32) -> Res<u64> {
        let slot = self.free_local(to)?;
        let key = self.key()?;
        let child = self.reserve_child(parent, rights)?;
        if let Err(e) = self.provision(to) {
            self.nodes.remove(child.slot());
            return Err(e);
        }
        self.install(to, slot, child, key);
        Ok(key)
    }
    fn descendants(&self, root: Node) -> Bits {
        let mut set = Bits::default();
        set.set(root.id.slot());
        // Parcours topologique borné sans récursion, ancêtres fermés compris.
        for depth in root.depth + 1..=8 {
            for i in self.nodes.ids() {
                let n = self.nodes.get(i);
                if n.endpoint == root.endpoint && n.depth == depth && set.has(n.parent.slot()) {
                    set.set(i);
                }
            }
        }
        set
    }
    fn prune(&mut self, mut id: Reference) {
        while let Some(n) = self.node(id) {
            if n.holder != ABSENT
                || n.reserved
                || self.nodes.ids().any(|i| self.nodes.get(i).parent == id)
            {
                break;
            }
            self.nodes.remove(id.slot());
            id = n.parent;
        }
    }
    fn complete(&mut self, i: usize, result: Res<u64>) {
        let w = *self.waits.get(i);
        if w.done.is_some() {
            return;
        }
        self.waits.get_mut(i).done = Some(result);
        if let Operation::Give { child, .. } = w.op {
            if let Some(n) = self.node(child).filter(|n| n.reserved) {
                self.nodes.remove(child.slot());
                self.prune(n.parent);
            }
        }
        self.wake_slot(i);
    }
    pub(crate) fn has_pending(&self) -> bool {
        self.waits.ids().any(|i| self.waits.get(i).done.is_none())
    }
    pub(crate) fn expire(&mut self, now: u64) {
        let mut expired = false;
        let now = self.probe_clock.unwrap_or(now);
        for i in self.waits.ids() {
            let w = self.waits.get(i);
            if w.done.is_none() && w.deadline <= now {
                self.complete(i, Err(TIMED_OUT));
                expired = true;
            }
        }
        if expired {
            self.signal_heads();
        }
    }
    fn sweep(&mut self) {
        for i in self.waits.ids() {
            let w = *self.waits.get(i);
            if w.done.is_some() {
                continue;
            }
            if !self.ends.has(w.ep.slot()) || self.ends.get(w.ep.slot()).id != w.ep {
                self.complete(i, Err(CLOSED));
                continue;
            }
            if matches!(w.op, Operation::Send(_))
                && self.ends.get(w.ep.slot()).pipe.is_some_and(|pipe| pipe.reader_closed) {
                self.complete(i, Err(CLOSED));
                if self.ends.get(w.ep.slot()).pipe.is_some_and(|pipe| pipe.trace) {
                    hal::log(format_args!("PIPE reveil producteur pid={} statut={CLOSED}", w.pid.number));
                }
                continue;
            }
            let valid = |entry: Entry| {
                self.node(entry.node)
                    .is_some_and(|n| n.key == entry.key && n.holder as usize == w.pid.slot)
            };
            if !valid(w.channel) || matches!(w.op,Operation::Give{source,..} if !valid(source)) {
                self.complete(i, Err(REVOKED));
            }
        }
        self.empty_locals();
    }
    fn revoke(&mut self, n: Node) -> u64 {
        if let Some(pipe) = &mut self.ends.get_mut(n.endpoint.slot()).pipe {
            pipe.revoked = true;
        }
        let mut cut = self.descendants(n);
        cut.clear(n.id.slot());
        let mut count = 0;
        for i in cut.indices() {
            let victim = *self.nodes.get(i);
            if victim.key != 0 {
                count += 1;
                self.unlink(victim.id);
            }
            self.nodes.remove(i);
        }
        self.sweep();
        count
    }
    fn destroy(&mut self, ep: Reference) {
        for i in self.nodes.ids() {
            let n = *self.nodes.get(i);
            if n.endpoint == ep {
                self.unlink(n.id);
                self.nodes.remove(i);
            }
        }
        let trace = self.ends.get(ep.slot()).pipe.filter(|p| p.trace);
        self.release_lane(ep);
        #[cfg(feature="novaauth-sessions-lab")]
        let owner=self.ends.get(ep.slot()).owner;
        self.ends.remove(ep.slot());
        #[cfg(feature="novaauth-sessions-lab")]
        {
        self.output_probe.endpoint_closed(ep);
        if option_env!("NOVA_ROOT_TRACE")==Some("1") {
            hal::log(format_args!("BUDGET destroy pid={} roots={}",owner,self.root_count(owner)));
        }
        }
        if let Some(pipe) = trace {
            let nodes = self.nodes.ids().filter(|&i| self.nodes.get(i).endpoint == ep).count();
            let waits = self.waits.ids().filter(|&i| self.waits.get(i).ep == ep && self.waits.get(i).done.is_none()).count();
            hal::log(format_args!("PIPE retrait noeuds={nodes} attentes={waits} file={} pic={} blocages={} lus={} fnv={:016x}",
                u8::from(self.ends.has(ep.slot())), pipe.peak, pipe.blocked, pipe.delivered, pipe.fingerprint));
        }
    }
    fn close(&mut self, n: Node) {
        self.pipe_close(n);
        if n.id == self.ends.get(n.endpoint.slot()).root {
            self.destroy(n.endpoint);
        } else {
            self.unlink(n.id);
            self.prune(n.id);
        }
        self.sweep();
    }
    fn cancel(&mut self, n: Node) -> u64 {
        let branch = self.descendants(n);
        let mut count = 0;
        for i in self.waits.ids() {
            let w = self.waits.get(i);
            if w.done.is_none() && w.ep == n.endpoint && branch.has(w.channel.node.slot()) {
                self.complete(i, Err(CANCELLED));
                count += 1;
            }
        }
        count
    }
    pub(super) fn death(&mut self, p: Pid, now: u64) {
        #[cfg(any(all(target_os = "none", target_arch = "x86_64"), feature = "ethernet-net4-ram"))]
        self.clore_prive(SignalPrive::Mort(p));
        #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
        let sortant = liaison_ethernet::avis::sortant(self, p);
        #[cfg(feature = "ethernet-bail-ram")]
        if let Some(b) = self.bail.as_mut() {
            b.depart(p);
        }
        self.expire(now);
        for i in self.waits.ids() {
            if self.waits.get(i).pid == p {
                self.complete(i, Err(CANCELLED));
                self.waits.remove(i);
                self.wakes &= !(1 << i);
            }
        }
        for i in self.ends.ids() {
            let ep = *self.ends.get(i);
            if ep.owner == p.number {
                self.destroy(ep.id);
            }
        }
        if let Some(t) = self.caps(p).copied() {
            for e in t.entries.into_iter().filter(|e| e.key != 0) {
                if let Some(n) = self.node(e.node) { self.pipe_close(n); }
                self.unlink(e.node);
                self.prune(e.node);
            }
        }
        self.sweep();
        self.signal_heads();
        #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
        if let Some((a, bits)) = sortant {
            liaison_ethernet::avis::mort(self, a, bits);
        }
    }
}

// Construction atomique par le lanceur avant de rendre les acteurs exécutables.
// En cas de refus, aucune racine ni capacité partielle ne subsiste.
fn bootstrap(s: &mut Core, owner: Pid, clients: &[(Pid, u32)]) -> Res<u64> {
    if s.ipc.caps(owner).is_some() || clients.iter().any(|&(p, _)| s.ipc.caps(p).is_some()) {
        return Err(BAD_ARGUMENT);
    }
    let key = s.ipc.create(owner)?;
    for (i, &(p, rights)) in clients.iter().enumerate() {
        if p == owner || clients[..i].iter().any(|&(other, _)| other == p) {
            let root = s.ipc.lookup(owner, key, 0)?;
            s.ipc.close(root);
            return Err(BAD_ARGUMENT);
        }
        match s.ipc.derive(owner, key, p, rights.into()) {
            Ok(h) => s.ipc.locals.get_mut(p.slot).bootstrap = h,
            Err(e) => {
                let root = s.ipc.lookup(owner, key, 0)?;
                s.ipc.close(root);
                return Err(e);
            }
        }
    }
    s.ipc.locals.get_mut(owner.slot).bootstrap = key;
    Ok(key)
}

pub(super) fn call(id: u64, args: [u64; 3]) -> Res<u64> {
    traffic::invoke(id, args)
}

pub(super) fn undo_unpublished(child: Child) {
    let pid = child.0;
    core::mem::forget(child);
    let (stack, space, instance) = with(|s| {
        cache::retired(s, pid);
        tmp::retired(s, pid, None);
        let index = s
            .slots
            .iter()
            .position(|t| t.as_ref().is_some_and(|t| t.owner == Some(pid)))
            .unwrap();
        for _ in 0..s.ready.len {
            let k = s.ready.pop().unwrap();
            if k != index {
                s.ready.push(k);
            }
        }
        let t = s.slots[index].take().unwrap();
        assert_eq!(t.state, State::Ready);
        let mut p = s.processes.slots[pid.slot].take().unwrap();
        if p.principal {
            assert!(s.processes.instances.stop(p.instance));
        }
        s.processes.instances.exited(p.instance);
        (t.stack, p.space.take().unwrap(), p.instance)
    });
    stack.release();
    heap::with_pages(|m| {
        space.release(m);
        Ok(())
    })
    .unwrap();
    release_instance(instance);
}

pub(super) fn launch_error(e: Error) -> u64 {
    match e {
        Error::Full => LIMIT,
        Error::Memory(crate::memory::Error::Exhausted) => NO_MEMORY,
        Error::Memory(_) => BAD_ARGUMENT,
        _ => panic!("lanceur IPC : {e:?}"),
    }
}

pub(super) fn launch<const N: usize>(members: [(&'static [u8], u32); N]) -> Res<[Child; N]> {
    assert!(N > 0 && N <= 32 && members[0].1 == ALL);
    let _irq = Guard::new();
    let mut group: [Option<Child>; N] = core::array::from_fn(|_| None);
    let attempt = (|| {
        for (c, &(image, _)) in group.iter_mut().zip(&members) {
            *c = Some(create_image(image, &[], None, None).map_err(launch_error)?);
        }
        let owner = group[0].as_ref().unwrap().0;
        let mut grants = [(owner, 0); N];
        let mut count = 0;
        for i in 1..N {
            if members[i].1 != 0 {
                grants[count] = (group[i].as_ref().unwrap().0, members[i].1);
                count += 1;
            }
        }
        with(|s| {
            let r = bootstrap(s, owner, &grants[..count]);
            s.ipc.empty_locals();
            s.ipc.collect();
            r
        })?;
        Ok(())
    })();
    if let Err(e) = attempt {
        for c in group.into_iter().flatten() {
            undo_unpublished(c);
        }
        return Err(e);
    }
    Ok(group.map(Option::unwrap))
}

/// Le lanceur conserve les deux racines créées par le noyau. L'admission est
/// séquentielle et limitée au même binaire client immuable pour cette version.
pub(super) struct Service {
    pub process: Child,
    requests: u64,
    replies: u64,
    previous: Pid,
    client_image: &'static [u8],
}

fn configure_session(s: &Core, pid: Pid, replies: u64, rounds: u64) {
    let space = s.processes.get(pid).space.as_ref().unwrap();
    heap::with_pages(|m| {
        space.write_data(m, 0, replies);
        space.write_data(m, 1, rounds);
        Ok(())
    })
    .unwrap();
}

impl Service {
    fn admission(&self, s: &Core) -> Res<()> {
        let owner = self.process.0;
        if s.processes.slots[self.previous.slot]
            .as_ref()
            .is_some_and(|p| p.pid == self.previous && p.space.is_some())
        {
            return Err(LIMIT);
        }
        let input = s.ipc.lookup(owner, self.requests, MANAGE)?.endpoint;
        let output = s.ipc.lookup(owner, self.replies, MANAGE)?.endpoint;
        // Aucun dépôt du client précédent ne doit franchir l'admission.
        // Le serveur doit déjà attendre la prochaine demande, sans réponse en vol.
        for id in [input, output] {
            let ep = s.ipc.ends.get(id.slot());
            if ep.len != 0 || ep.bits != 0 {
                return Err(WOULD_BLOCK);
            }
        }
        let listening = s.ipc.waits.ids().any(|i| {
            let w = s.ipc.waits.get(i);
            w.pid == owner
                && w.ep == input
                && w.done.is_none()
                && matches!(w.op, Operation::Receive { .. })
        });
        if listening { Ok(()) } else { Err(WOULD_BLOCK) }
    }

    pub(super) fn listening(&self) -> bool {
        with(|s| self.admission(s).is_ok())
    }

    pub(super) fn next_client(&mut self, rounds: u64) -> Res<Child> {
        let _irq = Guard::new();
        let owner = self.process.0;
        with(|s| self.admission(s))?;
        let child = create_image(self.client_image, &[], None, None).map_err(launch_error)?;
        let peer = child.0;
        let result = with(|s| {
            let writer = s.ipc.derive(owner, self.requests, peer, SEND.into())?;
            let reader = s.ipc.derive(owner, self.replies, peer, RECEIVE.into())?;
            s.ipc.locals.get_mut(peer.slot).bootstrap = writer;
            configure_session(s, peer, reader, rounds);
            Ok(())
        });
        if let Err(status) = result {
            retire_unpublished(child);
            return Err(status);
        }
        self.previous = peer;
        Ok(child)
    }

    pub(super) fn shutdown(&self) {
        with(|s| {
            for key in [self.requests, self.replies] {
                if let Ok(n) = s.ipc.lookup(self.process.0, key, MANAGE) {
                    s.ipc.close(n);
                }
            }
            s.flush_ipc();
            s.ipc.collect();
        });
    }
}

// Une seule racine SEND dans la table neuve. La désignation d'amorçage
// disparaît avec cette racine, sans page IPC ou canal de commande en plus.
#[cfg(feature = "nvme-titulaire-lab")]
pub(super) fn canal_titulaire(pid: Pid) -> Res<u64> {
    with(|s| {
        if s.ipc.caps(pid).is_some() {
            return Err(BAD_ARGUMENT);
        }
        let cle = s.ipc.lab_sender(pid)?;
        s.ipc.locals.get_mut(pid.slot).bootstrap = cle;
        Ok(cle)
    })
}

pub(super) fn retire_unpublished(child: Child) {
    with(|s| {
        #[cfg(feature="novaauth-sessions-lab")]
        session_relay::drain_files(s,child.0);
        s.ipc.death(child.0, ticks());
        s.ipc.collect();
    });
    undo_unpublished(child);
}

pub(super) fn launch_session(
    service: &'static [u8],
    client: &'static [u8],
    rounds: u64,
) -> Res<(Service, Child)> {
    let _irq = Guard::new();
    let [server, reader] = launch([(service, ALL), (client, SEND)])?;
    let (owner, peer) = (server.0, reader.0);
    let result = with(|s| {
        let root = s.ipc.create(owner)?;
        let handle = s.ipc.derive(owner, root, peer, RECEIVE.into())?;
        configure_session(s, owner, root, 0);
        configure_session(s, peer, handle, rounds);
        Ok((s.ipc.caps(owner).unwrap().bootstrap, root))
    });
    match result {
        Ok((requests, replies)) => Ok((
            Service {
                process: server,
                requests,
                replies,
                previous: peer,
                client_image: client,
            },
            reader,
        )),
        Err(status) => {
            retire_unpublished(server);
            retire_unpublished(reader);
            Err(status)
        }
    }
}

pub(super) fn begin_measure(client: Pid, service: Pid) {
    with(|s| s.ipc.metrics.start_session(client.number, service.number));
}
pub(super) fn end_measure(hz: u64) {
    with(|s| s.ipc.metrics.report(hz));
}

/// Deux sessions privées : NovaFS ↔ service bloc ↔ pilote. Une image n'obtient
/// que les deux sens IPC de son voisin. Le droit matériel est lié au seul pilote.
pub(super) fn launch_block<const N: usize>(
    images: [(&'static [u8], u32); N],
    key: u64,
    mode: u64,
) -> Res<[Child; N]> {
    launch_block_identifie(images, key, mode, None)
}

pub(super) fn launch_block_identifie<const N: usize>(
    images: [(&'static [u8], u32); N],
    key: u64,
    mode: u64,
    volume: Option<[u8; 16]>,
) -> Res<[Child; N]> {
    assert!(matches!(N, 3..=5));
    let private = crate::hardware::block::private_frames().map_err(|_| DENIED)?;
    let _guard = Guard::new();
    publish_block_group(images, key, mode, volume, &private)
}

// Le propriétaire tient la garde de publication de l’ensemble. Le relevé des
// cadres DMA a déjà libéré le mutex du périphérique avant cette garde.
pub(super) fn publish_block_group<const N: usize>(
    images: [(&'static [u8], u32); N],
    key: u64,
    profile: u64,
    volume: Option<[u8; 16]>,
    private: &[u64; 24],
) -> Res<[Child; N]> {
    let mode = storage::cli_mode(profile);
    let group = launch(images)?;
    let (server, consumer, device) = (group[0].0, group[1].0, group[2].0);
    let configured = with(|s| {
        for pid in [device, server, consumer] {
            let space = s.processes.get(pid).space.as_ref().unwrap();
            if !heap::with_pages(|m| Ok(space.audit_driver(m, private))).unwrap() {
                return Err(DENIED);
            }
        }
        let reply = s.ipc.create(server)?;
        let read_reply = s.ipc.derive(server, reply, consumer, RECEIVE.into())?;
        let input = s.ipc.create(device)?;
        let request = s.ipc.derive(device, input, server, SEND.into())?;
        let output = s.ipc.create(device)?;
        let response = s.ipc.derive(device, output, server, RECEIVE.into())?;
        s.ipc.locals.get_mut(device.slot).bootstrap = input;
        for (pid, words) in [
            (server, [reply, mode, request, response]),
            (device, [output, mode, key, 0]),
            (
                consumer,
                [read_reply, if matches!(profile, 75..=89) { mode } else { profile }, if N == 3 { key } else { 0 }, 0],
            ),
        ] {
            let space = s.processes.get(pid).space.as_ref().unwrap();
            heap::with_pages(|m| {
                for (i, v) in words.into_iter().enumerate() {
                    space.write_data(m, i, v)
                }
                Ok(())
            })
            .unwrap();
        }
        // Le transport accéléré appartient exclusivement à la paire moteur/pilote.
        if matches!(mode, 41 | 42) {
            let root = s.ipc.create(device)?;
            let peer = s
                .ipc
                .derive(device, root, consumer, (SEND | RECEIVE).into())?;
            s.ipc.bind_lane(device, root, consumer, peer)?;
            for (pid, cap) in [(device, root), (consumer, peer)] {
                let space = s.processes.get(pid).space.as_ref().unwrap();
                heap::with_pages(|m| {
                    space.write_data(m, 10, cap);
                    Ok(())
                })
                .unwrap();
            }
        }
        if let Some(guid) = volume {
            let space = s.processes.get(consumer).space.as_ref().unwrap();
            heap::with_pages(|m| {
                for (i, chunk) in guid.chunks_exact(8).enumerate() {
                    space.write_data(m, 2 + i, u64::from_le_bytes(chunk.try_into().unwrap()));
                }
                Ok(())
            })
            .unwrap();
        }
        let t3_fixture = cfg!(feature = "novafs-transactions-t3-probe") && mode == 41 && N == 6;
        let dual = N == 5 || t3_fixture;
        let client_end = if t3_fixture { 5 } else { N };
        for (i, member) in group[3..client_end].iter().enumerate() {
            let control = member.0;
            let a = s.ipc.create(consumer)?;
            let b = s.ipc.create(consumer)?;
            let shell = matches!(mode, 41 | 42) && !(t3_fixture && i == 1);
            let rights = if shell { SEND | GRANT } else { SEND };
            let tx = s.ipc.derive(consumer, a, control, rights.into())?;
            if shell {
                use crate::terminal::*;
                s.processes.instances.admit_shell(s.processes.get(control).instance);
                s.processes.get_mut(control).legacy_p8_launcher = matches!(profile, 73 | 74);
                let trace = if mode == 42 { QUALIFY } else { 0 };
                s.processes.get_mut(control).terminal =
                    INPUT | OUTPUT | ERROR | EDIT | LAUNCH | OBSERVE_SESSION | trace;
            }
            let rx = s.ipc.derive(consumer, b, control, RECEIVE.into())?;
            if shell {
                bind_grants(s, control, [tx, rx])?;
                s.ipc.bind_lane(consumer, b, control, rx)?;
            }
            s.ipc.locals.get_mut(control.slot).bootstrap = tx;
            configure_session(s, control, rx, mode);
            let space = s.processes.get(consumer).space.as_ref().unwrap();
            let app = s.processes.get(control).space.as_ref().unwrap();
            // L'endpoint témoin appartient au client. Sa mort révoque la vue
            // RECEIVE du service sans toucher au canal de l'autre session.
            // Child of the shell launch grant. Process retirement revokes descendants
            // before closing that grant. NovaFS already owns this same endpoint.
            let supervised_shell = cfg!(feature = "novafs-transactions-t3") && shell && i == 0;
            let life = if supervised_shell {
                s.ipc.derive(control, tx, consumer, SEND.into())?
            } else if dual {
                let token = s.ipc.create(control)?;
                s.ipc.derive(control, token, consumer, RECEIVE.into())?
            } else {
                0
            };
            heap::with_pages(|m| {
                app.write_data(m, 2, i as u64);
                space.write_data(m, 8 + i, life);
                space.write_data(m, 4 + 2 * i, a);
                space.write_data(m, 5 + 2 * i, b);
                Ok(())
            })
            .unwrap();
        }
        #[cfg(feature = "novafs-transactions-t3-probe")]
        if t3_fixture && cfg!(feature = "novafs-transactions-t3-death") {
            let service = s.processes.get(consumer).space.as_ref().unwrap();
            heap::with_pages(|m| {
                service.write_data(m, 19, 0x54335055);
                Ok(())
            })
            .unwrap();
        }
        #[cfg(feature = "novafs-transactions-t3-probe")]
        if t3_fixture {
            t3_fixture::signals(s, group[3].0, group[4].0, group[5].0)?;
        }
        if N == 5 {
            // Canal du banc pour observer les deux CWD au même instant.
            let test = group[3].0;
            let peer = group[4].0;
            let token = s.ipc.create(test)?;
            let limited = s.ipc.derive(test, token, peer, (SEND | RECEIVE).into())?;
            for (pid, cap) in [(test, token), (peer, limited)] {
                let space = s.processes.get(pid).space.as_ref().unwrap();
                heap::with_pages(|m| {
                    space.write_data(m, 3, cap);
                    Ok(())
                })
                .unwrap();
            }
        }
        if matches!(mode, 36 | 42) {
            s.ipc
                .metrics
                .start_session(consumer.number, group[3].0.number);
        }
        if matches!(mode, 6 | 25) {
            s.ipc.metrics.start_session(consumer.number, server.number)
        }
        // Le vecteur VT-d et les registres IRR/ISR du LAPIC appartiennent au BSP.
        // Le pilote détient seul le portail. Les autres processus restent mobiles.
        let pilote = s
            .slots
            .iter_mut()
            .flatten()
            .find(|t| t.owner == Some(device))
            .unwrap();
        pilote.cpu_mask = 1;
        if matches!(profile, 41 | 42 | 75..=89) {
            tmp::install(s, consumer, group[3].0)?;
        }
        if !crate::hardware::block::attach(device.number, key) {
            return Err(DENIED);
        }
        Ok(())
    });
    if let Err(e) = configured {
        for c in group {
            retire_unpublished(c)
        }
        return Err(e);
    }
    Ok(group)
}

pub(super) fn close_block_channels(roles: &[Pid]) {
    with(|s| {
        for i in s.ipc.ends.ids() {
            let ep = *s.ipc.ends.get(i);
            if roles.iter().any(|p| p.number == ep.owner) {
                // Passer par close : il invalide également les attentes avant
                // leur réveil. destroy seul retirerait l'endpoint sous un dormeur.
                let root = s.ipc.node(ep.root).expect("racine de canal vivant");
                s.ipc.close(root)
            }
        }
        s.flush_ipc();
        s.ipc.collect();
    });
}
