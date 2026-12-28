//! Les TCB désignent le processus par PID. Le processus possède les pages,
//! le parent ne conserve qu’un identifiant de génération et récupère le statut.
use super::*;
use crate::{
    heap,
    memory::user::{self, UserSpace},
};

mod abi_probe;
mod demo;
mod instances;
mod supervision;
pub(crate) mod tmp;
mod cache;
#[path = "../../../abi/service_caps.rs"]
mod service_caps;
use crate::instance_abi as iw;
use instances::{Instance, Registry};
#[cfg(feature = "materiel-lab")]
mod edu;
#[cfg(pile_usb)]
pub(crate) mod pilote_usb;
#[cfg(pile_usb)]
pub(crate) mod accueil;
#[cfg(pile_usb)]
pub(crate) mod session_pc;
#[cfg(pile_usb)]
pub(crate) mod comptes;
#[cfg(pile_usb)]
pub(crate) mod taches;
#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
pub(crate) mod nvme;
pub(super) mod threads;
#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
pub(crate) mod vtd;
#[cfg(feature = "materiel-lab")]
pub(crate) use edu::{lab_irq_notice, run as edu_lab, stop_if_requested};
pub(crate) mod ipc;
pub(crate) mod storage;
pub(super) use abi_probe::idle_sample;
pub(crate) use abi_probe::test as abi_test;
#[cfg(any(all(target_arch="aarch64",feature="net-arm-lab"),all(target_arch="x86_64",feature="net-q35-lab",feature="net-ethernet-lab")))]
pub(crate) mod net_preparation;
pub(crate) mod syscall;
pub(super) use demo::before_reap_probe;
pub(crate) use demo::{boot_demo, test};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Pid {
    slot: usize,
    number: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fault {
    pub trap: &'static str,
    pub access: &'static str,
    pub cause: &'static str,
    pub address: u64,
    pub syndrome: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Exit(u64),
    Fault(Fault),
}

struct Process {
    pid: Pid,
    space: Option<UserSpace>,
    threads: usize,
    application_threads: bool,
    instance: Instance,
    principal: bool,
    stop_offered: bool,
    service_owner: Option<Pid>,
    service_forced: bool,
    service_id: u64,
    service_caps: u64,
    launch_grants: ipc::LaunchGrants,
    tmp_cap: u64,
    legacy_p8_launcher: bool,
    watch: supervision::Watch,
    worker_image: Option<&'static [u8]>,
    wait_buffer: WaitBuffer,
    join_rights: Vec<threads::JoinRight>,
    observed: bool,
    wait_right: Option<WaitRight>,
    pipe_reader_wait: Option<WaitRight>,
    pending_reader: Option<ipc::PendingReader>,
    reader_receipt: Option<ipc::ReaderReceipt>,
    exec: Vec<ipc::exec::Ticket>,
    debug_messages: u8,
    terminal: u8,
    /// Tâche planifiée d'un PC, ou programme lancé par elle.
    #[cfg(pile_usb)]
    tache: bool,
    exit_counter: u64,
    // None pendant la vie du processus. Le statut reste disponible après collecte.
    outcome: Option<Outcome>,
    preemptions: u64,
    preempted_on: u64,
    /// Restriction posée par SYSCALL_FILTER : appels ABI v1 encore permis
    /// (bit n = sélecteur 0x1_0000 + n). None tant qu'aucune n'est posée.
    filtre: Option<u128>,
}
pub(super) struct Table {
    slots: [Option<Process>; MAX],
    serial: u64,
    instances: Registry<MAX>,
    temporary: tmp::Broker,
    cache: cache::Broker,
    manager: Option<ipc::service::Session>,
    pub(super) syscall_switches: u64,
    blocked_waits: u64,
    #[cfg(feature = "materiel-lab")]
    edu: Option<edu::Lease>,
}
impl Table {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { None }; MAX],
            serial: 0,
            instances: Registry::new(),
            temporary: tmp::Broker::new(),
            cache: cache::Broker::new(),
            manager: None,
            syscall_switches: 0,
            blocked_waits: 0,
            #[cfg(feature = "materiel-lab")]
            edu: None,
        }
    }
    fn get(&self, pid: Pid) -> &Process {
        let p = self.slots[pid.slot].as_ref().expect("PID absent");
        assert_eq!(p.pid, pid);
        p
    }
    fn get_mut(&mut self, pid: Pid) -> &mut Process {
        let p = self.slots[pid.slot].as_mut().expect("PID absent");
        assert_eq!(p.pid, pid);
        p
    }
    fn release_observer(&mut self, pid: Pid) {
        let p = self.get_mut(pid);
        p.observed = false;
        if p.space.is_none() {
            self.slots[pid.slot] = None;
        }
    }
    pub(super) fn space(&self, pid: Pid) -> SpaceId {
        self.get(pid).space.as_ref().unwrap().id()
    }
    pub(super) fn preempted(&mut self, pid: Pid) {
        let p = self.get_mut(pid);
        p.preemptions += 1;
        p.preempted_on |= 1 << crate::smp::index();
    }
}
fn enter() {
    let _irq = Guard::new();
    threads::stop_if_dying();
    tmp::before_entry();
    let (top, entry, sp, arg) = with(|s| {
        let t = s.thread(s.current());
        let user = t.user.as_ref().unwrap();
        let sp = if cfg!(target_arch = "x86_64") && user.secondary {
            user.layout.top - 8
        } else {
            user.layout.top
        };
        (t.stack.top, user.entry, sp, user.argument)
    });
    // La garde assure la publication complète du TCB jusqu’au retour matériel.
    _irq.unlock_masked();
    unsafe { context::enter_user(top, entry as usize, sp as usize, arg as usize) }
}

/// Droit noyau de suivre ce fils et de récolter son statut. Le PID numérique
/// sert au diagnostic ; il ne donne pas accès à ce droit depuis un programme.
struct Child(Pid);

/// Une référence forte, typée pour la seule opération WAIT. La clé locale ne
/// permet jamais de retrouver un objet par un PID fourni par l’utilisateur.
#[derive(Clone, Copy)]
struct WaitRight {
    target: Pid,
}
// Un seul PROCESS_WAIT utilisateur par processus (titulaire principal).
// La marque survit au réveil du TCB, jusqu’au contrôle sous la même garde.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitBuffer {
    Idle,
    Pending(u64),
    Invalidated,
}
impl WaitRight {
    fn key(self) -> u64 {
        self.target.number | (1 << 63)
    }
}

fn spawn_image(
    image: &'static [u8],
    data: &[u8],
    private_ro: Option<&[u8]>,
    wait_on: Option<Child>,
) -> Result<Child, Error> {
    prepare_and_publish(image, data, private_ro, wait_on, None)
}

// Le préparateur ne possède encore aucun slot ni droit publié. Le verrou des
// pages est relâché avant l'acquisition de celui de l'ordonnanceur.
fn prepare_and_publish(
    image: &'static [u8],
    data: &[u8],
    private_ro: Option<&[u8]>,
    wait_on: Option<Child>,
    mask: Option<u64>,
) -> Result<Child, Error> {
    let irq = hal::interrupts::Guard::new();
    if !irq.was_enabled() {
        return Err(Error::Critical);
    }
    drop(irq);
    reap();
    let space =
        heap::with_pages(|m| UserSpace::new(m, image, data, private_ro)).map_err(Error::Memory)?;
    let _gate = Guard::new();
    let child = publish_image(space, wait_on, iw::SYSTEM, None)?;
    if let Some(mask) = mask {
        with(|s| {
            s.slots
                .iter_mut()
                .flatten()
                .find(|t| t.owner == Some(child.0))
                .unwrap()
                .cpu_mask = mask
        });
    }
    Ok(child)
}

// Publication d'un groupe IPC : le créateur détient déjà la garde de l'ensemble.
fn create_image(
    image: &'static [u8],
    data: &[u8],
    private_ro: Option<&[u8]>,
    wait_on: Option<Child>,
) -> Result<Child, Error> {
    let space =
        heap::with_pages(|m| UserSpace::new(m, image, data, private_ro)).map_err(Error::Memory)?;
    publish_image(space, wait_on, iw::SYSTEM, None)
}
fn publish_image(
    space: UserSpace,
    wait_on: Option<Child>,
    app: u64,
    member: Option<Instance>,
) -> Result<Child, Error> {
    publish_image_numerote(space, wait_on, app, member, #[cfg(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35"))] None)
}

// Numéro consommé sous le verrou de la table. Ce jeton privé et non copiable
// lie le bail du NIC à la future publication. Son abandon laisse un numéro libre
// de tout processus, sans permettre sa réutilisation.
#[cfg(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35"))]
struct NumeroReserve(u64);
#[cfg(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35"))]
impl NumeroReserve {
    fn reserver() -> Option<Self> {
        with(|s| {
            let n = s.processes.serial.checked_add(1).filter(|n| *n < 1 << 63)?;
            s.processes.serial = n;
            Some(Self(n))
        })
    }
}

fn publish_image_numerote(
    space: UserSpace, wait_on: Option<Child>, app: u64, member: Option<Instance>,
    #[cfg(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35"))] titulaire: Option<NumeroReserve>,
) -> Result<Child, Error> {
    reap();
    let Some((slot, proc_slot)) = with(|s| {
        if member.is_none() && !s.processes.instances.available() {
            return None;
        }
        Some((
            s.slots.iter().position(Option::is_none)?,
            s.processes.slots.iter().position(Option::is_none)?,
        ))
    }) else {
        heap::with_pages(|m| {
            space.release(m);
            Ok(())
        })
        .unwrap();
        return Err(Error::Full);
    };
    let root = space.id();
    // Le masque IRQ reste en place de la réservation des slots à la publication
    // du couple PID/TCB. Le nouveau thread ne peut observer une racine par défaut.
    let cpus = crate::smp::ONLINE.load(Ordering::Acquire);
    // Le courtier 82574 purge l'IRR/ISR sur le CPU destinataire de son MSI.
    #[cfg(all(target_arch="x86_64",feature="vtd-natif-q35"))]
    let cpus = if titulaire.is_some() && crate::boot::scenario().starts_with(b"vtd-natif-") { 1 } else { cpus };
    if let Err(e) = create(
        slot,
        enter,
        Priority::Normal,
        cpus,
    ) {
        heap::with_pages(|m| {
            space.release(m);
            Ok(())
        })
        .unwrap();
        return Err(e);
    }
    let wait_right = wait_on.map(|child| {
        let right = WaitRight { target: child.0 };
        core::mem::forget(child); // Transfert de l’unique droit, repris par wait ou detach.
        right
    });
    Ok(with(|s| {
        #[cfg(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35"))]
        let reserve = titulaire.map(|n| n.0);
        #[cfg(not(any(all(feature="gestionnaire-4f", feature="net-q35-duo"),feature="vtd-natif-q35")))]
        let reserve: Option<u64> = None;
        let number = reserve.unwrap_or_else(|| {
            s.processes.serial = s.processes.serial.checked_add(1)
                .filter(|n| *n < 1 << 63).expect("PID épuisés");
            s.processes.serial
        });
        let pid = Pid {slot: proc_slot, number};
        let main = threads::Member::new(space.main_thread(), space.entry(), 0, false);
        let instance = match member {
            Some(key) => {
                assert!(s.processes.instances.attach(key));
                key
            }
            None => {
                let key = s.processes.instances.create(app).expect("slot réservé");
                s.processes.instances.activate(key);
                key
            }
        };
        // Le processus lancé hérite du filtre de son créateur ; le noyau lance sans filtre.
        let filtre = s.thread(s.current()).owner
            .and_then(|p| s.processes.slots[p.slot].as_ref().filter(|x| x.pid == p))
            .and_then(|x| x.filtre);
        s.processes.slots[proc_slot] = Some(Process {
            filtre,
            instance,
            principal: member.is_none(),
            stop_offered: false,
            service_owner: None,
            service_forced: false,
            service_id: 0,
            service_caps: 0,
            launch_grants: ipc::LaunchGrants::default(),
            tmp_cap: 0,
            legacy_p8_launcher: false,
            watch: supervision::Watch::None,
            worker_image: None,
            pid,
            space: Some(space),
            threads: 1,
            application_threads: false,
            wait_buffer: WaitBuffer::Idle,
            join_rights: Vec::new(),
            observed: true,
            wait_right,
            pipe_reader_wait: None,
            pending_reader: None,
            reader_receipt: None,
            exec: Vec::new(),
            debug_messages: 0,
            terminal: 0,
            #[cfg(pile_usb)]
            tache: false,
            exit_counter: 0,
            outcome: None,
            preemptions: 0,
            preempted_on: 0,
        });
        s.thread_mut(slot).owner = Some(pid);
        s.thread_mut(slot).user = Some(main);
        s.thread_mut(slot).space = root;
        Child(pid)
    }))
}

/// Appelé exclusivement depuis une exception synchrone dont le cadre matériel
/// atteste le mode utilisateur. La pile privée du noyau est active, IRQ masquées.
pub(crate) fn finish(result: Outcome, pc: u64, level: &'static str) -> ! {
    let _gate = Guard::new();
    threads::stop_if_dying();
    let entered = hal::timer::counter();
    let (pid, trace_exit) = with(|s| {
        let pid = s
            .thread(s.current())
            .owner
            .expect("exception hors processus");
        let p = s.processes.get(pid);
        let trace = !ipc::service::uses_private_journal(s, p.instance)
            && (p.watch == supervision::Watch::None && p.terminal == 0
                || p.terminal & crate::terminal::QUALIFY != 0
                || matches!(result, Outcome::Fault(_)));
        stop_process(s, pid, result, entered);
        (pid, trace)
    });
    if trace_exit && !ipc::quiet() {
        match result {
            Outcome::Exit(code) => hal::log(format_args!(
                "PROC pid={} niveau={level} pc={pc:#x} sortie={code}",
                pid.number
            )),
            Outcome::Fault(f) => hal::log(format_args!(
                "PROC pid={} niveau={level} pc={pc:#x} faute={} adresse={:#x} acces={} cause={} syndrome={:#x}",
                pid.number, f.trap, f.address, f.access, f.cause, f.syndrome
            )),
        }
    }
    dispatch(Reason::Exit);
    unreachable!("processus terminé repris")
}

// Seuls les processus d’une même incarnation sont concernés. La garde empêche
// toute admission entre l’arrêt du principal et le retrait des droits.
fn stop_process(s: &mut Core, pid: Pid, result: Outcome, entered: u64) {
    #[cfg(all(target_arch="x86_64",feature="vtd-natif-q35"))]
    crate::hardware::physical_dma::deces_ethernet(pid.number);
    let p = s.processes.get(pid);
    let key = p.instance;
    if p.principal {
        assert!(s.processes.instances.stop(key));
        for slot in 0..MAX {
            let Some(worker) = s.processes.slots[slot].as_ref() else {
                continue;
            };
            if worker.instance == key && !worker.principal && worker.outcome.is_none() {
                retire_member(s, worker.pid, Outcome::Exit(125), entered);
            }
        }
    }
    retire_member(s, pid, result, entered);
}

fn retire_member(s: &mut Core, pid: Pid, result: Outcome, entered: u64) {
    // Un parent mourant ne peut plus publier le lecteur de sa transaction.
    if let Some(pending) = s.processes.get_mut(pid).pending_reader.take() {
        pending.abort(s);
    }
    ipc::exec::retired(s, pid);
    crate::hardware::block::died(pid.number);
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    vtd::died(pid);
    #[cfg(feature = "materiel-lab")]
    edu::died(s, pid);
    ipc::service::retired(s, pid, entered);
    cache::retired(s, pid);
    tmp::retired(s, pid, Some(result));
    ipc::withdraw_grants(s, pid);
    s.ipc.death(pid, ticks());
    s.flush_ipc();
    s.ipc.collect();
    let p = s.processes.get_mut(pid);
    assert!(p.outcome.replace(result).is_none());
    p.join_rights = Vec::new();
    p.exit_counter = entered;
    s.processes.instances.exited(s.processes.get(pid).instance);
    threads::wake_dying(s, pid);
    let watch = s.processes.get(pid).watch;
    if watch != supervision::Watch::None {
        s.signal(Wait::Policy(pid));
    }
    // Une faute du gestionnaire ferme sa famille encore active.
    if let supervision::Watch::Bound(key) = watch {
        if let Some(principal) = s
            .processes
            .slots
            .iter()
            .flatten()
            .find(|p| p.principal && p.instance == key && p.outcome.is_none())
            .map(|p| p.pid)
        {
            stop_process(s, principal, Outcome::Exit(125), entered);
        }
    }
}

pub(super) fn detach(pid: Pid) {
    let last = with(|s| {
        let p = s.processes.get_mut(pid);
        p.threads = p.threads.checked_sub(1).expect("compte threads");
        if p.threads == 0 {
            assert!(p.outcome.is_some());
            let space = p.space.take().expect("dernier espace");
            let instance = p.instance;
            let orphan = !p.observed;
            let unused = [p.wait_right.take(), p.pipe_reader_wait.take()];
            if orphan {
                s.processes.slots[pid.slot] = None;
            }
            for right in unused.into_iter().flatten() {
                s.processes.release_observer(right.target);
            }
            s.signal(Wait::Process(pid));
            Some((space, instance))
        } else {
            None
        }
    });
    if let Some((space, instance)) = last {
        heap::with_pages(|m| {
            space.release(m);
            Ok(())
        })
        .unwrap();
        release_instance(instance);
    }
}

fn release_instance(instance: Instance) {
    with(|s| {
        s.processes.instances.released(instance);
        if s.processes.instances.destroyed(instance) {
            supervision::released(s, instance);
        }
    });
}

impl Child {
    fn try_result(&self) -> Option<Outcome> {
        reap();
        with(|s| {
            let p = s.processes.get(self.0);
            if p.space.is_none() { p.outcome } else { None }
        })
    }

    fn join(self) -> Outcome {
        loop {
            if let Some(outcome) = self.try_result() {
                // Le superviseur retrouve le reçu par sa référence forte.
                // Ne jamais prendre UNITES dans le retrait sous la garde.
                #[cfg(all(target_os = "none", target_arch = "x86_64"))]
                {
                    let _ = ipc::depot_prive::solder_oem(&self);
                }
                return outcome;
            }
            sleep(1);
        }
    }
}
/// Le gestionnaire reçoit une copie privée en lecture seule. Aucun handle de pilote
/// ni bail DMA ne figure dans sa table au lancement.
pub(crate) fn device_manager(inventory: &[u8]) -> bool {
    let image = include_bytes!(concat!(env!("OUT_DIR"), "/devices.bin"));
    match spawn_image(image, &[], Some(inventory), None) {
        Ok(child) => child.join() == Outcome::Exit(0),
        Err(error) => {
            hal::log(format_args!("MATERIEL gestionnaire indisponible {error:?}"));
            false
        }
    }
}

#[cfg(all(target_arch="x86_64", feature="vtd-natif-q35"))]
mod ethernet_82574;

/// Le processus publié consomme le numéro déjà attribué à sa capacité.
#[cfg(all(target_arch="x86_64", feature="vtd-natif-q35"))]
pub(crate) fn executer_pilote_vtd(
    installer: impl FnOnce(u64)->core::result::Result<u64,&'static str>
) -> core::result::Result<u64,&'static str> {
    let numero=NumeroReserve::reserver().ok_or("numero de processus")?;
    let key=installer(numero.0)?;
    use ipc::liaison_ethernet::avis;
    let source = crate::hardware::physical_dma::source_ethernet(numero.0, key).ok_or("route IRQ 82574")?;
    let mut cfg=[0u8;40];
    cfg[..8].copy_from_slice(b"NVTD8257");
    cfg[8..16].copy_from_slice(&key.to_le_bytes());
    cfg[16..32].copy_from_slice(&crate::boot_id::current().ok_or("epoque")?);
    cfg[32..].copy_from_slice(&u64::from(matches!(crate::boot::scenario(),b"vtd-natif-piloteperdu"|b"vtd-natif-multi-piloteperdu"|b"vtd-natif-multi-attente")).to_le_bytes());
    let espace=heap::with_pages(|m| UserSpace::new(m,include_bytes!(concat!(env!("OUT_DIR"),"/82574-natif.elf")),&cfg,None))
        .map_err(|_|"espace Ring 3")?;
    let groupe = {
        let _g = Guard::new();
        let pilote = publish_image_numerote(espace,None,iw::SYSTEM,None,Some(numero)).map_err(|_| "publication Ring 3")?;
        if with(|s| avis::installer(s, pilote.0, key, source)).is_err() {
            ipc::retire_unpublished(pilote);
            return Err("reception IRQ 82574");
        }
        if crate::hardware::physical_dma::banc_q35::port_ip() {
            match ethernet_82574::connecter(&pilote) {
                Ok(pair) => (pilote, Some(pair)),
                Err(e) => { ipc::retire_unpublished(pilote); return Err(e); }
            }
        } else { (pilote, None) }
    };
    let (child, pair) = groupe;
    if let Some((service, client, shell, serveur)) = pair {
        let rc = avis::rejoindre(client);
        let rs = avis::rejoindre(service);
        if let Some(shell) = shell {
            let resultat = shell.join();
            let role=if crate::hardware::physical_dma::banc_q35::suite_ip() {"application SDK UDP"}else{"nsh"};
            hal::log(format_args!("VTDM {role} {resultat:?}"));
            if resultat != Outcome::Exit(0) { return Err("session applicative"); }
        }
        if let Some(p)=serveur {
            let resultat=p.join();
            hal::log(format_args!("VTDM serveur SDK TCP {resultat:?}"));
            if resultat!=Outcome::Exit(0){return Err("serveur TCP");}
        }
        hal::log(format_args!("VTDM Ethernet v1 client={rc:?} service={rs:?}"));
        if rc != Outcome::Exit(0) || rs != Outcome::Exit(0) {
            let _ = child.join();
            return Err("dialogue du port Ethernet");
        }
    }
    match avis::rejoindre(child) { Outcome::Exit(v)=>Ok(v), Outcome::Fault(_)=>Err("faute Ring 3") }
}

/// Exécute une image utilisateur du profil passif, sans création d'un handle matériel.
#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
pub(crate) fn observer_pci(image: &'static [u8], mots: &[u64]) -> Option<u64> {
    let mut config = [0; 96];
    if mots.len() > config.len()/8 { return None; }
    for (dst, mot) in config.chunks_exact_mut(8).zip(mots) {
        dst.copy_from_slice(&mot.to_le_bytes());
    }
    let child = spawn_image(image, &config, None, None).ok()?;
    match child.join() {
        Outcome::Exit(code) => Some(code),
        Outcome::Fault(_) => None,
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        with(|s| s.processes.release_observer(self.0));
    }
}

pub(crate) const fn metadata_bytes() -> usize {
    size_of::<Table>()
}

fn measure(phase: &str) {
    with(|s| {
        let mut r = crate::memory::Resident::default();
        r.ipc = s.ipc.pages();
        r.tcb_bytes = s.slots.capacity() * size_of::<Option<Thread>>();
        for t in s.slots.iter().flatten() {
            r.stacks += (t.stack.top - t.stack.low) / 4096;
        }
        for p in s.processes.slots.iter().flatten() {
            r.processes += 1;
            r.process_bytes += size_of::<Process>();
            if let Some(space) = &p.space {
                let (data, stack) = space.page_counts();
                if matches!(phase, "cli_repos" | "cli_enfant") {
                    hal::log(format_args!(
                        "CLI mem pid={} privees={} pile={}",
                        p.pid.number, data, stack
                    ));
                }
                r.elf_headers += space.installed_header_frames();
                r.user += data;
                r.user_stacks += stack;
            }
        }
        heap::measure(phase, r);
    });
}

// Les démos de calcul ne font aucun yield. Le contrôleur exige un compteur
// utilisateur en progrès sur chaque PE avant de libérer les processus.
pub(super) fn smp_users() {
    let n = crate::smp::count();
    // Réserver un TCB idle par CPU et celui du coordinateur. Chaque CPU de
    // chaque groupe conserve deux processus concurrents épinglés sur lui.
    let par_groupe = (MAX - n - 1) / 2;
    assert!(par_groupe > 0);
    for base in (0..n).step_by(par_groupe) {
        let largeur = (n - base).min(par_groupe);
        smp_users_group(base, largeur);
    }
}

fn smp_users_group(base: usize, largeur: usize) {
    let mut children = alloc::vec::Vec::new();
    // Deux calculs par CPU imposent une permutation, y compris sur les AP.
    for i in 0..2 * largeur {
        let child = demo::spawn_pinned(base + i % largeur, 27 + i as u64);
        children.push(child);
    }
    let start = ticks();
    loop {
        let ready = with(|s| {
            children.iter().all(|child| {
                let p = s.processes.get(child.0);
                p.preemptions > 0
                    && heap::with_pages(|m| Ok(p.space.as_ref().unwrap().read_data(m, 3))).unwrap()
                        > 0
            })
        });
        if ready {
            break;
        }
        assert!(
            ticks() - start < u64::from(HZ) * 10,
            "processus utilisateur sans progression"
        );
        sleep(1);
    }
    for (i, child) in children.into_iter().enumerate() {
        let cpu = base + i % largeur;
        with(|s| {
            let p = s.processes.get(child.0);
            assert_eq!(p.preempted_on, 1 << cpu);
            let progress = heap::with_pages(|m| {
                let space = p.space.as_ref().unwrap();
                let count = space.read_data(m, 3);
                space.write_data(m, 4, 1);
                Ok(count)
            })
            .unwrap();
            hal::log(format_args!(
                "SMP utilisateur pid={} cpu={} preemptions={} progres={}",
                child.0.number, cpu, p.preemptions, progress
            ));
        });
        assert_eq!(child.join(), Outcome::Exit(27 + i as u64));
    }
}

#[cfg(feature = "user-fpu")]
pub(crate) fn fp_test() -> ! {
    let n = crate::smp::count();
    let image = include_bytes!(concat!(env!("OUT_DIR"), "/fp_probe.bin"));
    for round in 0..2 {
        let mut children = Vec::new();
        for i in 0..2 * n {
            let seed = 17 + (round * 2 * n + i) as u64;
            let mut config = [0u8; 16];
            config[8..].copy_from_slice(&seed.to_le_bytes());
            children
                .push(prepare_and_publish(image, &config, None, None, Some(1 << (i % n))).unwrap());
        }
        for phase in 0..2 {
            let deadline = ticks() + u64::from(HZ) * 5;
            for (i, c) in children.iter().enumerate() {
                let cpu = (i + phase) % n;
                let mut first = None;
                while with(|s| {
                    let p = s.processes.get(c.0);
                    assert!(
                        p.outcome.is_none(),
                        "programme FP terminé tôt {:?}",
                        p.outcome
                    );
                    let base = *first.get_or_insert(p.preemptions);
                    let progress =
                        heap::with_pages(|m| Ok(p.space.as_ref().unwrap().read_data(m, 3)))
                            .unwrap();
                    p.preemptions < base + 2 || p.preempted_on & (1 << cpu) == 0 || progress == 0
                }) {
                    assert!(ticks() < deadline, "préemption FP absente");
                    sleep(1);
                }
            }
            if phase == 0 && n > 1 {
                with(|s| {
                    for (i, c) in children.iter().enumerate() {
                        s.slots
                            .iter_mut()
                            .flatten()
                            .find(|t| t.owner == Some(c.0))
                            .unwrap()
                            .cpu_mask = 1 << ((i + 1) % n);
                    }
                });
            }
        }
        for (i, c) in children.into_iter().enumerate() {
            with(|s| {
                let p = s.processes.get(c.0);
                heap::with_pages(|m| {
                    p.space.as_ref().unwrap().write_data(m, 4, 1);
                    Ok(())
                })
                .unwrap();
            });
            assert_eq!(c.join(), Outcome::Exit(17 + (round * 2 * n + i) as u64));
        }
        hal::log(format_args!(
            "SMP FPU cycle={round} clients={} migrations={} OK",
            2 * n,
            if n > 1 { 2 * n } else { 0 }
        ));
    }
    hal::cpu::halt()
}
