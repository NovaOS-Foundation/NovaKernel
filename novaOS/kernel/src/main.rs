#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

#[path = "../../abi/native.rs"]
mod abi;
#[allow(dead_code)]
#[path = "../../abi/instances.rs"]
mod instance_abi;
mod alea;
mod arch;
mod boot;
mod boot_id;
mod canaris;
#[cfg(feature = "ethernet-oem-amont-ram")]
#[path = "../../tests/efi_cooperation/liaison.rs"]
mod liaison;
#[cfg(feature = "ethernet-oem-amont-ram")]
#[path = "../../tests/vtd_natif/amont_bsp.rs"]
mod amont;
#[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
mod admission_a8;
#[cfg(feature = "ethernet-oem-ferme-ram")]
#[allow(dead_code)]
#[path = "../../boot/preparation-a8/rapport.rs"]
pub(crate) mod rapport;
#[cfg(feature = "ethernet-oem-ferme-ram")]
#[allow(dead_code)]
mod admission_a8 {
    pub(crate) use crate::rapport;
    pub(crate) mod registres_usb {
        pub(crate) fn verifier_pair(
            _: u8, _: Option<&[u32; 14]>, _: (u64, u64), _: impl Fn(usize) -> u32,
        ) -> Result<(), &'static str> {
            Err("USB hors du profil fermé")
        }
    }
}
#[cfg(feature = "ethernet-oem-ferme-ram")]
#[allow(dead_code)]
#[path = "../../tests/vtd_natif/projection_fermee.rs"]
mod projection_fermee;
#[cfg(all(target_arch = "x86_64", feature = "novalogs-usb-ecriture"))]
mod journal_usb;
mod console;
pub mod hal;
mod hardware;
mod heap;
mod input;
#[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
mod live_video;
#[cfg(feature = "etapes-ecran")]
mod etapes;
/// Affichage des étapes du démarrage, propre à chaque profil d'essai.
#[cfg(feature = "etapes-ecran")]
use etapes as pas_a_pas;
#[cfg(all(pose_ecran, not(feature = "etapes-ecran")))]
use live_video as pas_a_pas;
#[cfg(all(target_arch = "x86_64", feature = "live-logs-6c"))]
mod live_logs;
#[cfg(all(target_arch = "x86_64", feature = "live-logs-6c-qemu"))]
mod live_usb;
#[cfg(all(target_arch = "x86_64", feature = "live-smp-6b"))]
mod live_smp;

macro_rules! smp_stage {
    ($stage:ident) => {
        #[cfg(all(target_arch = "x86_64", feature = "live-smp-6b"))]
        crate::live_smp::stage(crate::live_smp::Stage::$stage);
    };
}
pub(crate) use smp_stage;
mod memory;
mod sched;
mod smp;
#[allow(dead_code)]
#[path = "../../abi/terminal.rs"]
mod terminal;
// Entrée et sortie des programmes : l'écran et les claviers d'un PC, sinon le port série.
#[cfg(pile_usb)]
mod terminal_pc;
#[cfg(pile_usb)]
use terminal_pc as terminal_session;
#[cfg(not(pile_usb))]
use arch::serial as terminal_session;

use core::panic::PanicInfo;
use hal::log;
use hardware::framebuffer;

const BANNER: &str = concat!("NovaOS v", env!("CARGO_PKG_VERSION"));

// Le PE de diagnostic retourne avant EBS. Un lancement indépendant de cet
// ELF reste fermé, même avec la bonne sélection et la réponse Keep IOMMU.
// Aucune requête MP, initialisation HAL, découverte PCI ou liaison MAC.
#[cfg(feature = "dynabook-remise")]
#[unsafe(no_mangle)]
pub extern "C" fn nova_start() -> ! {
    let motif = boot::nova_dynabook_refus();
    live_video::debut();
    live_video::refus_dynabook(motif);
    hal::cpu::park_local()
}

// Sûreté : seul symbole d’entrée, désigné par ENTRY dans le script de liaison.
#[cfg(not(feature = "dynabook-remise"))]
#[unsafe(no_mangle)]
pub extern "C" fn nova_start() -> ! {
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    live_video::debut();
    #[cfg(feature = "etapes-ecran")]
    etapes::debut();
    smp::discover();
    smp_stage!(Topology);
    etape_pose("Interruptions du noyau");
    hal::init();
    etape_pose("Protections du processeur");
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    if boot::scenario() != b"smp-test" {
        live_video::refus(3);
        panic!("Profil Live non admis");
    }
    let info = boot::memory().unwrap_or_else(|reason| {
        #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
        live_video::refus(1);
        panic!("{reason}");
    });
    // Protections obligatoires : refus de démarrer sans SMEP/SMAP/NX ou PAN, et sans KASLR.
    // x86 : avant la mémoire, qui dépend de la décision KPTI (RDCL_NO) et dont le
    // port série est déjà disponible. AArch64 : le PL011 n'est projeté que par
    // Memory::init ; le refus suit donc immédiatement, avant tout code EL0.
    #[cfg(target_arch = "x86_64")]
    arch::context::exiger_protections();
    boot::exiger_kaslr(&info);
    alea::init(&info);
    canaris::graine();
    #[cfg(target_arch = "aarch64")]
    arch::cfi::preparer();
    etape_pose("Memoire du noyau");
    // Sûreté : unique appel au point d’entrée Limine, sans AP ni allocateur antérieur.
    let mut memory = unsafe { memory::Memory::init(info) }
        .unwrap_or_else(|error| {
            #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
            live_video::refus(2);
            #[cfg(all(target_arch = "x86_64", feature = "live-smp-6b"))]
            live_video::detail_memoire(&error);
            panic!("Initialisation mémoire : {error:?}");
        });
    #[cfg(target_arch = "aarch64")]
    arch::context::exiger_protections();
    log(format_args!("Protections : {} ; alea sources={}", arch::PROTECTIONS, alea::sources()));
    arch::journal_speculation();
    heap::graine();
    // v0.25.2 : IDT, décisions de spéculation et secret du tas scellées en lecture seule.
    let scellees = memory
        .sceller_ro_after_init()
        .unwrap_or_else(|error| panic!("ro_after_init : {error:?}"));
    log(format_args!("ro_after_init : {scellees} pages scellees en lecture seule (image et alias)"));
    log(format_args!("{BANNER}"));
    let scenario = boot::scenario();
    #[cfg(feature = "net-q35-duo")]
    if !sched::process::net_preparation::port_v1::admettre(scenario) {
        log(format_args!("ETH3 Q35 double : scénario hors profil"));
        hal::cpu::halt()
    }
    if scenario == b"mem-canari" {
        log(format_args!("SONDE canari : debordement volontaire d'un tampon de pile"));
        canaris::sonde();
        panic!("Canari de pile non détecté");
    }
    if scenario.starts_with(b"mem-") {
        memory
            .test(scenario)
            .unwrap_or_else(|error| panic!("Autotest mémoire : {error:?}"));
    }
    if matches!(scenario, b"abi-test" | b"ipc-test") {
        memory.report("init", memory::Resident::default());
    }
    let kernel_space = memory.space_id();
    #[cfg(all(target_arch = "x86_64", feature = "live-logs-6c"))]
    live_logs::event(live_logs::PAGES_LIBRES, [memory.free_pages(), 0, 0, 0]);
    etape_pose("Tas du noyau");
    heap::install(memory);
    // Avant l'ordonnanceur : aucune interruption n'a encore été servie.
    #[cfg(all(target_arch = "x86_64", feature = "garde-dma-pmr"))]
    hardware::garde_dma::demarrer();
    // v0.25.1 : DMA hérité du firmware coupé avant AP, processus et réemploi.
    #[cfg(all(dma_ferme, not(garde_permanente)))]
    hardware::dma_ferme::fermer(&[], false);
    // Les mêmes coupures, puis VT-d en refus par défaut pour toutes les cartes.
    #[cfg(garde_permanente)]
    hardware::garde_dma::permanente::demarrer();
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    live_video::jalon(live_video::MEMOIRE);
    #[cfg(all(target_arch = "x86_64", feature = "live-logs-6c-qemu"))]
    #[cfg(not(feature = "novalogs-diagnostic-q35"))]
    live_usb::initialiser();
    if scenario.starts_with(b"heap-") {
        heap::test(scenario);
    }
    // v0.25.2 : CFI matériel armé ici, dans une fonction qui ne retourne pas.
    arch::cfi::activer();
    #[cfg(target_arch = "aarch64")]
    {
        let (pac, bti) = arch::cfi::etat();
        log(format_args!("CFI : PAC={pac} BTI={bti} canaris=actifs"));
    }
    #[cfg(target_arch = "x86_64")]
    log(format_args!("CFI : IBT={} canaris=actifs", arch::cfi::etat()));
    sched::start(main_thread, kernel_space)
}

/// Repère à l'écran du diagnostic, avant l'opération nommée.
fn etape_pose(_quoi: &'static str) {
    #[cfg(pose_ecran)]
    {
        hardware::garde_dma::permanente::refus::pendant(|| pas_a_pas::pose(false, format_args!("{_quoi}")));
        hardware::garde_dma::permanente::refus::veiller(Some(_quoi));
    }
}

fn main_thread() {
    #[cfg(all(target_arch = "x86_64", feature = "retrait-efi-ram"))]
    if cfg!(feature = "retrait-efi-ram") {
        assert!(boot::maintien_demande(), "réponse Keep IOMMU absente");
        retrait_efi::executer();
    }
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    live_video::jalon(live_video::ORDONNANCEUR);
    smp_stage!(Bsp);
    boot_id::init();
    #[cfg(garde_permanente)]
    hardware::block::reserver_domaine();
    #[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
    hardware::i219::demarrer();
    #[cfg(feature = "ethernet-oem-amont-ram")]
    let passage = amont::initialiser(boot::scenario()).expect("entrée de laboratoire amont");
    // Le diagnostic capture les tables tant que le chargeur les possède, sur le BSP seul.
    #[cfg(all(target_arch = "x86_64", feature = "net-q35-lab"))]
    if matches!(boot::scenario(), b"net-q35-relais" | b"net-q35-retrait") || (cfg!(feature="net-ethernet-lab") && boot::scenario()==b"net-q35-ethernet") {
        let resultat = hardware::net_q35::executer(boot::scenario() != b"net-q35-relais");
        log(format_args!("NET Q35 etat={resultat:?} bail=false"));
        hal::cpu::halt()
    }
    let inventory = match boot::scenario() {
        b"materiel-inventaire" => Some(hardware::discovery::capture(false)),
        b"materiel-inventaire-qemu" => Some(hardware::discovery::capture(true)),
        _ => None,
    };
    #[cfg(feature = "materiel-lab")]
    let lab = (boot::scenario() == b"materiel-pilote-qemu").then(hardware::discovery::lab_edu);
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    let dma = hardware::discovery::VtdProfile::selected()
        .map(|profile| (profile, hardware::discovery::vtd_edu(profile)));
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    if matches!(dma, Some((_, None))) {
        log(format_args!(
            "VTD reprise refusee avant restitution firmware"
        ));
        log(format_args!("VTD bilan ok=false"));
        hal::cpu::halt()
    }
    #[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
    let nvme = sched::process::nvme::mode(boot::scenario()).map(|mode| {
        let Some(admission) = hardware::nvme_domain::discover() else {
            log(format_args!("NVME admission refusee avant restitution firmware"));
            hal::cpu::halt()
        };
        (mode, admission)
    });
    #[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
    let admission = (boot::scenario() == b"smp-test").then(admission_a8::capturer);
    #[cfg(all(target_arch = "x86_64", feature = "collecte-pci"))]
    let collecte = (boot::qr_brut(), (!boot::sans_collecte()).then(|| boot::collecte_pci().ok_or("remise de collecte absente")));
    #[cfg(all(target_arch="x86_64",feature="vtd-natif-q35"))]
    let remise_vtd=boot::scenario().starts_with(b"vtd-natif-").then(hardware::physical_dma::banc_q35::capturer_dmar);
    // Les étapes restent affichées pendant le relevé des cartes ci-dessus.
    #[cfg(all(garde_permanente, feature = "live-smp-6b"))]
    live_video::fin_pose();
    #[cfg(pile_usb)]
    arch::arret::preparer();
    smp_stage!(Launch);
    etape_pose("Horloge et lancement des processeurs");
    crate::smp::launch();
    etape_pose("Attente des processeurs");
    smp_stage!(Online);
    let start = sched::ticks();
    #[cfg(all(target_arch = "x86_64", feature = "live-smp-6b"))]
    let start_cycles = hal::timer::counter();
    while crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire)
        != (1 << crate::smp::count()) - 1
    {
        #[cfg(all(target_arch = "x86_64", feature = "live-smp-6b"))]
        {
            live_smp::refresh();
            if hal::timer::counter().wrapping_sub(start_cycles) > arch::stop_budget().saturating_mul(10) {
                live_smp::timeout();
            }
        }
        #[cfg(pose_ecran)]
        hardware::garde_dma::permanente::refus::veiller(None);
        if sched::ticks().wrapping_sub(start) >= 5 * u64::from(sched::HZ) {
            smp::shutdown("amorcage", format_args!("secondaire sans acquittement"));
        }
        core::hint::spin_loop();
    }
    #[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
    if let Some(remise) = remise_vtd {
        let resultat = remise.and_then(hardware::physical_dma::banc_q35::executer);
        log(format_args!("VTDM terminal {resultat:?}"));
        hardware::physical_dma::banc_q35::nova_vtd_arret_observable();
        hal::cpu::park_local();
    }
    // L'observation en Ring 3 attend des tâches de l'ordonnanceur. Le LAPIC
    // doit être calibré et tous les CPU en ligne avant la première demande.
    // Garder les pages de remise Limine réservées jusqu'à l'arrêt du profil.
    #[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
    if let Some(capture) = admission {
        admission_a8::executer(capture, #[cfg(feature="collecte-pci")] collecte);
    }
    smp_stage!(Handoff);
    etape_pose("Reprise de la memoire du chargeur");
    let (args, screen) = boot::handoff();
    #[cfg(pile_usb)]
    hardware::usb::noter_disque(boot::disque_de_demarrage());
    // Sûreté : tous les CPU exécutent leur pile privée et leurs propres tables, GDT/TSS
    // ou VBAR. Les réponses ont été copiées ; aucun lecteur Limine ne subsiste.
    // Tant que le profil expérimental conserve la responsabilité du remappage,
    // les anciennes pages du firmware ne peuvent pas changer de propriétaire.
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    let retain_loader = dma.is_some();
    #[cfg(not(all(target_arch = "x86_64", feature = "vtd-lab")))]
    let retain_loader = false;
    #[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
    let retain_loader = retain_loader || nvme.is_some();
    if !retain_loader {
        match unsafe { memory::reclaim_loader(screen.as_ref().ok().map(framebuffer::Screen::span)) }
        {
            Ok(()) => (),
            Err(memory::Error::Exhausted) => log(format_args!(
                "Carte mémoire conservée dans les cadres Limine."
            )),
            Err(e) => panic!("Restitution du chargeur : {e:?}"),
        }
    }
    let scenario = args.as_slice();
    #[cfg(feature = "input-6d-lab")]
    if matches!(scenario, b"input-hid-fr" | b"input-hid-us" | b"input-ps2-fr" | b"input-ps2-us" | b"input-usb-fr" | b"input-usb-us")
        || (cfg!(feature = "nsh-hid-6e") && matches!(scenario,
            b"input-usb-nsh-fr" | b"input-usb-nsh-us" | b"input-hid-nsh-fr" | b"input-hid-nsh-us")) || (cfg!(feature = "nsh-novafs-6f") && matches!(scenario,
            b"input-usb-nsh-6f-fr" | b"input-usb-nsh-6f-us" | b"input-hid-nsh-6f-fr" | b"input-hid-nsh-6f-us")) || sched::process::ipc::input::shared_volume(scenario) {
        let result = sched::process::ipc::input::run(scenario, screen.ok());
        log(format_args!("INPUT6D terminal {result:?}"));
        hal::cpu::halt()
    }
    #[cfg(all(target_arch = "aarch64", feature = "net-arm-mesure"))]
    if scenario==b"net-arm-p9" {
        let r=hardware::block::qualification::net_p9();
        hal::log(format_args!("NET ARM bilan {r:?}"));
        hal::cpu::halt()
    }
    #[cfg(feature = "materiel-lab")]
    if let Some(bar) = lab {
        let ok = match bar {
            Some(resource) => sched::process::edu_lab(resource),
            None => {
                let closed = hardware::lab_irq::shutdown();
                log(format_args!("PILOTE adoption refusee fermeture={closed}"));
                false
            }
        };
        log(format_args!("PILOTE bilan ok={ok}"));
        hal::cpu::halt()
    }
    #[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
    if let Some((profile, ticket)) = dma {
        let ok = ticket.is_some_and(|(bar, drhd)| {
            sched::process::vtd::run(bar.base, drhd, profile)
        });
        log(format_args!("VTD bilan ok={ok}"));
        hal::cpu::halt()
    }
    #[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
    if let Some((mode, admission)) = nvme {
        let ok = sched::process::nvme::run(mode, admission);
        log(format_args!("NVME bilan ok={ok}"));
        hal::cpu::halt()
    }
    if let Some(result) = inventory {
        let ok = result.is_some_and(|data| sched::process::device_manager(&data));
        log(format_args!("MATERIEL bilan ok={ok}"));
        hal::cpu::halt()
    }
    #[cfg(all(target_arch = "aarch64", feature = "gicv3-lab"))]
    if cfg!(feature = "dma-sequentiel") {
        #[cfg(feature = "ancres-p9-lab")]
        if scenario == b"ancres-p9-lab" {
            let r = hardware::block::qualification::ancres::executer();
            log(format_args!("P9LAB fin {r:?}"));
            hal::cpu::halt()
        }
        #[cfg(feature = "installation-gpt")]
        if scenario == b"installer-gpt" {
            let r = hardware::block::qualification::installer();
            log(format_args!("INSTALLATION bilan {r:?}"));
            hal::cpu::halt()
        }
        #[cfg(feature = "systeme-gpt")]
        if scenario == b"systeme-gpt" {
            log(format_args!(
                "SMP systeme cpus={} en_ligne={:#x}",
                smp::count(),
                smp::ONLINE.load(core::sync::atomic::Ordering::Acquire)
            ));
            let r = hardware::block::qualification::systeme();
            log(format_args!("SYSTEME bilan {r:?}"));
            hal::cpu::halt()
        }
        #[cfg(feature = "dma-sequentiel")]
        if matches!(scenario, b"dma-sequentiel" | b"dma-sequentiel-reemploi") {
            if scenario == b"dma-sequentiel-reemploi" {
                heap::with_pages(memory::Memory::verify_firmware_reuse)
                    .expect("réemploi des cadres EFI");
            }
            let resultat = hardware::block::qualification::executer();
            hal::log(format_args!("CIBLE bilan {resultat:?}"));
        } else {
            hal::log(format_args!("CIBLE mode de demarrage refuse"));
        }
        hal::cpu::halt()
    }
    if matches!(scenario, b"smp-arret" | b"smp-panique" | b"smp-cpu-muet") {
        sched::shutdown_test(scenario);
    }
    #[cfg(feature = "user-fpu")]
    if scenario == b"smp-fp" {
        sched::process::fp_test();
    }
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    if let Some(cas) = scenario.strip_prefix(b"ethernet-oem-ram-") {
        #[cfg(feature = "ethernet-oem-amont-ram")]
        let cas = cas.split(|&x| x == b':').next().unwrap();
        sched::process::ipc::thread_probe::ethernet::ferme::executer(
            cas,
            #[cfg(feature = "ethernet-oem-amont-ram")]
            passage,
        );
        hal::cpu::halt()
    }
    #[cfg(all(feature = "ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-ferme-ram"))))]
    if let Some(cas) = scenario.strip_prefix(b"ethernet-oem-ram-") {
        sched::process::ipc::thread_probe::ethernet::campagne_oem(cas);
        hal::cpu::halt()
    }
    #[cfg(all(feature = "ethernet-bail-ram", not(feature = "ethernet-oem-ram")))]
    if scenario == b"ethernet-bail-ram" {
        sched::process::ipc::thread_probe::ethernet::campagne();
        hal::cpu::halt()
    }
    #[cfg(feature = "thread-probe")]
    if scenario == b"sdk-example" {
        sched::process::ipc::thread_probe::run_example();
        hal::cpu::halt()
    }
    #[cfg(feature = "thread-probe")]
    if scenario == b"threads-test" {
        memory::user::test_thread_memory();
        sched::process::ipc::thread_probe::run();
        hal::cpu::halt()
    }
    #[cfg(target_arch = "x86_64")]
    if scenario == b"irq-orpheline" {
        let ok = arch::sonder_orphelines();
        log(format_args!("IRQ orphelines bilan ok={ok} cpus={}", smp::count()));
        hal::cpu::halt()
    }
    if scenario == b"instances-reboot" {
        sched::process::ipc::instance_probe::reboot(None, false);
        hal::cpu::halt()
    }
    for (prefix, forced) in [(b"instances-reboot=".as_slice(), false), (b"instances-coupure=".as_slice(), true)] {
        if let Some(previous) = scenario.strip_prefix(prefix) {
            let previous = core::str::from_utf8(previous).expect("identité de test hexadécimale");
            sched::process::ipc::instance_probe::reboot(Some(previous), forced);
            hal::cpu::halt()
        }
    }
    if scenario == b"tmp-attentes" {
        sched::process::tmp::wait_probe::run();
        hal::cpu::halt()
    }
    if scenario == b"instances-test" {
        sched::process::ipc::instance_probe::run();
        hal::cpu::halt()
    }
    if scenario == b"smp-test" {
        sched::smp_test();
    }
    if scenario.starts_with(b"sched-") {
        sched::test(scenario);
    }
    #[cfg(feature = "pile-usb-hostile")]
    if scenario == b"usb-pile-test" {
        sched::process::pilote_usb::banc();
        hal::cpu::halt()
    }
    if scenario == b"abi-test" {
        sched::process::abi_test();
    }
    if scenario.starts_with(b"ipc-") {
        sched::process::ipc::run(scenario);
    }
    if let Some(mode) = match scenario {
        b"namespace-f1-inflight" => Some(39),
        b"namespace-f2-inflight" => Some(40),
        b"namespace-disconnect" => Some(38),
        b"namespace-depth" => Some(36),
        b"namespace-inspect" => Some(37),
        b"cli" => Some(41),
        b"cli-test" => Some(42),
        b"services-test" => Some(75),
        b"services-perte" => Some(76),
        b"services-admin" => Some(77),
        b"journal-admin" => Some(89),
        b"services-config-admin" => Some(87),
        b"services-config-race" => Some(88),
        b"cache-test" => Some(78),
        b"cache-reprise" => Some(79),
        b"cache-coupure" => Some(80),
        b"cache-restaure" => Some(81),
        b"cache-reinstalle" => Some(82),
        b"cache-actualise" => Some(83),
        b"cache-reprise-purge" => Some(84),
        b"cache-pression" => Some(85),
        b"cache-propriete-invalide" => Some(86),
        b"cli-p8-test" => Some(73),
        b"cli-p8" => Some(74),
        b"tmp-contention" => Some(90),
        b"tmp-test" => Some(70),
        b"tmp-reprise" => Some(71),
        b"tmp-coupure" => Some(72),
        b"namespace-write" => Some(29),
        b"namespace-read" => Some(30),
        b"namespace-rename" => Some(31),
        b"namespace-f1-before" => Some(32),
        b"namespace-f1-after" => Some(33),
        b"namespace-f2-before" => Some(34),
        b"namespace-f2-after" => Some(35),
        b"files-recover" => Some(13),
        b"files-f1-before" => Some(14),
        b"files-f1-inflight" => Some(15),
        b"files-f1-after" => Some(16),
        b"files-f2-before" => Some(17),
        b"files-f2-inflight" => Some(18),
        b"files-f2-after" => Some(19),
        b"files-data" => Some(20),
        b"files-meta" => Some(21),
        b"files-close" => Some(22),
        b"files-remount" => Some(23),
        b"files-inject" => Some(24),
        b"files-info" => Some(26),
        b"files-abandon" => Some(27),
        b"files-restart" => Some(28),
        b"files-perf" => Some(25),
        b"files-write" => Some(11),
        b"files-read" => Some(12),
        b"storage-live" => Some(3),
        b"storage-write" => Some(4),
        b"storage-read" => Some(5),
        b"storage-perf" => Some(6),
        b"storage-page-write" => Some(9),
        b"storage-page-read" => Some(10),
        b"storage-eio" => Some(8),
        _ => None,
    } {
        let ok = if mode == 28 {
            !sched::process::storage::volume(mode) && sched::process::storage::volume(13)
        } else if matches!(mode, 25 | 36) {
            sched::process::storage::file_perf(mode)
        } else {
            sched::process::storage::volume(mode)
        };
        hal::log(format_args!("BLOC session terminee ok={ok}"));
        if mode != 3 {
            hal::cpu::halt()
        }
    }
    if scenario == b"dma-fence" {
        let result = hardware::block::probe_protection();
        hal::log(format_args!("DMA bilan {result:?}"));
        hal::cpu::halt()
    }
    if matches!(scenario, b"dma-user" | b"dma-flight") {
        sched::process::storage::qualify_transport(scenario == b"dma-flight");
    }
    #[cfg(all(target_arch = "aarch64", feature = "gicv3-lab"))]
    if scenario == b"dma-reemploi" {
        heap::with_pages(memory::Memory::verify_firmware_reuse).expect("réemploi des cadres EFI");
        hardware::block::probe();
    }
    if scenario == b"dma-qual" {
        hardware::block::probe();
    }
    if scenario == b"storage-test" {
        sched::process::storage::test();
    }
    if scenario == b"elf-test" {
        sched::process::storage::elf_test();
        hal::cpu::halt()
    }
    if scenario == b"proc-lifecycle" {
        sched::process::ipc::lifecycle::test();
        hal::cpu::halt()
    }
    if scenario == b"proc-test" {
        sched::process::test();
    }
    if let Err(reason) = interactive(scenario, screen) {
        hal::interrupts::mask();
        log(format_args!("{reason}"));
        hal::cpu::halt();
    }
}

fn interactive(
    scenario: &[u8],
    screen: Result<framebuffer::Screen, &'static str>,
) -> Result<(), &'static str> {
    let terminal = (|| {
        let (screen, bottom) = framebuffer::show_banner(screen?, BANNER)?;
        log(format_args!("Affichage prêt."));
        #[cfg(feature = "etapes-ecran")]
        etapes::sous_la_banniere(bottom);
        etape_pose("Clavier");
        let console = console::Console::new(screen, bottom)?;
        // Avec l'USB, un PC sans clavier interne reste utilisable.
        #[cfg(pile_usb)]
        let clavier = sched::process::pilote_usb::saisie();
        #[cfg(not(pile_usb))]
        let clavier = hal::keyboard()?;
        Ok((console, clavier))
    })();
    if let Err(reason) = terminal {
        #[cfg(feature = "etapes-ecran")]
        etapes::sans_saisie(reason);
        if scenario.is_empty() {
            // Le service de stockage démarre également sur la console série seule.
            log(format_args!("{reason}"));
            sched::process::storage::before_halt();
            hal::cpu::halt();
        }
        return Err(reason);
    }
    let (mut console, keyboard) = terminal?;
    match scenario {
        b"" => {
            etape_pose("Processus de demonstration");
            sched::process::boot_demo(false);
            etape_pose("Service de stockage");
            sched::process::storage::boot();
            #[cfg(feature = "etapes-ecran")]
            etapes::attendre_saisie();
        }
        b"proc-boot-fault" => sched::process::boot_demo(true),
        _ => {}
    }
    let Some(mut next_char) = keyboard else {
        return Ok(());
    };
    #[cfg(pile_usb)]
    if scenario.is_empty() {
        #[cfg(feature = "etapes-ecran")]
        etapes::ceder();
        return terminal_pc::servir(console.ecran(), next_char);
    }
    #[cfg(pile_usb)]
    let mut next_char = sched::process::pilote_usb::attendre(next_char);
    loop {
        let _line = input::read_line(&mut next_char, &mut console)?;
        #[cfg(feature = "etapes-ecran")]
        if !_line.as_chars().is_empty() {
            etapes::ligne_saisie();
        }
    }
}

#[cfg(feature = "dynabook-remise")]
#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    hal::cpu::park_local()
}

#[cfg(not(feature = "dynabook-remise"))]
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    hal::interrupts::mask();
    #[cfg(all(target_arch = "x86_64", feature = "live-admission-a8"))]
    if let Some(lieu) = info.location() {
        let fichier = lieu.file().rsplit('/').next().unwrap_or("?");
        live_video::origine_inventaire(format_args!("{fichier}:{}", lieu.line()));
    }
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a", feature = "garde-dma-pmr"))]
    live_video::cause_arret(format_args!("{}", info.message()));
    #[cfg(all(target_arch = "x86_64", feature = "live-video-6a"))]
    live_video::panique();
    smp::shutdown("panique", format_args!("Panique du noyau : {info}"))
}

// Profil de laboratoire autonome. Deux pages NVS réservées par le producteur
// Q35 avant Stop. Aucun retour à l'allocateur ni création de droit matériel.
#[cfg(all(target_arch = "x86_64", feature = "retrait-efi-ram"))]
mod retrait_efi {
    use sha2::{Digest, Sha256};
    const BASE: u64 = 0x0600_0000;
    const LOT: u64 = 17; // Unique bail de cette VM mono-CPU, jamais persistant.
    fn lire() -> Option<([u64; 32], bool, bool)> {
        let mut h = [0u8; 312];
        let mut page = alloc::vec![0u8;4096];
        if !crate::memory::firmware::copier_nvs_banc(BASE, &mut h)
            || !crate::memory::firmware::copier_nvs_banc(BASE + 4096, &mut page)
            || !page.iter().enumerate().all(|(i, x)| *x == (i as u8 ^ 0xa5))
        {
            return None;
        }
        let mut r = [0u64; 32];
        for (x, b) in r.iter_mut().zip(h.chunks_exact(8)) {
            *x = u64::from_le_bytes(b.try_into().ok()?)
        }
        // Notification de sortie unique et témoin intact pendant son rappel.
        if h[288..296] != 1u64.to_le_bytes() || h[296..304] != LOT.to_le_bytes() {
            return None;
        }
        // Le compteur tardif reste inscriptible par la garde après scellement.
        Some((r, Sha256::digest(&h[..256])[..] == h[256..288], h[304..312] == [0;8]))
    }
    fn ferme(r: &[u64; 32]) -> bool {
        // Le premier binding est porté par l'image. Le second a son propre
        // handle. Les deux parents et l'enfant partagé sont tous distincts.
        let ids = [r[3], r[4], r[6], r[7], r[8]];
        let identites = ids
            .iter()
            .enumerate()
            .all(|(i, x)| *x != 0 && !ids[..i].contains(x));
        r[..3]==[0x32544552564f4e,2,LOT] && identites && r[5]==r[3] && r[9]==BASE+4096
            // Stop enfant puis parent, succès, aucune ouverture résiduelle
            // de la cible, autre binding et Block I/O inchangés, aucune perte.
            && r[10..16]==[12,0,0,1,1,0]
            // Une demande de libération exactement, mise en attente.
            && r[16..18]==[1,1]
            // Soldes, traduction et route du bail RAM retirées à sa génération.
            && r[18..24]==[0,0,0,0,LOT,LOT]
            && r[24]==4 && (1..=32).contains(&r[25]) && r[26]==1 && r[27]==LOT
            // Fiche CPU rendue pendant Stop enfant ou parent, quatre contrôles
            // du prêt et du voisin. Aucun droit de réemploi ne découle de ces contrôles.
            && matches!(r[28],2|3) && r[29..]==[1,15,1]
    }
    #[cfg(all(feature="voisin-pcie",any(all(feature="voisin-nvme",feature="voisin-ahci"),not(any(feature="voisin-nvme",feature="voisin-ahci")))))]
    compile_error!("Un seul profil de voisin doit être sélectionné");
    // Le format de table est commun. Seul cet inventaire attendu dépend du banc.
    // Les adresses viennent du profil compilé, jamais du producteur EFI.
    #[cfg(feature = "voisin-pcie")]
    fn stockage(pages: &[u8], attendu: &mut [u8]) -> bool {
        use crate::hardware::physical_dma::tables::*;
        use crate::memory::firmware::{copier_nvs_banc, origine_voisin};
        const T: u64 = 0x6020000;
        const S: u64 = T + 65536;
        let Some((version, gsts, racine, irta, cap)) = origine_voisin() else {
            return false;
        };
        let bits = core::arch::x86_64::__cpuid(0x80000008).eax as u8;
        if racine != T || irta != T + 32775 || cap != 0x80d2008c222f0606 || gsts != 0xc7000000 {
            return false;
        }
        let mut extra = alloc::vec![0u8;3*4096];
        let mut secteur = [0u8; 512];
        if !copier_nvs_banc(S, &mut extra)
            || !copier_nvs_banc(S + 7 * 4096, &mut secteur)
            || secteur
                .iter()
                .enumerate()
                .any(|(i, b)| *b != (12 * 19 + i * 7) as u8)
        {
            return false;
        }
        let mut t = alloc::vec::Vec::new();
        for i in [0usize, 1, 5, 6, 7] {
            t.push(Table {
                cadre: T + i as u64 * 4096,
                copie: pages[i * 4096..][..4096].try_into().unwrap(),
            });
        }
        for (i, p) in extra.chunks_exact(4096).enumerate() {
            t.push(Table {
                cadre: S + i as u64 * 4096,
                copie: p.try_into().unwrap(),
            });
        }
        let droits = if cfg!(feature = "voisin-nvme") {
            [1, 2, 1, 2, 2]
        } else {
            [3, 2, 1, 0, 2]
        };
        let mut f = alloc::vec![Feuille {
            did: 2,
            iova: 4096,
            cadre: BASE + 8192,
            droits: 3
        }];
        for (i, d) in droits.into_iter().enumerate() {
            if d != 0 {
                f.push(Feuille {
                    did: 3,
                    iova: (i as u64 + 1) * 4096,
                    cadre: S + (3 + i as u64) * 4096,
                    droits: d,
                })
            }
        }
        let ctx = [Contexte { rid: 40, did: 2 }, Contexte { rid: 48, did: 3 }];
        let routes = [
            RouteVoisine {
                rid: 40,
                index: 2,
                vecteur: 226,
                destination: 0,
            },
            RouteVoisine {
                rid: 48,
                index: 3,
                vecteur: 227,
                destination: 0,
            },
        ];
        let mut exclus = alloc::vec![
            BASE,
            BASE + 4096,
            T + 8192,
            T + 12288,
            T + 16384,
            T + 36864,
            T + 40960
        ];
        if cfg!(feature = "voisin-ahci") {
            exclus.push(S + 6 * 4096)
        }
        if verifier_voisins(
            Registres {
                version,
                cap,
                gsts,
                racine,
                bits_physiques: bits,
            },
            &t,
            &ctx,
            &f,
            irta,
            &pages[32768..36864],
            &routes,
            &exclus,
        )
        .is_err()
        {
            return false;
        }
        for (o, x) in [
            (4096 + 48 * 16, S + 1),
            (4104 + 48 * 16, 769),
            (32768 + 48, 0xe30001),
            (32768 + 56, 0x40030),
        ] {
            attendu[o..o + 8].copy_from_slice(&x.to_le_bytes());
        }
        origine_voisin() == Some((version, gsts, racine, irta, cap))
    }

    // Lecture indépendante du profil Q35 fermé. Aucune adresse de table,
    // de périphérique ou de registre n'est acceptée du producteur.
    #[cfg(feature = "garde-efi-vtd")]
    fn unite() -> bool {
        use crate::memory::firmware::{copier_nvs_banc, registres_garde};
        const T: u64 = 0x06020000;
        let Some((cap, avant)) = registres_garde() else {
            return false;
        };
        let mut pages = alloc::vec![0u8;11*4096];
        let mut voisin = [0u8; 264];
        if !copier_nvs_banc(T, &mut pages) || !copier_nvs_banc(BASE + 8192, &mut voisin) {
            return false;
        }
        let Some((cap2, apres)) = registres_garde() else {
            return false;
        };
        crate::hal::log(format_args!("GARDE REG {:?} {:?}", avant, apres));
        let marque = 0x5041495200000004u64.to_le_bytes();
        if cap != cap2
            || avant != apres
            || voisin[..8] != marque
            || voisin[256..] != marque
            || avant != [0x87000000, T, T + 9 * 4096, T + 8 * 4096 + 7, 192, 192, 0]
        {
            return false;
        }
        // Comparaison exhaustive, y compris les entrées absentes. Le DID 1
        // et l'IRTE 1 ont disparu. Le voisin 00:05.0 garde son propre domaine.
        let mut attendu = alloc::vec![0u8;11*4096];
        let mut mot = |o: usize, x: u64| attendu[o..o + 8].copy_from_slice(&x.to_le_bytes());
        mot(0, T + 4097);
        mot(4096 + 40 * 16, T + 5 * 4096 + 1);
        mot(4096 + 40 * 16 + 8, 513);
        for p in [2, 3, 5, 6] {
            mot(p * 4096, T + (p as u64 + 1) * 4096 + 3)
        }
        mot(7 * 4096 + 8, BASE + 8192 + 3);
        mot(8 * 4096 + 32, 0xe20001);
        mot(8 * 4096 + 40, 0x40028);
        let drains = (((cap >> 54) & 1) << 6) | (((cap >> 55) & 1) << 7);
        for i in 0..3 {
            let o = 9 * 4096 + i * 64;
            let s = 10 * 4096 + (i + 1) * 8;
            let id = (LOT << 8) + i as u64 + 1;
            mot(o, if i == 2 { 0x10021 } else { 0x11 });
            mot(o + 16, drains | if i == 2 { 0x10022 } else { 0x12 });
            mot(o + 32, if i == 2 { 0x100000014 } else { 4 });
            mot(o + 48, (id << 32) | 0x65);
            mot(o + 56, T + s as u64);
            mot(s, id)
        }
        mot(10 * 4096 + 32, 1);
        #[cfg(feature = "voisin-pcie")]
        {
            let bon = stockage(&pages, &mut attendu);
            crate::hal::log(format_args!("VOISIN TABLES_SECTEUR {}", bon as u8));
            if !bon { return false; }
        }
        pages == attendu
    }

    pub(super) fn executer() -> ! {
        let cpu = core::arch::x86_64::__cpuid(0x40000000);
        assert!(
            crate::boot::scenario() == if cfg!(feature="garde-efi-vtd") { &b"garde-efi-vtd"[..] } else { &b"retrait-efi-ram"[..] }
                && [cpu.ebx, cpu.ecx, cpu.edx] == [0x54474354, 0x43544743, 0x47435447]
        );
        let (r, somme, stable) = lire().expect("remise NVS ou sortie EFI absente");
        // Rapprochement indépendant avec le journal EFI, y compris les refus.
        for (i, groupe) in r.chunks_exact(4).enumerate() {
            crate::hal::log(format_args!("RETRAIT LU {i} {groupe:?}"));
        }
        #[cfg(feature="garde-efi-vtd")]
        let protection = {
            // Dernière observation QMP après les lectures propres du noyau.
            // Le port privé Q35 ne permet ni admission ni restitution.
            #[cfg(feature = "voisin-pcie")]
            let parque = crate::hardware::voisin_parque();
            #[cfg(feature = "voisin-pcie")]
            crate::hal::log(format_args!("VOISIN PCI_PARQUE {}", parque as u8));
            let v = unite();
            #[cfg(feature = "voisin-pcie")]
            let v = v && parque;
            unsafe {
                use core::arch::asm;
                asm!("out dx,al", in("dx") 0x5e0u16, in("al") b'J');
                let t = core::arch::x86_64::_rdtsc();
                loop {
                    let s: u8;
                    asm!("in al,dx", in("dx") 0x5e5u16, out("al") s);
                    if s & 1 != 0 { break }
                    assert!(core::arch::x86_64::_rdtsc().wrapping_sub(t) < 5_000_000_000);
                }
                let signal: u8;
                asm!("in al,dx", in("dx") 0x5e0u16, out("al") signal);
                assert_eq!(signal, b'j');
            }
            crate::hal::log(format_args!("GARDE TABLES_ET_ACQUITS {}", v as u8));
            v
        };
        #[cfg(not(feature="garde-efi-vtd"))]
        let protection = true;
        let ok = protection && somme && stable && ferme(&r);
        crate::hal::log(format_args!(
            "RETRAIT NVS2 EBS1 INTACT SHA={} STABLE={} LOT={} FIN={} RETENU SANS_LIVE",
            somme as u8,
            stable as u8,
            r[2],
            if ok { "FERME_RAM" } else { "QUARANTAINE" }
        ));
        #[cfg(feature = "suite-pcie")]
        if ok {
            #[cfg(not(feature = "voisin-oem-q35"))]
            crate::hardware::relais::executer(unite);
            #[cfg(feature = "voisin-oem-q35")]
            {
                crate::boot_id::init();
                crate::smp::launch();
                crate::hardware::relais::hybride::executer(unite, r[27]);
            }
        }
        // Sûreté : sortie isa-debug-exit du banc uniquement. Même le chemin
        // fermé garde les deux pages. Aucun appel de service UEFI après relais.
        unsafe { core::arch::asm!("out dx,eax",in("dx")0xf4u16,in("eax")16u32) }
        crate::hal::cpu::halt()
    }
}
