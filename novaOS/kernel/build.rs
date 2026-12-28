#[allow(dead_code)]
#[path = "../abi/instances.rs"]
mod instance_abi;
#[allow(dead_code)]
#[path = "../abi/installation.rs"]
mod installation;
mod protections_programmes;
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    if env::var_os("CARGO_FEATURE_DYNABOOK_REMISE").is_some() {
        assert_eq!(env::var("TARGET").unwrap(), "x86_64-unknown-none",
                   "Diagnostic Dynabook réservé à x86_64 natif");
        for (nom, _) in env::vars_os() {
            if let Some(f) = nom.to_str().and_then(|n| n.strip_prefix("CARGO_FEATURE_")) {
                assert!(matches!(f, "DYNABOOK_REMISE" | "LIVE_VIDEO_6A"),
                        "Diagnostic Dynabook incompatible avec {}", f);
            }
        }
    }
    if env::var_os("CARGO_FEATURE_NVME_REGISTRE_LAB").is_some() {
        assert_eq!(env::var("TARGET").unwrap(), "x86_64-unknown-none", "Registre NVMe réservé à Q35");
        for (nom, _) in env::vars_os() {
            if let Some(f) = nom.to_str().and_then(|n| n.strip_prefix("CARGO_FEATURE_")) {
                assert!(matches!(f, "NVME_DOMAINE_LAB" | "NVME_TITULAIRE_LAB" | "NVME_VUES_LAB" | "NVME_REGISTRE_LAB" | "NVME_LAB" | "VTD_LAB" | "MATERIEL_LAB"),
                        "Registre NVMe incompatible avec {}", f);
            }
        }
    }
    if env::var_os("CARGO_FEATURE_ETHERNET_VITESSES_RAM").is_some() {
        for (nom, _) in env::vars_os() {
            if let Some(f) = nom.to_str().and_then(|n| n.strip_prefix("CARGO_FEATURE_")) {
                assert!(matches!(f, "ETHERNET_RENEGOCIATION_RAM" | "ETHERNET_VITESSES_RAM" | "ETHERNET_NET4_RAM"
                    | "ETHERNET_NET3_RAM" | "ETHERNET_NET2_RAM" | "ETHERNET_BAIL_RAM"
                    | "THREAD_PROBE" | "USER_FPU"), "Vitesses RAM incompatibles avec {}", f);
            }
        }
        println!("cargo::rerun-if-changed=../tests/vtd_natif/vitesses.rs");
    }
    // v0.25.1 : profil ordinaire = aucune feature de laboratoire. Le noyau y coupe
    // le bus mastering de toute fonction PCI terminale héritée du firmware.
    println!("cargo::rustc-check-cfg=cfg(dma_ferme)");
    let ordinaire = env::vars_os().all(|(nom, _)| {
        nom.to_str().and_then(|n| n.strip_prefix("CARGO_FEATURE_")).is_none_or(|f| {
            matches!(f, "PAN_LOGICIEL" | "USER_FPU" | "THREAD_PROBE" | "ETAPES_ECRAN" | "PILE_USB_HOSTILE" | "SESSION_ANONYME")
        })
    });
    // Protection DMA permanente : VT-d en refus par défaut à chaque démarrage du
    // PC, dans le profil ordinaire et dans celui du pilote USB natif. Les
    // laboratoires gardent leur propre ordre de prise des unités.
    let actif = |f: &str| env::var_os(format!("CARGO_FEATURE_{f}")).is_some();
    let usb = actif("NOVALOGS_USB_ECRITURE");
    assert!(!usb || !actif("GARDE_DMA_PMR"), "le pilote USB natif suit la garde permanente, pas la garde d'essai");
    let permanente = env::var("TARGET").unwrap() == "x86_64-unknown-none" && (ordinaire || usb);
    if ordinaire || permanente {
        println!("cargo::rustc-cfg=dma_ferme");
    }
    // Les étapes à l'écran ne changent rien d'autre au noyau ordinaire du PC.
    assert!(!actif("ETAPES_ECRAN") || (ordinaire && permanente), "etapes-ecran : noyau ordinaire x86_64 seulement");
    // Pile USB hors du noyau (v0.26.0), dans tout noyau ordinaire du PC. Le journal
    // sur clé et le clavier 6D prennent le même contrôleur : leurs noyaux ne l'ont pas.
    let pile_usb = ordinaire && permanente;
    assert!(!actif("PILE_USB_HOSTILE") || pile_usb, "pile-usb-hostile : noyau ordinaire x86_64 seulement");
    let x86 = env::var("TARGET").unwrap() == "x86_64-unknown-none";
    for (nom, pose) in [
        ("garde_permanente", permanente),
        ("pile_usb", pile_usb),
        ("garde_dma", permanente || actif("GARDE_DMA_PMR")),
        ("garde_irq", permanente || actif("ADMISSION_I219")),
        // Horloge du LAPIC sur le premier processeur aussi : sur un PC récent, le
        // PIT et le PIC ne donnent aucun tic (TECRA A50-J, mesuré).
        ("horloge_apic", x86 && (ordinaire || actif("LIVE_APIC_6B1"))),
        ("pose_ecran", permanente && (actif("LIVE_SMP_6B") || actif("ETAPES_ECRAN"))),
    ] {
        println!("cargo::rustc-check-cfg=cfg({nom})");
        if pose {
            println!("cargo::rustc-cfg={nom}");
        }
    }
    println!("cargo::rustc-check-cfg=cfg(oem_auto_ram)");
    println!("cargo::rustc-check-cfg=cfg(oem_novanet_ram)");
    println!("cargo::rustc-check-cfg=cfg(oem_autonome_ram)");
    println!("cargo::rustc-check-cfg=cfg(oem_observe_ram)");
    println!("cargo::rustc-check-cfg=cfg(oem_mixte_ram)");
    if env::var_os("CARGO_FEATURE_ETHERNET_OEM_RAM").is_some() {
        // Profil autonome mono-BSP, séparé de toute entrée Live, VT-d ou diagnostic.
        assert_eq!(env::var("TARGET").unwrap(), "x86_64-unknown-none", "OEM RAM réservé à Q35");
        let ferme = env::var_os("CARGO_FEATURE_ETHERNET_OEM_FERME_RAM").is_some();
        if env::var_os("CARGO_FEATURE_ETHERNET_OEM_FROID_RAM").is_some() {
            assert!(ferme && env::var_os("CARGO_FEATURE_ETHERNET_OEM_AMONT_RAM").is_some());
            println!("cargo::rerun-if-changed=../tests/vtd_natif/titulaire_froid.rs");
        }
        if env::var_os("CARGO_FEATURE_ETHERNET_OEM_AMONT_RAM").is_some() {
            println!("cargo::rerun-if-changed=../tests/efi_cooperation/liaison.rs");
            println!("cargo::rerun-if-changed=../tests/vtd_natif/amont_bsp.rs");
        }
        if ferme {
            for source in ["projection_fermee.rs", "remise_invitee.rs", "registre_ferme.rs", "titulaire_ferme.rs"] {
                println!("cargo::rerun-if-changed=../tests/vtd_natif/{source}");
            }
            println!("cargo::rerun-if-changed=../boot/preparation-a8");
        }
        let hybride = env::var_os("CARGO_FEATURE_VOISIN_OEM_Q35").is_some();
        let automatique = env::var_os("CARGO_FEATURE_ETHERNET_OEM_AUTO_RAM").is_some();
        assert!(!(automatique && hybride), "OEM automatique incompatible avec le voisin hybride");
        if hybride {
            assert_ne!(env::var_os("CARGO_FEATURE_VOISIN_NVME").is_some(),
                       env::var_os("CARGO_FEATURE_VOISIN_AHCI").is_some(), "un seul voisin Q35");
            println!("cargo::rerun-if-changed=../tests/efi_cooperation/hybride.rs");
        }
        for (nom, _) in env::vars_os() {
            if let Some(f) = nom.to_str().and_then(|n| n.strip_prefix("CARGO_FEATURE_")) {
                if ferme {
                    assert!(matches!(f, "ETHERNET_OEM_FROID_RAM" | "ETHERNET_OEM_AMONT_RAM" | "ETHERNET_OEM_FERME_RAM" | "ETHERNET_OEM_RAM"
                        | "ETHERNET_BAIL_RAM" | "THREAD_PROBE" | "USER_FPU"),
                        "Remise fermée incompatible avec {}", f);
                    continue;
                }
                assert!(matches!(f, "ETHERNET_OEM_RAM" | "ETHERNET_OEM_AUTO_RAM" | "ETHERNET_OEM_NOVANET_RAM" | "ETHERNET_OEM_AUTONOME_RAM" | "ETHERNET_OEM_OBSERVE_RAM" | "ETHERNET_OEM_MIXTE_RAM" | "ETHERNET_BAIL_RAM" | "THREAD_PROBE" | "USER_FPU") || (hybride && matches!(f, "VOISIN_OEM_Q35" | "SUITE_PCIE" | "VOISIN_PCIE" | "GARDE_EFI_VTD" | "RETRAIT_EFI_RAM" | "VOISIN_NVME" | "VOISIN_AHCI")),
                        "OEM RAM incompatible avec {}", f);
            }
        }
        if env::var_os("CARGO_FEATURE_ETHERNET_OEM_NOVANET_RAM").is_some() {
            assert!(automatique && !hybride);
            // config_link.rs partage les définitions de trames. La voie de
            // configuration ethernet_auto reste désactivée dans le noyau.
            println!("cargo::rustc-check-cfg=cfg(ethernet_auto)");
            println!("cargo::rustc-cfg=oem_novanet_ram");
            if env::var_os("CARGO_FEATURE_ETHERNET_OEM_AUTONOME_RAM").is_some() {
                println!("cargo::rustc-cfg=oem_autonome_ram");
                if env::var_os("CARGO_FEATURE_ETHERNET_OEM_OBSERVE_RAM").is_some() {
                    println!("cargo::rustc-cfg=oem_observe_ram");
                    if env::var_os("CARGO_FEATURE_ETHERNET_OEM_MIXTE_RAM").is_some() {
                        println!("cargo::rustc-cfg=oem_mixte_ram");
                    }
                    println!("cargo::rerun-if-changed=../tests/vtd_natif/fin_activite.rs");
                }
            }
            println!("cargo::rerun-if-changed=../tests/vtd_natif/bords_novanet.rs");
            println!("cargo::rerun-if-changed=../tests/ethernet_pci/net2");
            println!("cargo::rerun-if-changed=../tests/vtd_natif/pair_novanet.rs");
            println!("cargo::rerun-if-changed=../user/ethernet");
        }
        println!("cargo::rerun-if-changed=../tests/vtd_natif/invite_oem.rs");
        println!("cargo::rerun-if-changed=../tests/vtd_natif/lien_oem.rs");
    }
    if env::var_os("CARGO_FEATURE_VTD_NATIF_Q35").is_some() && env::var("TARGET").unwrap()=="x86_64-unknown-none" {
        for chemin in ["../tests/vtd_natif/pilote.py","../user/ethernet-pci","../user/ethernet","../user/storage/runtime.rs",
                       "../user/gate.rs","../abi","../tests/ethernet_v1","../user/gestionnaire-4d/acteur.ld",
                       "../user/novafs/service.ld","../user/killer-e2400/profil.rs",
                       "../libs/nova-system/src","../../components/shell/netctl_command.rs"] {
            println!("cargo::rerun-if-changed={chemin}");
        }
        assert!(Command::new("python3").args(["-B","../tests/vtd_natif/pilote.py"])
            .arg(env::var_os("OUT_DIR").unwrap()).status().unwrap().success(),"Pilote Ethernet utilisateur");
    }
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let script = manifest.join("linker.ld");
    println!("cargo::rerun-if-changed=linker.ld");
    println!("cargo::rustc-link-arg-bin=novaos=-T{}", script.display());
    // KASLR : Limine reloge l’image avant de la projeter. Les tables de pointeurs
    // restent ainsi en lecture seule ; aucune relocation ne vise le texte (contrôle
    // de construction tools/kaslr_elf.py).
    println!("cargo::rustc-link-arg-bin=novaos=-znotext");
    // La cible AArch64 nue ne produit pas d’exécutable statique PIE d’elle-même.
    if env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        println!("cargo::rustc-link-arg-bin=novaos=-pie");
        println!("cargo::rustc-link-arg-bin=novaos=--no-dynamic-linker");
    }

    // v0.25.2 : un constructeur qui remplace RUSTFLAGS perd les options de
    // .cargo/config.toml. Refuser plutôt que produire un noyau PC affaibli.
    if env::var("TARGET").unwrap() == "x86_64-unknown-none" {
        let options = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
        for exigee in ["relocation-model=pie", "stack-protector=strong", "cf-protection=branch", "jump-tables=no"] {
            assert!(options.contains(exigee), "protection obligatoire absente de RUSTFLAGS : {exigee}");
        }
    }

    let user = Path::new("../user");
    println!("cargo::rerun-if-changed=../user");
    println!("cargo::rerun-if-changed=../abi");
    let target = env::var("TARGET").unwrap();
    // v0.25.2 : programmes ELF en statique relogeable (base de code aléatoire)
    // sur x86_64. Sur AArch64, la bibliothèque core précompiliée de la cible
    // est en modèle statique (relocations absolues en lecture seule) : les
    // programmes restent ET_EXEC à base fixe jusqu'à leur build-std.
    let pie = target.starts_with("x86_64");
    let modele = if pie { "relocation-model=pie" } else { "relocation-model=static" };
    let liens: &[&str] = if pie {
        &["link-arg=-pie", "link-arg=--no-dynamic-linker", "link-arg=-ztext"]
    } else {
        &["link-arg=--defsym=NOVA_BASE_FIXE=0x1000000"]
    };
    // À adresse fixe, un segment DYNAMIC vide resterait dans l'en-tête. Le noyau
    // refuse avec raison tout DYNAMIC hors d'un exécutable relogeable.
    println!("cargo::rerun-if-changed=../user/novafs/service.ld");
    let script_service = manifest.join("../user/novafs/service.ld").canonicalize().unwrap();
    let script_service = if pie { script_service } else {
        use std::fs;
        let texte = fs::read_to_string(&script_service).unwrap();
        let fixe = texte.replace("  dynamic PT_DYNAMIC FLAGS(6);\n", "").replace(" :rw :dynamic", " :rw");
        assert!(!fixe.contains("PT_DYNAMIC") && !fixe.contains(":dynamic"), "script de liens à adresse fixe");
        let chemin = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("service-fixe.ld");
        fs::write(&chemin, fixe).unwrap();
        chemin
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // Pastilles BTI et retours signés dans tous les programmes ARM, `core` compris.
    println!("cargo::rerun-if-changed=protections_programmes.rs");
    let arm64 = target.starts_with("aarch64");
    let options_arm: Vec<String> = if arm64 {
        let racine = protections_programmes::racine_arm(&out, &target);
        protections_programmes::ARM.iter().map(|o| o.to_string())
            .chain([format!("--sysroot={}", racine.display())]).collect()
    } else { Vec::new() };
    if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_PROBE").is_some() {
        println!("cargo::rerun-if-changed=../tests/novafs_t3");
        println!("cargo::rerun-if-changed=../libs/nova-system");
        assert!(
            Command::new("python3")
                .args(["-B", "../tests/novafs_t3/build_peer.py", &target])
                .arg(&out)
                .args(&options_arm)
                .status()
                .unwrap()
                .success(),
            "T3 read-only SDK witness"
        );
        if arm64 { protections_programmes::exiger_arm(&out.join("t3-reader.elf")); }
    }
    // Le banc Q35 double assemble les modules historiques dans une copie isolée.
    println!("cargo::rustc-check-cfg=cfg(feature, values(\"net-q35-duo\"))");
    println!("cargo::rerun-if-env-changed=NOVAOS_NET_SERIE");
    println!("cargo::rerun-if-env-changed=NOVAOS_TCP_ENTROPY");
    println!("cargo::rustc-check-cfg=cfg(net_p9_coexistence)");
    println!("cargo::rerun-if-env-changed=NOVAOS_ETH3_CASE");
    println!("cargo::rerun-if-env-changed=NOVAOS_ETH3B_DETAIL");
    println!("cargo::rerun-if-changed=../tests/ethernet_v1");
    let port = env::var_os("CARGO_FEATURE_ETHERNET_V1_PORT").is_some();
    let ipv4 = env::var_os("CARGO_FEATURE_IPV4_ICMP_LAB").is_some();
    let stack = env::var_os("CARGO_FEATURE_NET_STACK_LAB").is_some();
    let udp = env::var_os("CARGO_FEATURE_UDP_LAB").is_some();
    let tcp = env::var_os("CARGO_FEATURE_TCP_LAB").is_some();
    let configurable=env::var_os("CARGO_FEATURE_NET_CONFIG_LAB").is_some();
    let active_v6 = matches!(env::var("NOVAOS_ETH3_CASE").as_deref(),Ok("tcp6"|"config6"));
    let udp_sdk = out.join("libnova_system_udp.rlib");
    if configurable {println!("cargo::rerun-if-changed=../../components/shell/netctl_command.rs");}
    if udp {
        println!("cargo::rerun-if-changed=../libs/nova-system/src");
        let mut sdk=Command::new(env::var_os("RUSTC").unwrap());
        if configurable {sdk.args(["--cfg","feature=\"network-v1\"","--cfg","feature=\"udp-v1-ffi\""]);}
        let built=sdk.args(&options_arm)
            .args(["--edition=2024","--crate-type=rlib","--crate-name","nova_system","--cfg",if tcp {"feature=\"tcp-v1-ffi\""} else {"feature=\"udp-v1-ffi\""},
                   "--target",&target,"-Cpanic=abort","-Copt-level=s","-Cno-redzone=yes","-Coverflow-checks=on",
                   &format!("-C{modele}"),"../libs/nova-system/src/lib.rs","-o"])
            .arg(&udp_sdk).status().unwrap();
        assert!(built.success(),"compilation du SDK UDP");
        println!("cargo::rerun-if-changed=../libs/nova-system/include");
        for (compiler,std,source,object) in [
            ("clang","-std=c11","udp_app_c.c","udp-app-c.o"),
            ("clang++","-std=c++20","udp_app_b.cpp","udp-app-b.o"),
        ] {
            if tcp && compiler=="clang" && !configurable {continue;}
            let source=if configurable && compiler=="clang" {"config_client.c"} else if tcp {"tcp_app_b.cpp"} else {source};
            let mut cc=Command::new(compiler);
            if tcp {cc.arg("-nostdinc++");}
            if configurable {
                cc.arg("-DNOVA_NET_CONFIG");
                if env::var_os("CARGO_FEATURE_NET_AUTO_LAB").is_some(){cc.arg("-DNOVA_NET_AUTO");}
                if matches!(env::var("NOVAOS_ETH3_CASE").as_deref(),Ok("config-shell"|"auto-shell")) {cc.arg("-DNOVA_NET_CONSOLE");}
            }
            if tcp && active_v6 {cc.arg("-DTCP_ACTIVE_V6");}
            if target=="x86_64-unknown-none" {
                cc.args(["--target=x86_64-none-elf","-mno-red-zone","-mno-sse","-mno-mmx","-fPIE"]);
            }else{ cc.args(["--target=aarch64-none-elf","-mgeneral-regs-only",protections_programmes::ARM_C]); }
            if compiler=="clang++" {cc.args(["-fno-exceptions","-fno-rtti"]);}
            let status=cc.args([std,"-Os","-ffreestanding","-fno-stack-protector","-fno-builtin",
                    "-Wall","-Wextra","-Werror","-I../libs/nova-system/include","-c"])
                .arg(Path::new("../tests/ethernet_v1").join(source)).arg("-o").arg(out.join(object)).status().unwrap();
            assert!(status.success(),"construction de {source}");
            // Côté ARM, l'éditeur de liens contrôle chaque objet (voir ARM).
            if target=="x86_64-unknown-none" {
                if let Err(raison)=protections_programmes::objet_x86(&std::fs::read(out.join(object)).unwrap()) {panic!("{source} : {raison}");}
            }
        }
    }
    let auto = env::var_os("CARGO_FEATURE_NET_AUTO_LAB").is_some();
    if ipv4 {
        let case = env::var("NOVAOS_ETH3_CASE").unwrap();
        assert!(if auto {case=="auto-shell"} else if configurable {matches!(case.as_str(),"config4"|"config6"|"config-shell")} else if tcp {matches!(case.as_str(),"tcp4"|"tcp6")} else if udp { matches!(case.as_str(),"udp"|"udp-data") } else if stack { matches!(case.as_str(), "reseau" | "reseau-data" | "reseau-revocation") }
                else { matches!(case.as_str(),"ipv4" | "ipv4-data" | "ipv4-revocation") });
        let arch = if target == "x86_64-unknown-none" { "CARGO_FEATURE_NET_Q35_LAB" } else { "CARGO_FEATURE_NET_ARM_LAB" };
        assert!(env::var_os(arch).is_some(), "profil VirtIO-net de laboratoire requis");
    }
    println!("cargo::rerun-if-changed=../user/ethernet");
    let net = env::var_os("CARGO_FEATURE_NET_ETHERNET_LAB").is_some();
    let nvme_lab = target == "x86_64-unknown-none" && env::var_os("CARGO_FEATURE_NVME_LAB").is_some();
    if env::var_os("CARGO_FEATURE_INPUT_6D_LAB").is_some() {
        println!("cargo::rerun-if-changed=../user/input");
        println!("cargo::rerun-if-changed=../abi/input.rs");
    }
    for name in [
        "demo",
        "input/driver",
        "input/session",
        "pipe_compute",
        "instance_manager",
        "instance_sample",
        "service_manager",
        "journal_service",
        "system_service",
        "service_control_test",
        "cache_client_test",
        "storage/managed",
        "tmp_sample",
        "devices",
        "edu",
        "edu_dma",
        "nvme_driver",
        "nvme_rw_driver",
        "nvme_rw_block",
        "nvme_client",
        "nvme_manager",
        "nvme_titulaire",
        "nvme_block",
        "fp_probe",
        "ipc",
        "ethernet_2b",
        "net_preparation",
        "ethernet_port",
        "ethernet_client",
        "udp_app_a",
        "udp_app_b",
        "storage/service",
        "storage/client",
        "storage/failure",
        "storage/relay",
        "storage/disk",
        "storage/stream_disk",
        "storage/requester",
        "storage/control",
        "storage/fileclient",
    ] {
        if name == "net_preparation" && !net && env::var_os("CARGO_FEATURE_NET_ARM_LAB").is_none() { continue; }
        if matches!(name, "ethernet_port" | "ethernet_client") && !port { continue; }
        let udp_app = matches!(name,"udp_app_a"|"udp_app_b");
        if udp_app && !udp { continue; }
        let input = name.starts_with("input/");
        if input && env::var_os("CARGO_FEATURE_INPUT_6D_LAB").is_none() {
            continue;
        }
        let nvme_rw = matches!(name, "nvme_rw_driver" | "nvme_rw_block");
        let output = out.join(format!("{}.bin", name.replace('/', "-")));
        if name == "edu_dma" && (env::var_os("CARGO_FEATURE_VTD_LAB").is_none() || target != "x86_64-unknown-none") {
            continue;
        }
        if name == "edu" && env::var_os("CARGO_FEATURE_MATERIEL_LAB").is_none() {
            continue;
        }
        if name == "nvme_titulaire" && env::var_os("CARGO_FEATURE_NVME_TITULAIRE_LAB").is_none() {
            continue;
        }
        if name.starts_with("nvme_") && !nvme_lab {
            continue;
        }
        if name == "ethernet_2b" {
            if env::var_os("CARGO_FEATURE_ETHERNET_2B_LAB").is_none() { continue; }
            println!("cargo::rerun-if-changed=../tests/ethernet_v1/phase2b");
        }
        let file_client = udp_app || name == "storage/stream_disk" || input || (port && matches!(name,"ethernet_port" | "ethernet_client" | "net_preparation")) || name == "ethernet_2b" || matches!(name, "pipe_compute" | "storage/fileclient" | "tmp_sample" | "service_manager" | "system_service" | "journal_service" | "service_control_test" | "cache_client_test" | "storage/managed");
        let linker = format!(
            "link-arg=-T{}",
            user.join(if file_client {
                script_service.to_str().unwrap()
            } else {
                "demo.ld"
            })
            .display()
        );
        if name == "fp_probe" && env::var_os("CARGO_FEATURE_USER_FPU").is_none() {
            continue;
        }
        let mut rust = Command::new(env::var_os("RUSTC").unwrap());
        rust.args(&options_arm);
        rust.arg(format!("--remap-path-prefix={}/.rustup=/rustup", env::var("HOME").unwrap()));
        let linker = if nvme_rw {
            format!("link-arg=-T{}", script_service.display())
        } else {
            linker
        };
        if name == "storage/relay" {
            for (feature, flag) in [("NOVAFS_T4_RELAY_F1", "t4_relay_f1"), ("NOVAFS_T4_RELAY_F2", "t4_relay_f2")] {
                if env::var_os(format!("CARGO_FEATURE_{feature}")).is_some() {
                    println!("cargo::rerun-if-changed=../tests/novafs_t4/relay.rs");
                    rust.args(["--cfg", flag]);
                }
            }
        }
        if nvme_lab && (nvme_rw || name == "storage/fileclient") {
            rust.arg("--cfg").arg("nvme_rw");
        }
        if auto && (udp_app || matches!(name,"ethernet_client"|"ethernet_port"|"net_preparation")) {rust.args(["--cfg","ethernet_auto"]);}
        if configurable && (udp_app || matches!(name,"ethernet_client"|"ethernet_port"|"net_preparation")) {rust.args(["--cfg","ethernet_config"]);}
        if tcp && (udp_app || matches!(name,"ethernet_client"|"ethernet_port")) { rust.args(["--cfg","ethernet_tcp"]); }
        if tcp && name == "ethernet_client" && target.starts_with("aarch64-")
            && env::var("NOVAOS_TCP_ENTROPY").as_deref() == Ok("qemu-max-rndr") {
            rust.args(["--cfg", "tcp_rndr_admitted"]);
        }
        if tcp && udp_app && active_v6 { rust.args(["--cfg","tcp_active_v6"]); }
        if udp_app { rust.arg("--extern").arg(format!("nova_system={}",udp_sdk.display())); }
        if port && matches!(name,"ethernet_client"|"net_preparation")
            && matches!(env::var("NOVAOS_ETH3_CASE").as_deref(),Ok("segment-interrompu"|"recu-collecte"|"rattrapage")) {
            rust.arg("--cfg").arg("ethernet_3b_incidents");
        }
        if ipv4 && matches!(name, "ethernet_client" | "ethernet_port" | "net_preparation") {
            rust.args(["--cfg", "ethernet_ipv4"]);
            if udp { rust.args(["--cfg","ethernet_udp"]); }
            if stack { rust.args(["--cfg", "ethernet_socle"]); }
        }
        if port && name=="net_preparation" { rust.args(["--cfg","ethernet_v1_port"]); }
        if name == "net_preparation" && net { rust.args(["--cfg","net_ethernet_lab"]); }
        let compact = name.starts_with("nvme_") || matches!(
            name,
            "instance_manager" | "instance_sample" | "devices" | "net_preparation" | "edu" | "edu_dma" | "storage/relay" | "storage/disk" | "storage/stream_disk" | "storage/requester" | "storage/control"
        ) || (arm64 && name == "storage/service"); // une seule page, pastilles comprises
        if name == "devices" && env::var_os("CARGO_FEATURE_MATERIEL_LAB").is_some() {
            rust.arg("--cfg").arg("materiel_lab");
        }
        if name == "journal_service" && env::var_os("CARGO_FEATURE_JOURNAL_PANNES_LAB").is_some() {
            rust.args(["--cfg", "journal_pannes"]);
        }
        if name == "ethernet_2b" { rust.arg("--cfg").arg("ethernet_2b_actor"); }
        if name == "ipc" && env::var_os("CARGO_FEATURE_IPC_SMP_LAB").is_some() {
            rust.args(["--cfg", "ipc_smp_lab"]);
        }
        if name == "ipc" && env::var_os("CARGO_FEATURE_IPC_EQUITE_LAB").is_some() {
            rust.args(["--cfg", "ipc_equite_lab"]);
        }
        // Ces ELF de services sont incorporés tels quels dans l'image noyau.
        // La machine invitée ne charge que PT_LOAD. Les sections DWARF et les
        // tables de symboles n'ont pas besoin de rester résidentes au démarrage.
        if matches!(name, "service_manager" | "system_service" | "journal_service" | "service_control_test" | "cache_client_test" | "storage/managed") {
            rust.args(["-C", "strip=symbols"]);
        }
        if input {
            rust.args(["-C", "strip=symbols"]);
        }
        if compact {
            rust.args([
                "-C",
                "lto=fat",
                "-C",
                "codegen-units=1",
                "-C",
                "strip=symbols",
            ]);
        }
        if file_client || nvme_rw {
            // v0.25.2 : ELF statique relogeable, base de code aléatoire.
            rust.args(["-C", "link-arg=-zmax-page-size=4096"]);
            for lien in liens {
                rust.args(["-C", lien]);
            }
        } else {
            rust.args(["-C", "link-arg=--oformat=binary"]);
        }
        let source = match name {
            "udp_app_a" if tcp => "ethernet/tcp_app",
            "udp_app_a" => "ethernet/udp_app",
            "udp_app_b" => {
                for object in ["udp-app-c.o","udp-app-b.o"] {if tcp && object=="udp-app-c.o" && !configurable {continue;} rust.args(["-C",&format!("link-arg={}",out.join(object).display())]);}
                "ethernet/udp_app_b"
            }
            "ethernet_2b" => "ipc",
            "ethernet_port" => "ethernet/service",
            "ethernet_client" => "ethernet/client",
            "pipe_compute" => "demo",
            "nvme_rw_driver" => "nvme_driver",
            "storage/stream_disk" => {
                rust.args(["--cfg", "storage_stream"]);
                "storage/disk"
            }
            "storage/managed" => {
                rust.args(["--cfg", "service_managed"]);
                "storage/service"
            }
            other => other,
        };
        let ok = rust
            .arg(user.join(format!("{source}.rs")))
            .args([
                "--edition=2024",
                "--target",
                &target,
                "-C",
                "panic=abort",
                "-C",
                if compact {
                    "opt-level=z"
                } else {
                    "opt-level=s"
                },
                "-C",
                if file_client || nvme_rw { modele } else { "relocation-model=static" },
                // v0.25.1 : contrôle des débordements entiers aussi en release.
                "-C",
                "overflow-checks=on",
                "-C",
                &linker,
                "-o",
            ])
            .arg(&output)
            .status()
            .expect("compilation du programme utilisateur");
        assert!(ok.success(), "édition de liens de {name}");
        if arm64 { protections_programmes::exiger_arm(&output); }
    }
    if pile_usb {
        println!("cargo::rerun-if-changed=../libs/xhci/src");
        let communs = ["--edition=2024", "--target", &target, "-Cpanic=abort", "-Copt-level=s", "-Cno-redzone=yes",
            "-Coverflow-checks=on", "-Ccodegen-units=1", &format!("-C{modele}")].map(String::from);
        let remap = format!("--remap-path-prefix={}/.rustup=/rustup", env::var("HOME").unwrap());
        let rlib = out.join("libxhci.rlib");
        let ok = Command::new(env::var_os("RUSTC").unwrap()).args(&communs).arg(&remap)
            .args(["--crate-type=rlib", "--crate-name=xhci", "../libs/xhci/src/lib.rs", "-o"]).arg(&rlib)
            .status().unwrap();
        assert!(ok.success(), "bibliothèque xHCI");
        let mut rust = Command::new(env::var_os("RUSTC").unwrap());
        if actif("PILE_USB_HOSTILE") {
            rust.args(["--cfg", "pilote_hostile"]);
        }
        let ok = rust.args(&communs).arg(&remap).args(liens.iter().map(|l| format!("-C{l}")))
            .args(["-Cstrip=symbols", "-Clink-arg=-zmax-page-size=4096"])
            .arg(format!("-Clink-arg=-T{}", script_service.display()))
            .arg("--extern").arg(format!("xhci={}", rlib.display()))
            .arg(user.join("usb/pilote.rs")).arg("-o").arg(out.join("pilote-usb.elf"))
            .status().unwrap();
        assert!(ok.success(), "pilote USB");
    }
    println!("cargo::rerun-if-changed=../../novaFS/src");
    println!("cargo::rerun-if-changed=../../novaFS/Cargo.toml");
    let service = user.join("novafs");
    let linker = script_service;
    let work = out.join("service-target");
    // Workspace et target-dir séparés pour que les dépendances invitées ne soient
    // jamais liées à l'ELF superviseur, même en compilation incrémentale.
    let options = [format!("-C{modele}")].into_iter().chain(liens.iter().map(|l| format!("-C{l}"))).collect::<Vec<_>>();
    let remap = format!("--remap-path-prefix={}/.rustup=/rustup", env::var("HOME").unwrap());
    let flags = options.iter().map(String::as_str).chain([
        remap.as_str(),
        "-Cno-redzone=yes",
        "-Coverflow-checks=on",
        "--cfg",
        "sha2_backend=\"soft\"",
        "--cfg",
        "chacha20_backend=\"soft\"",
        "--cfg",
        "poly1305_backend=\"soft\"",
        // Clés de sécurité : AES en logiciel, comme le reste.
        "--cfg",
        "aes_force_soft",
        "-Clink-arg=-zmax-page-size=4096",
        &format!("-Clink-arg=-T{}", linker.display()),
    ])
    .chain(options_arm.iter().map(String::as_str))
    .collect::<Vec<_>>()
    .join("\x1f");
    // Services des comptes et de cron : leurs paquets ont leur propre verrou.
    for nom in ["comptes", "cron"].into_iter().filter(|_| pile_usb) {
        let ok = Command::new(env::var_os("CARGO").unwrap())
            .args(["build", "--release", "--locked", "--target", &target])
            .current_dir(user.join(format!("novaauth/service-{nom}")))
            .env("CARGO_TARGET_DIR", &work).env("CARGO_ENCODED_RUSTFLAGS", &flags)
            .status().expect("compilation d'un service");
        assert!(ok.success(), "service {nom}");
        std::fs::copy(work.join(&target).join("release").join(nom), out.join(format!("{nom}.elf"))).unwrap();
    }
    let arm = env::var_os("CARGO_FEATURE_GESTIONNAIRE_4D").is_some();
    let q35 = env::var_os("CARGO_FEATURE_GESTIONNAIRE_4F").is_some();
    println!("cargo::rustc-check-cfg=cfg(gestionnaire_dynamique)");
    println!("cargo::rustc-check-cfg=cfg(gestionnaire_reprise)");
    if arm || q35 {
        assert!(!arm || !q35, "Un seul profil de gestionnaire");
        let isa = if q35 { "x86_64" } else { "aarch64" };
        assert_eq!(target, if q35 { "x86_64-unknown-none" } else { "aarch64-unknown-none-softfloat" });
        println!("cargo::rustc-cfg=gestionnaire_dynamique");
        println!("cargo::rerun-if-env-changed=NOVAOS_4D_REFUS");
        let manager = user.join("gestionnaire-4d");
        println!("cargo::rerun-if-changed=../user/gestionnaire-4d/acteur.ld");
        let control_linker = manager.join("acteur.ld").canonicalize().unwrap();
        let flags = flags.replace(&format!("-T{}", linker.display()), &format!("-T{}", control_linker.display()));
        println!("cargo::rerun-if-changed=../libs/catalogue-pilotes");
        println!("cargo::rerun-if-changed=../libs/gestionnaire-pilotes");
        assert!(Command::new("python3").args(["-B"]).arg(manager.join("preparer.py"))
            .arg(out.join("net_preparation.bin")).arg(&out).arg(isa).status().unwrap().success());
        let mut commande = Command::new(env::var_os("CARGO").unwrap());
        commande.args(["build", "--release", "--offline", "--locked", "--target", &target]);
        if q35 || env::var_os("CARGO_FEATURE_GESTIONNAIRE_4E1").is_some() {
            println!("cargo::rustc-cfg=gestionnaire_reprise");
            println!("cargo::rerun-if-env-changed=NOVAOS_4E1_CAS");
            commande.args(["--features", "reprise-4e1"]);
        }
        let built = commande
            .current_dir(manager).env("CARGO_TARGET_DIR", &work)
            .env("CARGO_ENCODED_RUSTFLAGS", format!("{flags}\x1f--cfg\x1fnovaos_mesure_tas_4d\x1f--cfg\x1fcurve25519_dalek_backend=\"serial\""))
            .env("CARGO_PROFILE_RELEASE_STRIP","symbols").env("NOVA_4D_OBJETS", &out).status().unwrap();
        assert!(built.success(), "construction des acteurs 4D");
        for name in ["gestionnaire", "pair"] {
            std::fs::copy(work.join(&target).join("release").join(name), out.join(format!("{name}.elf"))).unwrap();
            if arm64 { protections_programmes::exiger_arm(&out.join(format!("{name}.elf"))); }
        }
    }
    let mut cargo_service = Command::new(env::var_os("CARGO").unwrap());
    cargo_service.args(["build", "--release", "--locked", "--target", &target]);
    if env::var_os("CARGO_FEATURE_INSTALLATION_GPT").is_some() {
        cargo_service.args(["--features", "installation"]);
    }
    if env::var_os("CARGO_FEATURE_NOVAAUTH_LAB").is_some() {
        for path in ["src", "lab/guest.rs", "Cargo.toml"] {
            println!("cargo::rerun-if-changed=../user/novaauth/{path}");
        }
        cargo_service.args(["--features", "novaauth-lab"]);
    }
    if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3").is_some() {
        println!("cargo::rerun-if-changed=../abi/file_tx.rs");
        println!("cargo::rerun-if-changed=../user/novafs");
        println!("cargo::rerun-if-changed=../tests/novafs_t5/cut_probe.rs");
        println!("cargo::rerun-if-changed=../tests/novafs_t5/cost_probe.rs");
        let fault_variants = [
            ("CARGO_FEATURE_NOVAFS_T5_COST", "t5-cost"),
            ("CARGO_FEATURE_NOVAFS_T5_CUT", "t5-cut"),
            ("CARGO_FEATURE_NOVAFS_T4_EXIT_F1", "t4-exit-f1"),
            ("CARGO_FEATURE_NOVAFS_T4_EXIT_F2", "t4-exit-f2"),
            ("CARGO_FEATURE_NOVAFS_T4_FLIGHT", "t4-flight"),
        ];
        let mut enabled = fault_variants.iter().filter(|(name, _)| env::var_os(name).is_some());
        let selected = enabled.next();
        assert!(enabled.next().is_none(), "select one publication fault injection");
        let feature = if let Some((_, selected)) = selected {
            selected
        } else if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_DEATH").is_some() {
            "transactions-t3-death"
        } else if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_PREPARE_DEATH").is_some() {
            "transactions-t3-prepare-death"
        } else if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_PROBE").is_some() {
            "transactions-t3-observation"
        } else {
            "transactions-t3"
        };
        cargo_service.args(["--features", feature]);
    }
    if nvme_lab {
        cargo_service.args(["--features", "nvme-lab"]);
    }
    let result = cargo_service
        .current_dir(service)
        .env("CARGO_TARGET_DIR", &work)
        .env("CARGO_ENCODED_RUSTFLAGS", &flags)
        .status()
        .expect("compilation du service NovaFS");
    assert!(result.success(), "liaison du service NovaFS");
    std::fs::copy(
        work.join(&target).join("release/novaos-storage"),
        out.join("storage-media.bin"),
    )
    .unwrap();
    if arm64 { protections_programmes::exiger_arm(&out.join("storage-media.bin")); }

    println!("cargo::rerun-if-env-changed=NOVA_DOC_TRACE");
    println!("cargo::rerun-if-env-changed=NOVA_HISTORY_ENTRIES");
    println!("cargo::rerun-if-env-changed=NOVA_MORE_LINES");
    println!("cargo::rerun-if-env-changed=NOVA_MORE_COLUMNS");
    let components = manifest.join("../../components");
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "libraries",
        "coreutils",
        "shell",
        "vi",
    ] {
        println!(
            "cargo::rerun-if-changed={}",
            components.join(path).display()
        );
    }
    let mut cli = Command::new(env::var_os("CARGO").unwrap());
    if env::var_os("CARGO_FEATURE_NSH_NOVAFS_6F").is_some() {
        cli.args(["build", "--features", "nsh-novafs-6f"]);
        if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T5_PROBE").is_some() {
            println!("cargo::rerun-if-changed=../tests/novafs_t5/client.rs");
            cli.args(["--features","transactions-t5-probe"]);
        }
        if env::var_os("CARGO_FEATURE_NOVAFS_T4_REPLAY").is_some() {
            println!("cargo::rerun-if-changed=../tests/novafs_t4/client.rs");
            cli.args(["--features", "transactions-t4-replay"]);
        }
        if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_PROBE").is_some() {
            let feature = if env::var_os("CARGO_FEATURE_NOVAFS_TRANSACTIONS_T3_DEATH").is_some() {
                "transactions-t3-death"
            } else {
                "transactions-t3-probe"
            };
            cli.args(["--features", feature]);
        }
    } else if env::var_os("CARGO_FEATURE_NSH_HID_6E").is_some() {
        cli.args(["build", "--features", "nsh-hid-6e"]);
    } else {
        cli.arg("build");
    }
    let result = cli.args(["--release", "--locked", "--target", &target])
        .current_dir(&components)
        .env("CARGO_TARGET_DIR", &work)
        .env("CARGO_ENCODED_RUSTFLAGS", &flags)
        .status()
        .expect("compilation des ELF CLI");
    assert!(result.success(), "liaison des composants CLI");
    let mut catalog = String::from("&[");
    // Identifiants du manifeste de l’installation embarquée, indépendants des indices CLI.
    for &(name, installation) in installation::COMMANDS {
        let path = out.join(format!("{name}.elf"));
        std::fs::copy(work.join(&target).join("release").join(name), &path).unwrap();
        if arm64 { protections_programmes::exiger_arm(&path); }
        if name != "nsh" {
            let documentation = matches!(name, "ls" | "rm" | "vi" | "pwd" | "cat" | "head" | "tail" | "wc" | "more" | "cp" | "mv" | "touch" | "mkdir" | "rmdir");
            catalog.push_str(&format!("(include_bytes!({path:?}),{installation},{},{documentation}),", name == "probe"));
        } else {
            // Nom historique de l’image privée du lanceur, même ELF nsh.
            std::fs::copy(&path, out.join("shell.elf")).unwrap();
        }
    }
    // Admission explicite au catalogue de qualification. Les indices de la CLI
    // restent stables et le profil ordinaire n'importe aucune image externe.
    println!("cargo::rerun-if-env-changed=NOVA_THREAD_PROBE_ELF");
    if env::var_os("CARGO_FEATURE_THREAD_PROBE").is_some() {
        let source = PathBuf::from(env::var_os("NOVA_THREAD_PROBE_ELF")
            .expect("thread-probe exige un ELF natif explicitement sélectionné"))
            .canonicalize().expect("ELF du témoin externe absent");
        println!("cargo::rerun-if-changed={}", source.display());
        let admitted = out.join("thread-witness.elf");
        std::fs::copy(&source, &admitted).expect("admission du témoin externe");
        if arm64 { protections_programmes::exiger_arm(&admitted); }
        catalog.push_str(&format!("(include_bytes!({admitted:?}),crate::instance_abi::WITNESS,true,false),"));
    } else {
        // L’indice 15 est réservé au profil SDK.
        catalog.push_str("(&[],0,true,false),");
    }
    let sample = out.join("instance_sample.bin");
    catalog.push_str(&format!("(include_bytes!({sample:?}),crate::instance_abi::SAMPLE,false,false),"));
    catalog.push(']');
    std::fs::write(out.join("cli_catalog.rs"), catalog).unwrap();
}
