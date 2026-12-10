// SPDX-License-Identifier: MIT
//! Autorité de remise propre à la machine Q35 jetable, après ExitBootServices.
//! Cette source n'est pas liée à l'image physique.
use super::{natif, physical_domain};
use crate::hardware::{acpi, block::io::Region, discovery, pci_inventory as pci, pci_ports};
use crate::{
    boot, hal,
    memory::{self, firmware},
};
use alloc::vec::Vec;
use novaos_vtd_multi::{Adresse, Fonction, Inventaire};

// Repères d'exécution uniquement. Le banc arrête TCG sur RIP et relit le
// remappeur, les pages et les compteurs bloc sans écrire dans l'invité.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_racine_observable() {
    core::hint::black_box(0x5d01u64);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_bme_ferme_observable() {
    core::hint::black_box(0x5d05u64);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_arret_observable() {
    core::hint::black_box(0x5d02u64);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_reemploi_observable() {
    core::hint::black_box(0x5d03u64);
}

// Comparaison Q35 mono-émetteur. Garder la première série CPU déjà
// rendue par le domaine, puis choisir le moment de sa libération.
// Seule la marche des tables établit les cadres que l'allocateur fournit.
// Ces huit cadres sont la géométrie du banc (quatre tables et quatre pages).
type SerieCpu = [Option<memory::KernelFrame>; 8];
static TEMOIN_CPU: crate::sched::sync::Mutex<Option<SerieCpu>> =
    crate::sched::sync::Mutex::new(None);

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_marques_observables() {
    core::hint::black_box(0x5d07u64);
}

fn rendre_temoin() -> bool {
    let mut garde = TEMOIN_CPU.lock();
    let Some(cadres) = garde.as_ref() else { return false };
    if !cadres.iter().enumerate().all(|(i, slot)| {
        slot.as_ref().is_some_and(|cadre| {
            // Alias direct détenu par cette allocation, jamais délégué.
            let marque = unsafe { (cadre.alias() as *const u64).read_volatile() };
            marque == (0x4e56544400000000 | i as u64)
        })
    }) {
        return false;
    }
    nova_vtd_marques_observables();
    crate::heap::with_pages(|m| {
        let Some(serie) = garde.take() else { return Ok(false) };
        for cadre in serie.into_iter().flatten() {
            m.release_kernel_frame(cadre);
        }
        Ok(true)
    })
    .unwrap_or(false)
}

/// Huit allocations CPU ordinaires après le WAIT de retrait. Le témoin
/// extérieur connaît les huit adresses par sa propre marche des tables.
pub(super) fn qualifier_reemploi(incarnation: u64) -> bool {
    let retenir = incarnation == 1 && matches!(
        boot::scenario(), b"vtd-natif-multi-neuf" | b"vtd-natif-multi-reprise"
    );
    let mut garde = retenir.then(|| TEMOIN_CPU.lock());
    crate::heap::with_pages(|m| {
        let mut cadres = [const { None }; 8];
        let mut complet = true;
        for (i, slot) in cadres.iter_mut().enumerate() {
            let Ok(cadre) = m.take_kernel_frame() else {
                complet = false;
                break;
            };
            // Cadre exclusivement détenu par cette nouvelle allocation CPU.
            unsafe {
                (cadre.alias() as *mut u64).write_volatile(0x4e56544400000000 | i as u64);
            }
            *slot = Some(cadre);
        }
        if complet {
            nova_vtd_reemploi_observable();
            if let Some(slot) = garde.as_mut() {
                if slot.is_none() {
                    **slot = Some(cadres);
                    return Ok(true);
                }
            }
        }
        for cadre in cadres.into_iter().flatten() {
            m.release_kernel_frame(cadre);
        }
        Ok(complet)
    })
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub static NOVA_VTD_ETAPE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_etape_commune() {
    core::hint::black_box(0x5d04u64);
}

pub(super) fn etape_multi(n: u32) {
    if multi() {
        NOVA_VTD_ETAPE.store(n, core::sync::atomic::Ordering::Release);
        nova_vtd_etape_commune();
    }
}

// Le banc peut différer la réponse du pair jusqu'au retour du processus.
// Ce point ne commande ni périphérique ni attente de réponse.
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_perte_observable() {
    core::hint::black_box(0x5d05u64);
}

// Même porte que la collecte DD. Le titre refusé ne doit jamais obtenir les pages.
fn collecte_interdite(t: super::Token) -> bool {
    natif::avec_buffers(t, false, |_, _| Ok(())) == Err(super::Error::Denied)
}

// Unique chemin de lancement du banc, sérialisé par join puis terminer.
// Ce contrôle précoce ne constitue pas un allocateur concurrent de baux.
pub(super) fn admettre(
    installer: impl FnOnce(u64) -> core::result::Result<u64, &'static str>,
) -> core::result::Result<u64, &'static str> {
    if super::port_82574::titulaire_present() {
        return Err("titulaire present");
    }
    crate::sched::process::executer_pilote_vtd(installer)
}

pub(super) fn multi() -> bool {
    boot::scenario().starts_with(b"vtd-natif-multi-")
        || boot::scenario().starts_with(b"vtd-natif-x2multi-")
}
pub(crate) fn port_udp() -> bool { boot::scenario()==b"vtd-natif-udp4" }
pub(crate) fn suite_ip() -> bool { boot::scenario()==b"vtd-natif-suite" }
pub(crate) fn port_ip() -> bool {
    suite_ip() || port_udp() || matches!(boot::scenario(), b"vtd-natif-icmp" | b"vtd-natif-multi-icmp")
}

fn verifier(ok: bool, e: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(e) }
}
fn observer_registres(r: Region, phase: &str) -> Result<(), &'static str> {
    // Fenêtre vérifiée de la plateforme Q35. Le même lecteur est employé
    // dans l'image passive après validation indépendante des cartes EFI/Limine.
    let c = unsafe { super::lecture::lire(r.base()) }?;
    let presence = |v: Option<bool>| v.map(u8::from).unwrap_or(2);
    hal::log(format_args!(
        "VTDM registres {phase} VER={:x} CAP={:x} ECAP={:x} GSTS={:x} FSTS={:x} RT={} IQ={} IR={}",
        c.version, c.cap, c.ecap, c.gsts, c.fsts, u8::from(c.racine), presence(c.file), presence(c.interruptions)
    ));
    Ok(())
}
fn page(pa: u64, slot: usize) -> Result<Region, &'static str> {
    let plage_plateforme = (slot == 601 && pa == 0xe003_8000) || (slot == 605 && pa == 0xfed9_0000);
    if pa == 0
        || !(firmware::unlisted_extent(pa, 4096)
            || plage_plateforme && firmware::page_reservee_q35(pa))
    {
        hal::log(format_args!("VTDM aperture refusee pa={pa:x} slot={slot}"));
        return Err("aperture");
    }
    Region::map(pa, slot, 4096).map_err(|_| "mapping UC")
}
fn ahci_inactif(f: &pci::Function) -> Result<(), &'static str> {
    let pa = f.bars[5].ok_or("ABAR absent")?.base;
    let r = page(pa, 600)?;
    let pi = r.r32(0x0c);
    verifier(pi == 63 && r.r32(4) & 1 == 0, "AHCI changement en cours")?;
    for p in 0..6 {
        let o = 0x100 + p * 128;
        let cmd = r.r32(o + 0x18);
        let sact = r.r32(o + 0x34);
        let ci = r.r32(o + 0x38);
        hal::log(format_args!(
            "VTDM AHCI port={p} CMD={cmd:x} SACT={sact:x} CI={ci:x}"
        ));
        verifier(
            cmd & 0xc019 == 0 && sact == 0 && ci == 0,
            "AHCI herite actif",
        )?;
    }
    Ok(())
}

/// Tailles des BAR du modèle TCG fermé. Aucun sondage d'écriture sur les
/// voisins. QMP contrôle séparément leur géométrie effective avant la remise.
fn verifier_apertures(fonctions: &[(pci::Address, pci::Function)]) -> Result<(), &'static str> {
    let mut plages = Vec::new();
    for (a, f) in fonctions {
        for (i, b) in f
            .bars
            .iter()
            .enumerate()
            .filter_map(|(i, b)| b.map(|b| (i, b)))
        {
            let io = b.kind == pci::BarKind::Io;
            let n = match (f.vendor, f.device, i, io) {
                (0x8086, 0x10d3, 0 | 1, false) => 0x20000,
                (0x8086, 0x10d3, 2, true) => 32,
                (0x8086, 0x10d3, 3, false) => 0x4000,
                (0x1af4, 0x1042, 4, false) => 16384,
                (0x1af4, 0x1042, 1, false) => 4096,
                (0x1af4, 0x1001, 0, true) => 128,
                (0x1af4, 0x1001, 1, false) => 4096,
                (0x8086, 0x2922, 4, true) => 32,
                (0x8086, 0x2922, 5, false) => 4096,
                (0x8086, 0x2930, 4, true) => 64,
                _ => return Err("BAR de plateforme inconnue"),
            };
            let fin = b.base.checked_add(n).ok_or("limite BAR")?;
            verifier(
                b.base % n == 0
                    && (!io || fin <= 65536)
                    && plages.iter().all(|&(type_io, debut, limite)| {
                        io != type_io || fin <= debut || limite <= b.base
                    }),
                "chevauchement BAR",
            )?;
            if !io {
                verifier(
                    firmware::unlisted_extent(b.base, n),
                    "BAR hors fenetre MMIO",
                )?;
            }
            hal::log(format_args!(
                "VTDM BAR rid={:02x} index={i} io={} base={:x} octets={n}",
                a.device * 8 + a.function,
                u8::from(io),
                b.base
            ));
            plages.try_reserve(1).map_err(|_| "budget BAR")?;
            plages.push((io, b.base, fin));
        }
    }
    Ok(())
}

// Profil VirtIO PCI legacy du banc, sans pilote bloc NovaOS. Le statut zéro
// signifie que la réinitialisation du périphérique est achevée (VirtIO §2.4).
// Ni la lecture du statut ni le test ne soumettent de commande de stockage.
fn disque_reinitialise(f: &pci::Function) -> Result<u16, &'static str> {
    let b = f.bars[0].ok_or("BAR de statut VirtIO")?;
    verifier(
        f.command & 1 != 0
            && b.kind == pci::BarKind::Io
            && (0x1000..=0xff80).contains(&b.base)
            && b.base & 0x7f == 0,
        "aperture VirtIO",
    )?;
    let port = b.base as u16 + 18;
    let statut: u8;
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") statut, options(nostack, preserves_flags));
    }
    hal::log(format_args!("VTDM disque VirtIO statut={statut:x}"));
    verifier(statut == 0, "stockage VirtIO encore actif")?;
    Ok(port)
}

// Calibrage des seules BAR mémoire 32 bits du NIC à froid. Le décodage
// et BME sont fermés pendant la lecture du masque. Toujours restaurer la
// valeur originale avant vérification. Les BAR des voisins sont en lecture seule.
fn taille_bar_nic(rid: u16, indice: usize, base: u64, attendue: u64) -> Result<(), &'static str> {
    let cmd = pci_ports::port(rid, 4, 2, None);
    verifier(cmd & 4 == 0, "BME avant dimensionnement")?;
    let off = 0x10 + indice * 4;
    let original = pci_ports::port(rid, off, 4, None);
    verifier(
        original & 7 == 0 && u64::from(original & !15) == base,
        "type BAR",
    )?;
    pci_ports::port(rid, 4, 2, Some(cmd & !3));
    if pci_ports::port(rid, 4, 2, None) != cmd & !3 {
        return Err("decodage NIC non ferme");
    }
    pci_ports::port(rid, off, 4, Some(u32::MAX));
    let masque = pci_ports::port(rid, off, 4, None);
    pci_ports::port(rid, off, 4, Some(original));
    verifier(
        pci_ports::port(rid, off, 4, None) == original,
        "restauration BAR",
    )?;
    let octets = u64::from((!(masque & !15)).wrapping_add(1));
    verifier(
        octets == attendue && base % octets == 0,
        "taille BAR du modele",
    )?;
    pci_ports::port(rid, 4, 2, Some(cmd));
    verifier(
        pci_ports::port(rid, 4, 2, None) == cmd,
        "restauration decodage",
    )
}

/// Le scratch ACPI est réservé au BSP avant le lancement des AP.
pub(crate) fn capturer_dmar() -> Result<Vec<u8>, &'static str> {
    let mut dmar = Vec::new();
    let inv = acpi::discover_with(
        boot::rsdp_physical().ok_or("RSDP")?,
        firmware::copy_acpi,
        |sig, t| {
            if sig == *b"DMAR" {
                if !dmar.is_empty() {
                    return Err(acpi::Error::Format);
                }
                dmar.try_reserve_exact(t.len())
                    .map_err(|_| acpi::Error::NoMemory)?;
                dmar.extend_from_slice(t);
            }
            Ok(())
        },
    )
    .map_err(|_| "tables ACPI")?;
    verifier(
        inv.ecam.as_slice()
            == [acpi::Ecam {
                base: 0xe0000000,
                segment: 0,
                first_bus: 0,
                last_bus: 255,
            }],
        "MCFG",
    )?;
    Ok(dmar)
}

pub(crate) fn executer(dmar: Vec<u8>) -> Result<(), &'static str> {
    let cpuid = core::arch::x86_64::__cpuid;
    verifier(cpuid(1).ecx & (1 << 31) != 0, "profil virtuel requis")?;
    let hv = cpuid(0x40000000);
    verifier(
        hv.eax >= 0x40000000
            && hv.ebx.to_le_bytes() == *b"TCGT"
            && hv.ecx.to_le_bytes() == *b"CGTC"
            && hv.edx.to_le_bytes() == *b"GTCG",
        "autorite de plateforme hors banc TCG",
    )?;
    let cas = boot::scenario();
    verifier(
        matches!(
            cas,
            b"vtd-natif-msi"
                | b"vtd-natif-udp4"
                | b"vtd-natif-suite"
                | b"vtd-natif-icmp"
                | b"vtd-natif-msix"
                | b"vtd-natif-x2msi"
                | b"vtd-natif-x2msix"
                | b"vtd-natif-sata"
                | b"vtd-natif-xhci"
                | b"vtd-natif-nvme"
                | b"vtd-natif-sans-unite"
                | b"vtd-natif-piloteperdu"
                | b"vtd-natif-delai"
                | b"vtd-natif-irqinattendue"
                | b"vtd-natif-initpartielle"
                | b"vtd-natif-multi-msi"
                | b"vtd-natif-multi-neuf"
                | b"vtd-natif-multi-reprise"
                | b"vtd-natif-multi-icmp"
                | b"vtd-natif-multi-msix"
                | b"vtd-natif-multi-faute"
                | b"vtd-natif-multi-piloteperdu"
                | b"vtd-natif-multi-attente"
                | b"vtd-natif-multi-scelle"
                | b"vtd-natif-multi-pendant-msix"
                | b"vtd-natif-multi-contention"
                | b"vtd-natif-x2multi-msi"
                | b"vtd-natif-x2multi-msix"
                | b"vtd-natif-dmafaute"
        ),
        "profil inconnu",
    )?;
    verifier(
        ((multi() && !port_ip()) || crate::smp::count() == 1) && crate::smp::index() == 0,
        "profil BSP",
    )?;
    let mut pci = Vec::new();
    let mut complet = true;
    pci::enumerate(
        &mut discovery::Config,
        pci::BusRange {
            segment: 0,
            first: 0,
            last: 255,
        },
        |a, f| {
            if let Ok(f) = f
                && pci.try_reserve(1).is_ok()
            {
                pci.push((a, f));
            } else {
                complet = false;
            }
        },
    )
    .map_err(|_| "enumeration PCI")?;
    verifier(complet, "inventaire PCI incomplet")?;
    for (_, f) in &pci {
        match (f.class, f.subclass, f.interface) {
            (0x0c, 3, 0x30) => return Err("propriete xHCI non remise"),
            (1, 8, 2) => return Err("propriete NVMe non remise"),
            _ => (),
        }
    }
    verifier_apertures(&pci)?;
    let mut fs = Vec::new();
    let mut nic = None;
    let mut disque_actif = None;
    let mut plateforme = 0;
    let mut disques = [None; 2];
    for (a, f) in &pci {
        let rid = u16::from_be_bytes([a.bus, a.device * 8 + a.function]);
        let addr = Adresse {
            segment: a.segment,
            rid,
        };
        let classe = u32::from_be_bytes([0, f.class, f.subclass, f.interface]);
        hal::log(format_args!(
            "VTDM PCI RID={rid:04x} {:04x}:{:04x} CMD={:x}",
            f.vendor, f.device, f.command
        ));
        verifier(
            a.bus == 0 && f.header & 127 == 0 && !f.msi_armed && !f.rom_enabled,
            "pont, MSI ou ROM herites",
        )?;
        match (f.vendor, f.device, rid) {
            (0x8086, 0x29c0, 0) => plateforme |= 1,
            (0x8086, 0x2918, 248) => plateforme |= 2,
            (0x8086, 0x2930, 251) => plateforme |= 4,
            (0x8086, 0x2922, 250) => {
                ahci_inactif(f)?;
                plateforme |= 8;
            }
            (0x1af4, 0x1001, 0x28 | 0x30) if classe == 0x010000 => {
                let i = usize::from(rid == 0x30);
                disques[i] = Some(disque_reinitialise(f)?);
            }
            (0x1af4, 0x1042, 0x40) if multi() && classe >> 16 == 1 && disque_actif.is_none() => {
                let b = f.bars[4].ok_or("BAR témoin")?;
                verifier(
                    f.command & 2 != 0 && !f.msi_armed,
                    "témoin sans accès CPU ou IRQ héritée",
                )?;
                let common = Region::map(b.base, 700, 0x4000).map_err(|_| "aperture témoin")?;
                // VirtIO §2.4, reset terminé. Aucune file héritée ni requête
                // en vol sur le périphérique jetable remis par la plateforme.
                verifier(
                    common.r8(20) == 0 && common.r16(28) == 0,
                    "file témoin héritée",
                )?;
                disque_actif = Some((addr, f.pcie, f.command, common));
            }
            (0x8086, 0x10d3, _) if nic.is_none() && classe == 0x020000 && f.header == 0 => {
                nic = Some((addr, *f));
            }
            _ => return Err("demandeur non pris en charge"),
        }
        fs.try_reserve(1).map_err(|_| "budget PCI")?;
        fs.push(Fonction {
            adresse: addr,
            titulaire: Some(addr),
            classe,
            pont: None,
        });
    }
    verifier(
        (plateforme == 15 && disques == [None, None])
            || (plateforme == 7 && disques.iter().all(Option::is_some) && disques[0] != disques[1]),
        "topologie du banc",
    )?;
    verifier(disque_actif.is_some() == multi(), "remise du témoin")?;
    let (a, f) = nic.ok_or("82574L absent")?;
    let description = novaos_vtd_multi::decrire(&dmar, &fs).map_err(|_| "couverture")?;
    verifier(
        description.unites.len() == 1
            && description.reservations.is_empty()
            && dmar[37] & 1 != 0
            && !description.sources_irq.iter().any(|s| s.adresse == a),
        "source IRQ ou RMRR",
    )?;
    let v = Inventaire::decouvrir_groupes(&[&dmar], &fs).map_err(|_| "DMAR stricte")?;
    let unite = v.unite(a).map_err(|_| "DRHD")?;
    verifier(unite == 0xfed90000, "aperture Q35")?;
    let r = page(unite, 605)?;
    verifier(natif::initialement_froide(r), "unite VT-d deja utilisee")?;
    let ecam = page(0xe0000000 + (u64::from(a.rid) << 12), 601)?;
    let capacites = || novaos_vtd_multi::CapacitesEndpoint::lire(|off| Some(ecam.r32(off)));
    verifier(
        capacites().is_ok_and(|c| c.compatible_sans_cache()),
        "capacites PCIe non admises",
    )?;
    let base = f.bars[0].ok_or("BAR NIC")?.base;
    verifier(
        f.command & 2 != 0 && base & 0x1ffff == 0 && firmware::unlisted_extent(base, 0x20000),
        "BAR NIC ambigu",
    )?;
    let ctl = page(base, 602)?;
    let tx = page(base + 0x3000, 603)?;
    let rx = page(base + 0x2000, 604)?;
    let tctl = ctl.r32(0x400);
    let rctl = ctl.r32(0x100);
    hal::log(format_args!(
        "VTDM NIC TCTL={tctl:x} RCTL={rctl:x} IMS={:x}",
        ctl.r32(0xd0)
    ));
    let moteurs_fermes = || {
        ctl.r32(0x400) & 2 == 0
            && ctl.r32(0x100) & 2 == 0
            && ctl.r32(0xd0) == 0
            && [tx, rx].iter().all(|r| {
                [0x800, 0x804, 0x808, 0x810, 0x818]
                    .iter()
                    .all(|off| r.r32(*off) == 0)
            })
    };
    verifier(moteurs_fermes(), "NIC herite actif")?;
    let (_, express, _) = super::port_82574::capacites(a.rid).map_err(|_| "capacite PCIe NIC")?;
    let observer = || super::fermeture::Observation {
        commande: ecam.r16(4),
        statut_pcie: ecam.r16(express + 0x0a),
        moteurs_fermes: moteurs_fermes(),
        unite_froide: natif::initialement_froide(r),
    };
    // La plateforme TCG isolée a remis le NIC à files vierges. Aucune
    // branche de l'image physique n'a accès à cette autorité de laboratoire.
    let cycles = || unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    };
    let debut = cycles();
    super::fermeture::fermer_bme(f.command, observer, |c| {
        pci_ports::port(a.rid, 4, 2, Some(u32::from(c)));
    })?;
    if cas == b"vtd-natif-icmp" || port_udp() || suite_ip() {
        let duree = cycles().checked_sub(debut).ok_or("compteur TSC non monotone")?;
        hal::log(format_args!("VTDM fermeture BME RID={:04x} cycles_tsc={duree}", a.rid));
        observer_registres(r, "froids")?;
        nova_vtd_bme_ferme_observable();
    }
    if let Some((adresse, _, commande, common)) = disque_actif {
        verifier(
            common.r8(20) == 0
                && common.r16(28) == 0
                && pci_ports::port(adresse.rid, 4, 2, None) == u32::from(commande),
            "remise témoin devenue périmée",
        )?;
        pci_ports::port(adresse.rid, 4, 2, Some(u32::from(commande) & !4));
        verifier(
            pci_ports::port(adresse.rid, 4, 2, None) == u32::from(commande) & !4,
            "BME témoin",
        )?;
    }
    hal::log(format_args!(
        "VTDM unite {unite:x} CAP={:x} ECAP={:x} GSTS={:x}",
        r.r64(8),
        r.r64(16),
        r.r32(0x1c)
    ));
    let x2 = crate::arch::mode_irq_ethernet().ok_or("LAPIC non disponible")?;
    verifier(
        x2 == cas.starts_with(b"vtd-natif-x2"),
        "mode APIC inattendu",
    )?;
    taille_bar_nic(a.rid, 0, base, 0x20000)?;
    let aperture_msix = if cas.ends_with(b"msix") {
        let b = f.bars[3].ok_or("BAR MSI-X absente")?;
        taille_bar_nic(a.rid, 3, b.base, 0x4000)?;
        verifier(
            firmware::unlisted_extent(b.base, 0x4000)
                && (b.base + 0x4000 <= base || base + 0x20000 <= b.base),
            "aperture MSI-X",
        )?;
        Some((
            Region::map(b.base, 650, 0x4000).map_err(|_| "BAR MSI-X")?,
            3,
        ))
    } else {
        None
    };
    let bar = Region::map(base, 610, 0x20000).map_err(|_| "BAR 82574L")?;
    // Même garde pendant la préparation du témoin et la reprise native.
    // Le profil fermé Q35 exclut reconfiguration, autres auteurs et hotplug.
    let boot_initial=crate::boot_id::current().ok_or("identite du demarrage")?;
    let perimetre=v.perimetre_froid(a).map_err(|_|"perimetre initial")?;
    let gel=||crate::boot_id::current()==Some(boot_initial) && moteurs_fermes()
        && ecam.r16(4)&4==0 && ecam.r16(express+10)&32==0
        && pci.iter().all(|(b,f)| {
            let rid=u16::from_be_bytes([b.bus,b.device*8+b.function]);
            let cmd=if rid==a.rid {f.command & !4}else{f.command};
            pci_ports::port(rid,0,4,None)==(u32::from(f.vendor)|(u32::from(f.device)<<16))
                && pci_ports::port(rid,4,2,None)==u32::from(cmd)
        });
    let maintien=|boot,base,p:&novaos_vtd_multi::Perimetre|boot==boot_initial && base==unite && *p==perimetre && gel();
    let heritage=if port_udp(){
        let (_,largeur,_)=v.groupe_avec_ponts(a,x2,&[]).map_err(|_|"groupe UDP")?;
        let n=memory::pinned_dma_frames();
        let pa=unsafe{natif::preparer_heritage(r,largeur,gel)}.map_err(|_|"temoin dormant")?;
        verifier(memory::pinned_dma_frames()==n+1,"page de plateforme")?;
        Some(pa)
    }else{None};
    let avant = memory::pinned_dma_frames();
    let disque = if let Some((adresse, express, _, _)) = disque_actif {
        Some((
            adresse,
            express,
            Region::map(0xe0000000 + (u64::from(adresse.rid) << 12), 706, 4096)
                .map_err(|_| "ECAM témoin")?,
        ))
    } else {
        None
    };
    let faute_voisin = cas == b"vtd-natif-multi-faute";
    let pilote_perdu = matches!(cas, b"vtd-natif-multi-piloteperdu" | b"vtd-natif-multi-attente");
    let refus_fermeture = matches!(cas, b"vtd-natif-multi-scelle" | b"vtd-natif-multi-pendant-msix");
    let mut ancien: Option<super::Token> = None;
    for tour in 0..if multi() && !faute_voisin && !pilote_perdu && !refus_fermeture {
        2
    } else {
        1
    } {
        let code = admettre(|owner| {
            // La plateforme Q35 fermée exclut les acteurs cachés, le hotplug,
            // le firmware concurrent et les alias. Un PC doit l'établir séparément.
            let budget = if cas == b"vtd-natif-initpartielle" {
                11
            } else {
                13
            };
            let groupe = unsafe {
                natif::installer(
                    &v,
                    a,
                    &[(a, natif::Configuration::Express(ecam))],
                    natif::Transfert {
                        origine: match heritage {
                            Some(ancienne)=>natif::Origine::Dormante{ancienne,maintien:&maintien},
                            None=>natif::Origine::Froide,
                        },
                        ponts: &[],
                        titulaire: owner,
                        slot_mmio: 605,
                        x2apic: x2,
                        budget_cadres: budget,
                    },
                )
            }
            .map_err(|_| "prise de propriete VT-d")?;
            if let Some((adresse, express, cfg)) = disque
                && tour == 0
            {
                let proprietaire = crate::boot_id::nouveau_handle().ok_or("identité témoin")?;
                verifier(
                    proprietaire != owner && v.unite(adresse) == Ok(groupe.unit),
                    "unité témoin",
                )?;
                let config = if express {
                    natif::Configuration::Express(cfg)
                } else {
                    natif::Configuration::PciConventionnel(cfg)
                };
                let g = unsafe {
                    natif::installer(
                        &v,
                        adresse,
                        &[(adresse, config)],
                        natif::Transfert {
                            origine: natif::Origine::Froide,
                            ponts: &[],
                            titulaire: proprietaire,
                            slot_mmio: 605,
                            x2apic: x2,
                            budget_cadres: 15,
                        },
                    )
                }
                .map_err(|e| {
                    hal::log(format_args!("VTDM remise disque {e:?}"));
                    "remise domaine témoin"
                })?;
                if cas == b"vtd-natif-multi-contention" {
                    super::contention_q35::verifier([(groupe, owner), (g, proprietaire)])
                        .map_err(|_| "admissions concurrentes")?;
                }
                let bail = physical_domain(g, proprietaire).map_err(|_| "bail témoin")?;
                crate::hardware::block::temoin_vtd::demarrer(bail, adresse.rid as u8)
                    .map_err(|_| "démarrage témoin")?;
                etape_multi(1);
            }
            let cadres_attendus = avant + 5 + if multi() { 10 } else { 0 };
            verifier(
                !natif::initialement_froide(r),
                "racine active consideree libre",
            )?;
            verifier(
                physical_domain(groupe, owner + 1).is_err(),
                "titulaire etranger admis",
            )?;
            let token = physical_domain(groupe, owner).map_err(|_| "ouverture")?;
            verifier(
                natif::preparer(token, &[1; 5], 0x1000) == Err(super::Error::Exhausted)
                    && memory::pinned_dma_frames() == cadres_attendus,
                "reserve depassee",
            )?;
            if multi() {
                hal::log(format_args!(
                    "BAIL5 reserve pid={owner} demande=5 refus=Exhausted cadres={}",
                    memory::pinned_dma_frames() - avant
                ));
            }
            natif::preparer(token, &[1, 2], 0x1000).map_err(|_| "preparation DMA")?;
            if cas == b"vtd-natif-dmafaute" || faute_voisin {
                // Le générateur de faute de la fixture ne reçoit aucun argument
                // du pilote. L'unique adresse essayée est la garde non mappée.
                natif::preparer_sonde_de_garde(token).map_err(|_| "sonde hors domaine refusee")?;
                let garde = if faute_voisin { 0x10000 } else { 0x5000 };
                let fermeture = || {
                    if r.r32(0x34) != 0 {
                        return Err(super::Error::Quarantined);
                    }
                    let cmd = pci_ports::port(a.rid, 4, 2, None);
                    bar.w32(0xd8, u32::MAX);
                    bar.w32(0x3800, garde as u32);
                    bar.w32(0x3804, 0);
                    bar.w32(0x3808, 128);
                    bar.w32(0x3810, 0);
                    bar.w32(0x3818, 0);
                    pci_ports::port(a.rid, 4, 2, Some(cmd | 0x404));
                    bar.w32(0x400, 0x400fa);
                    bar.w32(0x3818, 1);
                    let observe = crate::hardware::block::io::wait(|| r.r32(0x34) & 2 != 0);
                    bar.w32(0x400, bar.r32(0x400) & !2);
                    let _ = bar.r32(8);
                    pci_ports::port(a.rid, 4, 2, Some(cmd));
                    if observe.is_err()
                        || pci_ports::port(a.rid, 4, 2, None) != cmd
                        || cmd & 4 != 0
                        || bar.r32(0x400) & 2 != 0
                    {
                        return Err(super::Error::Quarantined);
                    }
                    Ok(())
                };
                let faute = if faute_voisin {
                    etape_multi(7);
                    natif::faute_confinee(token, garde, fermeture)
                        .map_err(|_| "faute commune non résolue")?
                } else {
                    fermeture().map_err(|_| "faute DMA non confirmée")?;
                    natif::examiner_faute(groupe)
                        .map_err(|_| "faute DMA indeterminee")?
                        .ok_or("enregistrement primaire absent")?
                };
                verifier(
                    faute.rid == a.rid
                        && faute.page == garde
                        && faute.cause == 6
                        && physical_domain(groupe, owner) == Err(super::Error::Quarantined)
                        && natif::retirer_ferme(token).is_err(),
                    "faute DMA non attribuable",
                )?;
                hal::log(format_args!(
                    "VTDM faute DMA materielle rid={:04x} iova={:x} cause={:x} quarantaine=true",
                    faute.rid, faute.page, faute.cause
                ));
                return Err("faute DMA confirmee");
            }
            natif::retirer_ferme(token).map_err(|_| "retrait ferme")?;
            verifier(
                natif::retirer_ferme(token).is_err()
                    && memory::pinned_dma_frames() == cadres_attendus,
                "retrait perime ou fuite",
            )?;
            let actif = physical_domain(groupe, owner).map_err(|_| "bail pilote")?;
            hal::log(format_args!(
                "VTDM source fermee restitution=6 racine={:x} GSTS={:x} epochs={}/{}",
                r.r64(0x20),
                r.r32(0x1c),
                token.epoch,
                actif.epoch
            ));
            if let Some(precedent) = ancien {
                verifier(
                    actif.incarnation > precedent.incarnation
                        && actif.owner != precedent.owner
                        && natif::retirer_ferme(precedent).is_err()
                        && physical_domain(groupe, precedent.owner).is_err(),
                    "ancienne incarnation encore admise",
                )?;
            }
            hal::log(format_args!(
                "VTDM admission incarnation={} epoque={}",
                actif.incarnation, actif.epoch
            ));
            if cas == b"vtd-natif-multi-reprise" && ancien.is_some() {
                // Aucun droit DMA sur le témoin. Retour par la voie ordinaire,
                // après le retrait complet précédent et avant la nouvelle file.
                verifier(rendre_temoin(), "cadres CPU avant seconde installation")?;
                hal::log(format_args!("BAIL5 temoin CPU avant installation marques=8 rendus=8"));
            }
            let cle =
                super::port_82574::installer(actif, bar, a.rid, aperture_msix).map_err(|e| {
                    natif::quarantaine(actif);
                    hal::log(format_args!("VTDM admission pilote refusee {e:?}"));
                    "route ou PHY du pilote"
                })?;
            // Le successeur a ses pages et sa route. Un refus ne peut donc
            // plus être expliqué par la seule absence de file installée.
            if let Some(precedent) = ancien {
                if !collecte_interdite(precedent) {
                    natif::quarantaine(actif);
                    return Err("collecte ancienne admise");
                }
                hal::log(format_args!(
                    "BAIL5 collecte refusee pid={} incarnation={} epoque={} successeur={owner}",
                    precedent.owner, precedent.incarnation, precedent.epoch
                ));
            }
            ancien = Some(actif);
            etape_multi(2);
            if cas == b"vtd-natif-icmp" || port_udp() || suite_ip() {
                observer_registres(r, "propres")?;
            }
            nova_vtd_racine_observable();
            if cas == b"vtd-natif-irqinattendue" {
                super::port_82574::verifier_irq_hors_session().map_err(|_| "IRQ non attribuee")?;
                return Err("interruption hors session confirmee");
            }
            Ok(cle)
        });
        // Observer AVANT terminer(), qui retire aussi l'autorisation.
        // Même si le contrôle échoue, exécuter la coupure de sûreté.
        let perte = !pilote_perdu || ancien.is_some_and(|t| {
            code == Err("faute Ring 3") && super::port_82574::perte_confirmee(t)
        });
        if pilote_perdu && perte {
            nova_vtd_perte_observable();
        }
        let retire = super::port_82574::terminer();
        hal::log(format_args!(
            "VTDM pilote Ring3 resultat={code:?} retrait={retire} cadres={} IQH={} FSTS={:x}",
            memory::pinned_dma_frames() - avant,
            r.r64(0x80),
            r.r32(0x34)
        ));
        if faute_voisin || pilote_perdu || refus_fermeture {
            let attendu = if faute_voisin {
                Err("faute DMA confirmee")
            } else if pilote_perdu {
                Err("faute Ring 3")
            } else if cas == b"vtd-natif-multi-pendant-msix" {
                Ok(crate::abi::DENIED)
            } else {
                Ok(crate::abi::REFUSED)
            };
            if pilote_perdu || refus_fermeture {
                let t = ancien.ok_or("titre perdu absent")?;
                verifier(
                    perte && !retire
                        && physical_domain(t.group, t.owner) == Err(super::Error::Quarantined)
                        && natif::retirer_ferme(t) == Err(super::Error::Denied)
                        && collecte_interdite(t),
                    "droits ou restitution apres perte",
                )?;
                if refus_fermeture || cas == b"vtd-natif-multi-attente" {
                    verifier(super::port_82574::sans_droit(t), "autorisation residuelle")?;
                    let cadres = natif::retenus_q35(t).map_err(|_| "cadres non reserves")?;
                    hal::log(format_args!("BAIL6 retenus={cadres:?} droit=0"));
                }
                hal::log(format_args!(
                    "BAIL5 quarantaine pid={} incarnation={} epoque={} admission=Quarantined retrait=Denied collecte=Denied",
                    t.owner, t.incarnation, t.epoch
                ));
            }
            let retenus = if faute_voisin { 6 } else { 8 };
            verifier(
                code == attendu
                    && !retire
                    && memory::pinned_dma_frames() == avant + 15 + retenus,
                "quarantaine individuelle",
            )?;
            crate::hardware::block::temoin_vtd::progression("apres panne NIC")
                .map_err(|_| "voisin indisponible")?;
            etape_multi(8);
            crate::hardware::block::temoin_vtd::terminer().map_err(|_| "retrait voisin sain")?;
            verifier(
                memory::pinned_dma_frames() == avant + 5 + retenus,
                "réemploi prématuré",
            )?;
            etape_multi(9);
            return Ok(());
        }
        verifier(
            code == Ok(0)
                && retire
                && memory::pinned_dma_frames() == avant + 5 + if multi() { 10 } else { 0 },
            "pilote ou retrait incomplet",
        )?;
        if multi() {
            crate::hardware::block::temoin_vtd::progression("apres retrait NIC")
                .map_err(|_| "stockage après retrait")?;
            etape_multi(5);
        }
    }
    if multi() {
        crate::hardware::block::temoin_vtd::terminer().map_err(|_| "retrait témoin")?;
        verifier(
            memory::pinned_dma_frames() == avant + 5,
            "cadres témoin retenus",
        )?;
        if cas == b"vtd-natif-multi-neuf" {
            verifier(rendre_temoin(), "cadres CPU du premier retrait")?;
            hal::log(format_args!("BAIL5 temoin CPU intact marques=8 rendus=8"));
        }
        etape_multi(6);
    }
    Ok(())
}
