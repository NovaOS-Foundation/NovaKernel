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
pub extern "C" fn nova_vtd_arret_observable() {
    core::hint::black_box(0x5d02u64);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_vtd_reemploi_observable() {
    core::hint::black_box(0x5d03u64);
}

/// Huit allocations CPU ordinaires après le WAIT de retrait. Le témoin
/// extérieur connaît les huit adresses par sa propre marche des tables.
pub(super) fn qualifier_reemploi() -> bool {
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
        }
        for cadre in cadres.into_iter().flatten() {
            m.release_kernel_frame(cadre);
        }
        Ok(complet)
    })
    .unwrap_or(false)
}

fn verifier(ok: bool, e: &'static str) -> Result<(), &'static str> {
    if ok { Ok(()) } else { Err(e) }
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

pub(crate) fn executer() -> Result<(), &'static str> {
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
                | b"vtd-natif-dmafaute"
        ),
        "profil inconnu",
    )?;
    verifier(
        crate::smp::count() == 1 && crate::smp::index() == 0,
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
    let (a, f) = nic.ok_or("82574L absent")?;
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
    let description = novaos_vtd_multi::decrire(&dmar, &fs).map_err(|_| "couverture")?;
    verifier(
        description.unites.len() == 1
            && description.reservations.is_empty()
            && dmar[37] & 1 != 0
            && !description.sources_irq.iter().any(|s| s.adresse == a),
        "source IRQ ou RMRR",
    )?;
    let v = Inventaire::decouvrir(&[&dmar], &fs).map_err(|_| "DMAR stricte")?;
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
    verifier(
        tctl & 2 == 0
            && rctl & 2 == 0
            && ctl.r32(0xd0) == 0
            && [tx, rx].iter().all(|r| {
                [0x800, 0x804, 0x808, 0x810, 0x818]
                    .iter()
                    .all(|off| r.r32(*off) == 0)
            }),
        "NIC herite actif",
    )?;
    let cfg = |val| pci_ports::port(a.rid, 4, 2, val);
    if f.bus_master {
        cfg(Some(u32::from(f.command) & !4));
    }
    verifier(cfg(None) == u32::from(f.command) & !4, "fermeture NIC")?;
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
    let avant = memory::pinned_dma_frames();
    let code = crate::sched::process::executer_pilote_vtd(|owner| {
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
                ecam,
                natif::TransfertFroid {
                    titulaire: owner,
                    slot_mmio: 605,
                    x2apic: x2,
                    budget_cadres: budget,
                },
            )
        }
        .map_err(|_| "prise de propriete VT-d")?;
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
                && memory::pinned_dma_frames() == avant + 5,
            "reserve depassee",
        )?;
        natif::preparer(token, &[1, 2], 0x1000).map_err(|_| "preparation DMA")?;
        if cas == b"vtd-natif-dmafaute" {
            // Le générateur de faute de la fixture ne reçoit aucun argument
            // du pilote. L'unique adresse essayée est la garde non mappée.
            natif::preparer_sonde_de_garde(token).map_err(|_| "sonde hors domaine refusee")?;
            let ancien = r.r32(0x34);
            verifier(ancien == 0, "faute anterieure")?;
            let cmd = pci_ports::port(a.rid, 4, 2, None);
            bar.w32(0xd8, u32::MAX);
            bar.w32(0x3800, 0x5000);
            bar.w32(0x3804, 0);
            bar.w32(0x3808, 128);
            bar.w32(0x3810, 0);
            bar.w32(0x3818, 0);
            pci_ports::port(a.rid, 4, 2, Some(cmd | 0x404));
            bar.w32(0x400, 0x400fa);
            bar.w32(0x3818, 1);
            let faute = crate::hardware::block::io::wait(|| r.r32(0x34) & 2 != 0);
            bar.w32(0x400, bar.r32(0x400) & !2);
            let _ = bar.r32(8);
            pci_ports::port(a.rid, 4, 2, Some(cmd));
            verifier(faute.is_ok(), "faute DMA non confirmee")?;
            let faute = natif::examiner_faute(groupe)
                .map_err(|_| "faute DMA indeterminee")?
                .ok_or("enregistrement primaire absent")?;
            verifier(
                faute.rid == a.rid
                    && faute.page == 0x5000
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
            natif::retirer_ferme(token).is_err() && memory::pinned_dma_frames() == avant + 5,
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
        let cle = super::port_82574::installer(actif, bar, a.rid, aperture_msix).map_err(|e| {
            natif::quarantaine(actif);
            hal::log(format_args!("VTDM admission pilote refusee {e:?}"));
            "route ou PHY du pilote"
        })?;
        nova_vtd_racine_observable();
        if cas == b"vtd-natif-irqinattendue" {
            super::port_82574::verifier_irq_hors_session().map_err(|_| "IRQ non attribuee")?;
            return Err("interruption hors session confirmee");
        }
        Ok(cle)
    });
    let retire = super::port_82574::terminer();
    hal::log(format_args!(
        "VTDM pilote Ring3 resultat={code:?} retrait={retire} cadres={} IQH={} FSTS={:x}",
        memory::pinned_dma_frames() - avant,
        r.r64(0x80),
        r.r32(0x34)
    ));
    verifier(
        code == Ok(0) && retire && memory::pinned_dma_frames() == avant + 5,
        "pilote ou retrait incomplet",
    )?;
    Ok(())
}
