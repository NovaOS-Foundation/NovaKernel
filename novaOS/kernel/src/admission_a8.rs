// SPDX-License-Identifier: MIT
//! Profil passif. Les cadres du chargeur restent réservés jusqu'à l'arrêt.
use crate::{
    boot,
    console::Console,
    hal,
    hardware::{acpi, physical_dma},
    memory::firmware,
    sched::process,
};
use alloc::{format, vec::Vec};
use core::arch::x86_64::__cpuid;
#[path = "../../boot/preparation-a8/plan.rs"]
mod plan;
#[path = "../../boot/preparation-a8/rapport.rs"]
mod rapport;

const GESTIONNAIRE: &[u8] = include_bytes!(env!("NOVA_A8_GESTIONNAIRE"));
const ALX: &[u8] = include_bytes!(concat!(env!("NOVA_PAQUETS_ETHERNET"), "/alx.elf"));
const INTEL: &[u8] = include_bytes!(concat!(env!("NOVA_PAQUETS_ETHERNET"), "/e1000e.elf"));

fn cpu() -> ([u8; 48], u32) {
    let mut nom = [0; 48];
    if __cpuid(0x80000000).eax >= 0x80000004 {
        for (i, dst) in nom.chunks_exact_mut(16).enumerate() {
            let r = __cpuid(0x80000002 + i as u32);
            for (p, w) in dst.chunks_exact_mut(4).zip([r.eax, r.ebx, r.ecx, r.edx]) {
                p.copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    (nom, __cpuid(1).eax)
}

fn observer(ident: u32, classe: u32, typ: u64, digests: &[u64; 8]) -> Result<u64, &'static str> {
    let mut demande = [0; 12];
    demande[..4].copy_from_slice(&[plan::REQUETE, ident.into(), classe.into(), typ]);
    demande[4..].copy_from_slice(digests);
    let code =
        process::observer_pci(GESTIONNAIRE, &demande).ok_or("gestionnaire Ring 3 interrompu")?;
    if code & !0xff != plan::REPONSE {
        return Err("catalogue ou gestionnaire refuse");
    }
    Ok(code & 0xff)
}
fn bilan(ecrire: &mut impl FnMut(&str)) -> Result<(), &'static str> {
    let page = boot::inventaire_a8().ok_or("remise chargeur inaccessible")?;
    let inv = rapport::lire(&page)?;
    ecrire(if inv.secure {
        "Secure Boot actif | origine USB UEFI | profil STANDARD"
    } else {
        "Secure Boot inactif | origine USB UEFI | confiance reduite"
    });
    ecrire(&format!(
        "Modele SMBIOS : {}",
        inv.modele.unwrap_or("indetermine")
    ));
    let (nom, sig) = cpu();
    let nom = core::str::from_utf8(&nom)
        .ok()
        .map(|s| s.trim_matches([' ', '\0']))
        .filter(|s| !s.is_empty() && s.bytes().all(|c| (32..=126).contains(&c)))
        .unwrap_or("inconnu");
    ecrire(&format!("CPU {nom} [{sig:08x}]"));
    use limine::memory_map::EntryType;
    let mem = boot::memory()?
        .entries
        .iter()
        .filter(|e| e.entry_type == EntryType::USABLE)
        .try_fold(0u64, |a, e| a.checked_add(e.length))
        .ok_or("taille RAM")?;
    ecrire(&format!(
        "RAM utilisable (carte Limine) : {} Mio",
        mem >> 20
    ));
    let fs: Vec<_> = inv
        .fonctions
        .iter()
        .map(|f| novaos_vtd_multi::Fonction {
            adresse: novaos_vtd_multi::Adresse {
                segment: f.segment,
                rid: u16::from_be_bytes([f.bus, f.devfn]),
            },
            titulaire: None,
            classe: f.classe >> 8,
            pont: f.pont,
        })
        .collect();
    let mut unites = None;
    let mut dmar_vue = false;
    let mut ioapic = false;
    let infos = acpi::discover_with(
        boot::rsdp_physical().ok_or("RSDP")?,
        firmware::copy_acpi,
        |sig, t| {
            if sig == *b"DMAR" {
                if dmar_vue {
                    return Err(acpi::Error::Format);
                }
                dmar_vue = true;
                unites = novaos_vtd_multi::decrire(t, &fs).ok();
            }
            if sig == *b"APIC" {
                let mut r = t.get(44..).ok_or(acpi::Error::Length)?;
                while !r.is_empty() {
                    let n = usize::from(*r.get(1).ok_or(acpi::Error::Length)?);
                    if n < 2 || n > r.len() {
                        return Err(acpi::Error::Length);
                    }
                    ioapic |= r[0] == 1;
                    r = &r[n..];
                }
            }
            Ok(())
        },
    )
    .map_err(|_| "inventaire ACPI invalide")?;
    ecrire(&match &unites {
        Some(c) => format!(
            "VT-d : {} DRHD declares | droits effectifs inconnus",
            c.unites.len()
        ),
        None if dmar_vue => "VT-d : attribution indeterminee".into(),
        None => "VT-d : DMAR absente".into(),
    });
    // Les mêmes tranches .rodata sont ensuite chargées sans réouverture du média.
    use sha2::{Digest, Sha256};
    let mut digests = [0; 8];
    for (dst, elf) in digests.chunks_exact_mut(4).zip([ALX, INTEL]) {
        for (mot, b) in dst.iter_mut().zip(Sha256::digest(elf).chunks_exact(8)) {
            *mot = u64::from_le_bytes(b.try_into().unwrap());
        }
    }
    let mut pilotes = 0;
    for (i, f) in inv.fonctions.iter().enumerate() {
        let p = observer(f.ident, f.classe, 0, &digests)?;
        let (image, role) = match p {
            plan::ALX => (Some(ALX), "alx B0"),
            plan::I219 => (Some(INTEL), "e1000e TGP"),
            plan::I82574 => (Some(INTEL), "e1000e 82574L"),
            plan::AUCUN => (None, "aucun"),
            plan::PLATEFORME => (None, "plateforme"),
            _ => return Err("selection PCI contradictoire"),
        };
        let etiquette = format!(
            "PCI {:04x}:{:02x}:{:02x}.{} {:04x}:{:04x} {}",
            f.segment,
            f.bus,
            f.devfn >> 3,
            f.devfn & 7,
            f.ident as u16,
            f.ident >> 16,
            role
        );
        ecrire(&etiquette);
        if let Some(elf) = image {
            if let Some(c) = &unites {
                let unite = c.affectations[i];
                let partage = fs
                    .iter()
                    .zip(&c.affectations)
                    .any(|(s, u)| s.classe >> 16 == 1 && *u == unite);
                ecrire(if partage {
                    "VT-d : unite candidate partagee avec le stockage"
                } else {
                    "VT-d : aucun stockage recense sur cette unite candidate"
                });
            }
            if !nova_a8_identifier_pilote(elf, f.ident, f.classe) {
                return Err("identification du pilote Ring 3 refusee");
            }
            pilotes += 1;
        }
    }
    for (present, typ, nom) in [
        (ioapic, 1, "IOAPIC"),
        (infos.tables.contains(b"HPET"), 2, "HPET"),
    ] {
        if present {
            let etat = match observer(0, 0, typ, &digests)? {
                plan::AUCUN => "aucun",
                plan::CONFLIT => "conflit",
                plan::PLATEFORME => "selectionne",
                _ => return Err("selection ACPI"),
            };
            ecrire(&format!("ACPI {nom} : {etat}"));
        }
    }
    ecrire(&format!(
        "Pilotes Ethernet identifies en Ring 3 : {pilotes} | actifs : 0"
    ));
    ecrire(&format!(
        "{} | CPU {sig:08x} | {} Mio | Secure Boot {}",
        inv.modele.unwrap_or("Modele indetermine"),
        mem >> 20,
        if inv.secure { "actif" } else { "inactif" }
    ));
    ecrire(physical_dma::motif_physique());
    if pilotes == 0 {
        return Err("aucun pilote Ethernet compatible identifie en Ring 3");
    }
    if !inv.secure {
        ecrire("Developpement | confiance reduite | composants verifies");
    }
    Ok(())
}

#[inline(never)]
#[unsafe(no_mangle)]
fn nova_a8_identifier_pilote(elf: &'static [u8], ident: u32, classe: u32) -> bool {
    process::observer_pci(elf, &[plan::REQUETE, ident.into(), classe.into(), 0]) == Some(0)
}

pub(super) fn executer() -> ! {
    let mut console = crate::live_video::prendre_surface().and_then(|s| Console::new(s, 0).ok());
    let visible = console.is_some();
    let mut dire = |s: &str| {
        hal::log(format_args!("A8 {s}"));
        if let Some(c) = &mut console {
            c.rapport(s);
        }
    };
    let resultat = if visible {
        bilan(&mut dire)
    } else {
        Err("framebuffer indisponible")
    };
    match resultat {
        Ok(()) => dire("VERDICT PASSIF OK | arret local | A8 ferme"),
        Err(m) => dire(&format!("REFUS {m} | arret local")),
    }
    nova_a8_terminal()
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_a8_terminal() -> ! {
    hal::cpu::park_local()
}
