// SPDX-License-Identifier: MIT
//! Chemin de publication Q35. Aucun pilote physique n'est admis par ce type de reçu.
use super::{BulkOnly, Plage, Refus, Session, depot, obtenir};
use alloc::{format, string::String};
use core::fmt::Write as _;

pub(crate) fn exporter(
    journal: &str,
    collecte: &[u8],
    verdict: bool,
    cpu: u64,
    annexes: Option<&super::inventaire::Annexes>,
    mut statut: impl FnMut(&str),
) -> Result<(u16, usize), Refus> {
    let (bail, port) = obtenir()?;
    let o = bail.origine;
    let w = &bail.mots;
    let numero = u16::try_from(w[42])
        .ok()
        .and_then(|i| i.checked_add(1))
        .filter(|i| (1..=8).contains(i))
        .ok_or(Refus::Geometrie)?;
    let mut debut = w[12];
    let mut fichiers = [Plage { lba: 0, blocs: 0 }; 5];
    for (f, blocs) in fichiers.iter_mut().zip(depot::CAPACITES) {
        *f = Plage { lba: debut, blocs };
        debut = debut.checked_add(blocs).ok_or(Refus::Geometrie)?;
    }
    if fichiers[1].lba != w[13] || fichiers[4].lba != w[14] {
        return Err(Refus::Geometrie);
    }
    let reservation = depot::Reservation {
        origine: o,
        numero,
        fichiers,
        partition: Plage {
            lba: w[10],
            blocs: w[11],
        },
    };
    let mut image = String::new();
    for b in bail.image {
        write!(image, "{b:02x}").expect("String");
    }
    let mut rapport = format!(
        "{{\"schema\":\"NovaOS/Diagnostic/2\",\"session\":\"{}\",\"version_novaos\":\"0.25.0\",\"version_sources\":\"{}\",\"image_sha256\":\"{}\",\"architecture\":\"x86_64\",\"cpu\":{},\"verdict_passif\":{},\"donnees\":{{\"inventaire\":\"JOURNAL.TXT\",\"pci_uefi\":\"COLLECTE.BIN\",\"journaux_services_complets\":null}}",
        depot::session(&o),
        env!("CARGO_PKG_VERSION"),
        image,
        cpu,
        verdict
    );
    rapport.push_str(",\"journal_noyau\":[");
    let mut separateur = "";
    let complet = crate::live_logs::visiter(|[ty, a, b, c, d]| {
        write!(rapport, "{separateur}[{ty},{a},{b},{c},{d}]").expect("String");
        separateur = ",";
    });
    write!(
        rapport,
        "],\"journal_noyau_sature\":{},\"identifiants_apic\":[",
        !complet
    )
    .expect("String");
    for i in 0..crate::smp::count() {
        if rapport.len() + 21 > (depot::CAPACITES[0] * 512) as usize {
            return Err(Refus::Geometrie);
        }
        write!(
            rapport,
            "{}{}",
            if i == 0 { "" } else { "," },
            crate::smp::hardware(i)
        )
        .expect("String");
    }
    let cal = crate::arch::releve_journal();
    write!(
        rapport,
        "],\"apic_mode_code\":{},\"tsc_hz\":{},\"lapic_hz\":{},\"date_utc\":null",
        cal[0], cal[11], cal[12]
    )
    .expect("String");
    if let Some(a) = annexes {
        a.encoder(&mut rapport)?;
    } else {
        rapport.push_str(
            ",\"tables_acpi_hex\":null,\"carte_efi_type_phys_virt_pages_attributs\":null",
        );
    }
    rapport.push_str("}\n");
    let tag = u32::try_from(w[40]).map_err(|_| Refus::Geometrie)?;
    let disponible = port
        .budget_depots()
        .min((u32::MAX.saturating_sub(tag + 1) / 3) as usize);
    let mut transport = BulkOnly::nouveau(
        Session {
            port,
            bail,
            reserve: true,
        },
        tag,
    )?;
    statut("NOVALOGS identifie | export en cours");
    let r = depot::publier(
        &mut transport,
        reservation,
        depot::Fichiers {
            rapport: rapport.as_bytes(),
            journal: journal.as_bytes(),
            collecte,
        },
        disponible,
    );
    // Chaque CSW a été observé. Confirmer l'arrêt matériel avant de confirmer à
    // l'opérateur. Même en cas de succès, aucune page héritée ne retourne à l'allocateur.
    transport.achever().port.arreter()?;
    let r = r?;
    crate::hal::log(format_args!(
        "NOVALOGS BOOT{numero:04} blocs verifies en {} depots",
        r.transferts
    ));
    Ok((numero, r.octets))
}
