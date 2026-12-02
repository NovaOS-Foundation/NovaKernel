// SPDX-License-Identifier: MIT
//! Projection de lectures déjà autorisées. Aucun pointeur de firmware n'est exporté ou déréférencé ici.
use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

const TABLES: [[u8; 4]; 4] = [*b"DMAR", *b"MCFG", *b"APIC", *b"HPET"];
const MAX_JSON: usize = 32768;

#[derive(Default)]
pub(crate) struct Annexes {
    tables: [Option<Vec<u8>>; 4],
    incompletes: bool,
    carte: Option<(Vec<u8>, usize)>,
}

impl Annexes {
    pub(crate) fn table(&mut self, sig: [u8; 4], bytes: &[u8]) {
        let Some(i) = TABLES.iter().position(|v| *v == sig) else {
            return;
        };
        let mut copie = Vec::new();
        if self.tables[i].is_some()
            || bytes.len() > MAX_JSON / 2
            || copie.try_reserve_exact(bytes.len()).is_err()
        {
            self.incompletes = true;
        } else {
            copie.extend_from_slice(bytes);
            self.tables[i] = Some(copie);
        }
    }

    pub(crate) fn carte(&mut self, carte: Result<(Vec<u8>, usize), &'static str>) {
        self.carte = carte.ok();
    }

    pub(super) fn encoder(&self, out: &mut String) -> Result<(), super::Refus> {
        if self.incompletes {
            return Err(super::Refus::Geometrie);
        }
        out.push_str(",\"tables_acpi_hex\":{");
        for (i, (nom, contenu)) in TABLES.iter().zip(&self.tables).enumerate() {
            if i != 0 {
                out.push(',');
            }
            write!(out, "\"{}\":", core::str::from_utf8(nom).unwrap()).unwrap();
            if let Some(data) = contenu {
                if out.len() + 2 * data.len() + 2 > MAX_JSON {
                    return Err(super::Refus::Geometrie);
                }
                out.push('"');
                for b in data {
                    write!(out, "{b:02x}").unwrap();
                }
                out.push('"');
            } else {
                out.push_str("null");
            }
        }
        out.push_str("},\"carte_efi_type_phys_virt_pages_attributs\":");
        if let Some((carte, stride)) = &self.carte {
            out.push('[');
            for (i, d) in carte.chunks_exact(*stride).enumerate() {
                if out.len() + 120 > MAX_JSON {
                    return Err(super::Refus::Geometrie);
                }
                let w = |at| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
                let ty = u32::from_le_bytes(d[..4].try_into().unwrap());
                write!(
                    out,
                    "{}[{ty},{},{},{},{}]",
                    if i == 0 { "" } else { "," },
                    w(8),
                    w(16),
                    w(24),
                    w(32)
                )
                .unwrap();
            }
            out.push(']');
        } else {
            out.push_str("null");
        }
        Ok(())
    }
}
