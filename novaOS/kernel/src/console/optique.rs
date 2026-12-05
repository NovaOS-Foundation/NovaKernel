// SPDX-License-Identifier: MIT
//! NVP2. Une planche immobile par acquisition, sans entrée matérielle.
use alloc::vec::Vec;
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
use sha2::{Digest, Sha256};

const MAX: usize = (1 << 20) + 16; // enveloppe de la remise NVPCID01
const ENTETE: usize = 52;
const MARGE: usize = 4;
// Charge utile, version QR. Les 52 octets de framing tiennent au niveau M.
// À lisibilité suffisante, minimiser les photos puis la version du symbole.
const FORMATS: [(usize, u8); 4] = [(800, 23), (1200, 30), (1800, 36), (2250, 40)];

pub struct Plan<'a> {
    source: &'a [u8],
    zip: Vec<u8>,
    sha: [u8; 32],
    pub total: usize,
    pub colonnes: usize,
    pub pas: usize,
    pub cote: usize,
    charge: usize,
    version: u8,
}

impl<'a> Plan<'a> {
    pub fn nouveau(
        source: &'a [u8],
        brut: bool,
        largeur: usize,
        hauteur: usize,
    ) -> Result<Self, &'static str> {
        Self::mesurer(source,brut,largeur,hauteur,||{})
    }
    pub fn mesurer(source:&'a [u8],brut:bool,largeur:usize,hauteur:usize,mut borne:impl FnMut())->Result<Self,&'static str>{
        if !(16..=MAX).contains(&source.len()) {
            return Err("taille collecte hors contrat");
        }
        let mut zip = Vec::new();
        if !brut {
            // Source bornée, fenêtre du mode Fastest 128 Kio. Aucun dictionnaire.
            borne();
            let z = ruzstd::encoding::compress_to_vec(
                source,
                ruzstd::encoding::CompressionLevel::Fastest,
            );
            borne();
            if !z.is_empty() && z.len() < source.len() {
                zip = z;
            }
        }
        let n = if zip.is_empty() {
            source.len()
        } else {
            zip.len()
        };
        let mut formats = FORMATS;
        formats.sort_unstable_by_key(|&(charge, version)| {
            (version == 40, n.div_ceil(charge), version)
        });
        for mini in [3, 2] {
            // À deux pixels par module, réduire d'abord la densité du symbole.
            if mini == 2 {
                formats = FORMATS;
            }
            for (charge, version) in formats {
                let total = n.div_ceil(charge);
                let modules = 17 + 4 * usize::from(version) + 2 * MARGE;
                let (pas, colonnes) = (1..=total)
                    .map(|c| {
                        let lignes = total.div_ceil(c);
                        ((largeur / c).min(hauteur / lignes) / modules, c)
                    })
                    .max()
                    .unwrap();
                if pas >= mini {
                    return Ok(Self {
                        source,
                        zip,
                        sha: Sha256::digest(source).into(),
                        total,
                        colonnes,
                        pas,
                        cote: pas * modules,
                        charge,
                        version,
                    });
                }
            }
        }
        Err("QR complet trop grand pour ecran | aucun fragment affiche")
    }

    pub fn compresse(&self) -> bool {
        !self.zip.is_empty()
    }
    pub fn flux(&self) -> &[u8] {
        if self.compresse() {
            &self.zip
        } else {
            self.source
        }
    }

    // Le même rendu est exercé sur les deux jeux réels et en invité.
    pub fn dessiner(&self, mut noir: impl FnMut(usize, usize, usize)) -> Result<(), &'static str> {
        let version = Version::new(self.version);
        let mut travail = alloc::vec![0;version.buffer_len()];
        let mut sortie = alloc::vec![0;version.buffer_len()];
        let flux = self.flux();
        for (i, partie) in flux.chunks(self.charge).enumerate() {
            travail[..4].copy_from_slice(b"NVP2");
            travail[4] = self.compresse() as u8;
            travail[5] = 0;
            travail[6..8].copy_from_slice(&(i as u16).to_be_bytes());
            travail[8..10].copy_from_slice(&(self.total as u16).to_be_bytes());
            travail[10..12].copy_from_slice(&(self.charge as u16).to_be_bytes());
            travail[12..16].copy_from_slice(&(flux.len() as u32).to_be_bytes());
            travail[16..20].copy_from_slice(&(self.source.len() as u32).to_be_bytes());
            travail[20..ENTETE].copy_from_slice(&self.sha);
            let fin = ENTETE + partie.len();
            travail[ENTETE..fin].copy_from_slice(partie);
            let qr = QrCode::encode_binary(
                &mut travail,
                fin,
                &mut sortie,
                QrCodeEcc::Medium,
                version,
                version,
                None,
                false,
            )
            .map_err(|_| "encodage QR impossible")?;
            let x = i % self.colonnes * self.cote + MARGE * self.pas;
            let y = i / self.colonnes * self.cote + MARGE * self.pas;
            for r in 0..qr.size() {
                for c in 0..qr.size() {
                    if qr.get_module(c, r) {
                        noir(
                            x + c as usize * self.pas,
                            y + r as usize * self.pas,
                            self.pas,
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
