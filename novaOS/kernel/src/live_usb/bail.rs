//! Vérification avant tout accès au BAR. Le banc constitue le seul émetteur de ce type.
use super::{Origine, Plage, Refus, port::ticks};
use core::sync::atomic::{AtomicBool, Ordering};
use ed25519_dalek::{Signature, VerifyingKey};

pub const OCTETS: usize = 840;
const PUBLIC: &[u8; 32] = include_bytes!("../../../boot/diagnostic-5m/autorite-laboratoire.pub");
#[cfg(not(feature = "novalogs-diagnostic-q35"))]
const DOMAINE: &[u8] = b"NovaOS/QEMU/xHCI/post-EBS/v1";
#[cfg(feature = "novalogs-diagnostic-q35")]
const DOMAINE: &[u8] = b"NovaOS/QEMU/NOVALOGS/post-EBS/v2";
static CONSOMME: AtomicBool = AtomicBool::new(false);

pub(super) struct Bail {
    pub mots: [u64; 53],
    pub tables: [u8; 32],
    pub origine: Origine,
    pub image: [u8; 32],
    pub boot: [u8; 16],
}
impl Bail {
    pub fn prendre(blob: &[u8; OCTETS], defi: &[u8; 32], debut: u64) -> Result<Self, Refus> {
        let corps = &blob[..OCTETS - 64];
        if &corps[..DOMAINE.len()] != DOMAINE
            || corps[DOMAINE.len()..32].iter().any(|&v| v != 0)
            || corps[32..64] != *defi
            || corps[32..352]
                .chunks_exact(32)
                .any(|c| c.iter().all(|&v| v == 0))
        {
            return Err(Refus::SansBail);
        }
        let pk = VerifyingKey::from_bytes(PUBLIC).map_err(|_| Refus::SansBail)?;
        let sig = Signature::from_slice(&blob[OCTETS - 64..]).map_err(|_| Refus::SansBail)?;
        pk.verify_strict(corps, &sig).map_err(|_| Refus::SansBail)?;
        let mut w = [0u64; 53];
        for (dst, src) in w.iter_mut().zip(corps[352..].chunks_exact(8)) {
            *dst = u64::from_le_bytes(src.try_into().map_err(|_| Refus::Geometrie)?);
        }
        let now = ticks();
        if w[0] != 1
            || w[1] != 1
            || w[44] != debut
            || now < debut
            || now >= w[39]
            || w[39].checked_sub(debut).is_none_or(|v| v > 120_000_000_000)
            || w[43] != 512
            || w[41] == 0
            || w[4] == 0
            || w[6] != 0
        {
            return Err(Refus::SansBail);
        }
        let boot: [u8; 16] = corps[96..112].try_into().map_err(|_| Refus::SansBail)?;
        if boot == [0; 16] || corps[112..128] != [0; 16] {
            return Err(Refus::SansBail);
        }
        let o = Origine {
            epoque: boot,
            incarnation: w[1],
            generation: w[0],
            segment: w[2].try_into().map_err(|_| Refus::Geometrie)?,
            rid: w[3].try_into().map_err(|_| Refus::Geometrie)?,
            domaine: w[4].try_into().map_err(|_| Refus::Geometrie)?,
            port: w[5].try_into().map_err(|_| Refus::Geometrie)?,
            route: 0,
            slot: w[7].try_into().map_err(|_| Refus::Geometrie)?,
            lun: w[8].try_into().map_err(|_| Refus::Geometrie)?,
            blocs: w[9],
            taille_bloc: 512,
        };
        if o.lun > 15 || o.port == 0 || o.slot == 0 || w[40] > u64::from(u32::MAX - 12) {
            return Err(Refus::Geometrie);
        }
        if CONSOMME.swap(true, Ordering::AcqRel) {
            return Err(Refus::Sequence);
        }
        Ok(Self {
            mots: w,
            tables: corps[288..320].try_into().map_err(|_| Refus::SansBail)?,
            origine: o,
            image: corps[160..192].try_into().map_err(|_| Refus::SansBail)?,
            boot,
        })
    }
    pub fn zones(&self) -> (Plage, [Plage; 3]) {
        let w = &self.mots;
        (
            Plage {
                lba: w[10],
                blocs: w[11],
            },
            [
                Plage {
                    lba: w[12],
                    blocs: 4,
                },
                Plage {
                    lba: w[13],
                    blocs: 2,
                },
                Plage {
                    lba: w[14],
                    blocs: 1,
                },
            ],
        )
    }
}
