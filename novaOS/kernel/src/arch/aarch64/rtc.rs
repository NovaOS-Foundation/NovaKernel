//! Horloge civile PL031 de la machine QEMU virt, résolue à la seconde.
pub(super) const PA: u64 = 0x0901_0000;
pub(super) const VA: u64 = super::serial::VA + 0x3000;

/// Début de la fenêtre d'époque : 2026-01-01T00:00:00Z.
///
/// RTCDR est un compteur u32 de secondes Unix qui repasse à 0 le
/// 2106-02-07T06:28:16Z. Une valeur brute inférieure à ce repère ne peut
/// désigner une date antérieure à la publication du noyau : elle signale un
/// compteur déjà replié, auquel on rend 2^32 secondes. La fenêtre couvre ainsi
/// [2026-01-01, 2026-01-01 + 2^32 s[, soit jusqu'en 2162. Contrepartie : une RTC
/// remise à 0 (1970) se lit en 2106 au lieu de 1970.
const EPOCH_WINDOW_START: u32 = 1_767_225_600;

fn read(offset: u64) -> u32 {
    // Sûreté : map_devices réserve cette page Device au noyau. Les offsets
    // internes désignent uniquement des registres PL031 alignés en lecture.
    unsafe { ((VA + offset) as *const u32).read_volatile() }
}

/// Convertit la valeur brute de RTCDR en secondes Unix dans la fenêtre d'époque.
/// Aucune écriture du PL031 n'existe : l'inverse serait la troncature `as u32`.
fn unwrap_epoch(raw: u32) -> u64 {
    if raw < EPOCH_WINDOW_START {
        u64::from(raw) + (1 << 32)
    } else {
        u64::from(raw)
    }
}

pub(crate) fn seconds() -> Option<u64> {
    let id = [0x31, 0x10, 0x14, 0, 0x0d, 0xf0, 0x05, 0xb1];
    for (n, expected) in id.into_iter().enumerate() {
        if read(0xfe0 + 4 * n as u64) != expected {
            return None;
        }
    }
    Some(unwrap_epoch(read(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valeurs_dans_la_fenetre_inchangees() {
        assert_eq!(unwrap_epoch(EPOCH_WINDOW_START), 1_767_225_600);
        assert_eq!(unwrap_epoch(1_797_465_600), 1_797_465_600); // 2026-12-17
        assert_eq!(unwrap_epoch(u32::MAX), 4_294_967_295); // 2106-02-07T06:28:15Z
    }

    #[test]
    fn compteur_replie_apres_2106() {
        assert_eq!(unwrap_epoch(0), 4_294_967_296); // 2106-02-07T06:28:16Z
        assert_eq!(unwrap_epoch(EPOCH_WINDOW_START - 1), 6_062_192_895);
    }
}
