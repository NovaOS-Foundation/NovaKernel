// SPDX-License-Identifier: MIT
//! Lecture de confiance de la GPT et du volume FAT32 NOVALOGS.
//!
//! Le noyau n'écrit jamais de métadonnées : il localise les fichiers
//! préalloués BOOT0001 à BOOT0008 et retourne leurs étendues de secteurs.
//! Toute incohérence (CRC, taille, chaîne non contiguë, étendue hors de la
//! partition) est un refus.
extern crate alloc;
use alloc::vec::Vec;

pub type Resultat<T> = Result<T, &'static str>;
pub const SECTEUR: usize = 512;
/// Fichiers et capacités en secteurs, dans l'ordre de dépôt.
pub const FICHIERS: [(&[u8; 11], u64); 5] = [
    (b"RAPPOR~1JSN", 64),
    (b"JOURNAL TXT", 128),
    (b"COLLECTEBIN", 2049),
    (b"MANIFE~1JSN", 4),
    (b"SHA256~1   ", 1),
];
pub const EMPLACEMENTS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Etendue {
    pub lba: u64,
    pub blocs: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Novalogs {
    pub partition: Etendue,
    pub esp: Option<Etendue>,
    /// Pour chaque emplacement trouvé : numéro (1..=8) et les cinq étendues.
    pub emplacements: Vec<(u16, [Etendue; 5])>,
}

pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

const ESP: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// `lire(lba, tampon)` lit un nombre entier de secteurs de 512 octets.
pub fn localiser(
    blocs: u64,
    lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>,
) -> Resultat<Novalogs> {
    let mut s = [0u8; SECTEUR];
    lire(1, &mut s)?;
    if &s[..8] != b"EFI PART" {
        return Err("GPT primaire absente");
    }
    let taille = le32(&s, 12) as usize;
    if !(92..=SECTEUR).contains(&taille) {
        return Err("entete GPT invalide");
    }
    let mut h = [0u8; SECTEUR];
    h[..taille].copy_from_slice(&s[..taille]);
    let attendu = le32(&h, 16);
    h[16..20].fill(0);
    if crc32(&h[..taille]) != attendu {
        return Err("CRC de l'entete GPT");
    }
    if le64(&s, 24) != 1 || le64(&s, 32) >= blocs {
        return Err("LBA GPT incoherents");
    }
    let table = le64(&s, 72);
    let nombre = le32(&s, 80) as usize;
    let taille_entree = le32(&s, 84) as usize;
    let crc_table = le32(&s, 88);
    if taille_entree < 128 || taille_entree % 128 != 0 || nombre == 0 || nombre * taille_entree > 64 * 1024 {
        return Err("table GPT hors profil");
    }
    let octets = nombre * taille_entree;
    let secteurs = octets.div_ceil(SECTEUR);
    let mut t = Vec::new();
    t.try_reserve_exact(secteurs * SECTEUR).map_err(|_| "memoire GPT")?;
    t.resize(secteurs * SECTEUR, 0);
    for k in 0..secteurs {
        lire(table + k as u64, &mut t[k * SECTEUR..(k + 1) * SECTEUR])?;
    }
    if crc32(&t[..octets]) != crc_table {
        return Err("CRC de la table GPT");
    }
    let mut partition = None;
    let mut esp = None;
    for e in t[..octets].chunks(taille_entree) {
        if e[..16] == [0; 16] {
            continue;
        }
        let debut = le64(e, 32);
        let fin = le64(e, 40);
        if fin < debut || fin >= blocs {
            return Err("partition GPT hors support");
        }
        let etendue = Etendue { lba: debut, blocs: fin - debut + 1 };
        let mut nom = [0u16; 36];
        for (i, n) in nom.iter_mut().enumerate() {
            *n = le16(e, 56 + 2 * i);
        }
        let novalogs: [u16; 9] = [78, 79, 86, 65, 76, 79, 71, 83, 0];
        if nom[..9] == novalogs {
            if partition.replace(etendue).is_some() {
                return Err("deux partitions NOVALOGS");
            }
        }
        if e[..16] == ESP {
            esp = Some(etendue);
        }
    }
    let partition = partition.ok_or("partition NOVALOGS absente")?;
    // Aucune autre partition ne doit partager un secteur avec NOVALOGS.
    let mut chevauchements = 0;
    for e in t[..octets].chunks(taille_entree) {
        let (debut, fin) = (le64(e, 32), le64(e, 40));
        if e[..16] != [0; 16] && debut < partition.lba + partition.blocs && fin >= partition.lba {
            chevauchements += 1;
        }
    }
    if chevauchements != 1 {
        return Err("partition GPT qui recouvre NOVALOGS");
    }
    let emplacements = fat32(partition, lire)?;
    Ok(Novalogs { partition, esp, emplacements })
}

struct Volume {
    part: Etendue,
    fat: u64,
    secteurs_fat: u64,
    donnees: u64,
    par_cluster: u64,
    clusters: u64,
}

impl Volume {
    fn lba(&self, cluster: u64) -> Resultat<u64> {
        if cluster < 2 || cluster - 2 >= self.clusters {
            return Err("cluster FAT hors volume");
        }
        Ok(self.part.lba + self.donnees + (cluster - 2) * self.par_cluster)
    }
    fn suivant(&self, cluster: u64, lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>, cache: &mut (u64, [u8; SECTEUR])) -> Resultat<Option<u64>> {
        let o = cluster * 4;
        let secteur = o / SECTEUR as u64;
        if secteur >= self.secteurs_fat {
            return Err("FAT hors table");
        }
        let lba = self.part.lba + self.fat + secteur;
        if cache.0 != lba {
            lire(lba, &mut cache.1)?;
            cache.0 = lba;
        }
        let v = u64::from(le32(&cache.1, (o % SECTEUR as u64) as usize) & 0x0fff_ffff);
        Ok(match v {
            0x0fff_fff8..=0x0fff_ffff => None,
            0 | 1 | 0x0fff_fff7 => return Err("chaine FAT rompue"),
            n => Some(n),
        })
    }
    /// Étendue d'un fichier dont la chaîne doit être contiguë.
    fn contigu(&self, premier: u64, taille: u64, lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>, cache: &mut (u64, [u8; SECTEUR])) -> Resultat<Etendue> {
        let octets_cluster = self.par_cluster * SECTEUR as u64;
        let n = taille.div_ceil(octets_cluster);
        if n == 0 {
            return Err("fichier NOVALOGS vide");
        }
        let mut c = premier;
        for k in 1..n {
            match self.suivant(c, lire, cache)? {
                Some(s) if s == c + 1 => c = s,
                _ => return Err(if k > 0 { "fichier NOVALOGS fragmente" } else { "chaine FAT courte" }),
            }
        }
        if self.suivant(c, lire, cache)?.is_some() {
            return Err("chaine FAT plus longue que le fichier");
        }
        let lba = self.lba(premier)?;
        let blocs = taille.div_ceil(SECTEUR as u64);
        let fin = lba + blocs;
        if fin > self.part.lba + self.part.blocs {
            return Err("fichier NOVALOGS hors partition");
        }
        Ok(Etendue { lba, blocs })
    }
    /// Entrées courtes d'un répertoire d'un seul cluster (nom, premier cluster, taille, dossier).
    fn repertoire(&self, cluster: u64, lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>) -> Resultat<Vec<([u8; 11], u64, u64, bool)>> {
        let mut r = Vec::new();
        let mut s = [0u8; SECTEUR];
        let base = self.lba(cluster)?;
        for k in 0..self.par_cluster {
            lire(base + k, &mut s)?;
            for e in s.chunks(32) {
                if e[0] == 0 {
                    return Ok(r);
                }
                if e[0] == 0xe5 || e[11] == 0x0f || e[11] & 8 != 0 {
                    continue;
                }
                let mut nom = [0u8; 11];
                nom.copy_from_slice(&e[..11]);
                let premier = (u64::from(le16(e, 20)) << 16) | u64::from(le16(e, 26));
                r.push((nom, premier, u64::from(le32(e, 28)), e[11] & 0x10 != 0));
            }
        }
        Ok(r)
    }
}

fn fat32(part: Etendue, lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>) -> Resultat<Vec<(u16, [Etendue; 5])>> {
    let mut b = [0u8; SECTEUR];
    lire(part.lba, &mut b)?;
    if b[510..512] != [0x55, 0xaa] || &b[82..90] != b"FAT32   " {
        return Err("volume NOVALOGS non FAT32");
    }
    if le16(&b, 11) as usize != SECTEUR {
        return Err("secteurs FAT de 512 octets requis");
    }
    let par_cluster = u64::from(b[13]);
    let reserves = u64::from(le16(&b, 14));
    let copies = u64::from(b[16]);
    let total = u64::from(le32(&b, 32));
    let secteurs_fat = u64::from(le32(&b, 36));
    let racine = u64::from(le32(&b, 44));
    if par_cluster == 0 || !par_cluster.is_power_of_two() || copies == 0 || secteurs_fat == 0 {
        return Err("BPB FAT32 invalide");
    }
    if total > part.blocs {
        return Err("volume FAT plus grand que la partition");
    }
    let donnees = reserves + copies * secteurs_fat;
    if donnees >= total {
        return Err("BPB FAT32 incoherent");
    }
    let v = Volume {
        part,
        fat: reserves,
        secteurs_fat,
        donnees,
        par_cluster,
        clusters: (total - donnees) / par_cluster,
    };
    let mut cache = (u64::MAX, [0u8; SECTEUR]);
    let mut emplacements = Vec::new();
    for (nom, cluster, _, dossier) in v.repertoire(racine, lire)? {
        if !dossier || &nom[..4] != b"BOOT" || &nom[8..] != b"   " {
            continue;
        }
        let mut numero = 0u16;
        for &c in &nom[4..8] {
            if !c.is_ascii_digit() {
                return Err("nom d'emplacement invalide");
            }
            numero = numero * 10 + u16::from(c - b'0');
        }
        if !(1..=EMPLACEMENTS as u16).contains(&numero) {
            continue;
        }
        let entrees = v.repertoire(cluster, lire)?;
        let mut zones = [Etendue { lba: 0, blocs: 0 }; 5];
        for (z, (attendu, capacite)) in zones.iter_mut().zip(FICHIERS) {
            let (_, premier, taille, _) = entrees
                .iter()
                .find(|(n, _, _, d)| n == attendu && !d)
                .ok_or("fichier NOVALOGS manquant")?;
            if *taille != capacite * SECTEUR as u64 {
                return Err("taille de fichier NOVALOGS inattendue");
            }
            *z = v.contigu(*premier, *taille, lire, &mut cache)?;
        }
        // Les fichiers se suivent dans l'ordre de dépôt, sans recouvrement.
        for w in zones.windows(2) {
            if w[0].lba + w[0].blocs > w[1].lba {
                return Err("fichiers NOVALOGS desordonnes");
            }
        }
        if emplacements.iter().any(|(n, _)| *n == numero) {
            return Err("emplacement en double");
        }
        emplacements.push((numero, zones));
    }
    if emplacements.is_empty() {
        return Err("aucun emplacement BOOT dans NOVALOGS");
    }
    emplacements.sort_by_key(|(n, _)| *n);
    Ok(emplacements)
}

/// Retient le premier emplacement entièrement vierge. Un emplacement dont le
/// marqueur est vide mais une donnée écrite est « interrompu » et sauté.
pub fn choisir(
    n: &Novalogs,
    lire: &mut dyn FnMut(u64, &mut [u8]) -> Resultat<()>,
    secteurs_par_lecture: usize,
) -> Resultat<(u16, [Etendue; 5])> {
    let mut tampon = Vec::new();
    tampon.try_reserve_exact(secteurs_par_lecture * SECTEUR).map_err(|_| "memoire NOVALOGS")?;
    tampon.resize(secteurs_par_lecture * SECTEUR, 0);
    'emplacement: for (numero, zones) in &n.emplacements {
        for z in zones {
            let mut lba = z.lba;
            let fin = z.lba + z.blocs;
            while lba < fin {
                let k = (fin - lba).min(secteurs_par_lecture as u64) as usize;
                let t = &mut tampon[..k * SECTEUR];
                lire(lba, t)?;
                if t.iter().any(|&b| b != 0) {
                    continue 'emplacement;
                }
                lba += k as u64;
            }
        }
        return Ok((*numero, *zones));
    }
    Err("NOVALOGS plein | aucun emplacement vierge")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crc_reference() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
