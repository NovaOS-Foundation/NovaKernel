//! Ce qu'il faut pour éteindre le PC : registres PM1 de la table FADT et valeurs de l'objet
//! `_S5_`, cherché tel quel dans les octets AML. Aucun code du firmware n'est interprété :
//! ses méthodes de préparation (`_PTS`) ne sont donc pas appelées.
use super::*;

/// Une DSDT de PC dépasse souvent [`MAX_TABLE`]. Elle est lue par morceaux, jamais gardée.
const MAX_DSDT: usize = 4 << 20;
/// `_S5_` et ses deux valeurs, avec les préfixes et la longueur du paquet.
const MOTIF: usize = 32;
/// Bit de la FADT : pas de registres PM1.
const MATERIEL_REDUIT: u32 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Arret {
    /// Port PM1a_CNT et sa valeur SLP_TYP, puis de même pour PM1b s'il existe.
    pub(crate) a: (u16, u8),
    pub(crate) b: Option<(u16, u8)>,
    /// Port SMI_CMD et valeur qui demande le mode ACPI, si le firmware en a une.
    pub(crate) activation: Option<(u16, u8)>,
}

/// Même parcours validé que [`discover_with`], puis la DSDT.
pub(crate) fn preparer(rsdp: u64, mut read: impl FnMut(u64, &mut [u8]) -> bool) -> Result<Arret> {
    let mut fadt = Vec::new();
    let mut s5 = None;
    discover_with(rsdp, &mut read, |sig, table| {
        match &sig {
            b"FACP" => {
                fadt.try_reserve_exact(table.len()).map_err(|_| Error::NoMemory)?;
                fadt.extend_from_slice(table);
            }
            b"SSDT" => s5 = s5.or_else(|| chercher(table)),
            _ => (),
        }
        Ok(())
    })?;
    // La DSDT passe avant une table secondaire.
    let (typ_a, typ_b) = dsdt(&fadt, &mut read)?.or(s5).ok_or(Error::Format)?;
    if fadt.len() >= 116 && u32_at(&fadt, 112)? & MATERIEL_REDUIT != 0 {
        return Err(Error::Format);
    }
    let a = registre(&fadt, 64, 172)?.ok_or(Error::Address)?;
    let b = registre(&fadt, 68, 184)?;
    let smi = u16::try_from(u32_at(&fadt, 48)?).map_err(|_| Error::Address)?;
    let valeur = fadt[52];
    Ok(Arret { a: (a, typ_a), b: b.map(|b| (b, typ_b)), activation: (smi != 0 && valeur != 0).then_some((smi, valeur)) })
}

/// Port donné par le champ étendu, sinon par l'ancien. Seul l'espace d'entrées-sorties est admis.
fn registre(fadt: &[u8], ancien: usize, etendu: usize) -> Result<Option<u16>> {
    let adresse = if fadt.len() >= etendu + 12 && u64_at(fadt, etendu + 4)? != 0 {
        if fadt[etendu] != 1 {
            return Err(Error::Address);
        }
        u64_at(fadt, etendu + 4)?
    } else {
        u32_at(fadt, ancien)?.into()
    };
    match u16::try_from(adresse) {
        Ok(0) => Ok(None),
        // Un registre de deux octets, aligné.
        Ok(p) if p % 2 == 0 => Ok(Some(p)),
        _ => Err(Error::Address),
    }
}

fn dsdt(fadt: &[u8], read: &mut impl FnMut(u64, &mut [u8]) -> bool) -> Result<Option<(u8, u8)>> {
    let adresse = match if fadt.len() >= 148 { u64_at(fadt, 140)? } else { 0 } {
        0 => u32_at(fadt, 40)?.into(),
        a => a,
    };
    let mut tete = [0; HEADER];
    read_at(read, adresse, &mut tete)?;
    let longueur = u32_at(&tete, 4)? as usize;
    if &tete[..4] != b"DSDT" {
        return Err(Error::Signature);
    }
    if !(HEADER..=MAX_DSDT).contains(&longueur) {
        return Err(Error::Length);
    }
    span(adresse, longueur)?;
    // La fin d'un morceau est revue avec le suivant.
    let mut b = Vec::new();
    b.try_reserve_exact(MOTIF + 4096).map_err(|_| Error::NoMemory)?;
    b.resize(MOTIF + 4096, 0);
    let (mut lu, mut somme, mut s5) = (0, 0u8, None);
    while lu < longueur {
        let n = (longueur - lu).min(4096);
        let morceau = &mut b[MOTIF..MOTIF + n];
        read_at(read, adresse + lu as u64, morceau)?;
        somme = morceau.iter().fold(somme, |s, o| s.wrapping_add(*o));
        s5 = s5.or_else(|| chercher(&b[..MOTIF + n]));
        b.copy_within(n..n + MOTIF, 0);
        lu += n;
    }
    if somme != 0 { Err(Error::Checksum) } else { Ok(s5) }
}

/// `Name (_S5_, Package () { a, b, … })`, à la racine.
fn chercher(aml: &[u8]) -> Option<(u8, u8)> {
    aml.windows(4).enumerate().filter(|(_, m)| m == b"_S5_").find_map(|(i, _)| {
        let nomme = aml[..i].ends_with(&[0x08]) || aml[..i].ends_with(&[0x08, b'\\']);
        let [0x12, suite @ ..] = aml.get(i + 4..)? else { return None };
        // Longueur du paquet : ses deux bits hauts donnent le nombre d'octets qui la suivent.
        let suite = suite.get(1 + usize::from(suite.first()? >> 6)..)?;
        let (&nombre, suite) = suite.split_first()?;
        let (a, suite) = entier(suite)?;
        let b = if nombre >= 2 { entier(suite)?.0 } else { 0 };
        (nomme && nombre != 0 && a < 8 && b < 8).then_some((a, b))
    })
}
fn entier(aml: &[u8]) -> Option<(u8, &[u8])> {
    match aml {
        [0x0a, n, suite @ ..] | [0x0b, n, 0, suite @ ..] => Some((*n, suite)),
        [n @ (0 | 1), suite @ ..] => Some((*n, suite)),
        _ => None,
    }
}
