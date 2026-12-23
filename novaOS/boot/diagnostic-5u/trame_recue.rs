// SPDX-License-Identifier: MIT
//! Jugement d'une trame reçue. Le descripteur et le tampon viennent de la carte
//! et du câble : aucune valeur n'est crue avant d'être bornée. À appeler sur
//! une copie privée, une fois les pages retirées à la carte.

/// Octets du tampon avant l'écoute.
pub const MOTIF: u8 = 0xa5;
/// Type réservé aux essais locaux.
pub const TYPE: [u8; 2] = [0x88, 0xb5];
pub const TEXTE: &[u8; 28] = b"NovaOS essai v9 trame du Mac";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defaut {
    /// La carte n'a rien marqué comme reçu.
    Absente,
    /// Trame coupée ou marquée en erreur par la carte.
    Erreur,
    Longueur,
    Destination,
    Type,
    Texte,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trame {
    pub longueur: usize,
    pub source: [u8; 6],
    /// Numéro donné par l'expéditeur.
    pub numero: u32,
    /// Octets du tampon changés au-delà de la longueur annoncée.
    pub surplus: usize,
}

/// `etat` : second mot du descripteur ancien. Longueur, somme, état, erreurs.
pub fn juger(etat: u64, tampon: &[u8; 4096], carte: [u8; 6]) -> Result<Trame, Defaut> {
    if etat >> 32 & 1 == 0 {
        return Err(Defaut::Absente);
    }
    if etat >> 33 & 1 == 0 || etat >> 40 & 0xff != 0 {
        return Err(Defaut::Erreur);
    }
    let longueur = usize::from(etat as u16);
    // Le Mac envoie 60 octets ; 64 si la carte garde la somme de contrôle.
    if longueur != 60 && longueur != 64 {
        return Err(Defaut::Longueur);
    }
    let (t, reste) = tampon.split_at(longueur);
    if t[..6] != carte {
        return Err(Defaut::Destination);
    }
    if t[12..14] != TYPE {
        return Err(Defaut::Type);
    }
    if t[14..42] != *TEXTE {
        return Err(Defaut::Texte);
    }
    let mut source = [0; 6];
    source.copy_from_slice(&t[6..12]);
    let numero = u32::from_be_bytes([t[42], t[43], t[44], t[45]]);
    Ok(Trame { longueur, source, numero, surplus: reste.iter().filter(|o| **o != MOTIF).count() })
}

#[cfg(test)]
mod tests {
    use super::*;
    const CARTE: [u8; 6] = [0, 0x11, 0x22, 0x33, 0x44, 0x55];
    fn bonne() -> [u8; 4096] {
        let mut t = [MOTIF; 4096];
        t[..60].fill(0);
        t[..6].copy_from_slice(&CARTE);
        t[6..12].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        t[12..14].copy_from_slice(&TYPE);
        t[14..42].copy_from_slice(TEXTE);
        t[42..46].copy_from_slice(&7u32.to_be_bytes());
        t
    }
    const FAIT: u64 = 3 << 32;

    #[test]
    fn trame_attendue() {
        let attendu = Trame { longueur: 60, source: [2, 1, 2, 3, 4, 5], numero: 7, surplus: 0 };
        assert_eq!(juger(FAIT | 60, &bonne(), CARTE), Ok(attendu));
        // Somme calculée par la carte et octets d'alignement : sans importance.
        let mut t = bonne();
        t[60..64].fill(1);
        assert_eq!(juger(FAIT | 0xbeef << 16 | 60, &t, CARTE), Ok(Trame { surplus: 4, ..attendu }));
    }

    #[test]
    fn trame_hostile() {
        let e = |etat, t: &[u8; 4096]| juger(etat, t, CARTE);
        let t = bonne();
        assert_eq!(e(60, &t), Err(Defaut::Absente));
        assert_eq!(e(1 << 32 | 60, &t), Err(Defaut::Erreur));
        for b in 40..48 { assert_eq!(e(FAIT | 1 << b | 60, &t), Err(Defaut::Erreur)); }
        for n in [0, 1, 14, 59, 61, 65, 1518, 2048, 4096, 4097, 0xffff] { assert_eq!(e(FAIT | n, &t), Err(Defaut::Longueur)); }
        for (i, d) in [(0, Defaut::Destination), (5, Defaut::Destination), (12, Defaut::Type), (13, Defaut::Type), (14, Defaut::Texte), (41, Defaut::Texte)] {
            let mut t = bonne();
            t[i] ^= 1;
            assert_eq!(e(FAIT | 60, &t), Err(d));
        }
        // Aucun état ni contenu ne fait paniquer.
        for i in 0..64 { let _ = e(1 << i | FAIT, &[0xff; 4096]); let _ = e(!(1 << i), &t); }
    }
}
