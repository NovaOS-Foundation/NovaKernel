// SPDX-License-Identifier: MIT
use super::*;

fn acs_pont(off: usize) -> Option<u32> {
    Some(match off {
        0 => 0x12341234,
        4 => 1 << 20,
        8 => 0x06040000,
        12 => 1 << 16,
        0x18 => 0x040400,
        0x34 => 0x40,
        0x40 => 0x00420010,
        0x68 => 0,
        0x100 => 0x1000d,
        0x104 => 0x001f001f,
        _ => return None,
    })
}

#[test]
fn hpet_borne_au_groupe_alias_et_controles_acs_du_chemin() {
    let fs = fonctions();
    let mut t = table(&[record(0, 1, 9, U2, None, &scope(4, 0, &[[12, 0]]))]);
    t[37] = 1;
    checksum(&mut t);
    assert_eq!(Inventaire::decouvrir(&[&t], &fs).err(), Some(Refus::Ambigu));
    let g = Inventaire::decouvrir_groupes(&[&t], &fs).unwrap();
    assert_eq!(g.groupe_dma(NIC, false), Ok((U2, 48, vec![NIC.rid])));
    assert_eq!(g.groupe_dma(SATA, false), Err(Refus::Ambigu));
    assert_eq!(g.groupe_dma(USB, false), Err(Refus::Portee));
    let pont = || PontIsole::lire(PONT, acs_pont).unwrap();
    assert_eq!(
        g.groupe_avec_ponts(USB, false, &[pont()]),
        Ok((U2, 48, vec![USB.rid, ALIAS.rid]))
    );
    assert_eq!(
        g.groupe_avec_ponts(USB, false, &[pont(), pont()]),
        Err(Refus::Portee)
    );
    assert_eq!(
        g.groupe_avec_ponts(ALIAS, false, &[pont()]),
        Err(Refus::Alias)
    );
    assert_eq!(g.racine_neuve_possible(USB), Err(Refus::Portee));
    let mut alias = fs.clone();
    alias[4].titulaire = Some(NIC);
    let g = Inventaire::decouvrir_groupes(&[&t], &alias).unwrap();
    assert_eq!(g.groupe_dma(NIC, false), Err(Refus::Ambigu));
}

#[test]
fn preuve_acs_absente_perimee_ou_non_isolante_refusee() {
    for (offset, valeur) in [
        (0x104, 0x0000001f), // Capacités du pont présentes, contrôles désactivés.
        (0x104, 0x000f001f),
        (0x104, 0x005f005f),
        (0x68, 32),
        (0x34, 0x41),
        (0x100, 0x1001000d),
        (0x18, 0x030400),
    ] {
        assert!(
            PontIsole::lire(PONT, |off| if off == offset {
                Some(valeur)
            } else {
                acs_pont(off)
            })
            .is_err()
        );
    }
    let mut tours = 0;
    assert_eq!(
        PontIsole::lire(PONT, |off| {
            if off == 4 {
                tours += 1;
            }
            if off == 0x18 && tours == 2 {
                Some(0x050400)
            } else {
                acs_pont(off)
            }
        }),
        Err(Refus::Continuite)
    );
}

#[test]
fn pci_conventionnel_refuse_capacites_inconnues_cycles_et_pcie() {
    let cap = |id, lien| {
        configuration_pci_conventionnelle(|off| match off {
            6 => 16,
            0x34 => 0x40,
            0x40 => id,
            0x41 => lien,
            0x50 => 0x11,
            _ => 0,
        })
    };
    assert!(cap(9, 0x50));
    for (id, lien) in [(0x10, 0), (7, 0), (0xff, 0), (9, 0x40), (1, 0x43)] {
        assert!(!cap(id, lien));
    }
}

#[test]
fn fenetre_subordonnee_ne_remplace_pas_le_pont_manquant() {
    let mut fs = fonctions();
    fs[0].pont = Some((3, 4));
    let mut t = table(&[defaut()]);
    t[37] = 1;
    checksum(&mut t);
    assert_eq!(
        Inventaire::decouvrir_groupes(&[&t], &fs).err(),
        Some(Refus::Portee)
    );
}

#[test]
fn perimetre_commun_independant_de_l_ordre_mais_pas_des_voisins() {
    let mut t = table(&[defaut()]);
    t[37] = 1;
    checksum(&mut t);
    let calcul = |fs: &[Fonction]| {
        Inventaire::decouvrir_groupes(&[&t], fs)
            .unwrap()
            .perimetre_froid(NIC)
            .unwrap()
    };
    let mut fs = vec![pci(NIC, 0x020000), pci(SATA, 0x010000)];
    let p = calcul(&fs);
    fs.reverse();
    assert_eq!(p, calcul(&fs));
    fs[0].classe = 0x020000;
    assert_ne!(p, calcul(&fs));
    fs[0].titulaire = Some(NIC);
    assert_ne!(p, calcul(&fs));
    assert_ne!(p, calcul(&fs[1..]));
}

#[test]
fn racine_partagee_lie_aussi_irq_et_reservations_du_voisin() {
    let fs = [pci(NIC, 0x020000), pci(SATA, 0x010000)];
    let lire = |records: &[Vec<u8>]| {
        let mut t = table(records);
        t[37] = 1;
        checksum(&mut t);
        Inventaire::decouvrir_groupes(&[&t], &fs)
            .unwrap()
            .perimetre_froid(NIC)
    };
    let simple = lire(&[defaut()]).unwrap();
    let avec_irq = lire(&[record(0, 1, 9, U2, None, &scope(4, 0, &[[12, 0]]))]).unwrap();
    assert_ne!(simple, avec_irq);
    assert_eq!(
        lire(&[
            defaut(),
            record(1, 0, 9, Z, Some(Z + 4095), &scope(1, 0, &[[12, 0]]))
        ]),
        Err(Refus::Reservation)
    );
}

#[test]
fn pch_ne_confond_pas_cap_et_controle() {
    let lire=|ctl,entete|PontIsole::lire(PONT,|o| match o {
        0=>Some(0xa1108086),0x100=>Some(0x14010003),0x140=>Some(entete),
        0x144=>Some(31),0x148=>Some(ctl),_=>acs_pont(o)});
    assert!(lire(31,0x1000d).is_ok());
    assert_eq!(lire(0,0x1000d),Err(Refus::Permission));
    assert_eq!(lire(15,0x1000d),Err(Refus::Permission));
    assert_eq!(lire(31,0x1481000d),Err(Refus::Portee));
}
