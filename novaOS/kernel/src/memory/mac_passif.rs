// SPDX-License-Identifier: MIT
//! Un constat par contrôleur. Ni autorité de remise ni accès en écriture.
use super::*;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
#[path = "../../../user/ethernet-pci/lecture_bornee.rs"]
mod mac;
use crate::admission_a8::rapport::photo_decodeurs::Photo;

fn voisins(h: &Pont, d: Decodeurs, photo: &Photo, p: u64) -> Releve<()> {
    let (_, ep, dmi) = photo.hote[0].ok_or("EP/DMI absents")?;
    if photo.hote[0] != photo.hote[1]
        || photo.voisins[0] != photo.voisins[1]
        || photo.vt[0] != photo.vt[1]
        || d.contient(p)
    {
        return Err("voisin ou decodeur VT-d");
    }
    let mch = h.mch.ok_or("MCH absent")?;
    if (mch..mch + h.famille.etendue_mch()).contains(&p) {
        return Err("alias MCH");
    }
    let v = photo.voisins[0];
    let tiger = h.famille == Famille::TigerLake;
    for (x, n) in [
        (Some(ep), PAGE),
        (Some(dmi), PAGE),
        (v[0], 0x4000),
        (v[1], if tiger { 0x1000000 } else { PAGE }),
        (if tiger { v[2] } else { Some(0) }, 0x1000000),
    ] {
        let b = x.ok_or("voisin inconnu")? & !1;
        if b != 0 && (b..b.checked_add(n).ok_or("fin voisin")?).contains(&p) {
            return Err("alias voisin");
        }
    }
    Ok(())
}

impl Observation<'_> {
    pub(crate) fn relever_mac(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        sortie: &mut Vec<(u32, String)>,
    ) -> Releve<()> {
        for f in self.fonctions {
            let Some(mac) = mac::profil(f.ident, f.classe) else {
                continue;
            };
            let rid = (u32::from(f.segment) << 16) | (u32::from(f.bus) << 8) | u32::from(f.devfn);
            let mut s = format!("MAC {mac:?} RID {rid:08x} | DMA IRQ refuses | PHY non remis");
            let resultat = self.sonder_mac(h, d, photo, inventaire, f, mac, &mut s);
            if let Err(e) = resultat {
                let _ = write!(s, "\nBAR0 refuse | {e}");
            }
            sortie
                .try_reserve(1)
                .map_err(|_| "memoire diagnostic MAC")?;
            sortie.push((rid, s));
        }
        Ok(())
    }

    fn sonder_mac(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        f: &Fonction,
        mac: mac::Mac,
        s: &mut String,
    ) -> Releve<()> {
        if self.traces.doute.get() {
            return Err("retrait incertain");
        }
        let a = (f.segment, f.bus, f.devfn);
        let vues = self.traces.etendues.borrow();
        let vues = vues.as_deref().ok_or("ECAM absent")?;
        let v = vues
            .iter()
            .find(|v| v.adresse == a && v.refus.is_none())
            .ok_or("ECAM cible refuse")?;
        let vu = |o: usize| v.unique(o as u16);
        let lo = vu(16).ok_or("BAR0 absent")?;
        let hi = if lo & 15 == 4 {
            vu(20).ok_or("BAR0 haut absent")?
        } else {
            0
        };
        if !matches!(lo & 15, 0 | 4) {
            return Err("type BAR0");
        }
        let base = (u64::from(hi) << 32) | u64::from(lo & !15);
        let cmd = vu(4).ok_or("CMD absent")? as u16;
        let _ = write!(
            s,
            "\nBAR0 PCI {base:x} CMD {cmd:04x} BME {} INTxDisable {}",
            cmd >> 2 & 1,
            cmd >> 10 & 1
        );
        let amont = if f.bus == 0 {
            None
        } else {
            let mut parents = self
                .fonctions
                .iter()
                .filter(|x| x.segment == f.segment && x.pont.is_some_and(|p| p.0 == f.bus));
            let b = parents.next().ok_or("pont absent")?;
            if parents.next().is_some() || b.bus != 0 {
                return Err("route complexe");
            }
            let adresse = (b.segment, b.bus, b.devfn);
            let t = vues
                .iter()
                .find(|v| v.adresse == adresse && v.refus.is_none())
                .ok_or("pont non corrobore")?;
            let _ = write!(
                s,
                "\nPont {:02x}:{:02x}.{} ACS CAP/CTL {:x?} | separation non prouvee",
                b.bus,
                b.devfn >> 3,
                b.devfn & 7,
                t.acs(b.ident)
            );
            if t.unique(4).is_none_or(|c| c & 2 == 0) {
                return Err("MSE pont absent");
            }
            Some(adresse)
        };
        let r = self.ressources.ok_or("titres PI absents")?;
        // Afficher aussi les allocations qui interdisent une lecture. Ne
        // jamais convertir un titulaire PI inconnu en propriétaire réseau.
        let z = base.checked_add(mac.minimum() as u64).ok_or("fin BAR0")?;
        for (i, (b, n)) in apertures::plages(r.interdits).enumerate() {
            if b < z && base < b.saturating_add(n) {
                if let Some(t) = r.fait(i) {
                    let _ = write!(
                        s,
                        "\nPI {b:x}+{n:x} type {} titulaire {} attr {:x} caps {:x}",
                        t.genre, t.titulaire, t.attributs, t.capacites
                    );
                } else {
                    let _ = write!(s, "\nPI {b:x}+{n:x} sans titulaire etabli");
                }
            }
        }
        if let Some(e) = self.traces.veto_materiel() {
            return Err(e);
        }
        if !inventaire || self.traces.lecture_seule() {
            return Err("inventaire actif incomplet");
        }
        let config = || {
            self.route_independante(h, f.bus, vues)?;
            self.config(h, f, |lire| mac::config(f.ident, f.classe, vu, lire))
        };
        let etat = config()?;
        if etat.base != base || etat.commande != cmd {
            return Err("BAR0 ou CMD instable");
        }
        let _ = write!(
            s,
            "\nPMCSR {:04x} MSI/MSIX ctl {:x?}/{:x?}",
            etat.pm, etat.msi, etat.msix
        );
        let d = d?;
        if !r.pi_complet || r.faits_pi.is_none() {
            return Err("PI incomplet");
        }
        r.verifier_faits()?;
        let n = self
            .natif
            .ok_or("registre absent")?
            .bar_ethernet(a, amont, base)?;
        if n < mac.minimum() as u64 {
            return Err("BAR0 trop court");
        }
        self.verifier_dram(h, base, n)?;
        self.exclure_rcrb((base, n))?;
        if self
            .unites
            .unites
            .iter()
            .any(|&p| base <= p && p < base + n)
        {
            return Err("alias DRHD");
        }
        let _ = write!(s, "\nBAR0 +{n:x}");
        // Valider toutes les pages nécessaires avant la première lecture.
        let pages = mac.pages();
        for &delta in pages {
            let p = base + delta as u64;
            voisins(h, d, photo, p)?;
            self.verifier_page(p, false, Some((base, n)), None, None)?;
            // Compter toutes les intersections, même un fragment qui ne
            // contient pas la page entière. Vérifier avant de poser le BAR.
            let mut couvert = false;
            for (b, t) in apertures::plages(r.plateforme) {
                let fin = b.checked_add(t).ok_or("fin PI")?;
                if b >= p + PAGE || fin <= p {
                    continue;
                }
                if couvert || (b | t) % PAGE != 0 || b > p || fin < p + PAGE {
                    return Err("PI MMIO ambigu ou partiel");
                }
                couvert = true;
            }
            if !couvert {
                return Err("PI MMIO libre UC non unique");
            }
            lecture::description_efi(self.carte, self.pas, p)?;
        }
        let passage = || {
            let mut mots = [0; 8];
            for &delta in pages {
                if config()? != etat {
                    return Err("configuration changee");
                }
                self.lire(base + delta as u64, false, |va| {
                    for (i, &o) in mac.mots().iter().enumerate() {
                        if (o & !4095) == delta {
                            // Précédemment borné, page temporaire RO/NX/UC.
                            mots[i] =
                                unsafe { mac.lire(va, delta, o) }.ok_or("mot MAC inaccessible")?;
                        }
                    }
                    Ok(())
                })?;
            }
            if config()? != etat {
                return Err("configuration changee");
            }
            Ok(mots)
        };
        let mots = passage()?;
        if passage()? != mots {
            return Err("MAC instable");
        }
        s.push_str("\nBAR0 RO stable");
        for (&o, x) in mac.mots().iter().zip(mots) {
            let _ = write!(s, " {o:x}={x:08x}");
        }
        if mac == mac::Mac::Tgp {
            let _ = write!(
                s,
                "\nSWFLAG {} indice gestion {} | agent non exclu",
                mots[4] >> 5 & 1,
                mac::gestion_suspecte(mots[6], mots[5])
            );
        }
        Ok(())
    }
}
