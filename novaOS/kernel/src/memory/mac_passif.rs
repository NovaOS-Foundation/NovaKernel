// SPDX-License-Identifier: MIT
//! Un constat par contrôleur. Ni autorité de remise ni accès en écriture.
use super::*;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
#[path = "delegation_mac.rs"]
pub(crate) mod delegation;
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

/// Emprunt de la lecture effective, limité au veto du domaine fermé.
/// Aucun pointeur de page, titre actif, moyen d'écriture ou accès au Gel.
pub(crate) struct RemiseMac<'a> {
    lecture: delegation::Lecture<'a>,
    observation: &'a Observation<'a>,
    unite: u64,
    pub(crate) capacites: lecture::Capacites,
    refus: core::cell::Cell<Option<&'static str>>,
}

impl RemiseMac<'_> {
    pub(crate) fn epoque(&self) -> delegation::Epoque {
        self.lecture.epoque()
    }
    pub(crate) fn enfant(&self) -> delegation::Enfant {
        self.lecture.enfant
    }
    pub(crate) fn unite(&self) -> u64 {
        self.unite
    }
    pub(crate) fn verifier_carte(&self, carte: &[u8], pas: usize) -> Releve<()> {
        self.verifier()?;
        if self.observation.pas != pas || self.observation.carte != carte {
            let e = "carte finale ou pas discordant";
            self.refus.set(Some(e));
            return Err(e);
        }
        Ok(())
    }
    pub(crate) fn verifier(&self) -> Releve<()> {
        if let Some(e) = self.refus.get() {
            return Err(e);
        }
        let r = self
            .observation
            .sans_veto_mac()
            .and_then(|_| self.lecture.verifier(self.observation))
            .and_then(|_| self.observation.sans_veto_mac());
        // Une revalidation ultérieure favorable ne rouvre pas ce passage.
        if let Err(e) = r {
            self.refus.set(Some(e));
        }
        r
    }
}

// Le contrôle s'arrête avant le premier mot MAC. Ce type ne peut donc
// jamais être présenté à la place du constat de lecture RemiseMac.
#[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))]
pub(crate) struct TitreFroid<'a> {
    lecture: delegation::Lecture<'a>,
    observation: &'a Observation<'a>,
    unite: u64,
    pub(crate) capacites: lecture::Capacites,
    refus: core::cell::Cell<Option<&'static str>>,
}

#[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))]
#[allow(dead_code)]
impl TitreFroid<'_> {
    pub(crate) fn confronter(
        &self,
        epoque: delegation::Epoque,
        enfant: delegation::Enfant,
        unite: u64,
        carte: &[u8],
        pas: usize,
    ) -> Releve<()> {
        self.verifier()?;
        if self.lecture.epoque() != epoque
            || self.lecture.enfant != enfant
            || self.unite != unite
            || self.observation.carte != carte
            || self.observation.pas != pas
        {
            self.refus.set(Some("remise PI discordante"));
            return Err("remise PI discordante");
        }
        Ok(())
    }

    pub(crate) fn verifier(&self) -> Releve<()> {
        if let Some(e) = self.refus.get() {
            return Err(e);
        }
        let r = self
            .observation
            .sans_veto_mac()
            .and_then(|_| self.lecture.verifier(self.observation))
            .and_then(|_| self.observation.sans_veto_mac());
        if let Err(e) = r {
            self.refus.set(Some(e));
        }
        r
    }
}

impl Observation<'_> {
    fn sans_veto_mac(&self) -> Releve<()> {
        if self.traces.doute.get() {
            return Err("retrait incertain");
        }
        if let Some(e) = self.traces.veto_materiel() {
            return Err(e);
        }
        Ok(())
    }

    /// Variante interne de rapprochement, jamais une admission. Le
    /// gestionnaire désigne son enfant dans le registre des ressources.
    /// Son fournisseur doit transférer le gel. L'action confronte les
    /// preuves au domaine encore fermé, sans effet, attente ni réentrée.
    pub(crate) fn avec_remise_mac<'a>(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        sortie: &mut Vec<(u32, String)>,
        remise: (
            delegation::Etat<'a>,
            &[u64],
            &[(u64, Releve<(&'static str, lecture::Capacites)>)],
        ),
        transferer: impl FnOnce(delegation::Etat<'a>) -> Releve<delegation::Gel<'a>>,
        action: impl FnOnce(&RemiseMac<'_>) -> Releve<()>,
    ) -> Releve<()> {
        self.sans_veto_mac()?;
        let d = d?;
        let (etat, affectations, registres) = remise;
        let enfant = etat.enfant;
        let (f, unite, capacites) = self.cible_mac(enfant, inventaire, affectations, registres)?;
        let amont = self.amont_mac(f, |_, _| Ok(()))?;
        let (base, n) = enfant.bar;
        let r = self.natif.ok_or("registre absent")?;
        if r.route_ethernet(enfant.adresse, &amont, base)? != (enfant.racine, n) {
            return Err("affectation du gestionnaire discordante");
        }
        let mut gel = etat.transferer(self, transferer)?;
        let lecture = self
            .relever_titre_mac(
                h,
                Ok(d),
                photo,
                inventaire,
                sortie,
                Some((enfant.adresse, &mut gel)),
                true,
            )?
            .ok_or("releve de la cible absent")?;
        // Toutes les fenêtres RO transitoires ont été retirées. Garder la
        // lecture et ses protections jusqu'au dernier contrôle du rappel.
        let remise = RemiseMac {
            lecture,
            observation: self,
            unite,
            capacites,
            refus: core::cell::Cell::new(None),
        };
        remise.verifier()?;
        let resultat = action(&remise);
        remise.verifier()?;
        resultat
    }

    // Projection Darwin ou Q35 du seul précontrôle. Le résultat ne signifie jamais
    // que les mots de la MAC ont été observés. Aucun emprunt ne sort du rappel.
    #[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))]
    #[allow(dead_code)]
    pub(crate) fn avec_titre_froid<'a>(
        &self,
        h: &Pont,
        d: Decodeurs,
        photo: &Photo,
        inventaire: bool,
        etat: delegation::Etat<'a>,
        affectations: &[u64],
        registres: &[(u64, Releve<(&'static str, lecture::Capacites)>)],
        donner: impl FnOnce(delegation::Etat<'a>) -> Releve<delegation::Gel<'a>>,
        action: impl FnOnce(&TitreFroid<'_>) -> Releve<()>,
    ) -> Releve<()> {
        self.sans_veto_mac()?;
        let enfant = etat.enfant;
        let (f, unite, capacites) = self.cible_mac(enfant, inventaire, affectations, registres)?;
        let mac = mac::profil(f.ident, f.classe).ok_or("cible hors profil")?;
        let amont = self.amont_mac(f, |_, _| Ok(()))?;
        let (base, n) = enfant.bar;
        let r = self.natif.ok_or("registre absent")?;
        if r.route_ethernet(enfant.adresse, &amont, base)? != (enfant.racine, n) {
            return Err("affectation du gestionnaire discordante");
        }
        let mut gel = etat.transferer(self, donner)?;
        // sonder_mac confronte l'ECAM, le registre du gestionnaire et chaque
        // page de l'enfant avant la première fenêtre MAC, jamais ouverte ici.
        let lecture = self.sonder_mac(
            h,
            Ok(d),
            photo,
            inventaire,
            f,
            mac,
            &mut String::new(),
            Some(&mut gel),
            true,
            true,
        )?;
        let titre = TitreFroid {
            lecture,
            observation: self,
            unite,
            capacites,
            refus: core::cell::Cell::new(None),
        };
        titre.verifier()?;
        let resultat = action(&titre);
        titre.verifier()?;
        resultat
    }

    pub(crate) fn relever_mac(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        sortie: &mut Vec<(u32, String)>,
        remise: Option<(
            delegation::Gel<'_>,
            &[u64],
            &[(u64, Releve<(&'static str, lecture::Capacites)>)],
        )>,
    ) -> Releve<()> {
        let Some((mut gel, affectations, registres)) = remise else {
            return self.relever_avec_titre(h, d, photo, inventaire, sortie, None);
        };
        // Le destinataire vient du titre détenu par le BSP. Le registre
        // local doit retrouver cette fonction une seule fois dans la même
        // collecte. Une affectation DRHD ne donne aucun droit sur l'unité.
        let enfant = gel.enfant_natif()?;
        self.cible_mac(enfant, inventaire, affectations, registres)?;
        self.relever_avec_titre(
            h,
            d,
            photo,
            inventaire,
            sortie,
            Some((enfant.adresse, &mut gel)),
        )
    }

    fn cible_mac(
        &self,
        enfant: delegation::Enfant,
        inventaire: bool,
        affectations: &[u64],
        registres: &[(u64, Releve<(&'static str, lecture::Capacites)>)],
    ) -> Releve<(&Fonction, u64, lecture::Capacites)> {
        let mut cibles = self
            .fonctions
            .iter()
            .enumerate()
            .filter(|(_, f)| (f.segment, f.bus, f.devfn) == enfant.adresse);
        let (i, f) = cibles.next().ok_or("cible MAC absente")?;
        if cibles.next().is_some()
            || (f.ident, f.classe) != (enfant.ident, enfant.classe)
            || mac::profil(f.ident, f.classe).is_none()
            || !inventaire
            || affectations.len() != self.fonctions.len()
        {
            return Err("cible MAC ou inventaire discordant");
        }
        let unite = affectations[i];
        let mut lectures = registres.iter().filter(|(p, _)| *p == unite);
        let Some((_, Ok((_, caps)))) = lectures.next() else {
            return Err("DRHD de la cible MAC absente ou ambigue");
        };
        if unite == 0
            || unite % PAGE != 0
            || self.unites.unites.iter().filter(|&&p| p == unite).count() != 1
            || lectures.next().is_some()
        {
            return Err("DRHD de la cible MAC absente ou ambigue");
        }
        Ok((f, unite, *caps))
    }

    pub(crate) fn relever_avec_titre(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        sortie: &mut Vec<(u32, String)>,
        remise: Option<((u16, u8, u8), &mut delegation::Gel<'_>)>,
    ) -> Releve<()> {
        self.relever_titre_mac(h, d, photo, inventaire, sortie, remise, false)
            .map(|_| ())
    }

    fn relever_titre_mac<'a>(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        sortie: &mut Vec<(u32, String)>,
        mut remise: Option<((u16, u8, u8), &'a mut delegation::Gel<'_>)>,
        ferme: bool,
    ) -> Releve<Option<delegation::Lecture<'a>>> {
        let mut retenue = None;
        for f in self.fonctions {
            let Some(mac) = mac::profil(f.ident, f.classe) else {
                continue;
            };
            let rid = (u32::from(f.segment) << 16) | (u32::from(f.bus) << 8) | u32::from(f.devfn);
            let mut s = format!("MAC {mac:?} RID {rid:08x} | DMA IRQ refuses | PHY non remis");
            let titre = if remise
                .as_ref()
                .is_some_and(|x| x.0 == (f.segment, f.bus, f.devfn))
            {
                remise.take().map(|x| x.1)
            } else {
                None
            };
            let cible = titre.is_some();
            if ferme && !cible {
                continue;
            }
            let resultat = self.sonder_mac(
                h,
                d,
                photo,
                inventaire,
                f,
                mac,
                &mut s,
                titre,
                ferme,
                #[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))]
                false,
            );
            if let Err(e) = resultat {
                let _ = write!(s, "\nBAR0 refuse | {e}");
            }
            sortie
                .try_reserve(1)
                .map_err(|_| "memoire diagnostic MAC")?;
            sortie.push((rid, s));
            // Sans titre, chaque refus est un résultat du diagnostic. Avec
            // titre, l'appelant doit aussi recevoir l'échec de sa cible.
            if cible {
                retenue = Some(resultat?);
            }
        }
        if remise.is_some() {
            return Err("cible MAC absente");
        }
        Ok(retenue)
    }

    fn amont_mac(
        &self,
        f: &Fonction,
        mut verifier: impl FnMut(&Fonction, natives::Adresse) -> Releve<()>,
    ) -> Releve<Vec<natives::Adresse>> {
        let mut amont = Vec::new();
        let mut bus = f.bus;
        while bus != 0 {
            let mut parents = self.fonctions.iter().filter(|x| {
                x.segment == f.segment && x.pont.is_some_and(|p| p.0 == bus && p.1 >= f.bus)
            });
            let b = parents.next().ok_or("pont absent")?;
            if parents.next().is_some() || b.bus >= bus {
                return Err("route complexe");
            }
            let adresse = (b.segment, b.bus, b.devfn);
            verifier(b, adresse)?;
            amont.try_reserve(1).map_err(|_| "memoire chemin PCI")?;
            amont.push(adresse);
            bus = b.bus;
        }
        amont.reverse();
        Ok(amont)
    }

    fn sonder_mac<'a>(
        &self,
        h: &Pont,
        d: Releve<Decodeurs>,
        photo: &Photo,
        inventaire: bool,
        f: &Fonction,
        mac: mac::Mac,
        s: &mut String,
        remise: Option<&'a mut delegation::Gel<'_>>,
        ferme: bool,
        #[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))] sans_acces: bool,
    ) -> Releve<delegation::Lecture<'a>> {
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
        let amont = self.amont_mac(f, |b, adresse| {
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
            Ok(())
        })?;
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
        if ferme
            && (etat.commande & 0x407 != 0x402
                || etat.msi.is_some_and(|v| v & 1 != 0)
                || etat.msix.is_some_and(|v| v & 0x8000 != 0))
        {
            return Err("configuration PCI non fermee");
        }
        let d = d?;
        if !r.pi_complet || r.faits_pi.is_none() {
            return Err("PI incomplet");
        }
        r.verifier_faits()?;
        let (racine, n) = self
            .natif
            .ok_or("registre absent")?
            .route_ethernet(a, &amont, base)?;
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
        let enfant = delegation::Enfant {
            racine,
            bar: (base, n),
            adresse: a,
            ident: f.ident,
            classe: f.classe,
        };
        // Une plage PI libre ne démontre ni la provenance ni l'exclusivité.
        let titre =
            delegation::ouvrir(self, enfant, remise.ok_or("delegation exclusive absente")?)?;
        let verifier = || titre.verifier(self);
        // Aucun accès MAC avant contrôle de l'enfant entier, trous compris.
        for p in (base..base + n).step_by(PAGE as usize) {
            voisins(h, d, photo, p)?;
            self.verifier_page_titree(p, false, Some((base, n)), None, None, Some(&titre))?;
            lecture::description_efi(self.carte, self.pas, p)?;
            let ok = fenetres::with_pages(|m| {
                let mut couvert = false;
                for r in m.frames.regions() {
                    let Some(z) = r.base.checked_add(r.length) else {
                        return Ok(false);
                    };
                    if r.length == 0 || r.base >= p + PAGE || z <= p {
                        continue;
                    }
                    if couvert || r.entry_type != EntryType::RESERVED || r.base > p || z < p + PAGE
                    {
                        return Ok(false);
                    }
                    couvert = true;
                }
                Ok(p <= PHYS_MASK && m.space.verifier_sans_alias(&m.frames, p).is_ok())
            })
            .map_err(|_| "carte CPU")?;
            if !ok {
                return Err("alias CPU ou Limine enfant");
            }
        }
        #[cfg(any(all(test, target_os = "macos"), feature = "ethernet-oem-froid-ram"))]
        if sans_acces {
            verifier()?;
            return Ok(titre);
        }
        let passage = || {
            let mut mots = [0; 8];
            for &delta in pages {
                if config()? != etat {
                    return Err("configuration changee");
                }
                verifier()?;
                self.lire(base + delta as u64, false, |va| {
                    for (i, &o) in mac.mots().iter().enumerate() {
                        if (o & !4095) == delta {
                            // Précédemment borné, page temporaire RO/NX/UC.
                            verifier()?;
                            mots[i] =
                                unsafe { mac.lire(va, delta, o) }.ok_or("mot MAC inaccessible")?;
                            // Observation du mot réellement lu sur le bus de laboratoire.
                            // Aucun compteur ne participe à la décision du courtier.
                            #[cfg(all(target_arch = "x86_64", feature = "ethernet-oem-amont-ram"))]
                            crate::projection_fermee::mot_lu(o);
                        }
                    }
                    Ok(())
                })?;
            }
            if config()? != etat {
                return Err("configuration changee");
            }
            verifier()?;
            Ok(mots)
        };
        let mots = passage()?;
        if passage()? != mots {
            return Err("MAC instable");
        }
        let indices = if mac == mac::Mac::Tgp {
            Some(mac::indices_tgp(mots).ok_or("lecture TGP invalide")?)
        } else {
            None
        };
        s.push_str("\nBAR0 RO stable");
        for (&o, x) in mac.mots().iter().zip(mots) {
            let _ = write!(s, " {o:x}={x:08x}");
        }
        if let Some(t) = indices {
            let _ = write!(
                s,
                "\nSWFLAG {} indice gestion {} | agent non exclu\nIMS nul {} RX/TX arretes {} indices repos {} lien {} couplage reset PHY {} | drainage non prouve",
                u8::from(t.verrou),
                t.gestion,
                t.irq_masquees,
                t.rx_tx_arretes,
                t.vidange_observee,
                t.liaison,
                t.reset_phy_lie_pci
            );
        }
        Ok(titre)
    }
}
