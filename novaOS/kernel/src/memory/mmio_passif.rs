// SPDX-License-Identifier: MIT
//! Réservations temporaires privées du BSP pendant l'inventaire passif.
use super::*;
// Le profil fermé ne peut ni installer ni lire une feuille MMIO physique.
// Les appels de mac_passif emploient la même sélection via super::*.
#[cfg(feature = "ethernet-oem-ferme-ram")]
use crate::projection_fermee::heap as fenetres;
#[cfg(not(feature = "ethernet-oem-ferme-ram"))]
use crate::heap as fenetres;
use crate::{
    admission_a8::rapport::{
        Fonction, natives,
        apertures::{self, Ressources},
        decodeurs::{self, Decodeurs, Famille, Portee},
    },
    hardware::{acpi::Ecam, physical_dma::lecture},
};
use core::ops::Range;
use novaos_vtd_multi::CouvertureDeclaree;

type Releve<T> = core::result::Result<T, &'static str>;

#[derive(Clone, Copy)]
pub(crate) struct Constat {
    pub page: u64,
    pub cible: &'static str,
    pub base: u64,
    pub taille: u64,
    pub genre: u32,
    pub attr: u64,
    pub caps: u64,
    pub titulaire: u32,
    pub refus: bool,
}
// La page ECAM est déjà retirée lors de la conservation. Seuls les
// mots réellement lus et tracés sont copiés, jamais un pointeur noyau.
#[derive(PartialEq, Eq)]
pub(crate) struct Etendue {
    pub adresse: natives::Adresse,
    pub canaux: [Option<natives::canaux::Resume>;2],
    pub dpc: Option<natives::extensions::Dpc>,
    pub refus: Option<&'static str>,
    pub detail: Option<natives::Detail>,
    pub mots: alloc::vec::Vec<(u16,u32)>,
    pub rcrb: alloc::vec::Vec<u64>,
}
impl Etendue {
    pub(crate) fn unique(&self,o:u16)->Option<u32>{
        let mut mots=self.mots.iter().filter(|m|m.0==o);
        let x=mots.next()?.1;
        (mots.next().is_none() && x!=u32::MAX).then_some(x)
    }
    pub(crate) fn acs(&self,id:u32)->Option<(u16,u16)>{
        if self.refus.is_some(){return None}
        let mut p=256;
        for _ in 0..960 { // Nombre normatif de DWORD étendus
            if p<256 || p>4092 || p%4!=0 {return None}
            let h=self.unique(p)?;
            if h&0xfffff==0x1000d {
                let cap=self.unique(p+4)?;
                let mot=if natives::acs_separe(id){natives::joindre_acs(cap,self.unique(p+8)?)?}else{cap};
                return Some((mot as u16,(mot>>16) as u16))
            }
            p=(h>>20) as u16;
        }
        None
    }
    pub fn mot(&self,o:u16)->Option<u32>{
        self.mots.iter().find(|m|m.0==o).map(|m|m.1)
    }
    fn liens(&mut self, p:u16, n:u8, ecam:(u64,u64), registre:natives::Registre<'_>)->Releve<()> {
        for i in 1..=n {
            let o=p+16*u16::from(i);
            let lire=|p|self.mot(p).ok_or("RCLD | releve incomplet");
            let desc=lire(o)?;
            if desc&5==0 || desc&2!=0 {continue}
            let base=u64::from(lire(o+8)?) | u64::from(lire(o+12)?)<<32;
            if (ecam.0..ecam.0+ecam.1).contains(&base) {return Err("RCRB dans PCIEXBAR")}
            registre.exclure(base,PAGE)?;
            self.rcrb.try_reserve(1).map_err(|_|"memoire RCRB")?;
            self.rcrb.push(base);
        }
        Ok(())
    }
}
#[path="temps_passif.rs"]
pub(crate) mod temps;
#[derive(Default)]
pub(crate) struct Traces {
    #[cfg(any(
        all(test, target_os = "macos", feature = "nvme-lab"),
        all(target_arch = "x86_64", target_os = "none", feature = "live-admission-a8")
    ))]
    journal_nvme: passe_nvme::Journal,
    pub temps:temps::Mesures,
    pub versions:core::cell::RefCell<alloc::vec::Vec<(u64,u32,u32)>>,
    pub efi: core::cell::Cell<Option<Constat>>,
    pub pi: core::cell::Cell<Option<Constat>>,
    pub pci:core::cell::Cell<Option<(u16,u8,u8,Option<(usize,u32)>)>>,
    // Erreur globale et veto d'affectation sont deux décisions distinctes.
    pub refus_pci:core::cell::Cell<Option<&'static str>>,
    pub limite:core::cell::Cell<Option<natives::lecture_cpu::Frontiere>>,
    pub obstacle_lien:core::cell::Cell<Option<&'static str>>,
    veto_local:core::cell::Cell<Option<&'static str>>,
    voisins_cpu:core::cell::Cell<Option<(u32,u64,u64)>>,
    pub arret:core::cell::Cell<Option<&'static str>>,
    pub interruption:core::cell::Cell<Option<natives::Adresse>>,
    pub bar:core::cell::Cell<Option<natives::Detail>>,
    pub barres:core::cell::RefCell<Option<alloc::vec::Vec<natives::bar::Constat>>>,
    pub changement:core::cell::Cell<Option<natives::bar::Constat>>,
    pub vf:core::cell::RefCell<Option<alloc::vec::Vec<(natives::Adresse,natives::sriov::Releve)>>>,
    pub profils:core::cell::RefCell<Option<alloc::vec::Vec<(natives::Adresse,natives::constructeur::Releve)>>>,
    pub profil_refus:core::cell::Cell<Option<(natives::Adresse,natives::constructeur::Releve)>>,
    pub vf_refus:core::cell::Cell<Option<(natives::Adresse,natives::sriov::Releve)>>,
    pub etendues:core::cell::RefCell<Option<alloc::vec::Vec<Etendue>>>,
    pub capacite:core::cell::Cell<Option<(usize,u32)>>,
    pub collision:core::cell::Cell<Option<(&'static str,u64,u64)>>,
    pub geometrie:core::cell::Cell<Option<(usize,u16,u8,u64)>>,
    pub retraits:core::cell::Cell<usize>,
    pub doute:core::cell::Cell<bool>,
}
impl Traces {
    pub(crate) fn veto_materiel(&self)->Option<&'static str> {
        self.refus_pci.get().or(self.veto_local.get())
    }
    pub(crate) fn lecture_seule(&self)->bool {
        self.limite.get().is_some() && self.veto_local.get().is_some()
            && self.refus_pci.get().is_none() && !self.doute.get() && self.arret.get().is_none()
    }
    fn noter(case: &core::cell::Cell<Option<Constat>>, fait: Constat) {
        if case.get().is_none_or(|v| !v.refus && fait.refus) {
            case.set(Some(fait));
        }
    }
}

pub(crate) struct Observation<'a> {
    pub traces: &'a Traces,
    pub carte: &'a [u8],
    pub pas: usize,
    pub unites: &'a CouvertureDeclaree,
    pub ecam: &'a [Ecam],
    pub ressources: Option<Ressources<'a>>,
    pub exclusions: &'a [Range<u64>],
    pub pairs: Option<&'a [[u32;14]]>,
    pub natif: Option<natives::Registre<'a>>,
    pub fonctions: &'a [Fonction],
}

// Les champs sont privés ; seul le rapprochement PCIEXBAR/MCFG les construit.
pub(crate) struct Pont {
    config: u64,
    mch: Option<u64>,
    ident: u32,
    classe_revision: u32,
    famille: Famille,
    regs: (u64, u64),
    plan: apertures::geometrie::Plan,
}

impl Observation<'_> {
    fn ecam_reserve(&self, configuration: bool) -> Option<(u64, u64)> {
        let r = self.ressources?;
        if !configuration || !r.ecam_reserve {
            return None;
        }
        apertures::ecam_decode(r.pont?.0)
    }
    // Seuls les appels du parcours natif, après les contrôles propres
    // à la cible, peuvent rapprocher une réservation du décodeur exact.
    fn titre(&self, p: u64, configuration: bool, drhd: bool) -> Option<(&'static str, (u64, u64))> {
        self.natif?;
        let r = self.ressources?;
        r.faits_pi?;
        let f = self
            .fonctions
            .iter()
            .find(|f| (f.segment, f.bus, f.devfn) == (0, 0, 0))?;
        let famille = decodeurs::famille(f.ident, f.classe).ok()?;
        if !matches!(famille, Famille::Skylake | Famille::TigerLake) {
            return None;
        }
        let (pci, mch) = r.pont?;
        let (nom, (b, n)) = if configuration {
            ("ECAM", apertures::ecam_decode(pci)?)
        } else if drhd {
            ("DRHD", (p, PAGE))
        } else {
            ("MCHBAR", (famille.mch(mch)?, famille.etendue_mch()))
        };
        (b <= p && p.checked_add(PAGE)? <= b.checked_add(n)?).then_some((nom, (b, n)))
    }

    fn efi_native(
        &self,
        p: u64,
        nom: &'static str,
        titre: (u64, u64),
        nature: natives::Nature,
    ) -> Releve<Option<(u64, u64, u64)>> {
        let res = natives::Attribution::page(p, nature)?
            .carte_efi(self.carte, self.pas)
            .and_then(|_| lecture::description_native(self.carte, self.pas, p, nom == "ECAM", titre));
        if self.pas >= 40 {
            for d in self.carte.chunks_exact(self.pas) {
                let mot = |i: usize| u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
                let base = mot(8);
                let taille = mot(24).saturating_mul(PAGE);
                if base <= p && p - base < taille && (mot(32) >> 63 != 0 || res.is_err()) {
                    Traces::noter(
                        &self.traces.efi,
                        Constat {
                            page: p,
                            cible: nom,
                            base,
                            taille,
                            genre: mot(0) as u32,
                            attr: mot(32),
                            caps: 0,
                            titulaire: 0,
                            refus: res.is_err(),
                        },
                    );
                }
            }
        }
        res
    }

    // Le GCD attribue une allocation à une image sans nommer de périphérique.
    // Croiser la lecture du pont racine et du handle PCI avant EBS (17)
    // avec la géométrie et toutes les exclusions, avant même la première page.
    // Le demandeur relit ensuite le pont via ECAM. Aucun titre DMA ou IRQ.
    fn route_ecam(&self, f: apertures::FaitPi, titre: (u64, u64)) -> Releve<()> {
        let (b, n) = titre;
        let fin = b.checked_add(n).ok_or("fin ECAM")?;
        let r = self.ressources.ok_or("inventaire absent")?;
        if !r.pi_complet
            || f.titulaire != 17
            || f.genre != 3
            || (f.base, f.taille) != titre
            || f.capacites & 31 != 1
            || f.attributs & 1 == 0
            || f.attributs & !0x8000_0000_0002_5001 != 0
            || f.attributs & !f.capacites != 0
        {
            return Err("route racine ou attributs PI ECAM");
        }
        self.efi_exact(f, b, fin, false)
    }

    fn efi_exact(&self, f: apertures::FaitPi, b: u64, fin: u64, hors_runtime: bool) -> Releve<()> {
        let touche = |a: u64, z: u64| a < fin && b < z;
        // Un descripteur EFI MMIO exact, sans alias virtuel. Un trou de
        // carte ou un titre Runtime partagé ne confirme pas la réservation.
        if self.carte.is_empty()
            || !(40..=256).contains(&self.pas)
            || self.pas % 8 != 0
            || self.carte.len() % self.pas != 0
        {
            return Err("pas EFI MMIO");
        }
        let mut vu = false;
        for d in self.carte.chunks_exact(self.pas) {
            let mot = |i: usize| u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
            let a = mot(8);
            if a % PAGE != 0 || mot(24) == 0 {
                return Err("geometrie EFI MMIO");
            }
            let z = mot(24)
                .checked_mul(PAGE)
                .and_then(|t| a.checked_add(t))
                .ok_or("fin EFI MMIO")?;
            if touche(a, z) {
                if vu
                    || (a, z) != (b, fin)
                    || mot(0) as u32 != 11
                    || mot(16) != 0
                    || mot(32) != f.attributs
                {
                    return Err("plage, type, alias ou attributs EFI/PI discordants");
                }
                vu = true;
            }
        }
        // EDK II CoreGetMemoryMap omet le MMIO non Runtime. Un silence
        // est neutre seulement après identification PI complète du producteur.
        (vu || (hors_runtime && f.attributs == 1))
            .then_some(())
            .ok_or("reservation EFI MMIO absente")
    }

    // Aucune délégation. Seuls les appels qui ont déjà vérifié la route
    // matérielle du MCH ou du DRHD peuvent consommer cette concordance.
    // Opposer les exclusions à toute l'étendue, même entre deux pages lues.
    fn allocation_chipset(
        &self,
        f: apertures::FaitPi,
        titre: (u64, u64),
        drhd: Option<(u64, u64)>,
    ) -> Releve<()> {
        f.producteur_chipset(titre)?;
        let (b, n) = titre;
        let fin = b.checked_add(n).ok_or("fin chipset")?;
        let r = self.ressources.ok_or("inventaire absent")?;
        r.verifier_faits()?;
        if !r.pi_complet || self.traces.refus_pci.get().is_some() || self.traces.doute.get() {
            return Err("inventaire incomplet ou retrait douteux");
        }
        let (a, t) = drhd.unwrap_or(titre);
        let z = a.checked_add(t).ok_or("fin couverture EFI")?;
        if b < a || fin > z {
            return Err("page hors couverture EFI");
        }
        self.efi_exact(f, a, z, true)?;
        self.natif.ok_or("provenance PCI absente")?.exclure(b, n)?;
        self.exclure_rcrb(titre)?;
        let ecam = r
            .pont
            .and_then(|x| apertures::ecam_decode(x.0))
            .ok_or("PCIEXBAR absent")?;
        if r.conflit_fixe(b, fin)
            || apertures::plages(r.pci)
                .chain(apertures::plages(r.plateforme))
                .chain(core::iter::once(ecam))
                .any(|(a, t)| a < fin && a.checked_add(t).is_none_or(|z| z > b))
        {
            return Err("collision chipset PCI ou plateforme");
        }
        if self.ecam.iter().any(|x| {
            x.base < fin
                && x.base
                    .checked_add((u64::from(x.last_bus) + 1) << 20)
                    .is_none_or(|z| z > b)
        }) {
            return Err("collision chipset MCFG");
        }
        if self
            .unites
            .unites
            .iter()
            .any(|&a| a < fin && a.saturating_add(PAGE) > b && !(drhd.is_some() && a == b))
        {
            return Err("collision chipset DRHD");
        }
        for p in (b..fin).step_by(PAGE as usize) {
            decodeurs::exclure_acpi(
                p,
                self.exclusions,
                self.unites
                    .reservations
                    .iter()
                    .map(|(_, r)| (r.debut, r.octets)),
            )?;
        }
        // L'absence d'un descripteur Limine MMIO est permise comme avant.
        // Refuser toute mémoire exploitable même hors de la page consultée.
        fenetres::with_pages(|m| {
            for x in m.frames.regions() {
                if x.entry_type != EntryType::RESERVED
                    && x.length != 0
                    && x.base < fin
                    && x.base.checked_add(x.length).is_none_or(|z| z > b)
                {
                    return Ok(Err("collision Limine chipset"));
                }
            }
            Ok(Ok(()))
        })
        .map_err(|_| "carte Limine chipset")?
    }

    // Un trou MCFG interdit une lecture mais ne rétrécit jamais la zone
    // à exclure. Contrôle avant la première page, même sans le fait PI 17.
    fn exclure_fenetre(&self, b: u64, n: u64) -> Releve<()> {
        let fin = b.checked_add(n).ok_or("fin ECAM")?;
        let r = self.ressources.ok_or("inventaire absent")?;
        // Le plan impose l'appartenance à MCFG AVANT chaque lecture.
        // La réservation et les exclusions, elles, portent sur tout PCIEXBAR.
        if let Some(registre) = self.natif {
            registre.exclure(b, n)?;
        }
        let touche = |a: u64, z: u64| a < fin && b < z;
        let veto = |source: &'static str, a, t| {
            self.traces.collision.set(Some((source, a, t)));
            Err("conflit sur etendue ECAM")
        };
        if r.conflit_fixe(b, fin) {
            return Err("exclusion fixe sur etendue ECAM");
        }
        for (source, a, t) in apertures::plages(r.pci)
            .map(|(a, t)| ("PCI", a, t))
            .chain(apertures::plages(r.plateforme).map(|(a, t)| ("plateforme", a, t)))
            .chain(
                apertures::plages(r.interdits)
                    .filter(|x| *x != (b, n))
                    .map(|(a, t)| ("PI", a, t)),
            )
            .chain(self.unites.unites.iter().map(|&a| ("DRHD", a, PAGE)))
            .chain(
                self.unites
                    .reservations
                    .iter()
                    .map(|(_, x)| ("RMRR", x.debut, x.octets)),
            )
        {
            if touche(a, a.checked_add(t).ok_or("fin exclusion ECAM")?) {
                return veto(source, a, t);
            }
        }
        for x in self.exclusions {
            let n = x
                .end
                .checked_sub(x.start)
                .ok_or("exclusion ACPI inversee")?;
            if touche(x.start, x.end) {
                return veto("ACPI", x.start, n);
            }
        }
        if !(40..=256).contains(&self.pas) || self.pas % 8 != 0 || self.carte.len() % self.pas != 0 {
            return Err("pas EFI ECAM");
        }
        for d in self.carte.chunks_exact(self.pas) {
            let mot = |i: usize| u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
            let a = mot(8);
            let z = mot(24)
                .checked_mul(PAGE)
                .and_then(|t| a.checked_add(t))
                .ok_or("fin EFI ECAM")?;
            if touche(a, z) {
                if (a, z) != (b, fin) {
                    return veto("EFI", a, z - a);
                }
                self.efi_native(b, "ECAM", (b, n), natives::Nature::Pci)?;
            }
        }
        fenetres::with_pages(|m| {
            for r in m.frames.regions() {
                let Some(z) = r.base.checked_add(r.length) else {
                    return Ok(Err("fin Limine ECAM"));
                };
                if r.length != 0 && touche(r.base, z) && r.entry_type != EntryType::RESERVED {
                    return Ok(veto("Limine", r.base, r.length));
                }
            }
            Ok(Ok(()))
        })
        .map_err(|_| "carte Limine ECAM")?
    }

    fn verifier_page(&self, p: u64, configuration: bool, bar_normalise: Option<(u64,u64)>, gcd_usb: Option<(u64,u64)>, drhd:Option<(u64,u64)>) -> Releve<()> {
        self.verifier_page_titree(p,configuration,bar_normalise,gcd_usb,drhd,None)
    }

    fn verifier_page_titree(&self,p:u64,configuration:bool,bar_normalise:Option<(u64,u64)>,
        gcd_usb:Option<(u64,u64)>,drhd:Option<(u64,u64)>,titre:Option<&mac_passif::delegation::Lecture<'_>>)->Releve<()> {
        let _temps=self.traces.temps.exclusions.debut();
        let fin = p.checked_add(PAGE).ok_or("fin de page")?;
        if self.ressources.is_some_and(|r| r.conflit_fixe(p,fin)) {
            return Err("exclusion fixe PCI");
        }
        decodeurs::exclure_acpi(p, self.exclusions,
            self.unites.reservations.iter().map(|(_, r)| (r.debut, r.octets)))?;
        if !configuration && self.ressources.and_then(|r|r.pont)
            .and_then(|(v,_)|apertures::ecam_decode(v))
            .is_some_and(|(b,n)|p<b+n && b<fin) {
            return Err("recouvrement du decodeur PCIEXBAR");
        }
        if !configuration
            && self.ecam.iter().any(|e| {
                let debut = e.base.checked_add(u64::from(e.first_bus) << 20);
                let limite = e.base.checked_add((u64::from(e.last_bus) + 1) << 20);
                !matches!((debut,limite),(Some(b),Some(l)) if b<l && (p>=l || fin<=b))
            })
        {
            return Err("recouvrement MCFG");
        }
        if self
            .ressources
            .is_some_and(|r| apertures::plages(r.pci).any(|(b, n)| b < fin && b + n > p &&
                !bar_normalise.is_some_and(|(base,taille)| b <= base && base + taille <= b + n)))
        {
            return Err("conflit BAR/fenetre PCI");
        }
        if let Some(r)=self.ressources {
            for (i,(b,n)) in apertures::plages(r.interdits).enumerate() {
                if b>=fin || b+n<=p || gcd_usb==Some((b,n)) {continue}
                if let Some(t)=titre {
                    let (debut,longueur)=t.enfant.bar;
                    if !configuration && gcd_usb.is_none() && drhd.is_none() &&
                        bar_normalise==Some(t.enfant.bar) && debut<=p && fin<=debut+longueur &&
                        i==t.index && (b,n)==t.enfant.racine {
                        t.verifier(self)?;
                        continue
                    }
                }
                if let Some((nom,titre))=self.titre(p,configuration,drhd.is_some()) {
                    let f=r.fait(i).ok_or("provenance PI absente")?;
                    let preuve=if configuration && f.titulaire==17 {
                        self.route_ecam(f,titre)
                    } else if r.pi_complet && (b,n)==(f.base,f.taille) && f.compatible(titre,configuration) {
                        Ok(())
                    } else if !configuration && bar_normalise.is_none() && gcd_usb.is_none()
                        && (b,n)==(f.base,f.taille) && f.titulaire!=0 {
                        self.allocation_chipset(f,titre,drhd)
                    } else {Err("ressource PI occupee ou incompatible")};
                    let ok=preuve.is_ok();
                    Traces::noter(&self.traces.pi,Constat{page:p,cible:nom,base:b,taille:n,
                        genre:f.genre,attr:f.attributs,caps:f.capacites,titulaire:f.titulaire,refus:!ok});
                    preuve?;
                    continue
                } else if self.ecam_reserve(configuration)==Some((b,n)) {
                    // Le chemin historique exige déjà la réservation PI exacte
                    // de PCIEXBAR. Conserver la trace de son producteur sur V3.
                    if r.faits_pi.is_none() {continue}
                    if let Some(f)=r.fait(i) {
                        let ok=r.pi_complet && f.genre==1 && f.compatible((b,n),true)
                            && f.attributs&0x8000_0000_0000_0000==0;
                        Traces::noter(&self.traces.pi,Constat{page:p,cible:"ECAM",base:b,taille:n,
                            genre:f.genre,attr:f.attributs,caps:f.capacites,titulaire:f.titulaire,refus:!ok});
                        if ok {continue}
                    }
                }
                return Err("ressource PI occupee ou incompatible");
            }
        }
        Ok(())
    }

    fn lire<T>(
        &self,
        p: u64,
        exiger_limine: bool,
        lecture: impl FnOnce(usize) -> Releve<T>,
    ) -> Releve<T> {
        let valeur = fenetres::with_pages(|m| {
            let mut couvert = false;
            for r in m.frames.regions() {
                let Some(fin) = r.base.checked_add(r.length) else {
                    return Ok(Err("geometrie Limine"));
                };
                if r.length != 0 && r.base < p + PAGE && p < fin {
                    if couvert
                        || r.entry_type != EntryType::RESERVED
                        || r.base > p
                        || fin < p + PAGE
                    {
                        return Ok(Err("reservation Limine contradictoire"));
                    }
                    couvert = true;
                }
            }
            if exiger_limine && !couvert {
                return Ok(Err("absent de la carte Limine"));
            }
            let Ok(uc) = paging::device_cache() else {
                return Ok(Err("UC CPU indisponible"));
            };
            let alias=self.traces.temps.alias.debut();
            if p > PHYS_MASK
                || p % PAGE != 0
                || crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire) != 1
                || m.space.verifier_sans_alias(&m.frames, p).is_err()
            {
                return Ok(Err("alias CPU present ou indetermine"));
            }
            drop(alias);
            let pose=self.traces.temps.pose.debut();
            let leaf = paging::leaf(p, Access::ReadOnly, uc);
            if self.traces.doute.get(){return Ok(Err("retrait precedent incertain"))}
            self.traces.doute.set(true);
            m.space.insert(&mut m.frames, SCRATCH, leaf)?;
            paging::publish();
            paging::invalidate(SCRATCH);
            let descriptor=m.space.descriptor(&m.frames, SCRATCH);
            drop(pose);
            let valeur = match descriptor {
                Ok(reel) if paging::matches(reel, leaf) => lecture(SCRATCH as usize),
                _ => Err("permissions du mapping temporaire"),
            };
            let _retrait=self.traces.temps.retrait.debut();
            if m.space.remove(&mut m.frames, SCRATCH)? != p
                || !matches!(m.space.descriptor(&m.frames, SCRATCH), Err(Error::Missing))
            {
                return Err(Error::Verification);
            }
            self.traces.doute.set(false);
            self.traces.retraits.set(self.traces.retraits.get().saturating_add(1));
            Ok(valeur)
        })
        .map_err(|_| "mapping temporaire BSP")??;
        // Hors verrou du tas, après preuve de retrait et lecture réussie.
        // Les erreurs, les retraits douteux et les tentatives ne donnent aucun crédit.
        #[cfg(feature = "live-admission-a8")]
        crate::live_smp::inventaire::retrait(self.traces.retraits.get());
        Ok(valeur)
    }

    fn page_chipset<T>(
        &self,
        p: u64,
        configuration: bool,
        lecture: impl FnOnce(usize) -> Releve<T>,
    ) -> Releve<T> {
        // Une page de configuration ou du MCH ne peut aussi appartenir à DMAR.
        if self.ressources.is_none() || self.unites.unites.contains(&p) {
            return Err("propriete chipset ambigue");
        }
        self.verifier_page(p, configuration, None, None,None)?;
        let natif=self.natif.filter(|_|self.fonctions.iter().any(|f|
            (f.segment,f.bus,f.devfn)==(0,0,0) &&
            matches!(decodeurs::famille(f.ident,f.classe),Ok(Famille::Skylake|Famille::TigerLake))));
        let efi=if let Some(registre)=natif {
            registre.exclure(p,PAGE)?;
            let nature=if configuration {natives::Nature::Pci} else {natives::Nature::Fixe};
            if let Some((nom,titre))=self.titre(p,configuration,false) {
                self.efi_native(p,nom,titre,nature)?
            } else {
            natives::Attribution::page(p,nature)?.carte_efi(self.carte,self.pas)?;
            if configuration {
                let ecam=self.ressources.and_then(|r|r.pont).and_then(|r|apertures::ecam_decode(r.0));
                lecture::description_region(self.carte,self.pas,p,ecam)?
            } else {
                lecture::description_chipset(self.carte,self.pas,p)?
            }}
        } else {
            lecture::description_region(self.carte,self.pas,p,self.ecam_reserve(configuration))?
        };
        if !configuration && natif.is_none() {
            decodeurs::reservation(p, efi.is_some(), self.ressources.ok_or("ressources chipset absentes")?)?;
        }
        self.lire(p, false, lecture)
    }

    // Aucun service EFI ni accès CF8 après EBS. Chaque page ECAM est
    // retirée avant l'allocation de la file de bus ou le mapping suivant.
    pub(crate) fn recenser(&self, h: &Pont) -> Releve<natives::Bilan> {
        let b=self.inventorier_cpu(h)?;
        #[cfg(all(test, target_os = "macos"))]
        #[cfg(emprunt_nvme)]
        self.traces.veto_final_nvme();
        if let Some(e)=self.traces.veto_materiel(){return Err(e)}
        Ok(b)
    }

    // Ce résultat privé ne sort que vers le contrôle de la lecture chipset.
    fn inventorier_cpu(&self,h:&Pont)->Releve<natives::Bilan> {
        #[cfg(any(
            all(test, target_os = "macos", feature = "nvme-lab"),
            all(target_arch = "x86_64", target_os = "none", feature = "live-admission-a8")
        ))]
        self.traces.interdire_reentree_nvme()?;
        // Une seconde passe réussie ne réhabilite jamais un inventaire qui
        // a déjà divergé pendant cette observation.
        if let Some(e)=self.traces.refus_pci.get() {return Err(e)}
        let _temps=self.traces.temps.pci.debut();
        // Un relevé arrêté au bus 0 n'est jamais présenté comme complet.
        let r=self.parcourir(h).and_then(|b| {
            if cfg!(garde_permanente) && b.fonctions!=self.fonctions.len() {
                return Err("inventaire limite au bus 00");
            }
            Ok(b)
        });
        if let Err(e)=r {self.traces.refus_pci.set(Some(e));}
        r
    }

    fn parcourir(&self, h: &Pont) -> Releve<natives::Bilan> {
        let registre = self.natif.ok_or("provenance PCI native absente")?;
        self.verifier_pont(h)?;
        // Ce producteur ne connaît qu'une racine. Le parcours commun
        // refuse les autres segments sans preuve de leur propre route.
        let mut position = None;
        let mut inventaire=alloc::vec::Vec::new();
        let mut profils=alloc::vec::Vec::new();
        let mut barres=alloc::vec::Vec::new();
        let mut etendues=alloc::vec::Vec::new();
        // Une seule page de travail réutilisée. Aucune croissance sous mapping.
        let mut tampon=alloc::vec::Vec::new();
        tampon.try_reserve_exact(4096/4).map_err(|_|"memoire releve PCIe")?;
        let tampon=core::cell::RefCell::new(tampon);
        let mut capacite=None;
        let detail = core::cell::Cell::new(None);
        let mut premier=None;
        let mut divergences=0;
        let mut bus_verifie=None;
        let mut en_cours=None;
        let mut mf=false;
        let mut zero_refuse=false;
        let mut port=None;
        let mut borne=None;
        let mut veto_local=None;
        let hote=(h.ident,h.classe_revision);
        // Protection permanente : l'aval des ponts est coupé et aucun pilote ne
        // l'a demandé. Le relevé s'arrête au bus 0, sans rien lire au-delà.
        let mut locales=alloc::vec::Vec::new();
        let attendues=if cfg!(garde_permanente) {
            locales.try_reserve_exact(self.fonctions.len()).map_err(|_|"memoire releve PCIe")?;
            locales.extend(self.fonctions.iter().filter(|f|f.segment==0 && f.bus==0).cloned());
            &locales[..]
        } else {self.fonctions};
        let bilan = natives::collecter_plan(
            &[(0, 0, h.plan.couverture(0).2)],
            &h.plan,
            attendues,
            |a @ (seg, bus, devfn), p| {
                if cfg!(garde_permanente) && bus!=0 {return Ok(None);}
                en_cours=Some(a);
                if devfn&7==0 {mf=false;zero_refuse=false;}
                detail.set(None);
                let f=self.fonctions.iter().find(|f|(f.segment,f.bus,f.devfn)==a);
                // Après un veto local, vérifier de nouveau le décodeur
                // et le chemin des ponts avant de changer de bus. Le retrait
                // et les exclusions restent obligatoires sur chaque page.
                if premier.is_some() && bus_verifie!=Some(bus) {
                    self.route_independante(h,bus,&etendues)?;
                    bus_verifie=Some(bus);
                }
                let dernier = core::cell::Cell::new(None);
                let tete=core::cell::Cell::new(None);
                let suivant=core::cell::Cell::new(256);
                let vf=core::cell::Cell::new(None);
                let profil=core::cell::Cell::new(None);
                let dpc=core::cell::Cell::new(None);
                let tronque=core::cell::Cell::new(false);
                tampon.borrow_mut().clear();
                let limite=port.filter(|l:&natives::lecture_cpu::Frontiere|l.feuille==a && premier.is_none());
                let precedentes=self.traces.etendues.borrow();
                let fige=precedentes.as_deref().and_then(|v|v.iter().find(|t|t.adresse==a && t.refus.is_some()));
                let derive=core::cell::Cell::new(false);
                if limite.is_some() {
                    // Revalider les fenêtres, bus et contrôle avant toute suite de VSEC.
                    self.route_independante(h,bus,&etendues)?;
                }
                #[cfg(any(
                    all(test, target_os = "macos", feature = "nvme-lab"),
                    all(target_arch = "x86_64", target_os = "none", feature = "live-admission-a8")
                ))]
                let visite_nvme = (
                    self.traces.journal_nvme.accompagner(self.traces.commencer_visite(a))?,
                    divergences,
                );
                let lecture = self.page_chipset(p, true, |va| {
                    let lire=|o:usize| {
                            if o > 4092 || o % 4 != 0 {
                                return u32::MAX;
                            }
                            unsafe { ((va + o) as *const u32).read_volatile() }
                    };
                    let avant=f.map(|f|natives::Route::lire(f,lire)).transpose()?;
                    // Enregistrer les seules lectures autorisées par le lecteur.
                    // Garder aussi un second échantillon divergent. Ne jamais
                    // sonder un trou pour compléter la photographie.
                    let relever=|o:usize| {
                        if let Some(t)=fige {
                            if derive.get() || t.unique(o as u16).is_none() {
                                derive.set(true);
                                return u32::MAX;
                            }
                        }
                        let v=lire(o);
                        if fige.is_some_and(|t|t.unique(o as u16)!=Some(v)) {
                            derive.set(true);
                            return u32::MAX;
                        }
                        let mut t=tampon.borrow_mut();
                        if !t.contains(&(o as u16,v)) {
                            if t.len()==t.capacity() {tronque.set(true)} else {t.push((o as u16,v));}
                        }
                        v
                    };
                    let vue=natives::observer_cpu(relever,|o, v| {
                            dernier.set(Some((o, v)));
                            if o==0 {suivant.set(256); tete.set(None);}
                            if o>=256 && o==suivant.get() {
                                tete.set(Some((o,v)));
                                suivant.set((v>>20) as usize);
                            }
                        },
                        Some(f),&detail,Some((a,registre)),&vf,&profil,&dpc,limite,
                    );
                    if vue.as_ref().is_ok_and(Option::is_some) &&
                        f.is_some_and(|f|natives::lecture_cpu::peg(hote,a,f.ident,f.classe)) {
                        let x=relever(0x3c);
                        if x==u32::MAX || relever(0x3c)!=x {return Err("controle de pont instable");}
                    }
                    if derive.get(){return Err("feuille modifiee entre inventaires");}
                    if avant!=f.map(|f|natives::Route::lire(f,lire)).transpose()? {
                        return Err("route ECAM instable");
                    }
                    // Distinguer une erreur de lecture locale du résultat
                    // du mappeur. Une erreur externe interdit toute poursuite.
                    Ok((avant,vue))
                });
                position = Some((seg, bus, devfn, dernier.get()));
                capacite=tete.get();
                let (route,mut resultat)=lecture?;
                if let Ok(Some(v))=&resultat {
                    let variante=if zero_refuse && v.canaux.iter().any(Option::is_some) {
                        Err("VC | fonction zero refusee")
                    } else {natives::variante_vc(devfn,v,&mut mf)};
                    match variante.and_then(|_|natives::corroborer(registre,self.fonctions,a,v,&detail)) {
                        Ok(incertain)=>divergences+=usize::from(incertain),
                        Err(e)=>resultat=Err(e),
                    }
                }
                if tronque.get() {return Err("releve PCIe incomplet");}
                let lus=tampon.borrow();
                if f.is_some() {
                    let mut mots=alloc::vec::Vec::new();
                    mots.try_reserve_exact(lus.len()).map_err(|_|"memoire mots PCIe")?;
                    mots.extend_from_slice(&lus);
                    let mut e=Etendue{adresse:(seg,bus,devfn),canaux:[None;2],dpc:dpc.get(),refus:resultat.as_ref().err().copied(),detail:detail.get(),mots,rcrb:alloc::vec::Vec::new()};
                    if let Ok(Some(v))=&resultat {
                        e.canaux=v.canaux;
                        if let Some(x)=e.unique(0x3c).filter(|_|f.is_some_and(|f|
                            natives::lecture_cpu::peg(hote,a,f.ident,f.classe))) {
                            match natives::lecture_cpu::Frontiere::etablir(hote,a,v,x,self.fonctions,registre) {
                                Ok(l)=>port=Some(l),
                                Err(m)=>self.traces.obstacle_lien.set(Some(m)),
                            }
                        }
                        if let Some(m)=v.opaque {
                            let l=limite.ok_or("VSEC sans frontiere")?;
                            if borne.replace(l).is_some(){return Err("plusieurs liens opaques");}
                            l.exclure(h.config,apertures::ecam_decode(h.regs.0).ok_or("ECAM perdu")?.1)?;
                            veto_local=Some(m);
                            e.refus=Some(m);
                        }
                        if let Some((p,n))=v.declaration {
                            // Un conflit touchant ECAM demeure fatal au parcours.
                            if let Err(m)=e.liens(p,n,apertures::ecam_decode(h.regs.0).ok_or("PCIEXBAR perdu")?,registre) {
                                e.refus=Some(m);
                                etendues.try_reserve(1).map_err(|_|"memoire suivi PCIe")?;
                                etendues.push(e);
                                return Err(m);
                            }
                        }
                    }
                    etendues.try_reserve(1).map_err(|_|"memoire suivi PCIe")?;
                    etendues.push(e);
                }
                // La page a déjà été retirée. Conserver les mots, jamais une adresse virtuelle.
                if let Ok(Some(v))=&resultat {
                    barres.try_reserve(1).map_err(|_|"memoire suivi BAR")?;
                    barres.push(v.constat((seg,bus,devfn),registre));
                }
                if let Some(r)=profil.get() {
                    let vue=((seg,bus,devfn),r);
                    if resultat.is_err() || resultat.as_ref().ok().and_then(|v|v.as_ref()).is_some_and(|v|v.opaque.is_some()) {
                        if premier.is_none(){self.traces.profil_refus.set(Some(vue));}
                    }
                    else {
                        profils.try_reserve(1).map_err(|_|"memoire suivi VSEC")?;
                        profils.push(vue);
                    }
                }
                if let Some(r)=vf.get() {
                    let vue=((seg,bus,devfn),r);
                    if resultat.is_err() {if premier.is_none(){self.traces.vf_refus.set(Some(vue));}}
                    else {
                        inventaire.try_reserve(1).map_err(|_|"memoire suivi VF")?;
                        inventaire.push(vue);
                    }
                }
                #[cfg(any(
                    all(test, target_os = "macos", feature = "nvme-lab"),
                    all(target_arch = "x86_64", target_os = "none", feature = "live-admission-a8")
                ))]
                self.traces.journal_nvme.accompagner(self.traces.finir_visite(
                    a, visite_nvme.0, &resultat, f.is_some(), divergences != visite_nvme.1,
                ))?;
                match (route,resultat) {
                    (_,Ok(Some(v)))=>Ok(Some(natives::Passage::Complet(v))),
                    (None,Ok(None))=>Ok(None),
                    (Some(route),Err(e)) if a!=(0,0,0)=>{
                        if devfn&7==0 {zero_refuse=true;mf=false;}
                        premier.get_or_insert((position,capacite,detail.get(),e));
                        let f=f.ok_or("fonction sans reference")?;
                        self.verifier_pont(h)?;
                        self.page_chipset(p,true,|va|{
                            let lire=|o:usize|unsafe{((va+o) as *const u32).read_volatile()};
                            if natives::Route::lire(f,lire)?!=route {return Err("route modifiee apres refus");}
                            natives::independance(f,registre,lire)?;
                            if natives::Route::lire(f,lire)?!=route {return Err("route perdue apres refus");}
                            Ok(())
                        })?;
                        bus_verifie=None;
                        Ok(Some(route.ecarter(e)))
                    }
                    (_,Err(e))=>Err(e),
                    _=>Err("fonction attendue disparue"),
                }
            },
        );
        let bilan=bilan.unwrap_or_else(|e| {
            self.traces.arret.set(Some(e));
            self.traces.interruption.set(en_cours);
            Err(e)
        });
        let bilan=if let Some((a,c,d,motif))=premier {
            position=a; capacite=c; detail.set(d);
            Err(motif)
        } else {bilan};
        // Le rapprochement du BAR ou du pont peut aussi refuser après
        // la lecture de la page. Garder la dernière position, sans lui
        // attribuer la cause si la population entière est incomplète.
        if bilan.is_err() && self.traces.pci.get().is_none() {
            self.traces.pci.set(position);
            self.traces.bar.set(detail.get());
            if self.traces.barres.borrow().is_none() {
                self.traces.barres.replace(Some(core::mem::take(&mut barres)));
            }
            self.traces.capacite.set(capacite);
            if self.traces.etendues.borrow().is_none() {
                self.traces.etendues.replace(Some(core::mem::take(&mut etendues)));
            }
            if self.traces.profils.borrow().is_none() {
                self.traces.profils.replace(Some(core::mem::take(&mut profils)));
            }
            // Conserver les PF déjà lues si le premier parcours échoue
            // plus loin. Le veto de recenser reste définitif.
            if self.traces.vf.borrow().is_none() {
                self.traces.vf.replace(Some(core::mem::take(&mut inventaire)));
            }
        }
        let mut bilan = bilan?;
        bilan.incertitudes+=divergences;
        self.verifier_pont(h)?;
        // Comparer aussi les passages successifs avant toute autre
        // aperture. La disparition d'une capacité est un changement.
        let mut connus=self.traces.profils.borrow_mut();
        if let Some(v)=connus.as_ref() {
            if *v!=profils {
                self.traces.profil_refus.set(profils.iter().find(|x|!v.contains(x)).copied());
                return Err("VSEC modifiee entre inventaires");
            }
        } else {*connus=Some(profils);}
        let mut precedent=self.traces.vf.borrow_mut();
        if let Some(v)=precedent.as_ref() {
            if *v!=inventaire {return Err("SR-IOV modifie entre inventaires");}
        } else {*precedent=Some(inventaire);}
        // Le changement de BME seul ou le retour à une ancienne base
        // est significatif même quand les deux vues sont admissibles.
        let mut initial=self.traces.barres.borrow_mut();
        if let Some(v)=initial.as_ref() {
            if *v!=barres {
                self.traces.changement.set(barres.iter().enumerate()
                    .find(|(i,x)|v.get(*i)!=Some(*x)).map(|(_,x)|*x));
                return Err("BAR ou commande modifies entre inventaires");
            }
        } else {*initial=Some(barres);}
        // Seule une énumération intégrale, sans Passage écarté, arrive ici.
        // Ne jamais utiliser un état partiel pour autoriser un autre mapping.
        if let Some(l)=borne {self.route_independante(h,l.feuille.1,&etendues)?;}
        let mut precedentes=self.traces.etendues.borrow_mut();
        if let Some(v)=precedentes.as_ref() {
            if *v!=etendues || borne!=self.traces.limite.get() || veto_local!=self.traces.veto_local.get() {
                return Err("chaine, registres ou table PCIe modifies entre inventaires");
            }
        } else {*precedentes=Some(etendues);}
        self.traces.limite.set(borne);
        self.traces.veto_local.set(veto_local);
        Ok(bilan)
    }

    // Seulement après un échec de contenu. La file de découverte a déjà
    // exclu les fenêtres concurrentes et interdit toute descente derrière
    // un pont écarté. Revalider du haut vers le bas les liens conventionnels
    // (dont le contrôle ARI) des seuls ascendants déjà observés.
    fn route_independante(&self,h:&Pont,bus:u8,vues:&[Etendue])->Releve<()> {
        self.verifier_pont(h)?;
        let mut chaine=alloc::vec::Vec::new();
        let mut b=bus;
        while b!=0 {
            let mut candidats=self.fonctions.iter().filter(|f|f.segment==0 &&
                f.pont.is_some_and(|(x,fin)|x==b && bus<=fin));
            let f=candidats.next().ok_or("pont independant absent")?;
            if candidats.next().is_some() || f.bus>=b {return Err("ascendance ECAM ambigue");}
            let t=vues.iter().find(|e|e.adresse==(0,f.bus,f.devfn) && e.refus.is_none())
                .ok_or("ancetre sans preuve ECAM")?;
            chaine.try_reserve(1).map_err(|_|"memoire ascendance")?;
            chaine.push((f,t));
            b=f.bus;
        }
        for (f,t) in chaine.into_iter().rev() {
            let p=h.plan.page(0,f.bus,f.devfn)?;
            self.page_chipset(p,true,|va|{
                let lire=|o:usize|unsafe{((va+o) as *const u32).read_volatile()};
                let avant=natives::Route::lire(f,lire)?;
                if (lire(4)&(1<<20)!=0)!=t.mot(52).is_some() ||
                    t.mots.iter().any(|&(o,v)|o<256 && lire(usize::from(o))!=v) ||
                    avant!=natives::Route::lire(f,lire)? {
                    return Err("ascendance ECAM modifiee");
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn confirmer_lien(&self,h:&Pont)->Releve<()> {
        if let Some(l)=self.traces.limite.get() {
            let vues=self.traces.etendues.borrow();
            if let Err(e)=self.route_independante(h,l.feuille.1,vues.as_deref().unwrap_or(&[])) {
                self.traces.refus_pci.set(Some(e));
                return Err(e);
            }
        }
        Ok(())
    }

    fn exclure_rcrb(&self,(base,n):(u64,u64))->Releve<()> {
        if let Some(l)=self.traces.limite.get(){l.exclure(base,n)?;}
        let fin=base.checked_add(n).ok_or("fin de cible RCRB")?;
        let e=self.traces.etendues.borrow();
        for t in e.as_deref().ok_or("inventaire RCRB absent")? {
            if t.rcrb.iter().any(|&x|x<fin && base<x+PAGE) {
                return Err("collision avec une page RCRB declaree");
            }
        }
        Ok(())
    }

    fn exclure_pci(&self,h:&Pont,cible:(u64,u64))->Releve<()> {
        if let Some(registre)=self.natif {
            registre.exclure(cible.0,cible.1)?;
            self.inventorier_cpu(h)?;
            self.exclure_rcrb(cible)
        } else {
            self.verifier_pairs(h,cible)
        }
    }

    pub(crate) fn pont(&self, fs: &[Fonction]) -> Releve<Pont> {
        let f = fs
            .iter()
            .find(|f| (f.segment, f.bus, f.devfn) == (0, 0, 0) && f.classe_pci() == 0x060000)
            .ok_or("pont hote absent")?;
        let regs = self
            .ressources.ok_or("ressources PCI incompletes : ECAM interdit")?
            .pont
            .ok_or("PCIEXBAR indisponible")?;
        let famille = decodeurs::famille(f.ident, f.classe)?;
        let (config, n) = apertures::ecam_decode(regs.0).ok_or("geometrie PCIEXBAR")?;
        // Ce System Agent fournit exactement un décodeur indépendant.
        // Une autre racine nécessite son propre producteur avant observation.
        let plan=apertures::geometrie::Plan::nouveau(&[(0,regs.0)], self.ecam.iter()
            .map(|e|(e.base,e.segment,e.first_bus,e.last_bus)))?;
        let (plages,bus,dernier)=plan.couverture(0);
        self.traces.geometrie.set(Some((plages,bus,dernier,n>>20)));
        if plan.page(0,0,0)? != config {return Err("base du pont hors MCFG");}
        if !plan.complet() {return Err("autre domaine sans decodeur ECAM prouve")}
        for f in fs {plan.page(f.segment,f.bus,f.devfn)?;}
        if famille!=Famille::Q35 {self.exclure_fenetre(config,n)?;}
        let mch = famille.mch(regs.1);
        if mch.is_some_and(|b| b<config+n && config<b+famille.etendue_mch()) {
            return Err("alias PCIEXBAR/MCHBAR");
        }
        let pont = Pont {
            config,
            mch,
            ident: f.ident,
            classe_revision: f.classe,
            famille,
            regs,
            plan,
        };
        self.verifier_pont(&pont)?;
        Ok(pont)
    }

    fn verifier_pont(&self, h: &Pont) -> Releve<()> {
        self.page_chipset(h.config, true, |va| {
            let d = |off| unsafe { ((va + off) as *const u32).read_volatile() };
            let paire = |off: usize| u64::from(d(off)) | (u64::from(d(off + 4)) << 32);
            if d(0usize) != h.ident
                || d(8) != h.classe_revision
                || paire(0x60) != h.regs.0
                || h.ident != 0x29c08086 && paire(0x48) != h.regs.1
            {
                return Err("decodeur PCI perime");
            }
            if self.natif.is_some() && h.famille!=Famille::Q35 {
                let (b,n)=apertures::ecam_decode(h.regs.0).ok_or("PCIEXBAR invalide")?;
                let observe=|| (d(0xbc),paire(0x40),paire(0x68));
                let (t,ep,dmi)=observe();
                if (t,ep,dmi)!=observe(){return Err("voisin ECAM instable")}
                if self.traces.limite.get().is_some() && self.traces.voisins_cpu.replace(Some((t,ep,dmi)))
                    .is_some_and(|avant|avant!=(t,ep,dmi)) {
                    let m="TOLUD ou voisin change durant lecture CPU";
                    self.traces.refus_pci.set(Some(m));
                    return Err(m);
                }
                decodeurs::hors_dram_basse(t,b,n)?;
                for v in [ep,dmi] {
                    if decodeurs::voisin(v)?.is_some_and(|p|(b..b+n).contains(&p)){
                        return Err("alias EPBAR/DMIBAR avec ECAM");
                    }
                }
            }
            Ok(())
        })
    }

    fn verifier_dram(&self,h:&Pont,b:u64,n:u64)->Releve<()> {
        if self.natif.is_none() || h.famille==Famille::Q35 {return Ok(())}
        self.page_chipset(h.config,true,|va| {
            let lire=||unsafe {((va+0xbc) as *const u32).read_volatile()};
            let t=lire();
            if t!=lire() {return Err("TOLUD instable")}
            decodeurs::hors_dram_basse(t,b,n)
        })
    }

    // La seconde observation ACS/ATS/PRI/PASID ne peut pas ouvrir un
    // chemin refusé par le lecteur de ressources. Vérifier chaque lien
    // en direct contre la vue complète avant de le suivre. Le lecteur
    // ne demande qu'un mot de contrôle après ces quatre types connus.
    pub(crate) fn decrire_pcie(&self,h:&Pont,f:&Fonction)
        -> Releve<natives::capacites::Inventaire> {
        if let Some(e)=self.traces.veto_materiel() {return Err(e);}
        let vues=self.traces.etendues.borrow();
        let t=vues.as_deref().unwrap_or(&[]).iter()
            .find(|t|t.adresse==(f.segment,f.bus,f.devfn));
        if self.natif.is_some() && t.is_none() {return Err("chaine PCIe non validee");}
        self.config(h,f,|lire| {
            let controle=core::cell::Cell::new(None);
            natives::capacites::lire(&|p| {
                if controle.take()==Some(p) {
                    let cap=lire(p)?;
                    if natives::acs_separe(f.ident) && t?.mot((p-4) as u16)? as u16==13 {
                        // Aucune lecture à +8 sans le relevé natif complet.
                        let v=t?;
                        let ctl=v.mot((p+4) as u16)?;
                        if v.mot(p as u16)!=Some(cap) || lire(p+4)?!=ctl {return None}
                        return natives::joindre_acs(cap,ctl)
                    }
                    return Some(cap)
                }
                let attendu=match t {Some(t)=>Some(t.mot(p as u16)?),None=>None};
                let mot=lire(p)?;
                if attendu.is_some_and(|x|x!=mot) {return None;}
                if t.is_none() && matches!(mot as u16,0xb|0x1d|0x23) && mot>>20!=0 {
                    return None;
                }
                if matches!(mot as u16,13|15|19|27) {controle.set(Some(p+4));}
                Some(mot)
            })
        })
    }

    pub(crate) fn config<T>(
        &self,
        h: &Pont,
        f: &Fonction,
        lire: impl FnOnce(&dyn Fn(usize) -> Option<u32>) -> Releve<T>,
    ) -> Releve<T> {
        if let Some(m)=self.traces.veto_materiel(){return Err(m)}
        if cfg!(garde_permanente) && f.bus!=0 {return Err("carte derriere un pont coupe, non lue");}
        let page = h.plan.page(f.segment, f.bus, f.devfn)?;
        self.page_chipset(page, true, |va| {
            let d = |o: usize| {
                (o <= 4092 && o % 4 == 0 && !natives::extensions::interdit(f.ident,o))
                    .then(|| unsafe { ((va + o) as *const u32).read_volatile() })
            };
            if d(0) != Some(f.ident) || d(8) != Some(f.classe) {
                return Err("identite ECAM differente");
            }
            let res = lire(&d)?;
            if d(0) != Some(f.ident) || d(8) != Some(f.classe) {
                return Err("identite ECAM perimee");
            }
            Ok(res)
        })
    }

    // Prévol sur les faits du même démarrage. Aucun déréférencement du
    // BAR, de RTADDR ou des structures USB. Même le dernier résultat est
    // un obstacle, sans conversion en jeton de lecture ni en autorisation.
    #[cfg(feature = "novalogs-usb-natif")]
    pub(crate) fn obstacle_usb(&self,f:&Fonction,o:&crate::admission_a8::usb::Origine,
        unite:u64,v:&lecture::Capacites)->Releve<&'static str>{
        if self.traces.doute.get(){return Err("retrait incertain")}
        if let Some(e)=self.traces.veto_materiel(){return Err(e)}
        if f.segment!=0 || f.bus!=0 || f.classe_pci()!=0x0c0330 ||
            (o.segment,o.bus,o.devfn,o.ident,o.classe_revision)!=(0,0,f.devfn,f.ident,f.classe) {
            return Err("xHCI | chemin non recoupe")
        }
        let bar=o.bar.ok_or("xHCI | BAR0 EFI absent")?;
        let a=(0,0,f.devfn);
        let t=self.traces.etendues.borrow();
        let e=t.as_deref().unwrap_or(&[]).iter().find(|x|x.adresse==a && x.refus.is_none())
            .ok_or("xHCI | fonction non corroboree")?;
        let base=crate::admission_a8::registres_usb::bar_vif(&|off|e.unique(off as u16),bar)?;
        self.natif.ok_or("xHCI | titres absents")?.bar_usb(a,base,bar.2)?;
        let fin=base.checked_add(bar.2).ok_or("xHCI | fin BAR0")?;
        self.exclure_rcrb((base,bar.2))?;
        if !self.unites.unites.contains(&unite) || self.unites.unites.iter().any(|&p|base<=p && p<fin) {
            return Err("xHCI | conflit DRHD")
        }
        let r=self.ressources.ok_or("xHCI | ressources absentes")?;
        if !r.pi_complet {return Err("xHCI | PI incomplet")}
        r.verifier_faits()?;
        if !matches!(o.gcd,29|31) || o.producteur!=Some((base,bar.2)) {
            return Err("xHCI | proprietaire PI exact du BAR0 non recoupe")
        }
        self.verifier_page(base,false,Some((base,bar.2)),o.producteur,None)?;
        lecture::description_efi(self.carte,self.pas,base)?;
        if o.etat_xhci.is_none(){return Err("xHCI | etat EFI inconnu")}
        if v.racine || v.gsts & 0xc7000000!=0 {
            return Ok("xHCI | contexte DRHD herite sans transfert prouve")
        }
        Ok("xHCI | exclusion integrale, arret et provenance continue non prouves")
    }

    #[cfg(feature = "novalogs-usb-natif")]
    pub(crate) fn xhci(&self, pont: &Pont, f: &Fonction, o: &crate::admission_a8::usb::Origine)
        -> Releve<crate::admission_a8::registres_usb::Etat> {
        use crate::admission_a8::registres_usb;
        if let Some(m)=self.traces.veto_materiel(){return Err(m)}
        let avant = o.etat_xhci.ok_or("BAR non normalise avant EBS")?;
        let bar = o.bar.ok_or("etendue BAR0 absente")?;
        if f.bus != 0 { return Err("fenetres de pont a revalider"); }
        let config = || self.config(pont, f, |d| registres_usb::bar_vif(d, bar));
        let p = config()?;
        let r = self.ressources.ok_or("inventaire PCI incomplet")?;
        if apertures::plages(r.pci).filter(|x| *x == (p,bar.2)).count() != 1 {
            return Err("BAR0 vif sans etendue PCI unique");
        }
        if !o.pairs.iter().any(|a| a[0]==u32::from(f.devfn) && a[1]==f.ident && a[2]==f.classe) {
            return Err("recensement des decodeurs voisins incomplet");
        }
        let producteur = o.producteur.filter(|&(b,n)| r.pi_complet && matches!(o.gcd,29 | 31) &&
            b<=p && p+bar.2<=b+n);
        let voisins = || self.verifier_pairs(pont, (p,bar.2));
        voisins()?;
        let gcd = producteur.or_else(|| (r.pi_complet && matches!(o.gcd,111 | 127)).then_some((p,bar.2)));
        if o.gcd != 0 && gcd.is_none() {
            return Err("titulaire GCD du BAR sans preuve");
        }
        if pont.ident != 0x29c08086 && pont.regs.1 & 1 != 0 && pont.mch.is_none() {
            return Err("geometrie MCHBAR active invalide");
        }
        let autoriser = |page| -> Releve<()> {
            if page < p || page > p + bar.2 - PAGE || self.unites.unites.contains(&page) ||
                pont.mch.is_some_and(|b| (b..b+pont.famille.etendue_mch()).contains(&page)) {
                return Err("page hors BAR ou recouvrement chipset");
            }
            self.verifier_page(page,false,Some((p,bar.2)),gcd,None)?;
            lecture::description_efi(self.carte,self.pas,page)?;
            Ok(())
        };
        autoriser(p)?;
        let mut obs = self.lire(p,false,|va| registres_usb::observer(
            |off| (off <= 4092 && off % 4 == 0).then(|| unsafe { ((va+off) as *const u32).read_volatile() }), avant))?;
        if let Some(rt) = obs.runtime {
            obs.ir0 = (|| {
                // IR0 commence à RTSOFF+0x20, occupe 32 octets et ne traverse pas de page.
                let base = p.checked_add(rt as u64 + 0x20).ok_or("debordement RTSOFF")?;
                let page = base & !(PAGE-1);
                autoriser(page)?;
                let offset = (base-page) as usize;
                self.lire(page,false,|va| registres_usb::interrupteur(|o| {
                    (o<=28 && o%4==0 && offset+o<=4092).then(|| unsafe {
                        ((va+offset+o) as *const u32).read_volatile()
                    })
                })).map(Some)
            })();
        }
        config()?;
        voisins()?;
        self.verifier_pont(pont)?;
        Ok(obs)
    }

    /// Revalider les décodeurs aval avant d'utiliser la photographie EFI des tailles.
    fn verifier_pairs(&self, pont: &Pont, cible: (u64,u64)) -> Releve<()> {
        let pairs = self.pairs.ok_or("population PCI du bus racine indisponible")?;
        for devfn in 0..=u8::MAX {
            let attendu = pairs.binary_search_by_key(&u32::from(devfn), |a| a[0])
                .ok().map(|i| &pairs[i]);
            let page = pont.plan.page(0,0,devfn)?;
            self.page_chipset(page, true, |va| crate::admission_a8::registres_usb::verifier_pair(
                devfn, attendu, cible, |off| {
                    if off <= 4092 && off % 4 == 0 { unsafe { ((va + off) as *const u32).read_volatile() } }
                    else { u32::MAX }
                }))?;
        }
        Ok(())
    }

    pub(crate) fn decodeurs_vtd(&self, pont: &Pont) -> Releve<Decodeurs> {
        self.relever_decodeurs(pont, &mut Default::default())
    }

    pub(crate) fn relever_decodeurs(&self, pont: &Pont, trace: &mut crate::admission_a8::rapport::photo_decodeurs::Photo) -> Releve<Decodeurs> {
        self.verifier_pont(pont)?;
        if pont.famille == Famille::Q35 {
            return Ok(Decodeurs::default());
        }
        if self.natif.is_none() && !self.ressources.is_some_and(|r| r.pi_complet) { return Err("inventaire PI incomplet"); }
        let lire_hote = || self.page_chipset(pont.config, true, |va| {
            let d = |o:usize| unsafe { ((va+o) as *const u32).read_volatile() };
            let paire = |o| u64::from(d(o)) | u64::from(d(o+4)) << 32;
            Ok((d(0xe4), paire(0x40), paire(0x68)))
        });
        let hote = lire_hote()?;
        let (cap, ep, dmi) = hote;
        trace.hote[0] = Some(hote);
        let seconde = lire_hote()?;
        trace.hote[1] = Some(seconde);
        decodeurs::disponible(cap, seconde.0)?;
        if seconde != hote { return Err("decodeurs voisins instables"); }
        if pont.regs.1 & 1 == 0 { return Err("MCHBAR desactive"); }
        let mch = pont.mch.ok_or("geometrie MCHBAR active invalide")?;
        let voisins = [decodeurs::voisin(ep)?, decodeurs::voisin(dmi)?];
        if voisins.iter().flatten().any(|b| (mch..mch+pont.famille.etendue_mch()).contains(b)) {
            return Err("alias EPBAR/DMIBAR avec MCHBAR");
        }
        self.verifier_dram(pont,mch,pont.famille.etendue_mch())?;
        self.exclure_pci(pont, (mch, pont.famille.etendue_mch()))?;
        self.confirmer_lien(pont)?;
        let offsets = pont.famille.offsets();
        let mut relever = |passage:usize| -> Releve<([u64;7], [u64;3])> {
            let mut valeurs = [0;7];
            let mut adjacents = [0;3];
            // Regrouper les accès par page. Aucun accès aux fonctions PCI des pilotes.
            let mut debut = 0;
            while debut < offsets.len() {
                let page = offsets[debut] & !4095;
                self.page_chipset(mch+page as u64, false, |va| {
                    let mot = |off| unsafe { ((va + (off & 4095usize)) as *const u64).read_volatile() };
                    if page == 0x5000 {
                        adjacents[0] = mot(0x5408);
                        adjacents[1] = mot(0x5420);
                        trace.voisins[passage][0] = Some(adjacents[0]);
                        trace.voisins[passage][1] = Some(adjacents[1]);
                    } else if page == 0x7000 && pont.famille == Famille::TigerLake {
                        adjacents[2] = mot(0x7110);
                        trace.voisins[passage][2] = Some(adjacents[2]);
                    }
                    while debut < offsets.len() && offsets[debut] & !4095 == page {
                        valeurs[debut] = mot(offsets[debut]);
                        trace.vt[passage][debut] = Some(valeurs[debut]);
                        debut += 1;
                    }
                    Ok(())
                })?;
            }
            Ok((valeurs, adjacents))
        };
        let a = relever(0)?;
        let b = relever(1)?;
        let mut d = Decodeurs::par_unite(pont.famille, &a.0[..offsets.len()], &b.0[..offsets.len()])?;
        if a.1 != b.1 { return Err("decodeurs voisins du MCH instables"); }
        let mch = (mch, pont.famille.etendue_mch());
        d.borner_voisin(a.1[0], 0x4000, mch)?; // EDRAMBAR
        if pont.famille == Famille::TigerLake {
            // Enveloppe conservatrice de 16 Mio pour les fenêtres REGBAR.
            d.borner_voisin(a.1[1], 0x1000000, mch)?;
            d.borner_voisin(a.1[2], 0x1000000, mch)?;
        } else {
            d.borner_voisin(a.1[1], 0x1000, mch)?; // GDXCBAR
        }
        for &p in voisins.iter().flatten() {
            d.borner_voisin(p,PAGE,mch)?;
        }
        if lire_hote()? != hote { return Err("decodeurs voisins instables"); }
        self.verifier_pont(pont)?;
        self.confirmer_lien(pont)?;
        Ok(d)
    }

    // EDK II peut fusionner des MMIO adjacents dans GetMemoryMap.
    // Accepter cette représentation seulement si CHAQUE page possède son
    // propre titre PI exact, son décodeur et sa portée DMAR. Aucun trou,
    // suffixe inconnu, titre PI agrégé ou lecture des unités voisines.
    fn enveloppe_drhd(
        &self,
        p: u64,
        d: Decodeurs,
        role: &impl Fn(u64) -> Releve<Portee>,
    ) -> Releve<(u64, u64)> {
        let r = self.ressources.ok_or("carte PI absente")?;
        if !(40..=256).contains(&self.pas) || self.pas % 8 != 0 || self.carte.len() % self.pas != 0 {
            return Err("pas EFI DRHD");
        }
        for e in self.carte.chunks_exact(self.pas) {
            let mot = |i: usize| u64::from_le_bytes(e[i..i + 8].try_into().unwrap());
            let b = mot(8);
            let n = mot(24).checked_mul(PAGE).ok_or("taille EFI DRHD")?;
            let z = b.checked_add(n).ok_or("fin EFI DRHD")?;
            if p < b || p >= z || n <= PAGE || mot(32) >> 63 == 0 {
                continue;
            }
            if b % PAGE != 0 || mot(24) > self.unites.unites.len() as u64 || !r.pi_complet {
                return Err("MMIO Runtime plus large que les unites prouvees");
            }
            r.verifier_faits()?;
            for a in (b..z).step_by(PAGE as usize) {
                if self.unites.unites.iter().filter(|&&v| v == a).count() != 1 {
                    return Err("page sans DRHD unique dans MMIO Runtime");
                }
                d.source(a, role(a)?)?;
                let f = apertures::plages(r.interdits)
                    .position(|v| v == (a, PAGE))
                    .and_then(|i| r.fait(i))
                    .ok_or("titre PI individuel absent dans MMIO Runtime")?;
                f.producteur_chipset((a, PAGE))?;
                self.verifier_page(a, false, None, None, Some((b, n)))?;
            }
            return Ok((b, n));
        }
        Ok((p, PAGE))
    }

    #[cfg(test)]
    pub(crate) fn drhd(
        &self,
        p: u64,
        pont: Option<&Pont>,
        d: Decodeurs,
        portee: Portee,
    ) -> Releve<(&'static str, lecture::Capacites)> {
        self.drhd_portees(p, pont, d, |a| {
            if a == p {
                Ok(portee)
            } else {
                Err("portee non fournie")
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn drhd_portees(&self, p:u64, pont:Option<&Pont>, decodeurs:Decodeurs,
        role:impl Fn(u64)->Releve<Portee>) -> Releve<(&'static str,lecture::Capacites)> {
        self.encadree(p,pont,decodeurs,&role,&mut None)
    }

    /// Dans cette boucle exclusivement BSP, le recensement complet de
    /// sortie de A peut aussi encadrer l'entrée de B. Même pont, mêmes
    /// titres, même carte et aucune autre lecture matérielle intermédiaire.
    /// La résolution de portée consulte seulement les déclarations copiées.
    /// Ne jamais conserver cette frontière entre deux lots.
    pub(crate) fn lot_drhd(&self,pont:Option<&Pont>,d:Releve<Decodeurs>,
        lot:&mut [(u64,Releve<(&'static str,lecture::Capacites)>)],
        role:impl Fn(u64)->Releve<Portee>) {
        let mut frontiere=None;
        for (p,v) in lot.iter_mut() {
            *v=d.and_then(|d|self.encadree(*p,pont,d,&role,&mut frontiere));
            if v.is_err(){frontiere=None}
        }
        if let Some(e)=self.traces.refus_pci.get().or(self.traces.doute.get().then_some("retrait incertain")) {
            for (_,v) in lot {if v.is_ok(){*v=Err(e)}}
        }
    }

    fn encadree(&self,p:u64,pont:Option<&Pont>,decodeurs:Decodeurs,
        role:&impl Fn(u64)->Releve<Portee>,frontiere:&mut Option<usize>)
        ->Releve<(&'static str,lecture::Capacites)> {
        let precedente=frontiere.take();
        let _temps=self.traces.temps.attribution.debut();
        let portee=role(p)?;
        if let Some(e)=self.traces.refus_pci.get() {return Err(e);}
        if self.traces.doute.get() {return Err("retrait precedent incertain");}
        let r = self.ressources.ok_or("inventaire des ressources PCI incomplet")?;
        if !r.pi_complet && self.natif.is_none() { return Err("inventaire PI incomplet"); }
        if self.unites.unites.iter().filter(|x| **x == p).count() != 1 {
            return Err("unite absente ou dupliquee");
        }
        let h = pont.ok_or("pont hote non verifie")?;
        if h.mch.is_some_and(|b| (b..b+h.famille.etendue_mch()).contains(&p)) {
            return Err("recouvrement du MCHBAR");
        }
        let source = decodeurs.source(p, portee);
        // Le témoin historique est un produit de laboratoire distinct.
        #[cfg(feature = "mmio-temoin-q35")]
        let source = match source {
            Err(_) if pont.is_some_and(|h| h.famille == Famille::Q35) => {
                let d: &[u8;16] = include_bytes!(env!("NOVA_Q35_MMIO_RESOURCE"));
                let fenetre = (u64::from_le_bytes(d[..8].try_into().unwrap()),
                               u64::from_le_bytes(d[8..].try_into().unwrap()));
                apertures::attribuer_temoin(p, &self.unites.unites, r, fenetre)
            }
            autre => autre,
        };
        let source = source?;
        let natif=self.natif.is_some() && h.famille!=Famille::Q35 && decodeurs.contient(p);
        let titre=if natif {self.enveloppe_drhd(p,decodeurs,role)?} else {(p,PAGE)};
        self.verifier_page(p,false,None,None,Some(titre))?;
        let efi=if let Some((nom,_))=self.titre(p,false,true).filter(|_|natif) {
            self.efi_native(p,nom,titre,natives::Nature::Vtd)?
        } else if natif {
            natives::Attribution::page(p,natives::Nature::Vtd)?.carte_efi(self.carte,self.pas)?;
            lecture::description_chipset(self.carte,self.pas,p)?
        } else {
            if !r.pi_complet {return Err("inventaire PI incomplet")}
            lecture::description_efi(self.carte,self.pas,p)?
        };
        if decodeurs.contient(p) {
            if !natif {decodeurs::reservation(p, efi.is_some(), r)?;}
            if let Some(registre)=self.natif {registre.exclure(p,PAGE)?;}
            else {self.verifier_pairs(h,(p,PAGE))?;}
        }
        let commun=natif && precedente.is_some_and(|n|n!=usize::MAX && n==self.traces.retraits.get());
        if !commun && self.decodeurs_vtd(h)? != decodeurs {
            self.traces.refus_pci.set(Some("decodeur change avant lecture"));
            return Err("decodeur change avant lecture");
        }
        if natif {self.exclure_rcrb((p,PAGE))?;}
        self.verifier_dram(h,p,PAGE)?;
        // Réserver hors verrou du mappeur. La paire brute reste descriptive
        // même si le retrait ou le rapprochement final échoue.
        let mut brut=None;
        if natif {
            self.traces.versions.borrow_mut().try_reserve(1).map_err(|_|"memoire VER")?;
        }
        if natif {self.confirmer_lien(h)?;}
        let valeur = self.lire(p, false, |va| {
            let _temps=self.traces.temps.vtd.debut();
            if !natif {return unsafe { lecture::lire(va) }}
            // Mêmes offsets alignés de la seule page attribuée RO/NX/UC.
            lecture::sonder(|o|unsafe{((va+o) as *const u32).read_volatile()},
                |o|unsafe{((va+o) as *const u64).read_volatile()},&mut brut)
        });
        if let Some((a,b))=brut {self.traces.versions.borrow_mut().push((p,a,b));}
        if self.traces.doute.get(){return Err("retrait incertain")}
        let apres=self.verifier_dram(h,p,PAGE).and_then(|_|self.decodeurs_vtd(h));
        if apres!=Ok(decodeurs) {
            let e=apres.err().unwrap_or("decodeur change apres lecture");
            self.traces.refus_pci.set(Some(e));
            return Err(e);
        }
        let valeur=valeur?;
        if natif {*frontiere=Some(self.traces.retraits.get());}
        if decodeurs.contient(p) && self.natif.is_none() { self.verifier_pairs(h, (p, PAGE))?; }
        Ok((source, valeur))
    }
}

#[path="mac_passif.rs"]
pub(crate) mod mac_passif;

// L'observateur ne prête que des faits de cette énumération, pendant
// le rappel de fin de passe. Le banc hôte réemploie le même producteur.
#[cfg(all(test, target_os = "macos", feature = "nvme-lab"))]
pub(crate) use passe_nvme::{ClePasse, PasseNvme, VisiteNvme};

#[cfg(any(
    all(test, target_os = "macos", feature = "nvme-lab"),
    all(target_arch = "x86_64", target_os = "none", feature = "live-admission-a8")
))]
mod passe_nvme {
    use super::{Observation, Pont, Releve, Traces, natives};
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell};
    use natives::Adresse;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum VisiteNvme {
        Presence,
        Absence,
        Incertitude,
        Erreur,
    }

    #[derive(Default)]
    pub(super) struct Journal {
        cible: Cell<Option<Adresse>>,
        visites: RefCell<Vec<(Adresse, VisiteNvme)>>,
        // La Vue PCI est volumineuse. Ne pas l'ajouter à la pile du BSP.
        vue: RefCell<Vec<natives::Vue>>,
        pretee: Cell<bool>,
        refus: Cell<Option<&'static str>>,
        consultatif: Cell<bool>,
        constat: Cell<Option<Releve<()>>>,
        #[cfg(test)]
        epuiser: Cell<Option<Adresse>>,
        #[cfg(test)]
        veto: Cell<bool>,
    }

    impl Journal {
        // La perte de la collecte facultative révoque l'emprunt. Elle ne
        // change jamais la décision du diagnostic passif qui lui préexiste.
        pub(super) fn accompagner<T: Default>(&self, r: Releve<T>) -> Releve<T> {
            match r {
                Err(e) if self.consultatif.get() => {
                    self.refus.set(Some(e));
                    Ok(T::default())
                }
                _ => r,
            }
        }
    }

    struct Garde<'a>(&'a Journal);
    impl Drop for Garde<'_> {
        fn drop(&mut self) {
            *self.0.vue.borrow_mut() = Vec::new();
            self.0.consultatif.set(false);
            #[cfg(not(test))]
            { *self.0.visites.borrow_mut() = Vec::new(); }
            self.0.pretee.set(false);
            self.0.cible.set(None);
            // Même un abandon du rappel termine cet emprunt. Un échec
            // antérieur conserve son propre motif, sans seconde lecture.
            if self.0.refus.get().is_none() {
                self.0.refus.set(Some("passe NVMe consommee"));
            }
        }
    }

    impl Traces {
        #[cfg(test)]
        pub(crate) fn epuiser_nvme(&self, a: Adresse) {
            self.journal_nvme.epuiser.set(Some(a));
        }

        #[cfg(test)]
        pub(crate) fn imposer_veto_nvme(&self) {
            self.journal_nvme.veto.set(true);
        }

        #[cfg(test)]
        pub(super) fn veto_final_nvme(&self) {
            if self.journal_nvme.veto.get() && self.veto_materiel().is_none() {
                self.veto_local.set(Some("veto final de test"));
            }
        }

        /// Diagnostic de la tentative terminée, jamais une preuve empruntable.
        #[allow(dead_code)]
        pub(crate) fn corroboration_nvme(&self) -> Option<Releve<()>> {
            self.journal_nvme.constat.get().map(|r| r.and_then(|()| {
                if let Some(e) = self.veto_materiel().or(self.arret.get()) {
                    return Err(e);
                }
                if self.doute.get() { return Err("retrait precedent incertain"); }
                Ok(())
            }))
        }

        /// None signifie que cette adresse n'a pas été visitée. Même une
        /// fonction masquée par le bit monofonction n'est pas une absence lue.
        pub(crate) fn visite_nvme(&self, a: Adresse) -> Option<VisiteNvme> {
            self.journal_nvme.visites.borrow().iter().find(|v| v.0 == a).map(|v| v.1)
        }

        pub(crate) fn visites_nvme(&self) -> (usize, usize, usize, usize) {
            let mut n = (0, 0, 0, 0);
            for &(_, etat) in self.journal_nvme.visites.borrow().iter() {
                match etat {
                    VisiteNvme::Presence => n.0 += 1,
                    VisiteNvme::Absence => n.1 += 1,
                    VisiteNvme::Incertitude => n.2 += 1,
                    VisiteNvme::Erreur => n.3 += 1,
                }
            }
            n
        }

        // Réserver avant de mapper. Toute sortie anticipée, y compris un
        // retrait perdu, laisse une erreur et aucun crédit pour cette page.
        pub(super) fn commencer_visite(&self, a: Adresse) -> Releve<Option<usize>> {
            let j = &self.journal_nvme;
            if j.cible.get().is_none() || j.refus.get().is_some() {
                return Ok(None);
            }
            let attendu = self.retraits.get().checked_add(1).ok_or("compteur de retraits sature")?;
            let mut visites = j.visites.borrow_mut();
            #[cfg(test)]
            if j.epuiser.get() == Some(a) {
                return Err("memoire visites NVMe");
            }
            if visites.try_reserve(1).is_err() {
                return Err("memoire visites NVMe");
            }
            visites.push((a, VisiteNvme::Erreur));
            Ok(Some(attendu))
        }

        pub(super) fn finir_visite(
            &self,
            a: Adresse,
            attendu: Option<usize>,
            resultat: &Releve<Option<natives::Vue>>,
            annoncee: bool,
            divergence: bool,
        ) -> Releve<()> {
            let Some(n) = attendu else { return Ok(()) };
            if self.doute.get() || self.retraits.get() != n {
                return Err("retrait de visite NVMe non confirme");
            }
            let j = &self.journal_nvme;
            let mut visites = j.visites.borrow_mut();
            let entree = visites.last_mut().filter(|v| v.0 == a).ok_or("visite NVMe discordante")?;
            entree.1 = match resultat {
                Ok(None) if !annoncee => VisiteNvme::Absence,
                Ok(Some(v)) if divergence || v.incertaine_nvme() => VisiteNvme::Incertitude,
                Ok(Some(v)) if annoncee => {
                    if j.cible.get() == Some(a) {
                        let mut vues = j.vue.borrow_mut();
                        if !vues.is_empty() { return Err("double visite NVMe"); }
                        vues.try_reserve_exact(1).map_err(|_| "memoire vue NVMe")?;
                        vues.push(*v);
                    }
                    VisiteNvme::Presence
                }
                _ => VisiteNvme::Erreur,
            };
            Ok(())
        }

        pub(super) fn interdire_reentree_nvme(&self) -> Releve<()> {
            let j = &self.journal_nvme;
            if j.pretee.get() {
                j.refus.set(Some("reentree pendant la passe NVMe"));
                return Err("reentree pendant la passe NVMe");
            }
            Ok(())
        }

        fn validite_nvme(&self) -> Releve<()> {
            if let Some(e) = self.journal_nvme.refus.get().or(self.veto_materiel()).or(self.arret.get()) {
                return Err(e);
            }
            if self.doute.get() {
                return Err("retrait precedent incertain");
            }
            Ok(())
        }
    }

    // Le jeton compare deux emprunts vivants et rien d'autre. Il n'atteste
    // ni le démarrage ni l'époque du titulaire du stockage.
    pub(crate) struct ClePasse<'p>(&'p Cell<Option<Releve<()>>>);

    pub(crate) struct PasseNvme<'p> {
        // Aucune projection, résultat vérifié ou premier refus irréversible.
        marque: &'p Cell<Option<Releve<()>>>,
        traces: &'p Traces,
        retraits: usize,
        bilan: &'p natives::Bilan,
        releve: natives::ReleveNvme<'p>,
        ponts: &'p [Adresse],
    }

    impl PasseNvme<'_> {
        pub(crate) fn correspond(&self, cle: &ClePasse<'_>) -> bool {
            core::ptr::eq(self.marque, cle.0) && self.valide()
        }

        pub(crate) fn valide(&self) -> bool {
            if matches!(self.marque.get(), Some(Err(_))) {
                return false;
            }
            let valide = self.traces.journal_nvme.pretee.get()
                && self.bilan().fonctions == self.releve().fonctions().len()
                && self.bilan().incertitudes == 0
                && self.traces.validite_nvme().is_ok()
                && self.traces.retraits.get() == self.retraits;
            if !valide {
                self.marque.set(Some(Err("passe NVMe revoquee")));
            }
            valide
        }

        pub(crate) fn projeter(&self, cle: &ClePasse<'_>) -> Releve<natives::ProjectionNvme<'_>> {
            if !self.correspond(cle) {
                let motif = self.marque.get().and_then(Result::err).unwrap_or("passe NVMe etrangere");
                self.marque.set(Some(Err(motif)));
                return Err(motif);
            }
            // La vue, le registre et les ponts sont ceux de la même passe.
            // Le rapprochement porte sur des données conservées après retrait.
            let r = natives::projeter_nvme(self.releve(), self.ponts(), &Cell::new(None));
            self.marque.set(Some(r.as_ref().map(|_| ()).map_err(|e| *e)));
            r
        }

        pub(crate) fn bilan(&self) -> &natives::Bilan {
            self.bilan
        }

        pub(crate) fn releve(&self) -> &natives::ReleveNvme<'_> {
            &self.releve
        }

        pub(crate) fn ponts(&self) -> &[Adresse] {
            self.ponts
        }
    }

    impl Observation<'_> {
        // Remonter les seuls ponts corroborés de cette passe. La vérification
        // de leurs fenêtres et de la filiation complète reste à projeter_nvme.
        fn ponts_nvme(&self, cible: Adresse) -> Releve<Vec<Adresse>> {
            let mut ponts = Vec::new();
            let mut bus = cible.1;
            while bus != 0 {
                let mut candidats = self.fonctions.iter().filter(|f| {
                    f.segment == cible.0 && f.pont.is_some_and(|(b, fin)| b == bus && cible.1 <= fin)
                });
                let f = candidats.next().ok_or("pont NVMe absent")?;
                let a = (f.segment, f.bus, f.devfn);
                if candidats.next().is_some() || f.bus >= bus
                    || self.traces.visite_nvme(a) != Some(VisiteNvme::Presence)
                {
                    return Err("ascendance NVMe incertaine");
                }
                ponts.try_reserve(1).map_err(|_| "memoire ascendance NVMe")?;
                ponts.push(a);
                bus = f.bus;
            }
            ponts.reverse();
            Ok(ponts)
        }

        /// Garder le diagnostic ordinaire, même si aucune cible ne permet
        /// de présenter un emprunt. Ne jamais choisir le premier de plusieurs
        /// contrôleurs ni effectuer une seconde énumération après un échec.
        pub(crate) fn recenser_stockage(
            &self,
            h: &Pont,
            conclure: impl for<'p> FnOnce(ClePasse<'p>, PasseNvme<'p>) -> Releve<()>,
        ) -> Releve<natives::Bilan> {
            let j = &self.traces.journal_nvme;
            self.traces.interdire_reentree_nvme()?;
            if let Some(e) = j.refus.get() {
                return Err(e);
            }
            let mut nvme = self.fonctions.iter().filter(|f| f.classe >> 8 == 0x010802);
            let Some(f) = nvme.next() else {
                j.refus.set(Some("cible NVMe absente"));
                return self.recenser(h);
            };
            let eligibilite = if nvme.next().is_some() || f.pont.is_some() {
                Err("cible NVMe ambigue")
            } else {
                self.traces.validite_nvme()
            };
            if let Err(e) = eligibilite {
                j.refus.set(Some(e));
                j.constat.set(Some(Err(e)));
                return self.recenser(h);
            }
            let cible = (f.segment, f.bus, f.devfn);
            let resultat = self.avec_passe_nvme(h, cible, true, |cle, passe| {
                let marque = cle.0;
                conclure(cle, passe)?;
                // Un rappel vide n'a jamais confronté le chemin de BAR0.
                marque.get().unwrap_or(Err("projection NVMe non demandee"))
            });
            match resultat {
                Ok((bilan, issue)) => {
                    j.constat.set(Some(issue.and_then(|r| r)));
                    Ok(bilan)
                }
                Err(e) => {
                    j.constat.set(Some(Err(e)));
                    Err(e)
                }
            }
        }

        #[cfg(test)]
        pub(crate) fn recenser_nvme<T>(
            &self,
            h: &Pont,
            cible: Adresse,
            conclure: impl for<'p> FnOnce(ClePasse<'p>, PasseNvme<'p>) -> T,
        ) -> Releve<T> {
            self.avec_passe_nvme(h, cible, false, conclure)?.1
        }

        fn avec_passe_nvme<T>(
            &self,
            h: &Pont,
            cible: Adresse,
            consultatif: bool,
            conclure: impl for<'p> FnOnce(ClePasse<'p>, PasseNvme<'p>) -> T,
        ) -> Releve<(natives::Bilan, Releve<T>)> {
            let t = self.traces;
            let j = &t.journal_nvme;
            t.interdire_reentree_nvme()?;
            if let Some(e) = j.refus.get() {
                return Err(e);
            }
            if j.cible.get().is_some() {
                j.refus.set(Some("passe NVMe en cours"));
                return Err("passe NVMe en cours");
            }
            j.cible.set(Some(cible));
            j.consultatif.set(consultatif);
            let _garde = Garde(j);
            t.validite_nvme().inspect_err(|e| j.refus.set(Some(*e)))?;
            // Appel unique. Seul recenser valide l'inventaire entier,
            // sa stabilité et le veto matériel après la dernière page.
            let bilan = self.recenser(h).inspect_err(|e| j.refus.set(Some(*e)))?;
            let resultat = (|| {
                t.validite_nvme()?;
                let (presents, _, incertains, erreurs) = t.visites_nvme();
                if bilan.incertitudes != 0 || incertains != 0 {
                    return Err("inventaire NVMe incertain");
                }
                if erreurs != 0 || presents != bilan.fonctions || presents != self.fonctions.len() {
                    return Err("inventaire NVMe incomplet");
                }
                let vues = j.vue.borrow();
                let vue = vues.first().ok_or(match t.visite_nvme(cible) {
                    Some(VisiteNvme::Absence) => "absence NVMe observee",
                    _ => "cible NVMe non visitee",
                })?;
                let registre = self.natif.ok_or("provenance PCI native absente")?;
                let releve = natives::relever_nvme(registre, self.fonctions, cible, vue)?;
                let ponts = self.ponts_nvme(cible)?;
                let marque = Cell::new(None);
                let retraits = t.retraits.get();
                j.pretee.set(true);
                let r = conclure(ClePasse(&marque), PasseNvme {
                    marque: &marque, traces: t, retraits, bilan: &bilan, releve, ponts: &ponts,
                });
                t.validite_nvme()?;
                if let Some(Err(e)) = marque.get() { return Err(e); }
                if t.retraits.get() != retraits {
                    return Err("nouveau retrait pendant la passe NVMe");
                }
                Ok(r)
            })();
            if let Err(e) = &resultat {
                j.refus.set(Some(*e));
            }
            Ok((bilan, resultat))
        }
    }
}
