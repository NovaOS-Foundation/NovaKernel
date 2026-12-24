// SPDX-License-Identifier: MIT
//! Profil passif. Les cadres du chargeur restent réservés jusqu'à l'arrêt.
use crate::{
    boot,
    console::Rapport,
    hal,
    hardware::{acpi, physical_dma},
    memory::firmware,
    sched::process,
};
use alloc::{format, vec::Vec};
use core::arch::x86_64::__cpuid;
#[path = "../../boot/preparation-a8/plan.rs"]
mod plan;
#[path = "../../boot/preparation-a8/perimetre.rs"]
mod perimetre;
#[path = "../../boot/preparation-a8/rapport.rs"]
pub(crate) mod rapport;

use rapport::natives::capacites as ecam_passif;
const GESTIONNAIRE: &[u8] = include_bytes!(env!("NOVA_A8_GESTIONNAIRE"));
const ALX: &[u8] = include_bytes!(concat!(env!("NOVA_PAQUETS_ETHERNET"), "/alx.elf"));
const INTEL: &[u8] = include_bytes!(concat!(env!("NOVA_PAQUETS_ETHERNET"), "/e1000e.elf"));

/// Repris sur l'écran final, seul visible sans clavier.
#[cfg(feature="releve-i219")]
static PILOTES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn cpu() -> ([u8; 48], u32) {
    let mut nom = [0; 48];
    if __cpuid(0x80000000).eax >= 0x80000004 {
        for (i, dst) in nom.chunks_exact_mut(16).enumerate() {
            let r = __cpuid(0x80000002 + i as u32);
            for (p, w) in dst.chunks_exact_mut(4).zip([r.eax, r.ebx, r.ecx, r.edx]) {
                p.copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    (nom, __cpuid(1).eax)
}

fn observer(ident: u32, classe: u32, typ: u64, digests: &[u64; 8]) -> Result<u64, &'static str> {
    let mut demande = [0; 12];
    demande[..4].copy_from_slice(&[plan::REQUETE, ident.into(), classe.into(), typ]);
    demande[4..].copy_from_slice(digests);
    let code =
        process::observer_pci(GESTIONNAIRE, &demande).ok_or("gestionnaire Ring 3 interrompu")?;
    if code & !0xff != plan::REPONSE {
        return Err("catalogue ou gestionnaire refuse");
    }
    Ok(code & 0xff)
}
#[cfg(all(feature = "novalogs-usb-natif", feature = "live-logs-6c-qemu"))]
compile_error!("Le profil USB natif exclut l'autorité xHCI du laboratoire.");
#[cfg(all(feature = "novalogs-usb-natif", feature = "mmio-temoin-q35"))]
compile_error!("Le profil USB natif exclut l'aperture fournie par le superviseur.");
#[cfg(feature = "novalogs-usb-natif")]
#[path = "../../boot/novalogs/usb/origine.rs"]
pub(crate) mod usb;
#[path = "../../boot/novalogs/usb/registres.rs"]
pub(crate) mod registres_usb;

#[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
#[path = "../../boot/preparation-a8/annexe_optique.rs"]
mod annexe_optique;
#[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
#[path = "../../boot/preparation-a8/collecte_pi.rs"]
mod collecte_pi;

fn interruption(t:&firmware::mmio::Traces)->alloc::string::String {
    match (t.arret.get(),t.interruption.get()) {
        (Some(m),Some((s,b,d)))=>format!("dernier acces {s:04x}:{b:02x}:{:02x}.{} | {m}",d>>3,d&7),
        (Some(m),None)=>m.into(),
        _=>alloc::string::String::new(),
    }
}

#[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
fn completer_collecte(inv: &Capture, data: &mut Vec<u8>) -> Result<(), &'static str> {
    let veto = match inv.inventaire_natif.as_ref() {
        Some(Ok(_)) => "",
        Some(Err(e)) => *e,
        None => inv
            .pont_natif
            .as_ref()
            .err()
            .copied()
            .unwrap_or("inventaire non etabli"),
    };
    let t = &inv.traces;
    let veto = t.veto_materiel().unwrap_or(veto);
    let vues = t.etendues.borrow();
    annexe_optique::ajouter(
        data,
        t.retraits.get(),
        t.doute.get(),
        veto,
        &interruption(t),
        |a| {
            for f in &inv.fonctions {
                let id = (f.segment, f.bus, f.devfn);
                let v = vues
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .find(|e| e.adresse == id);
                a.fonction(
                    id,
                    f.ident,
                    f.classe,
                    v.map(|e| (e.refus, e.mots.as_slice())),
                )?;
            }
            if let Some(s) = &inv.structures {
                for &(seg, p, _) in &s.drhd {
                    let verdict = if t.doute.get() {
                        Err("retrait incertain")
                    } else if !veto.is_empty() && !t.lecture_seule() {
                        Err(veto)
                    } else if seg != 0 {
                        Err("segment non admis")
                    } else {
                        inv.registres
                            .iter()
                            .find(|(base, _)| *base == p)
                            .ok_or("couverture DMAR non resolue")
                            .and_then(|(_, r)| r.as_ref().map_err(|e| *e))
                            .map(|(_, v)| (v.version, v.cap, v.ecap, v.gsts, v.fsts))
                    };
                    let detail;
                    let verdict=match (verdict,inv.version_brute(seg,p)) {
                        (Err(e),Some((x,y)))=>{
                            detail=format!("{e} | VER {x:08x}/{y:08x}");
                            Err(detail.as_str())
                        }
                        (v,_)=>v,
                    };
                    a.unite(seg, p, verdict)?;
                }
            }
            a.cartes(inv.cartes_detail.as_ref().map_err(|e| *e)?)?;
            #[cfg(feature = "novalogs-usb-natif")]
            match &inv.usb {
                Err(e) => a.origine(None, e)?,
                Ok((o, i)) => {
                    let rid =
                        (u32::from(o.segment) << 16) | (u32::from(o.bus) << 8) | u32::from(o.devfn);
                    let motif = match &inv.xhci {
                        Ok(v) => v.obstacle(),
                        Err(e) => *e,
                    };
                    // Compléter le motif ASCII existant. Aucune adresse de
                    // table héritée, aucune donnée temporelle variable.
                    let detail;
                    let motif=if let Some(v)=inv.unites.as_ref().and_then(|c|c.affectations.get(*i))
                        .and_then(|p|inv.registres.iter().find(|x|x.0==*p))
                        .and_then(|x|x.1.as_ref().ok()).map(|x|&x.1) {
                        detail=format!("{motif} | RT {} mode {} IQ {:?} IR {:?} | LUN confirme {}",
                            v.racine,v.mode_racine,v.file,v.interruptions,o.lun.is_some());
                        detail.as_str()
                    }else{motif};
                    a.origine(
                        Some((
                            rid,
                            o.secteur,
                            o.blocs,
                            o.lun,
                            o.gcd,
                            &o.route[..o.profondeur],
                        )),
                        motif,
                    )?;
                }
            }
            if t.lecture_seule() {a.lecture_cpu()?;}
            for (rid,s) in &inv.ethernet {
                use core::fmt::Write;
                let mut detail=s.clone();
                match inv.population(|_|{}).and_then(|fs|perimetre::obstacles(&fs,*rid)) {
                    Ok(g)=>detail.push_str(&g),
                    Err(e)=>{let _=write!(detail,"\nGroupe indetermine | {e}");}
                }
                a.ethernet(*rid,&detail)?;
            }
            Ok(())
        },
    )
}

pub(super) struct Capture {
    #[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
    cartes_detail: Result<annexe_optique::Cartes,&'static str>,
    #[cfg(feature = "novalogs-usb-natif")]
    xhci: Result<registres_usb::Etat, &'static str>,
    #[cfg(feature = "novalogs-usb-natif")]
    usb: Result<(usb::Origine, usize), &'static str>,
    #[cfg(feature = "novalogs-diagnostic-q35")]
    annexes: crate::live_usb::inventaire::Annexes,
    diagnostic: Option<rapport::Diagnostic>,
    secure: bool,
    modele: alloc::string::String,
    fonctions: Vec<rapport::Fonction>,
    ram: u64,
    unites: Option<novaos_vtd_multi::CouvertureDeclaree>,
    refus: Option<(novaos_vtd_multi::Refus, novaos_vtd_multi::Position)>,
    structures: Option<novaos_vtd_multi::Declarations>,
    registres: Vec<(u64, Result<(&'static str, physical_dma::lecture::Capacites), &'static str>)>,
    pcie_natif:Vec<(u16,Result<ecam_passif::Inventaire,&'static str>)>,
    traces:firmware::mmio::Traces,
    pont_natif:Result<(),&'static str>,
    inventaire_natif:Option<Result<rapport::natives::Bilan,&'static str>>,
    ethernet: Vec<(u32,alloc::string::String)>,
    photo: rapport::photo_decodeurs::Photo,
    fixes: Vec<(u64,u32,u16)>,
    cartes: Option<(bool,usize,usize,usize)>,
    memoire_efi: Option<usize>,
    exclusions_acpi: usize,
    decodeurs_natifs:Result<usize,&'static str>,
    dmar_vue: bool,
    ioapic: bool,
    hpet: bool,
    ticks_avant_apic: u64,
    ticks_capture: u64,
    cycles_capture: u64,
}

impl Capture {
    // Diagnostic indépendant de la décision MMIO globale. Aucun appel au
    // courtier et aucune consultation des tables héritées, même en succès.
    fn population(&self,mut ligne:impl FnMut(&str))->Result<Vec<perimetre::Fonction>,&'static str>{
        let c=self.unites.as_ref().ok_or("affectations DMAR absentes")?;
        if self.traces.doute.get() || c.affectations.len()!=self.fonctions.len(){
            return Err("retrait ou population incertain")
        }
        let vues=self.traces.etendues.borrow();
        let vues=vues.as_deref().ok_or("vues PCI absentes")?;
        let mut fs=Vec::new();
        fs.try_reserve_exact(self.fonctions.len()).map_err(|_|"memoire perimetres")?;
        for (i,f) in self.fonctions.iter().enumerate(){
            let rid=(u32::from(f.segment)<<16)|u32::from(u16::from_be_bytes([f.bus,f.devfn]));
            let v=vues.iter().find(|e|e.adresse==(f.segment,f.bus,f.devfn));
            let commande=v.and_then(|e|e.unique(4)).map(|x|x as u16);
            let acs=v.filter(|e|e.refus.is_none()).and_then(|e|e.acs(f.ident));
            if rapport::natives::acs_separe(f.ident) {
                match acs {
                    Some((a,b))=>ligne(&format!("Pont {rid:08x} ACS DWORD +4/+8 CAP {a:04x} CTL {b:04x}")),
                    None=>ligne(&format!("Pont {rid:08x} ACS DWORD +8 indetermine")),
                }
            }
            fs.push(perimetre::Fonction{rid,unite:c.affectations[i],pont:f.pont,commande,acs,
                opaque:v.is_none_or(|e|e.refus.is_some()),stockage:f.est_stockage(),
                rmrr:c.reservations.iter().any(|(masque,_)|masque.contient(i))});
        }
        fs.sort_unstable_by_key(|f|f.rid);
        Ok(fs)
    }

    fn perimetres(&self,mut ligne:impl FnMut(&str))->Result<(),&'static str>{
        let fs=self.population(&mut ligne)?;
        for f in self.fonctions.iter().filter(|f|f.classe_pci()>>8==0x0200 || f.classe_pci()==0x0c0330) {
            let rid=(u32::from(f.segment)<<16)|u32::from(u16::from_be_bytes([f.bus,f.devfn]));
            let cible=fs.iter().find(|x|x.rid==rid).ok_or("cible absente")?;
            // Aucune preuve de coupe physique ni inventaire exhaustif
            // des alias. Conserver tous les chemins possibles.
            let p=perimetre::analyser(&fs,rid,&[],&[])?;
            ligne(&format!("RID {rid:08x} DRHD {:x} partage {} dont stockage {} | cible BME {:?} RMRR {} amont {:x?}",
                cible.unite,p.meme_unite,p.stockage_unite,cible.commande.map(|x|x>>2&1),cible.rmrr,p.amont));
            ligne(&format!(" Perimetre prudent {} | opaques {} BME actifs/? {} RID RMRR {} | alias/P2P non clos | DMA/IRQ interdits",
                p.membres.len(),p.opaques,p.actifs_ou_inconnus,p.reserves));
        }
        Ok(())
    }

    fn version_brute(&self,seg:u16,p:u64)->Option<(u32,u32)> {
        if seg!=0{return None}
        self.traces.versions.borrow().iter().find(|v|v.0==p).map(|&(_,a,b)|(a,b))
    }
}

// Le mappeur firmware temporaire est exclusivement utilisable sur le BSP.
// Aucune référence aux pages Limine/ACPI ne traverse cette frontière.
pub(super) fn capturer() -> Result<Capture, &'static str> {
    // Le Live actuel n'a pas d'émetteur de gel authentifié.
    capturer_avec_gel(None)
}

// Même collecte BSP pour l'autorité noyau détenant déjà la remise exclusive.
// Aucun titre n'est déduit des pages Limine, de GardeRam ou de l'identité 16 octets.
pub(super) fn capturer_avec_gel(
    mut gel: Option<firmware::mmio::mac_passif::delegation::Gel<'_>>,
) -> Result<Capture, &'static str> {
    let debut = hal::timer::counter();
    let ticks = crate::sched::ticks();
    let page = boot::inventaire_a8().ok_or("remise chargeur inaccessible")?;
    let inv = rapport::lire(&page)?;
    use limine::memory_map::EntryType;
    let mem = boot::memory()?
        .entries
        .iter()
        .filter(|e| e.entry_type == EntryType::USABLE)
        .try_fold(0u64, |a, e| a.checked_add(e.length))
        .ok_or("taille RAM")?;
    let fs: Vec<_> = inv
        .fonctions
        .iter()
        .map(|f| novaos_vtd_multi::Fonction {
            adresse: novaos_vtd_multi::Adresse {
                segment: f.segment,
                rid: u16::from_be_bytes([f.bus, f.devfn]),
            },
            titulaire: None,
            classe: f.classe_pci(),
            pont: f.pont,
        })
        .collect();
    let mut unites = None;
    let mut dmar_vue = false;
    let mut refus = None;
    let mut structures = None;
    let mut ioapic = false;
    let mut exclusions = Vec::new();
    let mut ajouter = |base:u64| -> Result<(),acpi::Error> {
        let page=base & !4095;
        let fin=page.checked_add(4096).ok_or(acpi::Error::Address)?;
        exclusions.try_reserve(1).map_err(|_|acpi::Error::NoMemory)?;
        exclusions.push(page..fin);
        Ok(())
    };
    #[cfg(feature = "novalogs-diagnostic-q35")]
    let mut annexes = crate::live_usb::inventaire::Annexes::default();
    let infos = acpi::discover_with(
        boot::rsdp_physical().ok_or("RSDP")?,
        firmware::copy_acpi,
        |sig, t| {
            #[cfg(feature = "novalogs-diagnostic-q35")]
            annexes.table(sig, t);
            if sig == *b"DMAR" {
                if dmar_vue {
                    return Err(acpi::Error::Format);
                }
                dmar_vue = true;
                structures = novaos_vtd_multi::structures(t);
                let mut pos = novaos_vtd_multi::Position::Entete;
                match novaos_vtd_multi::decrire_localise(t, &fs, &mut pos) {
                    Ok(c) => unites = Some(c),
                    Err(e) => refus = Some((e, pos)),
                }
            }
            if sig == *b"HPET" {
                if t.len()<56 || t[40]!=0 {return Err(acpi::Error::Format)}
                ajouter(u64::from_le_bytes(t[44..52].try_into().unwrap()))?;
            }
            if sig == *b"APIC" {
                if t.len()<44 {return Err(acpi::Error::Length);}
                ajouter(u64::from(u32::from_le_bytes(t[36..40].try_into().unwrap())))?;
                let mut r = t.get(44..).ok_or(acpi::Error::Length)?;
                while !r.is_empty() {
                    let n = usize::from(*r.get(1).ok_or(acpi::Error::Length)?);
                    if n < 2 || n > r.len() {
                        return Err(acpi::Error::Length);
                    }
                    if r[0]==1 {
                        if n<12 {return Err(acpi::Error::Format)}
                        ajouter(u64::from(u32::from_le_bytes(r[4..8].try_into().unwrap())))?;
                    } else if r[0]==5 {
                        if n<12 {return Err(acpi::Error::Format)}
                        ajouter(u64::from_le_bytes(r[4..12].try_into().unwrap()))?;
                    }
                    ioapic |= r[0] == 1;
                    r = &r[n..];
                }
            }
            Ok(())
        },
    )
    .map_err(|_| "inventaire ACPI invalide")?;
    #[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
    let mut cartes_detail=Ok(annexe_optique::Cartes::default());
    let mut registres = Vec::new();
    let mut pcie_natif=Vec::new();
    let traces=firmware::mmio::Traces::default();
    let mut pont_natif=Err("DMAR indisponible");
    let mut inventaire_natif=None;
    let mut ethernet = Vec::new();
    let mut photo = Default::default();
    let mut decodeurs_natifs=Err("pont hote non attribue");
    #[cfg(feature = "novalogs-usb-natif")]
    let usb = boot::origine_usb().and_then(|o| {
        let i = o.fonction(inv.fonctions.iter().map(|f| (f.segment, f.bus, f.devfn, f.ident, f.classe)))?;
        Ok((o, i))
    });
    #[cfg(feature = "novalogs-usb-natif")]
    let mut xhci = Err("ECAM ou DMAR indisponible");
    #[cfg(feature = "novalogs-usb-natif")]
    let mut prevol_usb=false;
    let carte = if unites.is_some() || cfg!(feature = "novalogs-diagnostic-q35") {
        boot::carte_mmio_a8()
    } else { Err("DMAR indisponible") };
    #[cfg(feature = "novalogs-usb-natif")]
    let pairs = usb.as_ref().ok().and_then(|(o,_)|
        (o.segment == 0 && o.bus == 0 && !o.pairs.is_empty()).then_some(o.pairs.as_slice()));
    #[cfg(not(feature = "novalogs-usb-natif"))]
    let pairs = None;
    if let Some(c) = &unites {
        registres.try_reserve_exact(c.unites.len()).map_err(|_| "memoire DRHD")?;
        match &carte {
            Err(e)=>{
                pont_natif=Err(*e);
                registres.extend(c.unites.iter().map(|&p|(p,Err(*e))));
            }
            Ok((map,pas))=>{
                let obs=firmware::mmio::Observation{traces:&traces,carte:map,pas:*pas,unites:c,ecam:&infos.ecam,
                    ressources:inv.ressources,exclusions:&exclusions,pairs,
                    natif:inv.origines,fonctions:&inv.fonctions};
                crate::etape_pose("Releve : pont hote");
                let pont=obs.pont(&inv.fonctions);
                pont_natif=pont.as_ref().map(|_|()).map_err(|e|*e);
                let mut decodeurs = Err("pont hote non verifie");
                if let Ok(ref h)=pont {
                    if inv.origines.is_some() {
                        crate::etape_pose("Releve : cartes du bus 00");
                        #[cfg(target_os = "none")]
                        let bilan = crate::hardware::attribution_pci::recenser_sans_stockage(&obs, h);
                        #[cfg(not(target_os = "none"))]
                        let bilan = obs.recenser(h);
                        inventaire_natif = Some(bilan);
                    }
                    #[cfg(feature = "novalogs-usb-natif")]
                    if let Ok((o,i)) = &usb {
                        crate::etape_pose("Releve : controleur USB");
                        xhci = if let Some(m)=traces.veto_materiel() {
                            Err(m)
                        } else if traces.doute.get() {
                            Err("retrait incertain")
                        } else if inv.diagnostic.is_some_and(|d|d.etape==0 && d.detail&48!=0) {
                            prevol_usb=true;
                            Err("exclusions natives sans droit xHCI")
                        } else {
                            // Une attribution chipset ne vaut jamais pour l'observation USB.
                            firmware::mmio::Observation {natif:None,..obs}.xhci(h, &inv.fonctions[*i], o)
                        };
                    }
                    crate::etape_pose("Releve : decodeurs du chipset");
                    decodeurs = if inv.diagnostic.is_some_and(|d| d.hote == 5) {
                        Err("MCHBAR illisible durant la remise EFI")
                    } else { obs.relever_decodeurs(h, &mut photo) };
                    decodeurs_natifs = decodeurs.map(|d| d.nombre());
                    for f in inv.fonctions.iter().filter(|f|f.pcie.is_some_and(|o|o.etat>=2)) {
                        pcie_natif.try_reserve(1).map_err(|_|"memoire ECAM")?;
                        let r=obs.decrire_pcie(h,f).and_then(|v|{
                            let o=f.pcie.unwrap();
                            if o.etat==2 && (v.acs,v.supports,v.actifs)!=(o.acs,o.disponibles,o.actifs) {
                                return Err("contradiction EFI/ECAM");
                            }
                            Ok(v)
                        });
                        pcie_natif.push((u16::from_be_bytes([f.bus,f.devfn]),r));
                    }
                }
                // Priorité à la lecture de l'unité déclarée pour Ethernet.
                // Garder toutes les unités dans les contrôles de collision.
                let reseau=|p:u64|inv.fonctions.iter().zip(&c.affectations)
                    .any(|(f,&a)|a==p && f.classe_pci()>>8==0x0200);
                for &p in c.unites.iter().filter(|&&p|reseau(p))
                    .chain(c.unites.iter().filter(|&&p|!reseau(p))) {
                    registres.push((p, Err("unite non examinee")));
                }
                crate::etape_pose("Releve : unites VT-d");
                obs.lot_drhd(pont.as_ref().ok(),decodeurs,&mut registres,|p|{
                    let desc=structures.as_ref().ok_or("declarations DRHD manquantes")?;
                    let (_,_,defaut)=desc.drhd.iter().find(|&&(seg,b,_)|seg==0 && b==p)
                        .ok_or("DRHD non attribuee au segment zero")?;
                    let portee=desc.directes.iter().find(|x|x.0==p)
                        .map(|&(_,genre,dev,f)|(genre,dev,f));
                    Ok(rapport::decodeurs::portee(*defaut,portee))
                });
                if let Ok(h)=&pont {
                    let complet=matches!(&inventaire_natif,Some(Ok(b)) if b.fonctions==inv.fonctions.len());
                    crate::etape_pose("Releve : carte Ethernet");
                    obs.relever_mac(h, decodeurs, &photo, complet, &mut ethernet,
                        gel.take().map(|g| (g, c.affectations.as_slice(), registres.as_slice())))?;
                    use core::fmt::Write;
                    for (rid,s) in &mut ethernet {
                        let bdf=|f:&rapport::Fonction| (u32::from(f.segment)<<16)|(u32::from(f.bus)<<8)|u32::from(f.devfn);
                        let i=inv.fonctions.iter().position(|f|bdf(f)==*rid).ok_or("RID Ethernet absent")?;
                        let p=*c.affectations.get(i).ok_or("DRHD Ethernet absente")?;
                        if let Some(v)=registres.iter().find(|x|x.0==p).and_then(|x|x.1.as_ref().ok()).map(|x|&x.1) {
                            let heritage=v.racine || v.mode_racine!=0 || v.gsts!=0 || v.file==Some(true) || v.interruptions==Some(true);
                            let _=write!(s,"\nDRHD {p:x} GSTS {:08x} RT {} mode {} IQ {:?} IR {:?} | {}",
                                v.gsts,v.racine,v.mode_racine,v.file,v.interruptions,
                                if heritage {"heritage | titulaire inconnu, remplacement interdit"}
                                else {"absence de remise exclusive"});
                        } else {s.push_str("\nDRHD non observee");}
                        // La portée de la racine et le groupe P2P sont deux
                        // ensembles différents. Aucune table héritée suivie.
                        // Les BME et les affectations sont déjà dans les
                        // enregistrements 13 et 15. N'ajouter que les RMRR.
                        for (j,(f,&u)) in inv.fonctions.iter().zip(&c.affectations).enumerate() {
                            if u!=p {continue}
                            let rmrr=c.reservations.iter().filter(|(m,_)|m.contient(j)).count();
                            if rmrr!=0 {let _=write!(s,"\nSID {:08x} RMRR {rmrr}",bdf(f));}
                        }
                        for irq in c.sources_irq.iter().filter(|x|x.unite==p) {
                            let _=write!(s,"\nSource DMAR type {} numero {} SID {:04x}:{:04x} | route IRQ non remise",
                                irq.type_portee,irq.numero,irq.adresse.segment,irq.adresse.rid);
                        }
                        s.push_str("\nAlias/P2P, drainage et purge IRQ non prouves | racine preservee");
                    }
                }
                #[cfg(feature="novalogs-usb-natif")]
                if prevol_usb {
                    // Le chemin natif reste fermé. Localiser la première
                    // dépendance accessible pour le seul contrôleur amorcé.
                    if let Ok((o,i))=&usb {
                        let diagnostic=||{
                            let p=*c.affectations.get(*i).ok_or("xHCI | RID sans DRHD")?;
                            let (_,v)=registres.iter().find(|x|x.0==p).ok_or("xHCI | DRHD absente")?
                                .1.as_ref().map_err(|e|*e)?;
                            obs.obstacle_usb(&inv.fonctions[*i],o,p,v)
                        };
                        xhci=Err(diagnostic().unwrap_or_else(|e|e));
                    }
                }
                #[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
                { cartes_detail=collecte_pi::copier(&obs,&photo); }
            }
        }
    }
    if gel.is_some() {
        return Err("remise MAC sans collecte DRHD et pont");
    }
    let fin = crate::sched::ticks();
    let memoire_efi = carte.as_ref().ok().and_then(|(m,p)|m.len().checked_div(*p));
    #[cfg(feature = "novalogs-diagnostic-q35")]
    annexes.carte(carte);
    Ok(Capture {
        #[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
        cartes_detail,
        #[cfg(feature = "novalogs-usb-natif")]
        usb,
        #[cfg(feature = "novalogs-usb-natif")]
        xhci,
        #[cfg(feature = "novalogs-diagnostic-q35")]
        annexes,
        diagnostic: inv.diagnostic,
        secure: inv.secure,
        modele: inv.modele.unwrap_or("indetermine").into(),
        fonctions: inv.fonctions,
        ram: mem,
        unites,
        refus,
        structures,
        registres,
        traces,
        pont_natif,
        inventaire_natif,
        ethernet,
        photo,
        memoire_efi,
        exclusions_acpi: exclusions.len(),
        fixes: inv.fixes_observees.chunks_exact(24).map(|p| (
            u64::from_le_bytes(p[..8].try_into().unwrap()),
            u32::from_le_bytes(p[8..12].try_into().unwrap()),
            u16::from_le_bytes(p[12..14].try_into().unwrap()))).collect(),
        cartes: inv.ressources.map(|r| (r.pi_complet,r.pci.len()/16,r.interdits.len()/16,r.plateforme.len()/16)),
        decodeurs_natifs,
        pcie_natif,
        dmar_vue,
        ioapic,
        hpet: infos.tables.contains(b"HPET"),
        ticks_avant_apic: fin,
        ticks_capture: fin.wrapping_sub(ticks),
        cycles_capture: hal::timer::counter().wrapping_sub(debut),
    })
}

fn bilan(inv: &Capture, tsc_hz: u64, ecrire: &mut impl FnMut(&str)) -> Result<(), &'static str> {
    let mem = inv.ram;
    let duree = (u128::from(inv.cycles_capture) * 1_000_000)
        .checked_div(u128::from(tsc_hz))
        .ok_or("frequence TSC indisponible")?;
    ecrire(&format!(
        "Avant APIC : ticks {} | capture {} ticks en {duree} us",
        inv.ticks_avant_apic, inv.ticks_capture
    ));
    ecrire(if inv.secure {
        "Secure Boot actif | origine USB UEFI | profil STANDARD"
    } else {
        "Secure Boot inactif | origine USB UEFI | confiance reduite"
    });
    if let Some(d)=inv.diagnostic {
        ecrire(&format!("Ressources EFI {} ({}) {:04x}:{:02x}:{:02x}.{} detail {:04x} EFI {:016x}",
            d.operation(),d.etape,d.segment,d.bus,d.devfn>>3,d.devfn&7,d.detail,d.statut));
        if d.cause!=0 {ecrire(&format!("Descripteur EFI {} ({})",d.descripteur(),d.cause));}
        if d.etape==0 && d.detail!=0 {
            ecrire(&format!("Plages PCI exclues | incertaines {} | imbriquees {} | recouvrements non attribues {}",
                d.detail&1!=0,d.detail&2!=0,d.detail&4!=0));
        }
        let etat=match d.hote {0=>"absent",1=>"profil inconnu",2=>"lecture refusee",
            3=>"lecture instable",4=>"stable",_=>"stable, MCHBAR illisible"};
        ecrire(&format!("Pont EFI {etat} | PCIEXBAR {:016x} | MCHBAR {:016x}",d.pcie,d.mch));
        if d.hote>=4 {
            match rapport::apertures::ecam_decode(d.pcie) {
                Some((base,n))=>ecrire(&format!("Decodeur EFI actif {:x} {} Mio | lecture native separee",base,n>>20)),
                None if d.pcie&1==0=>ecrire("Decodeur EFI desactive"),
                None=>ecrire("Decodeur EFI actif | taille ou base hors profil"),
            }
        }
    }
    ecrire(&format!("Modele SMBIOS : {}", inv.modele));
    let (nom, sig) = cpu();
    let nom = core::str::from_utf8(&nom)
        .ok()
        .map(|s| s.trim_matches([' ', '\0']))
        .filter(|s| !s.is_empty() && s.bytes().all(|c| (32..=126).contains(&c)))
        .unwrap_or("inconnu");
    ecrire(&format!("CPU {nom} [{sig:08x}]"));
    ecrire(&format!(
        "RAM utilisable (carte Limine) : {} Mio",
        mem >> 20
    ));
    ecrire(&match &inv.unites {
        Some(c) => format!(
            "VT-d : {} DRHD declares | droits effectifs inconnus",
            c.unites.len()
        ),
        None if inv.dmar_vue => "VT-d : attribution indeterminee".into(),
        None => "VT-d : DMAR absente".into(),
    });
    if let Some(d) = &inv.structures {
        ecrire(&format!("DMAR declarations : DRHD {} | RMRR {} | autres {}",d.drhd.len(),d.rmrr,d.autres));
        if inv.refus.is_some() {
            for (segment,base,defaut) in &d.drhd {
                ecrire(&format!("DRHD declaree seg {segment:04x} base {base:x} defaut {}",u8::from(*defaut)));
            }
        }
    }
    if let Some(c) = &inv.unites {
        for irq in c.sources_irq.iter().filter(|s| s.pci_visible) {
            let source = if irq.type_portee == 4 { "HPET" } else { "IOAPIC" };
            ecrire(&format!("VT-d {source} {} RID {:04x}:{:04x} aussi visible en PCI | IRQ non attribuee",
                irq.numero, irq.adresse.segment, irq.adresse.rid));
        }
    }
    if let Some((raison,pos)) = inv.refus {
        use novaos_vtd_multi::Position::*;
        let detail = match pos {
            Pci(a) => format!("PCI {:04x} RID {:04x}", a.segment, a.rid),
            Structure {offset, genre, portee} => format!("offset {offset:#x} type {genre:#x} scope {portee:?}"),
            Entete => "entete".into(),
            Inventaire => "inventaire PCI".into(),
        };
        ecrire(&format!("VT-d refus {raison:?} | {detail}"));
    }
    match inv.pont_natif {
        Ok(())=>ecrire("PCIEXBAR et MCFG concordants | ECAM CPU RO UC NX"),
        Err(e)=>ecrire(&format!("ECAM natif indisponible : {e}")),
    }
    if inv.pont_natif.is_ok() {
        match inv.decodeurs_natifs {
            Ok(n)=>ecrire(&format!("Decodeurs VT-d actifs et stables dans MCHBAR : {n}")),
            Err(e)=>ecrire(&format!("Decodeurs VT-d du chipset indisponibles : {e}")),
        }
    }
    for (rid,lecture) in &inv.pcie_natif {
        match lecture {
            Ok(v)=>{
                let acs=v.acs.map(|(c,a)|format!("{c:04x}/{a:04x}")).unwrap_or_else(||"absent".into());
                let reste=if v.opaque {" | taille inconnue ailleurs"} else {""};
                ecrire(&format!("ECAM {rid:04x} ACS {acs} ATS/PRI/PASID {:x}/{:x}{reste}",v.supports,v.actifs));
            }
            Err(e)=>ecrire(&format!("ECAM {rid:04x} : {e}")),
        }
    }
    for (base, etat) in &inv.registres {
        match etat {
            Err(motif) => ecrire(&format!("DRHD {base:x} | registres non etablis : {motif}")),
            Ok((source,r)) => {
                ecrire(&format!("Reservation MMIO {base:x} {source} | CPU RO UC NX"));
                ecrire(&format!("DRHD {base:x} v{:x} TES {} IRES {}", r.version, r.gsts >> 31, (r.gsts >> 25) & 1));
                ecrire(&format!("CAP {:016x} ECAP {:016x}", r.cap, r.ecap));
                ecrire(&format!("GSTS {:08x} FSTS {:08x}", r.gsts, r.fsts));
                ecrire(&format!("VT-d MGAW {} bits SAGAW {:#x} SMTS {} FLTS {} SLTS {}",
                    ((r.cap >> 16) & 63) + 1, (r.cap >> 8) & 31, (r.ecap >> 43) & 1,
                    (r.ecap >> 47) & 1, (r.ecap >> 46) & 1));
                ecrire(&format!("RTADDR.TTM {} | QI {}/{} IR {}/{} | domaines inconnus",
                    r.mode_racine, (r.ecap >> 1) & 1, (r.gsts >> 26) & 1,
                    (r.ecap >> 3) & 1, (r.gsts >> 25) & 1));
                let present = |v| match v { Some(true) => "1", Some(false) => "0", None => "n/a" };
                ecrire(&format!("Ressources programmees RT {} IQ {} IR {} | propriete inconnue",
                    u8::from(r.racine), present(r.file), present(r.interruptions)));
            }
        }
    }
    // Les mêmes tranches .rodata sont ensuite chargées sans réouverture du média.
    use sha2::{Digest, Sha256};
    let mut digests = [0; 8];
    for (dst, elf) in digests.chunks_exact_mut(4).zip([ALX, INTEL]) {
        for (mot, b) in dst.iter_mut().zip(Sha256::digest(elf).chunks_exact(8)) {
            *mot = u64::from_le_bytes(b.try_into().unwrap());
        }
    }
    let mut pilotes = 0;
    for (i, f) in inv.fonctions.iter().enumerate() {
        let p = observer(f.ident, f.classe, 0, &digests)?;
        let (image, role) = match p {
            plan::ALX => (Some(ALX), "alx B0"),
            plan::I219 => (Some(INTEL), "e1000e TGP"),
            plan::I82574 => (Some(INTEL), "e1000e 82574L"),
            plan::AUCUN => (None, "aucun"),
            plan::PLATEFORME => (None, "plateforme"),
            _ => return Err("selection PCI contradictoire"),
        };
        let etiquette = format!(
            "PCI {:04x}:{:02x}:{:02x}.{} {:04x}:{:04x} {}",
            f.segment,
            f.bus,
            f.devfn >> 3,
            f.devfn & 7,
            f.ident as u16,
            f.ident >> 16,
            role
        );
        ecrire(&etiquette);
        if let Some(elf) = image {
            if let Some([cmd,bar,irq]) = f.config_eth {
                let irq = if irq & 128 != 0 {
                    format!("MSI {}/{} MSI-X {}/{}",irq&1,(irq>>1)&1,(irq>>2)&1,(irq>>3)&1)
                } else { "liste IRQ indeterminee".into() };
                ecrire(&format!("PCI BME {} BAR0 attr {:02x} | {irq}", (cmd>>2)&1,bar));
            } else { ecrire("PCI commande, BAR0 et IRQ indetermines"); }
            if let Some(c) = &inv.unites {
                let unite = c.affectations[i];
                let partage = inv
                    .fonctions
                    .iter()
                    .zip(&c.affectations)
                    .any(|(s, u)| s.est_stockage() && *u == unite);
                ecrire(if partage {
                    "VT-d : unite candidate partagee avec le stockage"
                } else {
                    "VT-d : aucun stockage recense sur cette unite candidate"
                });
                let usb = inv.fonctions.iter().zip(&c.affectations)
                    .any(|(s,u)| s.classe_pci() >> 8 == 0x0c03 && *u == unite);
                let rmrr = c.reservations.iter().filter(|(mask,_)| mask.contient(i)).count();
                ecrire(&format!("RID {:04x} DRHD {unite:x} RMRR {rmrr} USB partage {}", u16::from_be_bytes([f.bus,f.devfn]),u8::from(usb)));
            }
            if !nova_a8_identifier_pilote(elf, f.ident, f.classe) {
                return Err("identification du pilote Ring 3 refusee");
            }
            pilotes += 1;
        }
    }
    for f in &inv.fonctions {
        let rid = u16::from_be_bytes([f.bus,f.devfn]);
        let Some(o) = f.pcie else { continue; };
        let etiquette = if f.pont.is_some() {"pont"} else if f.est_stockage() {"stockage"}
            else if f.classe_pci() >> 8 == 0x0c03 {"USB"} else {"reseau"};
        match o.etat {
            0 => ecrire(&format!("Heritage {etiquette} {:04x}:{rid:04x} PCIe indetermine",f.segment)),
            1 => ecrire(&format!("Heritage {etiquette} {:04x}:{rid:04x} BME {} PCIe non declare",f.segment,(o.commande>>2)&1)),
            3..=6 => {
                let motif = match o.etat { 3 => "illisible", 4 => "invalide", 5 => "instable", _ => "version non prise en charge" };
                ecrire(&format!("Heritage {etiquette} {:04x}:{rid:04x} BME {} PCIe {:x} etendu {motif}",
                    f.segment,(o.commande>>2)&1,o.type_port));
            }
            _ => {
                let acs = o.acs.map_or_else(|| "absent".into(),|(cap,ctl)|format!("{cap:04x}/{ctl:04x}"));
                ecrire(&format!("Heritage {etiquette} {:04x}:{rid:04x} BME {} PCIe {:x} ACS {acs}",f.segment,(o.commande>>2)&1,o.type_port));
                if f.pont.is_some() || f.classe_pci()>>16==2 || o.disponibles!=0 {
                    ecrire(&format!("RID {rid:04x} ATS PRI PASID cap/actif {:x}/{:x} (bits 1/2/4)",o.disponibles,o.actifs));
                }
            }
        }
    }
    ecrire("Remise absente : alias, PHY et DMA en vol non prouves");
    for (present, typ, nom) in [(inv.ioapic, 1, "IOAPIC"), (inv.hpet, 2, "HPET")] {
        if present {
            let etat = match observer(0, 0, typ, &digests)? {
                plan::AUCUN => "aucun",
                plan::CONFLIT => "conflit",
                plan::PLATEFORME => "selectionne",
                _ => return Err("selection ACPI"),
            };
            ecrire(&format!("ACPI {nom} : {etat}"));
        }
    }
    #[cfg(feature="releve-i219")]
    PILOTES.store(pilotes as u32, core::sync::atomic::Ordering::Relaxed);
    ecrire(&format!(
        "Pilotes Ethernet identifies en Ring 3 : {pilotes} | actifs : 0"
    ));
    ecrire(&format!(
        "{} | CPU {sig:08x} | {} Mio | Secure Boot {}",
        inv.modele,
        mem >> 20,
        if inv.secure { "actif" } else { "inactif" }
    ));
    ecrire(physical_dma::motif_physique());
    if inv.traces.doute.get(){return Err("retrait MMIO incertain | arret obligatoire");}
    if pilotes == 0 {
        return Err("aucun pilote Ethernet compatible identifie en Ring 3");
    }
    if !inv.secure {
        ecrire("Developpement | confiance reduite | composants verifies");
    }
    Ok(())
}

#[inline(never)]
#[unsafe(no_mangle)]
fn nova_a8_identifier_pilote(elf: &'static [u8], ident: u32, classe: u32) -> bool {
    process::observer_pci(elf, &[plan::REQUETE, ident.into(), classe.into(), 0]) == Some(0)
}

// Le détail reste dans le journal paginé, avant la synthèse photographique.
#[cfg(feature="photo-decodeurs")]
fn detail_trafic(inv:&Capture,mut ligne:impl FnMut(&str)) {
    for t in inv.traces.etendues.borrow().as_deref().unwrap_or(&[]) {
        let (s,b,d)=t.adresse;
        for r in t.canaux.iter().flatten() {
            let nom=if r.entete as u16==8 {"MFVC"} else {"VC"};
            let [a,k,c]=r.port;
            ligne(&format!("{nom} {s:04x}:{b:02x}:{:02x}.{} +{:03x}={:08x} port {a:08x} {k:08x} {c:08x}",
                d>>3,d&7,r.pos,r.entete));
            ligne(&format!(" Masques locaux actifs {:02x} inactifs {:02x} incertains {:02x} | tables lues {}/{} | trafic seul",
                r.actifs,r.inactifs,r.incertains,r.lues,r.tables));
            for i in 0..=(a&7) as u16 {
                let o=r.pos+16+i*12;
                if let (Some(k),Some(c),Some(z))=(t.mot(o),t.mot(o+4),t.mot(o+8)) {
                    ligne(&format!(" +{o:03x} ressource {i} cap {k:08x} controle {c:08x} statut {:04x}",z>>16));
                }
            }
        }
        for p in &t.rcrb {ligne(&format!("RCLD {s:04x}:{b:02x}:{:02x}.{} exclut RCRB {p:016x} +1000",d>>3,d&7));}
    }
}

fn photographie(inv:&Capture, mut ligne:impl FnMut(&str)) {
    ligne("NovaOS | Diagnostic passif des decodeurs VT-d");
    let h = inv.fonctions.iter().find(|f| (f.segment,f.bus,f.devfn)==(0,0,0));
    if let Some(f)=h { ligne(&format!("Pont {:04x}:{:04x} rev {:02x}",f.ident as u16,f.ident>>16,f.classe as u8)); }
    else { ligne("Pont hote absent"); }
    if let Some(d)=inv.diagnostic.filter(|d| d.hote>=4) {
        ligne(&format!("PCIEXBAR EFI {:016x} | MCHBAR EFI {}",d.pcie,if d.hote==4 {format!("{:016x}",d.mch)} else {"non lu".into()}));
    } else { ligne("PCIEXBAR / MCHBAR EFI non confirmes"); }
    if let Some(d)=inv.diagnostic.filter(|d| d.etape!=0 || d.cause!=0) {
        if d.etape==18 {
            if d.detail==3 && d.brut.is_some() { ligne("DXE GetMemorySpaceMap non appele"); }
            ligne(&format!("EFI GCD global | controle {} statut {:016x}",d.detail,d.statut));
        } else {
            ligne(&format!("EFI {} / {} BDF {:02x}:{:02x}.{} detail {:04x}",d.operation(),d.descripteur(),d.bus,d.devfn>>3,d.devfn&7,d.detail));
        }
        if let Some([cap,ep,dmi])=d.pont_efi {
            ligne(&format!("PCI EFI CAPID0_A {cap:08x} VTDD {} | EPBAR {ep:x} DMIBAR {dmi:x}",(cap>>23)&1));
        }
        if let Some([a,b,c])=d.brut {
            if d.etape==16 {
                ligne(&format!("BAR haut:bas {b:08x}:{a:08x}"));
                if (c>>16)&255==1 { ligne(&format!("Descripteur EFI octets {:02x} {:02x}",c&255,(c>>8)&255)); }
                if let Some([pci,cpu,taille,total,couvertures])=d.route_spi {
                    ligne(&format!("Racine SPI : {total} fenetres memoire | {couvertures} couvertures"));
                    if total!=0 { ligne(&format!("Plus proche PCI {pci:x} CPU {cpu:x} taille {taille:x}")); }
                }
                if d.cause==15 { ligne(&format!("Revision SPI {:02x}", c>>32)); }
                if d.route_spi.is_some() {
                    let gcd=match c>>56 {1=>"instable",2=>"absent",3=>"type ou geometrie differents",
                        4=>"page MMIO au handle SPI",5=>"titulaire distinct ou inconnu",_=>"non etabli"};
                    ligne(&format!("GCD a la base candidate SPI : {gcd}"));
                }
                if (c>>48)&255==1 { ligne(&format!("SPI commande {:04x} MSE {}",(c>>24)&65535,(c>>25)&1)); }
            } else if d.detail==3 {
                let motif=match d.cause {17=>"pointeur nul",18=>"hors carte",19=>"geometrie EFI",
                    20=>"couverture multiple",21=>"type non executable",22=>"protection RP",
                    23=>"protection XP",_=>"indetermine"};
                ligne(&format!("DXE entree {a:016x} | {motif}"));
                ligne(&format!("EFI type {b:08x} attributs {c:016x}"));
                if let Some([table,local,motif])=d.dxe {
                    ligne(&format!("Table {table:016x} | service local {local:016x} refus {}",motif & 255));
                    let droits=|val:u64| if val & 8 == 0 { "inconnues".into() } else {
                        format!("RP{} XP{} RO{}",(val>>2)&1,(val>>1)&1,val&1)
                    };
                    ligne(&format!("Permissions EFI page globale {} | locale {}",droits(motif>>8),droits(motif>>16)));
                }
            } else {
                ligne(&format!("GCD A {a:016x} B {b:016x} C {c:016x}"));
            }
        }
    }
    inv.photo.tableau(h.and_then(|f|rapport::decodeurs::famille(f.ident,f.classe).ok()), &mut ligne);
    if let Some((complet,pci,interdits,plateforme))=inv.cartes {
        ligne(&format!("PI complet {} | PCI {pci} exclusions {interdits} plateforme {plateforme}",u8::from(complet)));
        if inv.diagnostic.is_some_and(|d| d.detail&8!=0) { ligne("GCD par adresse | deux parcours concordants"); }
        if inv.diagnostic.is_some_and(|d| d.detail&32!=0) { ligne("DXE code non etabli | aucun appel | attribution native"); }
        if inv.diagnostic.is_some_and(|d| d.detail&16!=0) { ligne("SPI interne DMI | exclusion seule | aucun acces SPI"); }

    } else { ligne(&format!("Inventaire partiel | {} identites PCI | ressources indeterminees",inv.fonctions.len())); }
    if let Some((plages,bus,dernier,mio))=inv.traces.geometrie.get() {
        ligne(&format!("PCIEXBAR {mio} Mio | MCFG seg0 {plages} plages {bus} bus | dernier {dernier} decimal"));
    }
    match &inv.inventaire_natif {
        Some(Ok(b))=>{
            ligne(&format!("ECAM natif {} fonctions | ponts {} MSI {} MSI-X {} | slots simples {}",b.fonctions,b.ponts,b.msi,b.msix,b.monofonctions));
            if let Some(((s,bus,d),p,q))=b.retour {
                ligne(&format!("Lien PCIe descendant {s:04x}:{bus:02x}:{:02x}.{} {p:03x} -> {q:03x}",d>>3,d&7));
            }
            if b.incertitudes!=0 {ligne(&format!("Indices DMA/IRQ incomplets ou discordants {}",b.incertitudes));}
        },
        Some(Err(_)) if inv.traces.lecture_seule()=>ligne("Inventaire ECAM borne pour les seules lectures CPU"),
        Some(Err(e))=>ligne(&format!("ECAM natif refuse | {e}")),
        None=>{}
    }
    if let Some([terminees,bornees,attribuees,incertaines])=inv.diagnostic.and_then(|d|d.statistiques) {
        ligne(&format!("PCI {terminees}/{} fonctions | {bornees} exclusions bornees", inv.fonctions.len()));
        ligne(&format!("Ressources attribuees {attribuees} (releve EFI) | enveloppes indeterminees {incertaines}"));
    }
    for (hote,bar,cmd) in &inv.fixes {
        ligne(&format!("SPI BAR0 {bar:08x} CMD {cmd:04x} MSE {} | CPU {hote:016x} +1000 exclu",(cmd>>1)&1));
    }
    let cartes=inv.memoire_efi.map_or_else(||"absente".into(),|n|format!("{n} desc."));
    ligne(&format!("Carte EFI {cartes} | exclusions HPET/APIC {} | RMRR {}",inv.exclusions_acpi,
        inv.structures.as_ref().map_or_else(||"?".into(),|s|format!("{}",s.rmrr))));
    if let Some((motif,pos))=inv.refus { ligne(&format!("Resolution DMAR refusee {motif:?} {pos:?}")); }
    if let Err(e)=inv.perimetres(&mut ligne){ligne(&format!("Perimetres indetermines | {e}"))}
    #[cfg(feature="novalogs-usb-natif")]
    if let Err(e)=inv.xhci {ligne(&format!("Prevol USB | {e} | aucun transfert"));}
    let mut premier=None;
    if let Some(s)=&inv.structures {
        let reseau=|p:u64|inv.unites.as_ref().is_some_and(|c|inv.fonctions.iter().zip(&c.affectations)
            .any(|(f,&a)|a==p && f.classe_pci()>>8==0x0200));
        for &(seg,p,defaut) in s.drhd.iter().filter(|x|reseau(x.1))
            .chain(s.drhd.iter().filter(|x|!reseau(x.1))) {
            if reseau(p){ligne("Portee Ethernet declaree | aucun droit DMA/IRQ");}
            let directe=s.directes.iter().find(|v|v.0==p).map(|&(_,g,d,f)|(g,d,f));
            let role=rapport::decodeurs::portee(defaut,directe);
            let r=if seg!=0 {Err("segment non admis")} else {inv.registres.iter().find(|(b,_)|*b==p)
                .map_or(Err("couverture DMAR non resolue"),|(_,r)|r.as_ref().map(|_|()).map_err(|&e|e))};
            if let Err(e)=r {premier.get_or_insert(e);}
            let verdict=inv.photo.unite(p,role,r);
            if inv.version_brute(seg,p).is_some() && r.is_err(){
                ligne(&verdict.replace("exclusions non validees","lecture tentee"));
            }else{ligne(&verdict)}
            if let (Err(_),Some((a,b)))=(r,inv.version_brute(seg,p)){
                ligne(&format!(" VER brut {a:08x}/{b:08x} | majeur {} mineur {} | refus maintenu",a>>4&15,a&15));
            }
            if let Some((_,Ok((_,v))))=inv.registres.iter().find(|(b,_)|seg==0 && *b==p) {
                ligne(&format!(" VER {:x} CAP {:016x} ECAP {:016x} GSTS {:08x} FSTS {:08x}",v.version,v.cap,v.ecap,v.gsts,v.fsts));
                ligne(&format!(" RTADDR present {} mode {} | IQA {:?} IRTA {:?} (presence)",v.racine,v.mode_racine,v.file,v.interruptions));
                if reseau(p) {
                    ligne(&format!(" TES {} RTPS {} QIES {} IRES {} | capacites QI {} IR {} EIM {} | transfert non prouve",
                        v.gsts>>31,v.gsts>>30&1,v.gsts>>26&1,v.gsts>>25&1,v.ecap>>1&1,v.ecap>>3&1,v.ecap>>4&1));
                }
            }
        }
    }
    for (origine,fait) in [("EFI",inv.traces.efi.get()),("PI",inv.traces.pi.get())] {
        if let Some(f)=fait {
            ligne(&format!("{origine} {} {} page {:x} plage {:x}+{:x} type {} attr {:016x}",
                f.cible,if f.refus {"veto"} else {"compatible"},f.page,f.base,f.taille,f.genre,f.attr));
            if origine=="PI" {
                let titulaire=match f.titulaire {0=>"aucun handle",1=>"image inconnue",2=>"appareil inconnu",
                    3=>"image et appareil inconnus",5=>"image du pont",7=>"image et racine du pont",9=>"reservation coeur DXE",17=>"image inconnue | route racine recoupee",
                    33=>"coeur DXE Boot recoupe",65=>"pont unique Boot recoupe",
                    129=>"autre image Boot",257=>"image hors Boot ou carte incompatible",
                    513=>"preuve PI incoherente",1025=>"route non recoupee",
                    2049=>"sans LoadedImage",4097=>"pont parent sans delegation implicite",_=>"inconnu"};
                ligne(&format!(" PI capacites {:016x} titulaire {titulaire}",f.caps));
            }
        }
    }
    if let Some((source,b,n))=inv.traces.collision.get() {
        ligne(&format!("Exclusion {source} dans PCIEXBAR | {b:016x} +{n:x}"));
    }
    for t in inv.traces.etendues.borrow().as_deref().unwrap_or(&[]) {
        let (s,b,d)=t.adresse;
        if let Some(r)=t.dpc {
            ligne(&format!("DPC {s:04x}:{b:02x}:{:02x}.{} PCI {:08x} rev {:02x} +{:03x}={:08x} +04={:08x}",
                d>>3,d&7,r.ident,r.revision,r.pos,r.entete,r.brut));
            ligne(&format!(" PCIe {:04x} FLIT support {} | taille annoncee {} DW | aucun journal lu",
                r.flags,u8::from(r.flit()),r.annonce()));
            if r.opaque {
                ligne(&format!(" Intel {:04x} | taille reelle inconnue | suffixe ECAM exclu jusqu'a +1000 | aucun droit",r.ident>>16));
            }
        }
        for r in t.canaux.iter().flatten() {
            ligne(&format!("VC {s:04x}:{b:02x}:{:02x}.{} +{:03x}={:08x} local oui/non/? {:02x}/{:02x}/{:02x} tables {}/{}",
                d>>3,d&7,r.pos,r.entete,r.actifs,r.inactifs,r.incertains,r.lues,r.tables));
        }
    }
    let profils=inv.traces.profils.borrow();
    let valides=profils.as_deref().unwrap_or(&[]).iter().copied().map(|x|(x,"lu"));
    for (((s,b,d),r),etat) in valides.chain(inv.traces.profil_refus.get().map(|x|(x,"refus"))) {
        let genre=if r.dvsec() {"DVSEC"} else {"VSEC"};
        ligne(&format!("{genre} {s:04x}:{b:02x}:{:02x}.{} PCI {:08x} rev {:02x} +{:03x}={:08x} {etat}",
            d>>3,d&7,r.fonction,r.classe as u8,r.pos,r.entete));
        if let Some(x)=r.definition {
            let id=r.id().map_or_else(||"????".into(),|v|format!("{v:04x}"));
            ligne(&format!(" +{:03x}={x:08x} constructeur {:04x} ID {id} rev {} longueur {} octets",
                r.pos+4,r.constructeur().unwrap_or(0),x>>16&15,x>>20));
        }
        if r.fonction==0x139b10de && !r.dvsec() && r.definition==Some(0x02410001) {
            let suivant=(r.entete>>20) as u16;
            let vues=inv.traces.etendues.borrow();
            let mot=vues.as_deref().unwrap_or(&[]).iter().find(|e|e.adresse==(s,b,d))
                .and_then(|e|e.unique(suivant));
            let suite=mot.map_or_else(||"non etabli".into(),|x|format!("{x:08x}"));
            ligne(&format!(" GM107 | lien PCIe +{suivant:03x} {suite} | corps et miroir BAR0 non lus"));
        }
        if let Some([ltr,ptr,lat])=r.dev_idle {
            ligne(&format!(" Intel CNVi DevIdle | +16c={ltr:08x} +170={ptr:08x} +174={lat:08x} | aucun acces cible"));
            if let Some((bus,cpu,n))=r.bar {
                ligne(&format!(" Titre BAR0 bus {bus:016x} CPU {cpu:016x} taille {n:x} | offset annonce {:03x}",ptr>>20));
            }
        }
    }
    let precedent=inv.traces.vf.borrow();
    for ((s,b,d),r) in precedent.as_deref().unwrap_or(&[]).iter().copied().chain(inv.traces.vf_refus.get()) {
        let m=r.mots;
        let etat=match r.etat {
            rapport::natives::sriov::Etat::Inactives=>"inactives",
            rapport::natives::sriov::Etat::Actives=>"actives | refus",
            rapport::natives::sriov::Etat::Indetermine=>"indetermine | refus",
        };
        ligne(&format!("SR-IOV v1 {s:04x}:{b:02x}:{:02x}.{} +{:03x} {etat} | cap {:08x} ctrl {:04x} etat {:04x}",
            d>>3,d&7,r.pos,m[1],m[2] as u16,m[2]>>16));
        ligne(&format!("VF init/total/num {}/{}/{} | DID {:04x} lien {:02x} offset {} pas {} | pages {:08x}/{:08x}",
            m[3] as u16,m[3]>>16,m[4] as u16,m[6]>>16,m[4]>>16,m[5] as u16,m[5]>>16,m[7],m[8]));
        if let Some((a,z))=r.rid {ligne(&format!("RID potentiels {a:04x}..{z:04x} | aucun droit"));}
        ligne(&format!("VF BAR bruts {:08x?} | migration {:08x}",&m[9..15],m[15]));
        for (i,t) in r.rebar.iter().enumerate() {
            if let Some((c,v))=t {
                ligne(&format!("VF ReBAR{i} cap {c:08x} ctrl {v:08x}"));
                if let Some(p)=r.plages[i] {
                    ligne(&format!(" Bus {:x} pas {:x?} fin exclue {:x?}",p.base,p.pas,p.fin));
                }
            }
        }
    }
    let barres=inv.traces.barres.borrow();
    let changement=inv.traces.changement.get();
    for v in barres.as_deref().unwrap_or(&[]).iter().filter(|v|v.exclusion.is_some() ||
            changement.is_some_and(|c|c.adresse==v.adresse)).chain(changement.iter()) {
        let (s,b,d)=v.adresse;
        ligne(&format!("Vue CPU {s:04x}:{b:02x}:{:02x}.{} ID {:08x} entete {:02x} CMD {:04x} MSE={} BME={} BAR0 {:08x} haut {:08x}",
            d>>3,d&7,v.ident,v.entete,v.commande,v.commande>>1&1,v.commande>>2&1,v.mots[0],v.mots[1]));
        if let Some((base,n))=v.exclusion {
            ligne(&format!("Base non assignee | exclusion EFI conservee {base:016x} +{n:x} | aucun droit DMA/IRQ"));
            ligne(&format!("Serial IO PM {:08x} descripteurs 09 {:x?} | aucune cible suivie",v.pm.unwrap_or(0),v.veille));
        }
    }
    if inv.traces.lecture_seule() {
        if let Some(l)=inv.traces.limite.get() {
            let [(a,b),(c,d)]=l.fenetres;
            ligne(&format!("Lecture CPU seule | pont {:02x}:{:02x}.{} hors [{a:x},{b:x}) [{c:x},{d:x}) | veto DMA/IRQ et USB",
                l.port.1,l.port.2>>3,l.port.2&7));
        }
    } else if let Some(e)=inv.traces.obstacle_lien.get().filter(|_|inv.traces.refus_pci.get().is_some()) {
        ligne(e);
    }
    if let Some(e)=inv.traces.veto_materiel() {
        let vues=inv.traces.etendues.borrow();
        let toutes=vues.as_deref().unwrap_or(&[]);
        ligne(&format!("Admission PCI bloquee | {e} | collecte {}/{} fonctions",toutes.len(),inv.fonctions.len()));
        for t in toutes {
            if let Some(m)=t.refus {
                let (s,b,d)=t.adresse;
                ligne(&format!(" REFUS {s:04x}:{b:02x}:{:02x}.{} | {m}",d>>3,d&7));
            }
        }
        if inv.traces.arret.get().is_some(){ligne(&format!("Arret de la collecte | {}",interruption(&inv.traces)));}
    }
    if let Some((seg,bus,d,mot))=inv.traces.pci.get() {
        if let Some((p,x))=inv.traces.capacite.get() {
            ligne(&format!("Derniere capacite PCIe +{p:03x} ID {:04x} v{} brut {x:08x}",x as u16,x>>16&15));
            if matches!(x as u16,2|8|9) {
                if let Some(t)=inv.traces.etendues.borrow().as_deref().unwrap_or(&[]).iter().find(|t|t.adresse==(seg,bus,d)) {
                    // Même en cas de refus, uniquement les mots déjà acquis.
                    if t.mot(p as u16)==Some(x) {
                        if let Some(a)=t.mot(p as u16+4) {
                            let fin=p+16+12*(1+(a&7) as usize);
                            for &(o,v) in &t.mots {
                                if (p+4..fin).contains(&(o as usize)) {ligne(&format!(" VC partiel +{o:03x}={v:08x}"));}
                            }
                        }
                    }
                }
            }
        }
        let mut detail=format!("Derniere page PCI avant refus {seg:04x}:{bus:02x}:{:02x}.{}",d>>3,d&7);
        if let Some((o,x))=mot {detail.push_str(&format!(" | dernier ID ou lien ECAM +{o:03x}={x:08x}"));}
        ligne(&detail);
        if let Some(b)=inv.traces.bar.get() {
            let label=if b.offset==12 {"Entete".into()} else if b.offset>=256 {format!("ReBAR index {}",b.bas&7)}
                else if b.entete&127==1 && b.offset>=32 {"Fenetre pont".into()}
                else {format!("BAR{}",(b.offset-16)/4)};
            ligne(&format!("{label} +{:03x} ID {:08x} entete {:02x} CMD {:04x} brut {:08x} haut {}",
                b.offset,b.ident,b.entete,b.commande,b.bas,b.haut.map_or_else(||"-".into(),|v|format!("{v:08x}"))));
            if let Some((lo,hi))=b.limites {ligne(&format!("Pont hauts base {lo:08x} limite {hi:08x}"));}
            if let Some((base,n))=b.efi {ligne(&format!("Titre EFI bus {base:016x} +{n:x}"));}
            if let Some((o,cap,ctrl))=b.rebar {ligne(&format!("ReBAR controle +{o:03x} cap {cap:08x} ctrl {ctrl:08x}"));}
        }
    }
    ligne(&format!("Retraits verifies RO/NX/UC {} | retrait incertain {}",inv.traces.retraits.get(),u8::from(inv.traces.doute.get())));
    for (_,s) in &inv.ethernet {
        // La liste détaillée des voisins reste dans le QR pour ne pas
        // repousser les verdicts hors de la synthèse photographique.
        for l in s.lines().filter(|l| !l.starts_with("SID ") && !l.starts_with("Source DMAR ")) {ligne(l);}
    }
    if let Some((cycles, retrait)) = crate::live_smp::inventaire::ancien_seuil() {
        ligne(&format!("R05 ancien seuil atteint sur IRQ | cycles {cycles} | dernier retrait {retrait}"));
    } else if inv.traces.limite.get().is_some() {
        ligne("R05 ancien seuil non observe sur IRQ pendant l'inventaire");
    }
    let obstacle=inv.pont_natif.err()
        .or(inv.traces.refus_pci.get())
        .or(inv.inventaire_natif.as_ref().and_then(|r|r.as_ref().err().copied()))
        .or(inv.decodeurs_natifs.err()).or(premier);
    if inv.traces.lecture_seule() {
        ligne(&format!("Obstacle lecture DRHD | {}",inv.decodeurs_natifs.err().or(premier).unwrap_or("aucun")));
        ligne(&format!("Activation interdite | {}",inv.traces.veto_materiel().unwrap_or("PCI non attribue")));
    } else {
        ligne(&format!("Premier obstacle | {}",obstacle.unwrap_or("aucun pour la lecture passive")));
    }
    ligne("Pilotes actifs 0 | DMA non attribue");
}

/// Carte d'après le relevé déjà fait : aucune lecture PCI ici. L'IOAPIC et le
/// HPET écrivent sous une identité déclarée par la table VT-d.
#[cfg(pose_ecran)]
fn nommer(inv: Option<&Capture>, rid: u16) -> alloc::string::String {
    let Some(inv) = inv else { return "releve absent".into() };
    let mut nom = match inv.fonctions.iter().find(|f| f.segment == 0 && u16::from_be_bytes([f.bus, f.devfn]) == rid) {
        None => alloc::string::String::from("absente du releve PCI"),
        Some(f) => format!("{:04x}:{:04x} {}", f.ident as u16, f.ident >> 16, match f.classe_pci() >> 8 {
            0x0300 | 0x0302 | 0x0380 => "ecran",
            0x0200 => "Ethernet",
            0x0280 => "Wi-Fi",
            0x0101 | 0x0104 | 0x0106 | 0x0108 => "stockage",
            0x0c03 => "USB",
            0x0401 | 0x0403 | 0x0480 => "audio",
            0x0600 => "pont hote",
            0x0601 => "pont ISA",
            0x0604 => "port PCIe",
            0x0780 => "gestion (ME)",
            0x0c05 => "SMBus",
            0x1180 => "capteur",
            _ => "autre",
        }),
    };
    if let Some(c) = &inv.unites {
        for s in c.sources_irq.iter().filter(|s| s.adresse.segment == 0 && s.adresse.rid == rid) {
            nom.push_str(if s.type_portee == 4 { ", identite aussi declaree par le HPET" } else { ", identite aussi declaree par l'IOAPIC" });
        }
    }
    nom
}

fn afficher(console: &mut Option<Rapport>, texte: &str) {
    #[cfg(pose_ecran)]
    crate::hardware::garde_dma::permanente::refus::veiller(None);
    hal::log(format_args!("A8 {texte}"));
    if let Some(c) = console {
        c.line(texte);
    }
}

pub(super) fn executer(capture: Result<Capture, &'static str>, #[cfg(feature="collecte-pci")] (qr_brut, collecte): (bool, Option<Result<Vec<u8>, &'static str>>)) -> ! {
    use core::sync::atomic::Ordering;
    let online = crate::smp::ONLINE.load(Ordering::Acquire);
    let cpu = crate::smp::count();
    let cal = crate::arch::releve_journal();
    let mut console = crate::live_video::prendre_surface().and_then(Rapport::new);
    #[cfg(pose_ecran)]
    crate::hardware::garde_dma::permanente::refus::veiller(Some("bilan avant la cle USB"));
    afficher(&mut console,"Console paginee Spleen native | journal RAM");
    if let Some(c)=&console {
        let (w,h,cols,rows)=c.surface();
        afficher(&mut console,&format!("Surface {w}x{h} | {cols} colonnes {rows} lignes dont 1 de statut"));
    }
    let minuterie = match cal[0] {
        1 => "xAPIC",
        2 => "x2APIC",
        _ => "inconnu",
    };
    afficher(
        &mut console,
        &format!(
            "CPU en ligne {online:04x} / {cpu} | {minuterie} etape {} erreur {} IRQ {}",
            cal[3], cal[4], cal[15]
        ),
    );
    let pret = online == (1u64 << cpu) - 1 && cal[3] == 5 && cal[4] == 0 && cal[15] >= 2;
    if !pret {
        afficher(
            &mut console,
            "REFUS horloge ou CPU avant Ring 3 | arret local",
        );
        crate::smp::shutdown("admission", format_args!("condition Ring 3 absente"));
    }
    let mut resultat = if console.is_some() {
        capture.as_ref().map_err(|e| *e).and_then(|inv| bilan(inv, cal[11], &mut |s| afficher(&mut console, s)))
    } else {
        Err("framebuffer indisponible")
    };
    crate::smp_stage!(Park);
    crate::smp::request_park();
    let debut = hal::timer::counter();
    while crate::smp::ONLINE.load(Ordering::Acquire) != 1 {
        if hal::timer::counter().wrapping_sub(debut) >= crate::arch::stop_budget() {
            afficher(&mut console, "REFUS arret secondaire sans acquittement");
            crate::smp::shutdown("admission", format_args!("stationnement incomplet"));
        }
        #[cfg(pose_ecran)]
        crate::hardware::garde_dma::permanente::refus::veiller(None);
        crate::sched::yield_now();
    }
    #[cfg(feature = "novalogs-usb-natif")]
    {
        let observation = capture.as_ref().map_err(|e| *e).and_then(|c| {
            let (o, i) = c.usb.as_ref().map_err(|e| *e)?;
            afficher(&mut console, &format!("Origine USB EFI {:04x}:{:02x}:{:02x}.{} route {:?} LUN {:?}",
                o.segment, o.bus, o.devfn >> 3, o.devfn & 7, &o.route[..o.profondeur], o.lun));
            afficher(&mut console, &format!("USB {} blocs x {} | ESP {}+{} | lecture seule EFI {}",
                o.blocs, o.secteur, o.esp.0, o.esp.1, o.lecture_seule));
            if let Some([version, ports, cmd, sts, legsup, ctlsts, caps]) = o.etat_xhci {
                afficher(&mut console, &format!("xHCI EFI version {:04x} ports {} RUN {} HALT {} xECP {caps}",
                    version >> 16, ports >> 24, cmd & 1, sts & 1));
                afficher(&mut console, &format!("USBLEGSUP {legsup:08x} USBLEGCTLSTS {ctlsts:08x}"));
            } else {
                afficher(&mut console, "xHCI EFI | registres non attribues ou indisponibles");
            }
            afficher(&mut console, &format!("xHCI BAR GCD {:02x} | exact {} MMIO {} titulaire PCI {} producteur {} etape {} pairs {}",o.gcd,
                o.gcd & 2 != 0,o.gcd & 4 != 0,o.gcd & 64 != 0,o.producteur.is_some(),o.etape_racine,o.pairs.len()));
            match &c.xhci {
                Ok(v) => afficher(&mut console, &format!("xHCI natif RO | ports {} connectes {} changements {} RUN {} HALT {} BIOS {:?} OS {:?} SMI {:?} CRR {} DCBAA {} EINT {} | {}",
                    v.ports,v.connectes,v.changements,v.run,v.halt,v.bios,v.os,v.controle_smi,v.commande_active,v.contextes_configures,v.interruption,v.obstacle())),
                Err(e) => afficher(&mut console, &format!("xHCI natif RO | {e}")),
            }
            if let Ok(v) = &c.xhci {
                match &v.ir0 {
                    Ok(Some(ir)) => afficher(&mut console, &format!("xHCI IR0 RO | IE {} IP {} ERSTSZ {} ERSTBA {} ERDP {} EHB {}",
                        ir.active,ir.en_attente,ir.segments,ir.table_configuree,ir.dequeue_configure,ir.gestion_en_cours)),
                    Ok(None) => afficher(&mut console,"xHCI IR0 | geometrie runtime non attribuee"),
                    Err(e) => afficher(&mut console,&format!("xHCI IR0 | {e}")),
                }
            }
            let drhd = c.unites.as_ref().and_then(|u| u.affectations.get(*i)).ok_or("DRHD non resolue")?;
            afficher(&mut console, &format!("xHCI DRHD declaree {drhd:x}"));
            if let Some(e)=c.traces.veto_materiel(){return Err(e);}
            let (_, regs) = c.registres.iter().find(|(p, _)| p == drhd).ok_or("DRHD non observee")?;
            let (_, regs) = regs.as_ref().map_err(|e| *e)?;
            if regs.gsts & (1 << 31) == 0 { return Err("traduction DMA inactive"); }
            Err::<(), _>("propriete des tables DMA et des anneaux non etablie")
        });
        #[cfg(not(feature = "novalogs-usb-ecriture"))]
        if let Err(m) = observation {
            afficher(&mut console, &format!("NOVALOGS REFUS | {m} | continuite du port non prouvee | secours QR"));
        }
        #[cfg(feature = "novalogs-usb-ecriture")]
        if let Err(m) = observation {
            afficher(&mut console, &format!("Observation passive USB | {m} | pilote natif ensuite"));
        }
    }
    // Un seul instantané post-EBS pour les deux transports. Une extension
    // impossible laisse le préfixe EFI intact pour le secours optique.
    #[cfg(any(feature="photo-decodeurs",feature="novalogs-diagnostic-q35"))]
    let (collecte, annexe) = match collecte {
        Some(Ok(mut data)) => {
            let r = capture.as_ref().map_err(|e| *e)
                .and_then(|inv| completer_collecte(inv, &mut data));
            if let Err(e) = r {
                afficher(&mut console, &format!("Annexe native indisponible | {e}"));
            }
            (Some(Ok(data)), r)
        }
        autre => (autre, Err("collecte native indisponible")),
    };
    #[cfg(feature="photo-decodeurs")]
    let mode = match (&collecte, annexe) {
        (None, _) => "STANDARD | diagnostic passif",
        (Some(Err(_)), _) => "QR | collecte indisponible",
        (_, Ok(())) => "QR | EFI et observations natives",
        (_, Err(_)) => "QR | EFI seul | annexe absente",
    };
    #[cfg(feature = "novalogs-diagnostic-q35")]
    let enregistre = {
        let tentative = (|| {
            let brut = collecte.as_ref().ok_or("collecte desactivee")?.as_ref().map_err(|e| *e)?;
            annexe?;
            if brut.get(12..16) != Some(&[0,0,0,0][..]) {
                return Err("collecte EFI tronquee");
            }
            let journal = console.as_ref().and_then(|c| c.journal_export()).ok_or("journal absent ou sature")?;
            let mut copie = alloc::string::String::new();
            copie.try_reserve(journal.len() + 128).map_err(|_| "memoire insuffisante")?;
            copie.push_str(journal);
            copie.push_str(resultat.as_ref().err().copied().unwrap_or("VERDICT PASSIF OK"));
            copie.push('\n');
            crate::live_usb::exporter(&copie, brut, resultat.is_ok(), cpu as u64, capture.as_ref().ok().map(|c| &c.annexes),
                |s| afficher(&mut console, s)).map_err(|e| match e {
                    crate::live_usb::Refus::SansBail => "bail post-EBS absent, expire ou retire",
                    crate::live_usb::Refus::Isolation => "isolation xHCI non etablie",
                    crate::live_usb::Refus::Geometrie => "etendue ou budget de transfert insuffisant",
                    crate::live_usb::Refus::Occupe => "emplacement deja reserve",
                    crate::live_usb::Refus::Sequence => "sequence invalide ou recu consomme",
                    crate::live_usb::Refus::Quarantaine => "E/S incertaine | quarantaine",
                })
        })();
        match tentative {
            Ok((n, octets)) => {
                afficher(&mut console, &format!("NOVALOGS BOOT{n:04} | export verifie | {octets} octets"));
                true
            }
            Err(m) => { afficher(&mut console, &format!("NOVALOGS REFUS | {m} | secours QR")); false }
        }
    };
    #[cfg(all(feature = "collecte-pci", not(feature = "novalogs-diagnostic-q35"), not(feature = "novalogs-usb-ecriture")))]
    let enregistre = false;
    #[cfg(feature="photo-decodeurs")]
    if let Ok(inv)=&capture { detail_trafic(inv, |s|afficher(&mut console,s)); }
    #[cfg(feature="photo-decodeurs")]
    #[cfg_attr(not(feature = "novalogs-usb-ecriture"), allow(unused_mut))]
    let mut debut_photo = console.as_ref().map(|c|c.position_ligne());
    #[cfg(feature="photo-decodeurs")]
    {
        if let Ok(inv)=&capture { inv.traces.temps.lignes(cal[11],|s|afficher(&mut console,s)); photographie(inv, |s|afficher(&mut console,s)); }
        afficher(&mut console,&format!("Mode {mode} | lot COLLECTE"));
        #[cfg(feature="releve-i219")]
        {
            afficher(&mut console,if cfg!(feature="ecriture-i219") {"--- Essai ACTIF : une ecriture interdite, refus attendu ---"} else if cfg!(feature="reception-i219") {"--- Essai ACTIF : une seule trame recue, aucun envoi ---"} else if cfg!(feature="refus-i219") {"--- Essai ACTIF : un acces interdit, refus attendu ---"} else if cfg!(feature="trame-i219") {"--- Essai ACTIF : une seule trame envoyee, sans reception ---"} else if cfg!(feature="lien-i219") {"--- Essai ACTIF : etat du lien, sans envoi, IRQ ni DMA ---"} else if cfg!(feature="interruption-i219") {"--- Essai ACTIF : prise de l'I219, une interruption, sans DMA ---"} else if cfg!(feature="prise-i219") {"--- Essai ACTIF : prise de l'I219 sans IRQ ni DMA ---"} else {"--- Essai DMA et I219 ---"});
            crate::hardware::i219::releve(|s|afficher(&mut console,s));
            afficher(&mut console,if cfg!(any(feature="refus-i219",feature="reception-i219")) {"Aucun redemarrage automatique : bouton d'alimentation 10 secondes"} else {"Redemarrage automatique 5 minutes apres cet ecran"});
            afficher(&mut console,&format!("Pilotes Ethernet identifies en Ring 3 : {} | actifs : 0",PILOTES.load(Ordering::Relaxed)));
        }
    }
    // Écriture native sur la clé d'origine, après toutes les lignes à photographier.
    // Un refus reste affiché avec sa raison, sans planche QR qui le cacherait.
    #[cfg(feature = "novalogs-usb-ecriture")]
    let enregistre = {
        // L'écran final commence ici : court, et lisible sur une seule photo.
        debut_photo = console.as_ref().map(|c| c.position_ligne());
        afficher(&mut console, "--- Essai : protection DMA permanente ---");
        let (_, ligne) = crate::hardware::garde_dma::permanente::constat();
        afficher(&mut console, &ligne);
        for l in crate::hardware::garde_dma::permanente::broches::lignes() {
            afficher(&mut console, &l);
        }
        for l in crate::hardware::garde_dma::permanente::refus::lignes(|rid| nommer(capture.as_ref().ok(), rid)) {
            afficher(&mut console, &l);
        }
        crate::hardware::garde_dma::permanente::refus::veiller(Some("ecriture de la cle USB"));
        let tentative = (|| {
            let brut = collecte.as_ref().ok_or("collecte desactivee")?.as_ref().map_err(|e| *e)?;
            let (o, _) = capture.as_ref().map_err(|e| *e)?.usb.as_ref().map_err(|e| *e)?;
            let (journal, sature) = console.as_ref().map(|c| c.journal_brut()).ok_or("console absente")?;
            let mut copie = alloc::string::String::new();
            copie.try_reserve(journal.len() + 160).map_err(|_| "memoire insuffisante")?;
            copie.push_str(journal);
            if sature { copie.push_str("[journal console sature]\n"); }
            copie.push_str(resultat.as_ref().err().copied().unwrap_or("VERDICT PASSIF OK"));
            copie.push('\n');
            let o = o.clone();
            crate::journal_usb::exporter(&o, &copie, brut, resultat.is_ok(), cpu as u64, cal[11],
                |s| afficher(&mut console, s))
        })();
        crate::hardware::garde_dma::permanente::refus::veiller(Some("apres la cle USB"));
        match tentative {
            Ok(d) => {
                afficher(&mut console, &format!("NOVALOGS BOOT{:04} | journal ecrit et relu sur la cle | {} octets{}", d.numero, d.octets,
                    if d.durable { "" } else { " | cle sans vidage de cache, attendre 30 s avant l'arret" }));
                true
            }
            Err(m) => { afficher(&mut console, &format!("NOVALOGS REFUS | {m} | photographier cet ecran")); false }
        }
    };
    let ok = "VERDICT PASSIF OK | arret local | A8 ferme";
    if resultat.is_ok() && !console.as_mut().is_some_and(|c| c.place(ok)) {
        resultat = Err("journal RAM plein");
    }
    #[cfg(feature="collecte-pci")]
    let optique = if let (false,Some(c),Some(collecte))=(enregistre || cfg!(feature="novalogs-usb-ecriture"),&mut console,collecte) {
        crate::smp_stage!(Optical);
        match collecte.and_then(|data| c.exporter_qr(&data,qr_brut,cal[11])) {
            Ok(()) => {
                hal::log(format_args!("A8 Collecte PCI QR terminee"));
                true
            }
            Err(e) => {
                afficher(&mut console,&format!("Secours QR indisponible | {e}"));
                #[cfg(not(feature = "novalogs-diagnostic-q35"))]
                { resultat=Err(e); }
                false
            }
        }
    } else {false};
    #[cfg(not(feature="collecte-pci"))]
    let optique=false;
    crate::smp_stage!(Complete);
    let succes = resultat.is_ok();
    let terminal = resultat.err().map(|m| if cfg!(feature = "novalogs-usb-ecriture") {
        format!("Autres controles, hors essai | {m}")
    } else { format!("REFUS {m} | arret local") });
    let texte = terminal.as_deref().unwrap_or(ok);
    if optique {hal::log(format_args!("A8 {texte}"));} else {afficher(&mut console, texte);}
    // Dernière ligne, relue dans les unités après l'écriture sur la clé.
    #[cfg(feature = "novalogs-usb-ecriture")]
    let succes = {
        let _ = succes;
        let (active, ligne) = crate::hardware::garde_dma::permanente::constat();
        for l in crate::hardware::garde_dma::permanente::refus::nouvelles(|rid| nommer(capture.as_ref().ok(), rid)) {
            afficher(&mut console, &l);
        }
        afficher(&mut console, &ligne);
        afficher(&mut console, match (active, enregistre) {
            (true, true) => "ESSAI REUSSI : protection DMA active, journal ecrit et relu sur la cle",
            (true, false) => "ESSAI PARTIEL : protection DMA active, journal non ecrit",
            (false, _) => "ESSAI NON REUSSI : protection DMA absente ou perdue",
        });
        active && enregistre
    };
    if let Some(c)=&mut console {
        if optique {
            #[cfg(feature="collecte-pci")]
            c.verdict_qr(texte);
        } else {
            c.terminer(succes);
            #[cfg(feature="photo-decodeurs")]
            if let Some(debut)=debut_photo {c.cadrer(debut); }
        }
        let (utilise,alloue)=c.memoire();
        hal::log(format_args!("Console RAM UTF-8 {utilise}/{alloue} octets"));
    }
    nova_a8_terminal()
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_a8_terminal() -> ! {
    #[cfg(all(feature="releve-i219", not(any(feature="refus-i219", feature="reception-i219"))))]
    crate::hal::timer::redemarrer_apres(300);
    // Seul un arrêt complet convient : un redémarrage relancerait l'essai.
    #[cfg(any(not(feature="releve-i219"), feature="refus-i219", feature="reception-i219"))]
    hal::cpu::park_local()
}
