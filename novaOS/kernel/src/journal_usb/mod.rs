// SPDX-License-Identifier: MIT
//! Écriture du diagnostic sur la clé de démarrage par un pilote xHCI natif.
//!
//! Profil `novalogs-usb-ecriture`, décision MOA du 20 décembre 2026 : sur
//! machine physique, l'écriture est autorisée par le noyau lui-même, sans reçu
//! de laboratoire, après qu'il a réinitialisé le contrôleur d'origine et
//! reconnu le support (capacité, GPT, ESP et NOVALOGS). Le pilote n'écrit que
//! dans les fichiers préalloués d'un emplacement BOOTnnnn entièrement vierge.
//! Aucun autre périphérique de stockage n'est ouvert.
extern crate alloc;

mod reservation;
pub(crate) mod xhci;
#[allow(dead_code)]
#[path = "../../../boot/live-6c/courtier.rs"]
mod courtier;
#[allow(dead_code)]
#[path = "../../../boot/novalogs/depot.rs"]
mod depot;

use crate::admission_a8::usb::Origine as OrigineEfi;
use alloc::{format, string::String};
use core::fmt::Write as _;
use courtier::{Origine, Plage, Refus};
use reservation::{Etendue, SECTEUR};
use crate::hardware::garde_dma::permanente::{self, Titre};
use xhci::{CC_COURT, CC_STALL, CC_SUCCES, Droits, Plateforme, Resultat, Xhci};

/// Fenêtre virtuelle réservée au BAR du contrôleur (1 Mio maximum).
const FENETRE: u64 = crate::memory::IO_BASE + 0x00d0_0000;
const FENETRE_PAGES: usize = 256;
/// Une page DMA par commande SCSI de lecture.
const LECTURE: usize = 8;

struct Noyau {
    va: usize,
    taille: usize,
    pa: u64,
    hz_ms: u64,
    rid: u16,
    /// Domaine VT-d du seul contrôleur. Absent après une fermeture prouvée.
    titre: Option<Titre>,
    pages: alloc::vec::Vec<u64>,
    /// Le contrôleur a annoncé un registre hors de la fenêtre projetée.
    hors: core::cell::Cell<bool>,
}

fn maitre(rid: u16, oui: bool) -> bool {
    let c = crate::hardware::journal_pci(rid, 4, 2, None);
    crate::hardware::journal_pci(rid, 4, 2, Some(if oui { c | 4 } else { c & !4 }));
    (crate::hardware::journal_pci(rid, 4, 2, None) & 4 != 0) == oui
}

impl Drop for Noyau {
    fn drop(&mut self) {
        let _ = self.clore();
    }
}

impl Noyau {
    /// Sur toute issue : bus coupé, domaine fermé, puis cadres rendus. Une
    /// fermeture non prouvée garde les cadres épinglés et la carte condamnée.
    /// Un accès refusé pendant la session, même tardif, en fait un échec.
    fn clore(&mut self) -> Resultat<()> {
        let Some(mut titre) = self.titre.take() else { return Ok(()) };
        maitre(self.rid, false);
        match titre.fermer() {
            Ok(saine) => {
                titre.rendre();
                crate::hal::log(format_args!("USB {:04x} : domaine ferme, {} pages rendues, saine={saine}", self.rid, self.pages.len()));
                // Sûreté : domaine retiré, traductions vidées et confirmées. Le
                // pilote n'utilise plus ses anneaux après cet appel.
                self.pages.drain(..).for_each(|pa| unsafe { crate::memory::release_dma(pa) });
                if saine { Ok(()) } else { Err("acces memoire interdit tente par le controleur USB") }
            }
            Err(e) => {
                crate::hal::log(format_args!("USB {:04x} : fermeture non prouvee {e:?}, cadres gardes", self.rid));
                Err("fermeture DMA du controleur USB non prouvee")
            }
        }
    }
    fn etendre(&mut self, octets: usize) -> Resultat<()> {
        let pages = octets.div_ceil(4096);
        if pages > FENETRE_PAGES {
            return Err("BAR xHCI plus grand que la fenetre");
        }
        for i in self.taille / 4096..pages {
            crate::memory::map_io(self.pa + i as u64 * 4096, FENETRE + i as u64 * 4096)
                .map_err(|_| "projection du BAR xHCI refusee")?;
        }
        self.taille = self.taille.max(pages * 4096);
        Ok(())
    }
}

impl Plateforme for Noyau {
    fn page_dma(&mut self, droits: Droits) -> Resultat<(u64, *mut u8)> {
        let titre = self.titre.as_mut().ok_or("protection DMA absente")?;
        self.pages.try_reserve(1).map_err(|_| "pages DMA epuisees")?;
        let (pa, va) = crate::memory::pin_dma().map_err(|_| "pages DMA epuisees")?;
        let droits = match droits { Droits::Lecture => 1, Droits::Ecriture => 2, Droits::Deux => 3 };
        // Inscrite avant d'être posée : rendue seulement après la fermeture.
        self.pages.push(pa);
        let vue = titre.poser(self.pages.len() - 1, pa, droits).map_err(|_| "page refusee par la protection DMA")?;
        Ok((vue, va as *mut u8))
    }
    fn ouvrir_dma(&mut self) -> Resultat<()> {
        self.titre.as_mut().ok_or("protection DMA absente")?.ouvrir().map_err(|_| "domaine DMA refuse")?;
        if maitre(self.rid, true) { Ok(()) } else { Err("bus mastering xHCI refuse") }
    }
    fn dma_sain(&self) -> bool {
        !self.hors.get() && self.titre.as_ref().is_some_and(Titre::saine)
    }
    fn lire32(&self, o: usize) -> u32 {
        // Les décalages viennent du contrôleur : jamais une raison de paniquer.
        if o % 4 != 0 || o + 4 > self.taille {
            self.hors.set(true);
            return u32::MAX;
        }
        // Sûreté : page Device/UC projetée par `etendre`, accès aligné.
        unsafe { core::ptr::read_volatile((self.va + o) as *const u32) }
    }
    fn ecrire32(&mut self, o: usize, v: u32) {
        if o % 4 != 0 || o + 4 > self.taille {
            self.hors.set(true);
            return;
        }
        unsafe { core::ptr::write_volatile((self.va + o) as *mut u32, v) }
    }
    fn ms(&self) -> u64 {
        crate::hal::timer::counter() / self.hz_ms
    }
    fn pause(&self) {
        for _ in 0..64 {
            core::hint::spin_loop();
        }
    }
}

/// Lecture des capacités pour dimensionner la fenêtre avant de toucher au contrôleur.
fn etendue_registres(n: &mut Noyau) -> Resultat<usize> {
    let cap0 = n.lire32(0);
    let caplength = (cap0 & 0xff) as usize;
    let hcs1 = n.lire32(4);
    let hcc1 = n.lire32(0x10);
    let db = (n.lire32(0x14) & !3) as usize;
    let rt = (n.lire32(0x18) & !0x1f) as usize;
    let ports = (hcs1 >> 24) as usize;
    let slots = (hcs1 & 0xff) as usize;
    let mut fin = (caplength + 0x400 + 0x10 * ports)
        .max(rt + 0x40)
        .max(db + 4 * (slots + 1));
    // Les capacités étendues sont lues page par page.
    let mut o = ((hcc1 >> 16) as usize) * 4;
    for _ in 0..64 {
        if o == 0 {
            break;
        }
        n.etendre(o + 0x40)?;
        fin = fin.max(o + 0x40);
        let v = n.lire32(o);
        let suivant = ((v >> 8) & 0xff) as usize * 4;
        if v == u32::MAX || suivant == 0 {
            break;
        }
        o += suivant;
    }
    Ok(fin)
}

/// Commandes SCSI de reconnaissance sur Bulk-Only, avec tags partagés.
struct Scsi<'a> {
    x: &'a mut Xhci<Noyau>,
    lun: u8,
    tag: u32,
    /// Octets réellement passés pendant la dernière phase de données, comptés
    /// par le contrôleur. Le résidu du CSW, faux sur certaines clés, est ignoré.
    passes: usize,
}

impl Scsi<'_> {
    fn commande(&mut self, cdb: &[u8], entree: bool, donnees: &mut [u8]) -> Resultat<u8> {
        self.tag = self.tag.checked_add(1).ok_or("tags epuises")?;
        let mut cbw = [0u8; 31];
        cbw[..4].copy_from_slice(b"USBC");
        cbw[4..8].copy_from_slice(&self.tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(donnees.len() as u32).to_le_bytes());
        cbw[12] = if entree { 0x80 } else { 0 };
        cbw[13] = self.lun;
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);
        let (c, _) = self.x.bulk(false, &mut cbw)?;
        if c != CC_SUCCES {
            return Err("CBW refuse");
        }
        self.passes = 0;
        if !donnees.is_empty() {
            let (c, reste) = self.x.bulk(entree, donnees)?;
            if c == CC_SUCCES || c == CC_COURT {
                self.passes = donnees.len().saturating_sub(reste as usize);
            }
            if c == CC_STALL {
                self.x.lever_stall(entree)?;
            } else if c != CC_SUCCES && c != CC_COURT {
                return Err("phase de donnees en erreur");
            }
        }
        let mut csw = [0u8; 13];
        let (mut c, _) = self.x.bulk(true, &mut csw)?;
        if c == CC_STALL {
            self.x.lever_stall(true)?;
            c = self.x.bulk(true, &mut csw)?.0;
        }
        if c != CC_SUCCES || &csw[..4] != b"USBS" || csw[4..8] != self.tag.to_le_bytes() {
            return Err("CSW invalide");
        }
        crate::live_smp::avance_usb();
        Ok(csw[12])
    }

    /// Clé de sense, ASC et ASCQ après un CSW en échec.
    fn sense(&mut self) -> Option<[u8; 3]> {
        let mut r = [0u8; 18];
        self.commande(&[3, 0, 0, 0, 18, 0], true, &mut r).ok()?;
        Some([r[2] & 0xf, r[12], r[13]])
    }

    fn pret(&mut self) -> Resultat<()> {
        let mut inquiry = [0u8; 36];
        if self.commande(&[0x12, 0, 0, 0, 36, 0], true, &mut inquiry)? != 0 || inquiry[0] & 0x1f != 0 {
            return Err("INQUIRY : pas un disque a acces direct");
        }
        for _ in 0..20 {
            if self.commande(&[0; 6], false, &mut [])? == 0 {
                return Ok(());
            }
            let mut sense = [0u8; 18];
            let _ = self.commande(&[3, 0, 0, 0, 18, 0], true, &mut sense)?;
            let debut = self.x.p.ms();
            while self.x.p.ms().wrapping_sub(debut) < 100 {
                self.x.p.pause();
            }
        }
        Err("support jamais pret (TEST UNIT READY)")
    }

    fn capacite(&mut self) -> Resultat<(u64, u32)> {
        let mut r = [0u8; 8];
        if self.commande(&[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], true, &mut r)? != 0 || self.passes != 8 {
            return Err("READ CAPACITY refuse");
        }
        let dernier = u32::from_be_bytes(r[..4].try_into().unwrap());
        if dernier == u32::MAX {
            return Err("support de plus de 2 Tio hors profil");
        }
        Ok((u64::from(dernier) + 1, u32::from_be_bytes(r[4..].try_into().unwrap())))
    }

    fn lire(&mut self, lba: u64, tampon: &mut [u8]) -> Resultat<()> {
        let n = tampon.len() / SECTEUR;
        if n == 0 || tampon.len() % SECTEUR != 0 || tampon.len() > 4096 {
            return Err("lecture hors page");
        }
        let lba = u32::try_from(lba).map_err(|_| "LBA hors READ(10)")?;
        let l = lba.to_be_bytes();
        let k = (n as u16).to_be_bytes();
        tampon.fill(0);
        if self.commande(&[0x28, 0, l[0], l[1], l[2], l[3], 0, k[0], k[1], 0], true, tampon)? != 0 {
            return Err("READ(10) refuse");
        }
        // Une lecture courte ferait passer un secteur écrit pour vierge.
        if self.passes != tampon.len() {
            return Err("READ(10) incomplet");
        }
        Ok(())
    }
}

/// Transport natif : WRITE(10), SYNCHRONIZE CACHE(10) puis READ(10) comparé.
/// Une clé qui refuse le vidage de cache (ILLEGAL REQUEST) reste admise, mais
/// sa relecture peut venir de son cache interne : durabilité non prouvée, dit
/// à l'écran. Tout est relu une seconde fois à la fin.
struct Natif<'a> {
    scsi: Scsi<'a>,
    origine: Origine,
    sans_flush: bool,
    motif: Option<String>,
    /// Position, longueur et CRC de chaque écriture, la dernière faisant foi.
    ecrits: alloc::vec::Vec<(u64, usize, u32)>,
}

impl Natif<'_> {
    /// Relit toute l'écriture, longtemps après chaque bloc.
    fn relire_tout(&mut self) -> Resultat<()> {
        let mut tampon = [0u8; 2048];
        for &(lba, n, crc) in &self.ecrits {
            let t = &mut tampon[..n];
            self.scsi.lire(lba, t)?;
            if reservation::crc32(t) != crc {
                return Err("relecture finale differente");
            }
        }
        Ok(())
    }
    fn echec(&mut self, etape: &str, sense: Option<[u8; 3]>) -> Refus {
        self.motif = Some(match sense {
            Some([k, a, q]) => format!("{etape} refuse | sense {k:x}/{a:02x}/{q:02x}"),
            None => format!("{etape} en erreur de transport"),
        });
        Refus::Quarantaine
    }
}

impl courtier::Transport for Natif<'_> {
    fn identite_verrouillee(&self) -> Result<Origine, Refus> {
        Ok(self.origine)
    }
    fn verifier_domaine_et_prets(&self, _: &Origine) -> Result<(), Refus> {
        // Port toujours connecté et activé.
        let x = &self.scsi.x;
        if x.portsc(x.port) & 3 != 3 {
            return Err(Refus::SansBail);
        }
        Ok(())
    }
    fn reservation_novalogs_exclusive(&mut self) -> Result<(Plage, [Plage; 3]), Refus> {
        Err(Refus::Sequence)
    }
    fn ecrire_flush_relire(&mut self, o: &Origine, p: Plage, data: &[u8]) -> Result<(), Refus> {
        if data.is_empty()
            || data.len() > 2048
            || p.blocs.checked_mul(SECTEUR as u64) != Some(data.len() as u64)
            || p.lba.checked_add(p.blocs).is_none_or(|fin| fin > o.blocs)
        {
            return Err(Refus::Geometrie);
        }
        let lba = u32::try_from(p.lba).map_err(|_| Refus::Geometrie)?.to_be_bytes();
        let n = (p.blocs as u16).to_be_bytes();
        let mut tampon = [0u8; 2048];
        let t = &mut tampon[..data.len()];
        t.copy_from_slice(data);
        match self.scsi.commande(&[0x2a, 0, lba[0], lba[1], lba[2], lba[3], 0, n[0], n[1], 0], false, t) {
            Ok(0) if self.scsi.passes == data.len() => {}
            Ok(0) => { self.motif = Some("WRITE(10) incomplet".into()); return Err(Refus::Quarantaine); }
            Ok(_) => { let s = self.scsi.sense(); return Err(self.echec("WRITE(10)", s)); }
            Err(e) => { self.motif = Some(format!("WRITE(10) | {e}")); return Err(Refus::Quarantaine); }
        }
        if !self.sans_flush {
            match self.scsi.commande(&[0x35, 0, lba[0], lba[1], lba[2], lba[3], 0, n[0], n[1], 0], false, &mut []) {
                Ok(0) => {}
                Ok(_) => match self.scsi.sense() {
                    // ILLEGAL REQUEST : commande non prise en charge par la clé.
                    Some([5, _, _]) => self.sans_flush = true,
                    s => return Err(self.echec("SYNCHRONIZE CACHE(10)", s)),
                },
                Err(e) => { self.motif = Some(format!("SYNCHRONIZE CACHE(10) | {e}")); return Err(Refus::Quarantaine); }
            }
        }
        let relu = &mut tampon[..data.len()];
        relu.fill(0);
        match self.scsi.commande(&[0x28, 0, lba[0], lba[1], lba[2], lba[3], 0, n[0], n[1], 0], true, relu) {
            Ok(0) if self.scsi.passes == data.len() => {}
            Ok(0) => { self.motif = Some("READ(10) incomplet".into()); return Err(Refus::Quarantaine); }
            Ok(_) => { let s = self.scsi.sense(); return Err(self.echec("READ(10)", s)); }
            Err(e) => { self.motif = Some(format!("READ(10) | {e}")); return Err(Refus::Quarantaine); }
        }
        if relu != data {
            self.motif = Some(format!("relecture differente au LBA {}", p.lba));
            return Err(Refus::Quarantaine);
        }
        let ecrit = (p.lba, data.len(), reservation::crc32(data));
        match self.ecrits.iter_mut().find(|e| e.0 == p.lba) {
            Some(e) => *e = ecrit,
            None => {
                self.ecrits.try_reserve(1).map_err(|_| Refus::Geometrie)?;
                self.ecrits.push(ecrit);
            }
        }
        Ok(())
    }
}

fn session(rid: u16) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"NovaOS/NOVALOGS/xhci-natif/1");
    h.update(crate::hal::timer::counter().to_le_bytes());
    h.update(rid.to_le_bytes());
    let mut s = [0u8; 16];
    s.copy_from_slice(&h.finalize()[..16]);
    s
}

pub(crate) struct Depot {
    pub numero: u16,
    pub octets: usize,
    /// La clé a vidé son cache à la demande.
    pub durable: bool,
}

/// Exporte le diagnostic sur la clé d'origine. `statut` reçoit chaque étape pour l'écran.
pub(crate) fn exporter(
    o: &OrigineEfi,
    journal: &str,
    collecte: &[u8],
    verdict: bool,
    cpu: u64,
    tsc_hz: u64,
    mut statut: impl FnMut(&str),
) -> Resultat<Depot> {
    crate::live_smp::avance_usb();
    // 0. Garde-fous sur l'origine décrite par le chargeur.
    if o.segment != 0 {
        return Err("segment PCI non nul hors profil");
    }
    if o.profondeur != 1 {
        return Err("cle derriere un hub | brancher sur un port de la machine");
    }
    if o.secteur != SECTEUR as u32 {
        return Err("secteurs de 512 octets requis");
    }
    if o.lecture_seule {
        return Err("support en lecture seule selon le firmware");
    }
    let rid = (u16::from(o.bus) << 8) | u16::from(o.devfn);
    let pci = |off: usize, n: usize, v: Option<u32>| crate::hardware::journal_pci(rid, off, n, v);
    let ident = pci(0, 4, None);
    let classe = pci(8, 4, None);
    if ident != o.ident || classe >> 8 != 0x0c0330 {
        return Err("fonction PCI differente du xHCI d'origine");
    }
    let bar0 = pci(0x10, 4, None);
    if bar0 & 1 != 0 {
        return Err("BAR xHCI non memoire");
    }
    let mut base = u64::from(bar0 & !0xf);
    if (bar0 >> 1) & 3 == 2 {
        base |= u64::from(pci(0x14, 4, None)) << 32;
    }
    if base == 0 || base & 0xfff != 0 {
        return Err("BAR xHCI non attribue");
    }
    // Registres lisibles, INTx masqué, bus encore coupé : il n'est ouvert
    // qu'une fois le contrôleur réinitialisé et ses pages accordées.
    let titre = permanente::prendre(rid).map_err(|_| "protection DMA absente ou refusee pour ce controleur")?;
    let commande = pci(4, 2, None);
    pci(4, 2, Some((commande & !4 | 0x2 | (1 << 10)) & 0xffff));
    let hz = if tsc_hz != 0 { tsc_hz } else { crate::hal::timer::counter_hz() };
    let mut n = Noyau { va: FENETRE as usize, taille: 0, pa: base, hz_ms: (hz / 1000).max(1), rid, titre: Some(titre), pages: alloc::vec::Vec::new(), hors: core::cell::Cell::new(false) };
    n.etendre(4096)?;
    let fin = etendue_registres(&mut n)?;
    n.etendre(fin)?;
    statut("NOVALOGS natif | prise du controleur xHCI");
    let mut x = Xhci::demarrer(n)?;
    let port = o.route[0].0.checked_add(1).ok_or("port d'origine invalide")?;
    let xecp = ((x.p.lire32(0x10) >> 16) as usize) * 4;
    let usb3 = x.port_usb3(xecp, port);
    statut(&format!(
        "xHCI {:x}.{:02x} | {} | port {port} {} | scratchpad {}",
        x.version >> 8,
        x.version & 0xff,
        x.prise_bios,
        match usb3 { Some(true) => "USB 3", Some(false) => "USB 2", None => "protocole inconnu" },
        x.scratchpads
    ));
    let r = (|| -> Resultat<Depot> {
        let vitesse = x.preparer_port(port, usb3)?;
        x.adresser()?;
        let d = x.descripteur(1, 8)?;
        if d.len() < 8 || d[1] != 1 {
            return Err("descripteur d'appareil invalide");
        }
        if vitesse == xhci::Vitesse::Pleine {
            x.corriger_mps0(u32::from(d[7]))?;
        }
        let d = x.descripteur(1, 18)?;
        let (vendeur, produit) = (u16::from_le_bytes([d[8], d[9]]), u16::from_le_bytes([d[10], d[11]]));
        let c = x.descripteur(2, 9)?;
        let total = u16::from_le_bytes([c[2], c[3]]).clamp(9, 1024);
        let c = x.descripteur(2, total)?;
        let interface = xhci::analyser_configuration(&c)?;
        statut(&format!(
            "Cle {vendeur:04x}:{produit:04x} | {} | bulk {:02x}/{:02x}",
            vitesse.nom(),
            interface.entree.adresse,
            interface.sortie.adresse
        ));
        x.configurer(&interface)?;
        let lun = o.lun.unwrap_or(0);
        let mut scsi = Scsi { x: &mut x, lun, tag: 0, passes: 0 };
        scsi.pret()?;
        let (blocs, taille) = scsi.capacite()?;
        if taille != SECTEUR as u32 || blocs != o.blocs {
            return Err("capacite differente du support d'origine");
        }
        let mut lire = |lba: u64, t: &mut [u8]| -> Resultat<()> {
            for (k, s) in t.chunks_mut(4096).enumerate() {
                scsi.lire(lba + (k * 8) as u64, s)?;
            }
            Ok(())
        };
        let nl = reservation::localiser(blocs, &mut lire)?;
        // L'ESP déclarée par le firmware doit être celle de la GPT relue.
        let esp = nl.esp.ok_or("ESP absente de la GPT")?;
        if o.esp != (0, 0) && (esp.lba, esp.blocs) != o.esp {
            return Err("ESP differente de celle du chargement");
        }
        let (numero, zones) = reservation::choisir(&nl, &mut lire, LECTURE)?;
        statut(&format!("NOVALOGS BOOT{numero:04} vierge | ecriture en cours"));
        let origine = Origine {
            epoque: session(rid),
            incarnation: 1,
            generation: 1,
            segment: 0,
            rid,
            route: u32::from(port),
            port,
            slot: 1,
            lun,
            domaine: 1,
            taille_bloc: SECTEUR as u32,
            blocs,
        };
        let plage = |e: Etendue| Plage { lba: e.lba, blocs: e.blocs };
        let rapport = rapport(&origine, verdict, cpu, (vendeur, produit), vitesse.nom())?;
        let mut transport = Natif { scsi, origine, sans_flush: false, motif: None, ecrits: alloc::vec::Vec::new() };
        let r = depot::publier(
            &mut transport,
            depot::Reservation {
                origine,
                partition: plage(nl.partition),
                fichiers: zones.map(plage),
                numero,
            },
            depot::Fichiers { rapport: rapport.as_bytes(), journal: journal.as_bytes(), collecte },
            usize::MAX,
        );
        if transport.sans_flush {
            statut("Cle sans vidage de cache | durabilite non prouvee");
        }
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                let detail = transport.motif.take().unwrap_or_else(|| String::from(match e {
                    Refus::SansBail => "cle retiree ou port desactive pendant l'ecriture",
                    Refus::Geometrie => "etendue NOVALOGS ou taille de fichier refusee",
                    _ => "depot refuse",
                }));
                statut(&format!("NOVALOGS BOOT{numero:04} interrompu | {detail}"));
                return Err("ecriture interrompue | detail ligne precedente");
            }
        };
        transport.relire_tout()?;
        Ok(Depot { numero, octets: r.octets, durable: !transport.sans_flush })
    })();
    let arret = x.arreter();
    let cloture = x.p.clore();
    let d = r?;
    arret?;
    cloture?;
    Ok(d)
}

fn rapport(o: &Origine, verdict: bool, cpu: u64, (v, p): (u16, u16), vitesse: &str) -> Resultat<String> {
    let mut r = String::new();
    r.try_reserve(4096).map_err(|_| "memoire rapport")?;
    write!(
        r,
        "{{\"schema\":\"NovaOS/Diagnostic/2\",\"session\":\"{}\",\"version_novaos\":\"0.26.0\",\"version_sources\":\"{}\",\"architecture\":\"x86_64\",\"cpu\":{cpu},\"verdict_passif\":{verdict},\"transport\":\"xhci-natif\",\"cle_usb\":{{\"vendeur\":\"{v:04x}\",\"produit\":\"{p:04x}\",\"vitesse\":\"{vitesse}\",\"port\":{},\"blocs\":{}}},\"donnees\":{{\"inventaire\":\"JOURNAL.TXT\",\"pci_uefi\":\"COLLECTE.BIN\",\"journaux_services_complets\":null}},\"identifiants_apic\":[",
        depot::session(o),
        env!("CARGO_PKG_VERSION"),
        o.port,
        o.blocs,
    )
    .map_err(|_| "rapport")?;
    for i in 0..crate::smp::count() {
        write!(r, "{}{}", if i == 0 { "" } else { "," }, crate::smp::hardware(i)).map_err(|_| "rapport")?;
    }
    let cal = crate::arch::releve_journal();
    write!(
        r,
        "],\"apic_mode_code\":{},\"tsc_hz\":{},\"lapic_hz\":{},\"date_utc\":null}}\n",
        cal[0], cal[11], cal[12]
    )
    .map_err(|_| "rapport")?;
    if r.len() > (depot::CAPACITES[0] as usize) * SECTEUR {
        return Err("rapport trop long");
    }
    Ok(r)
}

