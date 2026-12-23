//! Admission de l'I219 du Dynabook. Titre unique et fenêtre exclusive (L3),
//! interruptions isolées (L4), prise et restitution sans trame (L5).
//!
//! Exécuté une fois sur le BSP, avant les autres processeurs et le premier
//! processus, sous la garde DMA en refus par défaut. Seule la fonction 00:1f.6
//! est écrite en configuration. Avec `releve-i219` seul, elle-même est seulement
//! lue ; `prise-i219` la prend sans interruption ni DMA, `interruption-i219` avec un
//! seul message. Aucune autre fonction, SSD compris, n'est
//! modifiée. `trame-i219` envoie une seule trame depuis deux pages accordées
//! par VT-d. `reception-i219` en reçoit une seule, sans rien envoyer.
use super::{block::io::{Region, wait}, garde_dma, pci_ports};
use crate::{boot, boot_id, hal::log, memory};
use core::sync::atomic::{AtomicU32, Ordering, fence};
use novaos_vtd_multi::{
    garde_pmr::{Plage, fin_naturelle},
    prise_i219::{Carte, Etat, Faute, Issue, Lien, cycle},
    titre_carte::{Cliche, Guichet, OCTETS, PAGES, RID, Refus, Titre, Usage},
};

const SLOT: usize = 3200;
pub(crate) const VECTEUR: u8 = 0x60;
static RECUES: AtomicU32 = AtomicU32::new(0);
/// Appelé sous interruption. Une livraison sans vecteur en service compte
/// aussi : elle fait échouer le compte exact attendu par la prise.
pub(crate) fn signaler(en_service: bool) {
    RECUES.fetch_add(if en_service { 1 } else { 1 << 16 }, Ordering::Relaxed);
}

static GUICHET: garde_dma::Reserve<Guichet> = garde_dma::Reserve::new(Guichet::nouveau());
/// Seul choix du profil : lire la carte, ou la prendre.
const USAGE: Usage = if cfg!(all(feature = "releve-i219", not(feature = "prise-i219"))) { Usage::Lecture } else { Usage::Prise };

/// L6a : ni MSI, ni route, ni bus mastering. L6b : un seul message.
const AVEC_IRQ: bool = cfg!(any(not(feature = "prise-i219"), feature = "interruption-i219"));
/// L6c : état du lien lu pendant la prise.
const AVEC_LIEN: bool = cfg!(feature = "lien-i219");
/// Une trame reçue au lieu d'être envoyée.
#[cfg(feature = "trame-i219")]
const RECEPTION: bool = cfg!(feature = "reception-i219");
/// L7 : une trame de diffusion, type réservé aux essais locaux (88B5).
#[cfg(feature = "trame-i219")]
fn trame(source: [u8; 6]) -> [u8; 60] {
    let mut t = [0; 60];
    t[..6].fill(0xff);
    t[6..12].copy_from_slice(&source);
    t[12..14].copy_from_slice(&[0x88, 0xb5]);
    let texte = if cfg!(feature = "refus-i219") { b"NovaOS essai v8 non lisible!" } else { b"NovaOS essai v7 trame unique" };
    t[14..14 + texte.len()].copy_from_slice(texte);
    t
}

#[derive(Debug)]
#[allow(dead_code)] // Champs lus par le journal.
pub(crate) enum Arret {
    Titre(Refus),
    Garde,
    Configuration,
    Projection(memory::Error),
}
impl From<Refus> for Arret {
    fn from(r: Refus) -> Self {
        Self::Titre(r)
    }
}
type Resultat<T> = Result<T, Arret>;

fn cfg(rid: u16, o: usize) -> u32 {
    pci_ports::port(rid, o, 4, None)
}
fn cfg16(o: usize) -> u16 {
    pci_ports::port(RID, o, 2, None) as u16
}
fn cfg16_ecrire(o: usize, v: u16) {
    pci_ports::port(RID, o, 2, Some(v.into()));
}

/// Position d'une capacité de la carte, liste bornée et sans boucle.
fn capacite(id: u8) -> Option<usize> {
    capacite_de(RID, id)
}
fn capacite_de(rid: u16, id: u8) -> Option<usize> {
    if cfg(rid, 4) & 1 << 20 == 0 {
        return None;
    }
    let mut p = cfg(rid, 0x34) as usize & 0xfc;
    for _ in 0..48 {
        if p < 0x40 {
            return None;
        }
        let c = cfg(rid, p);
        if c as u8 == id {
            return Some(p);
        }
        p = (c >> 8) as usize & 0xfc;
    }
    None
}

fn cliche() -> Cliche {
    let mut bars = [0; 6];
    for (i, b) in bars.iter_mut().enumerate() {
        *b = cfg(RID, 0x10 + 4 * i);
    }
    Cliche {
        rid: RID,
        ident: cfg(RID, 0),
        commande: cfg16(4),
        classe_revision: cfg(RID, 8),
        entete: (cfg(RID, 0xc) >> 16) as u8,
        bars,
        pmcsr: capacite(1).map(|p| cfg16(p + 4)),
        msi: capacite(5).map(|p| cfg16(p + 2)),
    }
}

/// Appelle `voir` pour chaque fonction du segment 0. Lectures seulement.
fn fonctions(mut voir: impl FnMut(u16)) {
    for bus in 0..256u16 {
        for dev in 0..32u16 {
            for f in 0..8u16 {
                let rid = bus << 8 | dev << 3 | f;
                if cfg(rid, 0) as u16 == 0xffff {
                    if f == 0 {
                        break;
                    }
                    continue;
                }
                voir(rid);
                if f == 0 && cfg(rid, 0xc) >> 23 & 1 == 0 {
                    break;
                }
            }
        }
    }
}

/// Toute plage déjà attribuée. Une BAR voisine n'est mesurable qu'en
/// l'écrivant, ce qui est exclu : sa base ne doit pas tomber dans la nôtre.
/// Les fenêtres des ponts, elles, sont lues en entier.
fn occupes(bar: Plage, larges: bool) -> Resultat<alloc::vec::Vec<Plage>> {
    let mut v = alloc::vec::Vec::new();
    let plein = Arret::Projection(memory::Error::Exhausted);
    for e in boot::memory().map_err(|_| Arret::Configuration)?.entries {
        if e.length != 0 {
            v.push(Plage { debut: e.base, fin: e.base.checked_add(e.length).ok_or(Arret::Configuration)? });
        }
    }
    // IOAPIC, HPET, TPM, remappeurs, LAPIC et mémoire de démarrage.
    v.push(Plage { debut: 0xfec0_0000, fin: 1 << 32 });
    for base in garde_dma::bases() {
        v.push(Plage { debut: base, fin: base + 4096 });
    }
    fonctions(|rid| {
        if rid == RID {
            return;
        }
        let entete = cfg(rid, 0xc) >> 16 & 0x7f;
        let n = match entete { 0 => 6, 1 => 2, _ => 0 };
        let mut i = 0;
        while i < n {
            let b = cfg(rid, 0x10 + 4 * i);
            if b & 1 == 0 {
                let mut base = u64::from(b & !15);
                // La moitié basse d'une BAR 64 bits peut être nulle.
                if b & 6 == 4 {
                    i += 1;
                    base |= u64::from(cfg(rid, 0x10 + 4 * i)) << 32;
                }
                if base != 0 {
                    // Taille inconnue : la base seule, ou tout ce qu'elle permet.
                    let fin = if larges { fin_naturelle(base) } else { base.saturating_add(16) };
                    v.push(Plage { debut: base, fin });
                }
            }
            i += 1;
        }
        if entete == 1 {
            let m = cfg(rid, 0x20);
            let (a, b) = (u64::from(m & 0xfff0) << 16, u64::from(m >> 16 & 0xfff0) << 16 | 0xf_ffff);
            if a <= b && (a, b) != (0, 0xf_ffff) {
                v.push(Plage { debut: a, fin: b + 1 });
            }
            let p = cfg(rid, 0x24);
            let haut = |o| if p & 15 == 1 { u64::from(cfg(rid, o)) << 32 } else { 0 };
            let (a, b) = (
                haut(0x28) | u64::from(p & 0xfff0) << 16,
                haut(0x2c) | u64::from(p >> 16 & 0xfff0) << 16 | 0xf_ffff,
            );
            if a <= b && (a, b) != (0, 0xf_ffff) {
                v.push(Plage { debut: a, fin: b + 1 });
            }
        }
    });
    if v.len() > 4096 {
        return Err(plein);
    }
    for o in v.iter().filter(|o| o.recouvre(bar)) {
        log(format_args!("I219 plage voisine {:x}-{:x}", o.debut, o.fin));
    }
    Ok(v)
}

/// Seul accès aux registres. Détient le titre ; le rendre détruit la fenêtre.
pub(crate) struct Fenetre {
    titre: Titre,
    demarrage: [u8; 16],
    vue: Region,
}

impl Fenetre {
    fn va(n: usize) -> u64 {
        memory::IO_BASE + ((SLOT + n) * 4096) as u64
    }

    /// Pour une prise, ferme d'abord BME et INTx. Pour une lecture, n'écrit
    /// rien : la garde refuse déjà tout accès mémoire à la carte. Émet le titre et projette
    /// les 32 pages, chacune relue : superviseur, non exécutable, non cachée,
    /// sans autre projection dans le noyau. Aucune lecture de registre.
    pub(crate) fn ouvrir() -> Resultat<Self> {
        if !garde_dma::intacte() || crate::smp::ONLINE.load(Ordering::Acquire) != 1 {
            return Err(Arret::Garde);
        }
        let demarrage = boot_id::current().ok_or(Arret::Configuration)?;
        let avant = cliche();
        log(format_args!("I219 trouvee {avant:x?}"));
        if USAGE == Usage::Prise && avant.ident == novaos_vtd_multi::titre_carte::IDENT {
            cfg16_ecrire(4, avant.commande & !4 | 1 << 10);
            if cfg16(4) & 0x404 != 0x400 {
                return Err(Arret::Configuration);
            }
        }
        let c = cliche();
        let base = u64::from(c.bars[0]);
        let voisins = occupes(Plage { debut: base, fin: base + OCTETS }, false)?;
        let titre = GUICHET.avec(|g| g.emettre(USAGE, demarrage, c, cliche(), voisins))?;
        for n in 0..PAGES {
            if let Err(e) = memory::projeter_page_titree(titre.page(n)?, Self::va(n)) {
                Self::retirer(&titre, n)?;
                return Err(Arret::Projection(e));
            }
        }
        // Tout refus tardif retire aussi les pages déjà projetées.
        let vue = match memory::fenetre_titree_seule(titre.base(), Self::va(0), PAGES)
            .and_then(|()| Region::map(titre.base(), SLOT, OCTETS as usize).map_err(|_| memory::Error::Verification))
        {
            Ok(v) => v,
            Err(e) => {
                Self::retirer(&titre, PAGES)?;
                return Err(Arret::Projection(e));
            }
        };
        let f = Self { titre, demarrage, vue };
        log(format_args!("I219 titre unique base={base:x} pages={PAGES} UC NX exclusif"));
        Ok(f)
    }

    fn retirer(titre: &Titre, n: usize) -> Resultat<()> {
        for m in 0..n {
            memory::retirer_page_titree(titre.page(m)?, Self::va(m)).map_err(Arret::Projection)?;
        }
        Ok(())
    }

    fn page(&self, o: usize) -> Resultat<()> {
        let n = self.titre.recouper(self.demarrage, &cliche(), o)?;
        if !garde_dma::intacte() {
            return Err(Arret::Garde);
        }
        if !memory::vue_io_exacte(self.titre.page(n)?, Self::va(n) as usize) {
            return Err(Arret::Projection(memory::Error::Verification));
        }
        Ok(())
    }

    /// Titre, fonction, page et garde sont recoupés à chaque accès.
    pub(crate) fn lire(&self, o: usize) -> Resultat<u32> {
        self.page(o)?;
        Ok(self.vue.r32(o))
    }
    pub(crate) fn ecrire(&self, o: usize, v: u32) -> Resultat<()> {
        if self.titre.usage() != Usage::Prise {
            return Err(Arret::Configuration);
        }
        self.page(o)?;
        fence(Ordering::SeqCst);
        self.vue.w32(o, v);
        Ok(())
    }

    /// Ferme la carte et retire les 32 pages. Le titre disparaît avec `self`.
    pub(crate) fn rendre(self) -> Resultat<()> {
        let ferme = match self.titre.usage() {
            Usage::Lecture => cfg16(4) == self.titre.commande(),
            Usage::Prise => {
                cfg16_ecrire(4, self.titre.commande() & !4 | 1 << 10);
                cfg16(4) & 0x404 == 0x400
            }
        };
        Self::retirer(&self.titre, PAGES)?;
        if !ferme {
            return Err(Arret::Configuration);
        }
        Ok(())
    }
}

/// Prise en cours. Le MSI d'origine est remis tel quel à la fermeture.
struct Session<'a> {
    fenetre: &'a Fenetre,
    voie: Option<garde_dma::Voie>,
    /// Position de la capacité, adresse basse, haute et donnée d'origine.
    msi: Option<(usize, u32, u32, u16)>,
    #[cfg(feature = "trame-i219")]
    acces: Option<garde_dma::Acces>,
    /// Retrait non prouvé ou accès refusé : la carte est perdue.
    #[cfg(feature = "trame-i219")]
    anomalie: bool,
    /// Le refus attendu, et lui seul, a été noté ; bus fermé et retrait prouvé.
    #[cfg(feature = "refus-i219")]
    bloque: bool,
    #[cfg(feature = "refus-i219")]
    trames: Option<u32>,
    #[cfg(feature = "reception-i219")]
    pages: Option<garde_dma::Reprises>,
    #[cfg(feature = "reception-i219")]
    bonne: bool,
}

impl<'a> Session<'a> {
    fn neuve(fenetre: &'a Fenetre) -> Self {
        Self { fenetre, voie: None, msi: None, #[cfg(feature = "trame-i219")] acces: None, #[cfg(feature = "trame-i219")] anomalie: false,
            #[cfg(feature = "refus-i219")] bloque: false, #[cfg(feature = "refus-i219")] trames: None,
            #[cfg(feature = "reception-i219")] pages: None, #[cfg(feature = "reception-i219")] bonne: false }
    }
    fn bme(&self, ouvert: bool) -> bool {
        let v = self.fenetre.titre.commande() & !4 | 1 << 10 | u16::from(ouvert) << 2;
        cfg16_ecrire(4, v);
        cfg16(4) == v
    }
}

fn msi_ecrire(p: usize, bas: u32, haut: u32, donnee: u16) -> bool {
    let large = cfg16(p + 2) & 128 != 0;
    let d = p + if large { 12 } else { 8 };
    pci_ports::port(RID, p + 4, 4, Some(bas));
    if large {
        pci_ports::port(RID, p + 8, 4, Some(haut));
    }
    cfg16_ecrire(d, donnee);
    cfg(RID, p + 4) == bas && (!large || cfg(RID, p + 8) == haut) && cfg16(d) == donnee
}

impl Carte for Session<'_> {
    fn lire(&mut self, o: usize) -> Result<u32, Faute> {
        self.fenetre.lire(o).map_err(|_| Faute::Acces)
    }
    fn ecrire(&mut self, o: usize, v: u32) -> Result<(), Faute> {
        self.fenetre.ecrire(o, v).map_err(|_| Faute::Acces)
    }
    fn attendre(&mut self, mut pret: impl FnMut(&mut Self) -> Result<bool, Faute>) -> Result<bool, Faute> {
        let mut r = Ok(false);
        let _ = wait(|| {
            r = pret(self);
            r != Ok(false)
        });
        r
    }
    fn interruption(&self) -> bool {
        AVEC_IRQ
    }
    fn veut_lien(&self) -> bool {
        AVEC_LIEN
    }
    fn lien(&mut self, l: Lien) {
        noter(match l.debit() {
            Some((d, plein)) => alloc::format!("LIEN ETABLI {d} Mb/s duplex {}", if plein { "integral" } else { "alterne" }),
            None => "LIEN ABSENT".into(),
        });
        noter(alloc::format!("PHY 0:{:04x} 1:{:04x} 4:{:04x} 5:{:04x} 9:{:04x} 10:{:04x} | STATUS {:08x} | carte et PHY {}",
            l.commande, l.etat, l.annonce, l.pair, l.annonce_giga, l.pair_giga, l.status,
            if l.coherent() { "d'accord" } else { "EN DESACCORD" }));
    }
    #[cfg(feature = "trame-i219")]
    fn veut_envoi(&self) -> bool {
        !RECEPTION
    }
    #[cfg(feature = "reception-i219")]
    fn veut_reception(&self) -> bool {
        true
    }
    #[cfg(feature = "reception-i219")]
    fn comptes(&mut self, n: [u32; 4]) {
        noter(alloc::format!("Pendant l'ecoute : trames vues {} | manquees {} | sommes fausses {} | envoyees {} (0 attendue)", n[2], n[1], n[0], n[3]));
    }
    /// Copie privée, faite après le retrait. Seuls des champs fixes sont
    /// affichés, en hexadécimal : jamais le texte venu du câble.
    #[cfg(feature = "reception-i219")]
    fn recue(&mut self, carte: [u8; 6]) -> bool {
        #[cfg(not(feature = "ecriture-i219"))]
        use novaos_vtd_multi::trame_recue::juger;
        let Some(p) = self.pages.take() else {
            noter("Tampon non lu : retrait non prouve".into());
            return false;
        };
        let (etat, tampon) = p.copier();
        #[cfg(feature = "ecriture-i219")]
        {
            let n = tampon.iter().filter(|o| **o != novaos_vtd_multi::trame_recue::MOTIF).count();
            noter(alloc::format!("Tampon interdit : {n} octet(s) change(s), 0 attendu"));
            self.bloque &= n == 0;
            let _ = (etat, carte);
            false
        }
        #[cfg(not(feature = "ecriture-i219"))]
        {
        let r = juger(etat, &tampon, carte);
        noter(match &r {
            Ok(t) => alloc::format!("TRAME DU MAC RECUE : {} octets, numero {}, expediteur {:02x?}, octets en plus {}", t.longueur, t.numero, t.source, t.surplus),
            Err(d) => alloc::format!("PAS LA TRAME ATTENDUE : {d:?} | descripteur {etat:016x} | debut {:02x?}", &tampon[..14]),
        });
        self.bonne = r.is_ok();
        self.bonne
        }
    }
    #[cfg(feature = "trame-i219")]
    fn accorder(&mut self, source: [u8; 6]) -> Result<u64, Faute> {
        if self.acces.is_some() || cfg16(4) & 4 != 0 {
            return Err(Faute::Memoire);
        }
        // L'attente du lien est finie : l'échange a tout le délai de garde.
        #[cfg(feature = "reception-i219")]
        crate::smp_stage!(Bsp);
        #[cfg(feature = "reception-i219")]
        noter(alloc::format!("Avant l'ecoute : RXDCTL {:08x} RDTR {:08x} RFCTL {:08x} MRQC {:08x} RAH0 {:08x} file {:04x}",
            self.lire(0x2828)?, self.lire(0x2820)?, self.lire(0x5008)?, self.lire(0x5818)?, self.lire(0x5404)?, cfg16(0xe4)));
        // Autres adresses que la carte accepterait : la trame attendue pourrait
        // ne pas être la première. Lecture seule, elles restent au firmware.
        #[cfg(feature = "reception-i219")]
        {
            let mut autres = alloc::string::String::new();
            for i in 1..19 {
                let (b, h) = (self.lire(0x5400 + 8 * i)?, self.lire(0x5404 + 8 * i)?);
                if h >> 31 != 0 {
                    autres += &alloc::format!(" {i}:{h:08x}{b:08x}");
                }
            }
            noter(alloc::format!("GCR {:08x} | autres adresses acceptees :{}", self.lire(0x5b00)?, if autres.is_empty() { " aucune" } else { &autres }));
        }
        // Lectures seules, pour comprendre un envoi manqué : TARC0, FEXTNVM4 et
        // l'état de file que la carte publie en configuration.
        // Files que le firmware devait vider avant tout usage : on n'y touche pas.
        #[cfg(feature = "reception-i219")]
        if cfg16(0xe4) & 1 << 8 != 0 {
            return Err(Faute::Agitee);
        }
        #[cfg(not(feature = "reception-i219"))]
        noter(alloc::format!("Avant l'envoi : TARC0 {:08x} NVM4 {:08x} file {:04x}",
            self.lire(0x3840)?, self.lire(0x24)?, cfg16(0xe4)));
        let base = self.fenetre.titre.base();
        let bar = Plage { debut: base, fin: base + OCTETS };
        let mut v = occupes(bar, true).map_err(|_| Faute::Memoire)?;
        v.push(bar);
        let a = garde_dma::accorder(RID, (!RECEPTION).then(|| trame(source)).as_ref(), &v).map_err(|e| {
            noter(alloc::format!("Memoire refusee a la carte : {e:?}"));
            Faute::Memoire
        })?;
        noter(if cfg!(feature = "refus-i219") {
            alloc::format!("Memoire ouverte : 1 page, vue a {:x} | trame INTERDITE a {:x}", a.anneau, a.tampon)
        } else {
            alloc::format!("Memoire ouverte : 2 pages, vues a {:x} | rien d'autre", a.anneau)
        });
        let anneau = a.anneau;
        self.acces = Some(a);
        Ok(anneau)
    }
    #[cfg(feature = "trame-i219")]
    fn ouvrir_bus(&mut self) -> Result<(), Faute> {
        if self.acces.is_some() && self.bme(true) { Ok(()) } else { Err(Faute::Memoire) }
    }
    #[cfg(feature = "refus-i219")]
    fn veut_refus(&self) -> bool {
        true
    }
    #[cfg(any(feature = "refus-i219", feature = "reception-i219"))]
    fn refuse(&mut self) -> bool {
        self.acces.as_ref().is_some_and(|a| a.refus().0.is_some())
    }
    #[cfg(feature = "trame-i219")]
    fn traitee(&mut self) -> bool {
        self.acces.as_ref().is_some_and(|a| a.traitee())
    }
    #[cfg(feature = "trame-i219")]
    fn retirer(&mut self) -> Result<(), Faute> {
        let Some(a) = self.acces.take() else {
            return if self.anomalie { Err(Faute::Memoire) } else { Ok(()) };
        };
        let ferme = self.bme(false);
        let faite = a.traitee();
        #[cfg(feature = "refus-i219")]
        let exact = {
            let (x, total) = a.refus();
            let exact = x.is_some_and(|x| x.lecture != RECEPTION && x.adresse == a.tampon && x.cause == if RECEPTION { 5 } else { 6 });
            noter(match x {
                Some(x) if exact => alloc::format!(
                    "ACCES INTERDIT BLOQUE : {} a {:x} refusee par VT-d, cause {:02x}",
                    if x.lecture { "lecture" } else { "ecriture" }, x.adresse, x.cause),
                Some(x) => alloc::format!("REFUS INATTENDU : {} a {:x}, cause {:02x}",
                    if x.lecture { "lecture" } else { "ecriture" }, x.adresse, x.cause),
                None => "AUCUN REFUS NOTE pour la carte : protection non prouvee".into(),
            });
            if total > 1 {
                noter(alloc::format!("REFUS INATTENDUS : {total} notes pour la carte, 1 attendu"));
            }
            exact && total == 1
        };
        #[cfg(all(feature = "reception-i219", not(feature = "refus-i219")))]
        if let (Some(x), n) = a.refus() {
            noter(alloc::format!("REFUS VT-d : {} a {:x}, cause {:02x}, {n} note(s)",
                if x.lecture { "lecture" } else { "ecriture" }, x.adresse, x.cause));
        }
        #[cfg(feature = "ecriture-i219")]
        let _deborde = a.debordee();
        let (r, _pages) = garde_dma::retirer(a);
        #[cfg(feature = "reception-i219")]
        {
            self.pages = _pages;
        }
        noter(alloc::format!("Memoire refermee : {} | bus coupe {ferme} | descripteur {}",
            match &r { Ok(()) => "aucun refus VT-d".into(), Err(garde_dma::Refus::Acces) if cfg!(feature = "refus-i219") => "refus note".into(), Err(e) => alloc::format!("ANOMALIE {e:?}") },
            if faite { "traite" } else { "NON TRAITE" }));
        #[cfg(feature = "refus-i219")]
        {
            self.bloque = exact && ferme && r == Err(garde_dma::Refus::Acces);
        }
        #[cfg(feature = "ecriture-i219")]
        if _deborde {
            noter("Autres refus de VT-d non notes : place unique".into());
        }
        // La carte dit elle-même si une file reste à vider.
        #[cfg(feature = "reception-i219")]
        let reste = {
            let v = cfg16(0xe4);
            noter(alloc::format!("File apres l'ecoute : {v:04x}"));
            v & 1 << 8 != 0
        };
        #[cfg(not(feature = "reception-i219"))]
        let reste = false;
        self.anomalie = !ferme || reste || r.is_err();
        if self.anomalie { Err(Faute::Memoire) } else { Ok(()) }
    }
    #[cfg(feature = "trame-i219")]
    fn envoyee(&mut self, n: u32) {
        #[cfg(feature = "refus-i219")]
        {
            self.trames = Some(n);
        }
        noter(alloc::format!("TRAMES ENVOYEES {n} ({} attendue)", u8::from(!cfg!(feature = "refus-i219"))));
    }
    #[cfg(feature = "trame-i219")]
    fn ecart(&mut self, o: usize, voulu: u32, lu: u32) {
        noter(alloc::format!("Registre {o:04x} : ecrit {voulu:08x}, relu {lu:08x}"));
    }
    fn etape(&mut self, _nom: &'static str) {
        #[cfg(all(feature = "prise-i219", feature = "live-video-6a"))]
        crate::live_video::etape_dma(alloc::format!("I219 : {_nom}").as_bytes(), 0);
    }
    fn ouvrir_irq(&mut self) -> Result<(), Faute> {
        if !AVEC_IRQ {
            return Err(Faute::Interruption);
        }
        let p = capacite(5).ok_or(Faute::Interruption)?;
        let controle = cfg16(p + 2);
        if self.voie.is_some() || controle & 1 != 0 || !crate::arch::vecteur_local_vide(VECTEUR) {
            return Err(Faute::Interruption);
        }
        let large = controle & 128 != 0;
        self.msi = Some((
            p, cfg(RID, p + 4), if large { cfg(RID, p + 8) } else { 0 },
            cfg16(p + if large { 12 } else { 8 }),
        ));
        RECUES.store(0, Ordering::Release);
        let (voie, m) = garde_dma::ouvrir_voie(RID, VECTEUR, crate::smp::hardware(0) as u32)
            .map_err(|_| Faute::Interruption)?;
        self.voie = Some(voie);
        // Un seul message, puis MSI actif, puis bus mastering en dernier.
        if !msi_ecrire(p, m.adresse, 0, m.donnee) {
            return Err(Faute::Interruption);
        }
        cfg16_ecrire(p + 2, controle & !0x70 | 1);
        if cfg16(p + 2) & 0x71 != 1 || !self.bme(true) {
            return Err(Faute::Interruption);
        }
        log(format_args!("I219 MSI ouvert adresse={:x} vecteur={VECTEUR:x} INTx=masque", m.adresse));
        Ok(())
    }
    fn fermer_irq(&mut self) -> Result<(), Faute> {
        let mut ok = self.bme(false);
        if let Some((p, bas, haut, donnee)) = self.msi.take() {
            cfg16_ecrire(p + 2, cfg16(p + 2) & !0x71);
            ok &= cfg16(p + 2) & 1 == 0 && msi_ecrire(p, bas, haut, donnee);
        }
        if let Some(v) = self.voie.take() {
            ok &= garde_dma::fermer_voie(v).is_ok();
        }
        // Un message déjà accepté par le processeur est servi avant le compte.
        ok &= wait(|| crate::arch::vecteur_local_vide(VECTEUR)).is_ok();
        if ok { Ok(()) } else { Err(Faute::Interruption) }
    }
    fn recues(&mut self) -> u32 {
        RECUES.load(Ordering::Acquire)
    }
}

/// Empreinte de la configuration des autres fonctions, pour prouver que
/// l'admission n'en a modifié aucune. Les bits d'état matériel sont exclus.
fn voisins() -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    fonctions(|rid| {
        if rid == RID {
            return;
        }
        for o in [0usize, 4, 8, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c, 0x3c] {
            let mut v = cfg(rid, o);
            if o == 4 {
                v &= 0xffff;
            }
            if o == 0x1c && cfg(rid, 0xc) >> 16 & 0x7f == 1 {
                v &= 0xffff;
            }
            h = (h ^ u64::from(v) ^ u64::from(rid) << 32).wrapping_mul(0x100_0000_01b3);
        }
    });
    h
}

/// Fonctions qui partagent l'appareil de la carte : seules cibles possibles
/// d'un accès direct avant VT-d. Sans capacité PCIe, aucune ne peut déclarer
/// ACS. Lectures seulement.
#[cfg(feature = "lien-i219")]
fn noter_pairs() {
    let mut l = alloc::string::String::from("Appareil 1f, CMD et PCIe :");
    for f in 0..8u16 {
        let rid = RID & !7 | f;
        if cfg(rid, 0) as u16 != 0xffff {
            let pcie = match capacite_de(rid, 0x10) { Some(_) => "oui", None => "non" };
            l += &alloc::format!(" .{f} {:04x} {pcie}", cfg(rid, 4) as u16);
        }
    }
    noter(l);
}

/// Lignes du relevé, gardées pour l'écran final.
static RELEVE: garde_dma::Reserve<alloc::vec::Vec<alloc::string::String>> =
    garde_dma::Reserve::new(alloc::vec::Vec::new());
fn noter(l: alloc::string::String) {
    log(format_args!("{l}"));
    RELEVE.avec(|v| v.push(l));
}
#[cfg(feature = "live-admission-a8")]
pub(crate) fn releve(mut ligne: impl FnMut(&str)) {
    let v = RELEVE.avec(core::mem::take);
    v.iter().for_each(|l| ligne(l));
    #[cfg(feature = "releve-i219")]
    garde_dma::releve(&mut ligne);
    ligne(if garde_dma::intacte() { "Garde DMA toujours en vigueur" } else { "GARDE DMA PERDUE" });
}

/// Deux lectures complètes, sans aucune écriture sur la carte.
fn relever() -> Resultat<Result<(), Faute>> {
    let f = Fenetre::ouvrir()?;
    let lectures = {
        let mut s = Session::neuve(&f);
        (Etat::lire(&mut s), Etat::lire(&mut s))
    };
    f.rendre()?;
    Ok(noter_etat(lectures))
}

fn noter_etat(lectures: (Result<Etat, Faute>, Result<Etat, Faute>)) -> Result<(), Faute> {
    let e = match lectures {
        (Ok(a), Ok(b)) => {
            if a != b {
                noter(alloc::format!("I219 lectures differentes, seconde : {b:x?}"));
            }
            a
        }
        (Err(f), _) | (_, Err(f)) => return Err(f),
    };
    noter(alloc::format!("I219 CTRL {:08x} STATUS {:08x} RCTL {:08x} TCTL {:08x} IMS {:08x}", e.ctrl, e.status, e.rctl, e.tctl, e.ims));
    noter(alloc::format!("I219 FWSM {:08x} MANC {:08x} EXTCNF {:08x} 5F04 {:08x} | maitre {}", e.fwsm, e.manc, e.ext, e.debug, e.maitre()));
    e.juger()
}

fn admettre() -> Resultat<Issue> {
    let f = Fenetre::ouvrir()?;
    // Usage unique : une seconde demande échoue pendant la détention.
    let seconde = Fenetre::ouvrir();
    let issue = if matches!(seconde, Err(Arret::Titre(Refus::Consomme))) {
        let mut s = Session::neuve(&f);
        let avant = Etat::lire(&mut s);
        let issue = cycle(&mut s);
        // Avant et après sur l'écran : la restitution doit se voir.
        #[cfg(feature = "releve-i219")]
        {
            let _ = noter_etat((avant, Etat::lire(&mut s)));
        }
        #[cfg(not(feature = "releve-i219"))]
        let _ = avant;
        #[cfg(feature = "refus-i219")]
        {
            // La protection est jugée sur VT-d, le bus et le retrait, jamais sur
            // la bonne volonté de la carte. Elle peut attendre pour toujours la
            // fin de la lecture refusée : signalé à part, elle reste perdue.
            let attente = issue == Issue::Perdue(Faute::Vidange, Faute::Vidange);
            let attendue = attente || issue == Issue::Perdue(Faute::Memoire, Faute::Memoire)
                || RECEPTION && matches!(issue, Issue::Perdue(..));
            noter(match s.trames {
                _ if RECEPTION && attendue && s.bloque => "ESSAI REUSSI : ecriture interdite bloquee".into(),
                Some(0) if attendue && s.bloque => "ESSAI REUSSI : acces interdit bloque, aucune trame partie".into(),
                Some(n) if attendue && s.bloque =>
                    alloc::format!("ACCES BLOQUE, mais {n} trame(s) parties : contenu a verifier sur le Mac"),
                _ => "ESSAI NON CONCLUANT : ne pas relancer".into(),
            });
            if attente {
                noter(alloc::format!("Carte : attend toujours {} refusee, arret complet obligatoire", if RECEPTION { "l'ecriture" } else { "la lecture" }));
            }
        }
        #[cfg(all(feature = "reception-i219", not(feature = "refus-i219")))]
        noter(match issue {
            Issue::Rendue { .. } if s.bonne => "ESSAI REUSSI : trame du Mac recue, carte rendue",
            _ if s.bonne => "TRAME RECUE, mais un controle a echoue : ne pas relancer",
            _ => "ESSAI NON CONCLUANT : ne pas relancer",
        }.into());
        issue
    } else {
        Issue::Refusee(Faute::Acces)
    };
    // Rendue ou perdue, la carte n'a plus ni bus mastering ni fenêtre.
    f.rendre()?;
    Ok(issue)
}

/// Aucune erreur n'arrête le démarrage : la carte reste simplement fermée.
/// Seule la perte d'une garde l'arrête.
pub(crate) fn demarrer() {
    let avant = voisins();
    noter(alloc::format!("Garde DMA {} | interruptions forgees {}",
        if garde_dma::intacte() { "active" } else { "PERDUE" },
        if garde_dma::interruptions_fermees() { "refusees" } else { "NON FILTREES" }));
    #[cfg(all(feature = "prise-i219", feature = "live-video-6a"))]
    crate::live_video::etape_dma(b"I219 : prise dans 3 s", 3);
    // Les attentes de l'envoi ont tout le délai de garde pour elles.
    #[cfg(feature = "trame-i219")]
    crate::smp_stage!(Bsp);
    if USAGE == Usage::Lecture {
        let c = cliche();
        noter(alloc::format!("I219 {:08x} rev {:02x} CMD {:04x} BAR0 {:08x} PMCSR {:04x?} MSI {:04x?}",
            c.ident, c.classe_revision as u8, c.commande, c.bars[0], c.pmcsr, c.msi));
        let r = relever();
        let intacts = voisins() == avant;
        noter(match r {
            Ok(Ok(())) => "I219 lue, non prise | prise possible".into(),
            Ok(Err(f)) => alloc::format!("I219 lue, non prise | la prise serait refusee : {f:?}"),
            Err(a) => alloc::format!("I219 non lue : {a:x?}"),
        });
        noter(alloc::format!("Voisins inchanges {intacts} | fenetre fermee {}",
            (0..PAGES).all(|n| !memory::projetee(Fenetre::va(n)))));
        assert!(garde_dma::intacte(), "garde DMA ou IRQ perdue pendant le relevé");
        return;
    }
    #[cfg(feature = "lien-i219")]
    noter_pairs();
    let r = if garde_dma::interruptions_fermees() { admettre() } else { Err(Arret::Garde) };
    let intacts = voisins() == avant;
    let fermee = (0..PAGES).all(|n| !memory::projetee(Fenetre::va(n)));
    let garde = garde_dma::intacte();
    #[cfg(feature = "releve-i219")]
    {
        noter(match &r {
            Ok(Issue::Rendue { phy }) => alloc::format!("I219 PRISE PUIS RENDUE | PHY {phy:08x}"),
            Ok(Issue::Refusee(f)) => alloc::format!("I219 PRISE REFUSEE, carte rendue intacte : {f:?}"),
            Ok(Issue::Perdue(f, g)) if cfg!(any(feature = "refus-i219", feature = "reception-i219")) => alloc::format!("I219 FERMEE : {f:?} puis {g:?} | ETEINDRE COMPLETEMENT le PC, puis retirer la cle"),
            Ok(Issue::Perdue(f, g)) => alloc::format!("I219 PERDUE, fermee jusqu'au redemarrage : {f:?} puis {g:?}"),
            Err(a) => alloc::format!("I219 non prise : {a:x?}"),
        });
        if AVEC_IRQ {
            noter(alloc::format!("Interruptions recues {} (1 attendue)", RECUES.load(Ordering::Acquire)));
        }
        noter(alloc::format!("Commande PCI finale {:04x} | bus mastering {} | voisins inchanges {intacts} | fenetre fermee {fermee}",
            cfg16(4), if cfg16(4) & 4 == 0 { "coupe" } else { "ACTIF" }));
    }
    log(format_args!("I219 admission {r:x?} voisins_intacts={intacts} fenetre_fermee={fermee} garde={garde}"));
    assert!(garde, "garde DMA ou IRQ perdue pendant l'admission");
}
