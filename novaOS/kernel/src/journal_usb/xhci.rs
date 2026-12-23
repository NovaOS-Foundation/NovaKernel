// SPDX-License-Identifier: MIT
//! Pilote xHCI natif minimal pour le seul support de démarrage.
//!
//! Le noyau prend le contrôleur au firmware (USBLEGSUP), le réinitialise et
//! construit ses propres structures : DCBAA, anneau de commandes, anneau
//! d'événements, contextes et anneaux de transfert. Il fonctionne en
//! scrutation, sans interruption. Seul l'appareil branché sur le port racine
//! désigné par le chargeur est énuméré. Les hubs ne sont pas pris en charge.
//!
//! Aucune adresse n'est fournie par un appelant : les pages DMA viennent de la
//! plate-forme, qui ne les reprend qu'une fois le domaine DMA fermé.

extern crate alloc;
pub type Resultat<T> = Result<T, &'static str>;

/// Accès du contrôleur à une page, vu de son côté.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Droits {
    Lecture,
    Ecriture,
    Deux,
}

/// Accès matériel. Le noyau fournit une implémentation, les tests une autre.
pub trait Plateforme {
    /// Page de 4 Kio remise à zéro, alignée, cohérente avec le DMA.
    /// Retourne l'adresse physique et l'adresse virtuelle.
    /// L'adresse rendue est celle que voit le contrôleur, limitée à `droits`.
    fn page_dma(&mut self, droits: Droits) -> Resultat<(u64, *mut u8)>;
    /// Ouvre l'accès du contrôleur à ces pages. Appelé une fois, après sa
    /// réinitialisation : aucune ancienne structure ne peut plus être suivie.
    fn ouvrir_dma(&mut self) -> Resultat<()>;
    /// Vrai si aucun accès du contrôleur n'a été refusé. Vérifié avant de
    /// croire un événement ou un octet reçu.
    fn dma_sain(&self) -> bool;
    fn lire32(&self, decalage: usize) -> u32;
    fn ecrire32(&mut self, decalage: usize, valeur: u32);
    /// Millisecondes écoulées depuis un instant arbitraire, monotone.
    fn ms(&self) -> u64;
    fn pause(&self);
}

const TRB_PAR_ANNEAU: usize = 256;

// Types de TRB.
const T_NORMAL: u32 = 1;
const T_SETUP: u32 = 2;
const T_DATA: u32 = 3;
const T_STATUS: u32 = 4;
const T_LINK: u32 = 6;
const T_ENABLE_SLOT: u32 = 9;
const T_ADDRESS: u32 = 11;
const T_CONFIGURE: u32 = 12;
const T_EVALUATE: u32 = 13;
const T_RESET_EP: u32 = 14;
const T_STOP_EP: u32 = 15;
const T_SET_DEQUEUE: u32 = 16;
const E_TRANSFERT: u32 = 32;
const E_COMMANDE: u32 = 33;

// Codes de complétion.
pub const CC_SUCCES: u32 = 1;
pub const CC_COURT: u32 = 13;
pub const CC_STALL: u32 = 6;

// Bits de PORTSC.
const P_CCS: u32 = 1 << 0;
const P_PED: u32 = 1 << 1;
const P_PR: u32 = 1 << 4;
const P_PP: u32 = 1 << 9;
const P_CSC: u32 = 1 << 17;
const P_PEC: u32 = 1 << 18;
const P_WRC: u32 = 1 << 19;
const P_OCC: u32 = 1 << 20;
const P_PRC: u32 = 1 << 21;
const P_PLC: u32 = 1 << 22;
const P_CEC: u32 = 1 << 23;
const P_WPR: u32 = 1 << 31;
const P_CHANGEMENTS: u32 = P_CSC | P_PEC | P_WRC | P_OCC | P_PRC | P_PLC | P_CEC;
// Bits conservés pour une écriture neutre (lecture seule ou lecture/écriture
// persistante). Les bits RW1C et PED ne sont jamais réécrits par accident.
const P_RO: u32 = (1 << 0) | (1 << 3) | (0xf << 10) | (1 << 30);
const P_RWS: u32 = (0xf << 5) | (1 << 9) | (0x3 << 14) | (0x7 << 25);

fn neutre(portsc: u32) -> u32 {
    portsc & (P_RO | P_RWS)
}

#[derive(Clone, Copy)]
struct Page {
    phys: u64,
    virt: *mut u8,
}

impl Page {
    fn mot(&self, i: usize) -> *mut u32 {
        assert!(i < 1024);
        // Sûreté : page de 4 Kio possédée par le pilote.
        unsafe { self.virt.cast::<u32>().add(i) }
    }
    fn lire(&self, i: usize) -> u32 {
        unsafe { core::ptr::read_volatile(self.mot(i)) }
    }
    fn ecrire(&self, i: usize, v: u32) {
        unsafe { core::ptr::write_volatile(self.mot(i), v) }
    }
    fn ecrire64(&self, i: usize, v: u64) {
        self.ecrire(i, v as u32);
        self.ecrire(i + 1, (v >> 32) as u32);
    }
    fn effacer(&self) {
        for i in 0..1024 {
            self.ecrire(i, 0);
        }
    }
    pub fn octets(&self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.virt, 4096) }
    }
}

fn barriere() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Anneau producteur (commandes ou transferts) d'un seul segment fermé par un Link TRB.
struct Anneau {
    page: Page,
    index: usize,
    cycle: u32,
}

impl Anneau {
    fn nouveau(page: Page) -> Self {
        page.effacer();
        Self { page, index: 0, cycle: 1 }
    }
    fn dequeue(&self) -> u64 {
        self.page.phys + (self.index * 16) as u64 | u64::from(self.cycle)
    }
    /// Publie un TRB et retourne son adresse physique.
    fn pousser(&mut self, trb: [u32; 4]) -> u64 {
        let i = self.index;
        let base = i * 4;
        self.page.ecrire(base, trb[0]);
        self.page.ecrire(base + 1, trb[1]);
        self.page.ecrire(base + 2, trb[2]);
        barriere();
        self.page.ecrire(base + 3, (trb[3] & !1) | self.cycle);
        barriere();
        let adresse = self.page.phys + (i * 16) as u64;
        self.index += 1;
        if self.index == TRB_PAR_ANNEAU - 1 {
            let l = (TRB_PAR_ANNEAU - 1) * 4;
            self.page.ecrire(l, self.page.phys as u32);
            self.page.ecrire(l + 1, (self.page.phys >> 32) as u32);
            self.page.ecrire(l + 2, 0);
            barriere();
            // Toggle Cycle : le consommateur inverse son état au passage.
            self.page.ecrire(l + 3, (T_LINK << 10) | (1 << 1) | self.cycle);
            barriere();
            self.index = 0;
            self.cycle ^= 1;
        }
        adresse
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Evenement {
    pub trb: u64,
    pub code: u32,
    pub reste: u32,
    pub slot: u8,
    pub genre: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vitesse {
    Pleine,
    Basse,
    Haute,
    Super,
    SuperPlus,
}

impl Vitesse {
    fn depuis(code: u32) -> Option<Self> {
        Some(match code {
            1 => Self::Pleine,
            2 => Self::Basse,
            3 => Self::Haute,
            4 => Self::Super,
            5 => Self::SuperPlus,
            _ => return None,
        })
    }
    fn mps0(self) -> u32 {
        match self {
            Self::Basse | Self::Pleine => 8,
            Self::Haute => 64,
            Self::Super | Self::SuperPlus => 512,
        }
    }
    pub fn nom(self) -> &'static str {
        match self {
            Self::Pleine => "USB 1.1 pleine vitesse",
            Self::Basse => "USB 1.1 basse vitesse",
            Self::Haute => "USB 2.0",
            Self::Super => "USB 3 SuperSpeed",
            Self::SuperPlus => "USB 3 SuperSpeed+",
        }
    }
}

/// Description du point de terminaison bulk retenu dans la configuration.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bulk {
    pub adresse: u8,
    pub mps: u16,
    pub rafale: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct Interface {
    pub configuration: u8,
    pub numero: u8,
    pub alternatif: u8,
    pub sortie: Bulk,
    pub entree: Bulk,
}

/// Cherche une interface Mass Storage SCSI transparente Bulk-Only (08/06/50).
pub fn analyser_configuration(d: &[u8]) -> Resultat<Interface> {
    if d.len() < 9 || d[1] != 2 {
        return Err("descripteur de configuration invalide");
    }
    let configuration = d[5];
    let mut i = 0;
    let mut courante: Option<Interface> = None;
    let mut dernier_bulk: Option<bool> = None;
    while i + 2 <= d.len() {
        let n = usize::from(d[i]);
        if n < 2 || i + n > d.len() {
            break;
        }
        let x = &d[i..i + n];
        match x[1] {
            4 if n >= 9 => {
                if let Some(c) = courante.filter(|c| c.sortie.adresse != 0 && c.entree.adresse != 0) {
                    return Ok(c);
                }
                courante = (x[5] == 8 && x[6] == 6 && x[7] == 0x50).then_some(Interface {
                    configuration,
                    numero: x[2],
                    alternatif: x[3],
                    sortie: Bulk::default(),
                    entree: Bulk::default(),
                });
                dernier_bulk = None;
            }
            5 if n >= 7 => {
                if let Some(c) = courante.as_mut() {
                    if x[3] & 3 == 2 {
                        let b = Bulk {
                            adresse: x[2],
                            mps: u16::from_le_bytes([x[4], x[5]]) & 0x7ff,
                            rafale: 0,
                        };
                        if x[2] & 0x80 != 0 {
                            if c.entree.adresse == 0 {
                                c.entree = b;
                                dernier_bulk = Some(true);
                            }
                        } else if c.sortie.adresse == 0 {
                            c.sortie = b;
                            dernier_bulk = Some(false);
                        }
                    } else {
                        dernier_bulk = None;
                    }
                }
            }
            // Compagnon SuperSpeed du dernier endpoint bulk.
            0x30 if n >= 6 => {
                if let (Some(c), Some(entree)) = (courante.as_mut(), dernier_bulk) {
                    if entree {
                        c.entree.rafale = x[2];
                    } else {
                        c.sortie.rafale = x[2];
                    }
                }
                dernier_bulk = None;
            }
            _ => {}
        }
        i += n;
    }
    courante
        .filter(|c| c.sortie.adresse != 0 && c.entree.adresse != 0)
        .ok_or("aucune interface stockage de masse Bulk-Only")
}

pub struct Xhci<P: Plateforme> {
    pub p: P,
    op: usize,
    rt: usize,
    db: usize,
    ports: u8,
    ctx: usize,
    dcbaa: Page,
    commandes: Anneau,
    evenements: Page,
    ev_index: usize,
    ev_cycle: u32,
    // Slot unique.
    slot: u8,
    entree_ctx: Page,
    sortie_ctx: Page,
    ep0: Option<Anneau>,
    bulk_sortie: Option<(u8, Anneau)>,
    bulk_entree: Option<(u8, Anneau)>,
    /// Octets reçus puis octets envoyés : jamais la même page.
    recu: Page,
    envoi: Page,
    pub vitesse: Option<Vitesse>,
    pub port: u8,
    pub mps0: u32,
    /// Octets non reçus de la dernière phase de données.
    manque: u32,
    pub version: u16,
    pub scratchpads: u32,
    pub prise_bios: &'static str,
}

impl<P: Plateforme> Xhci<P> {
    fn page(p: &mut P, droits: Droits) -> Resultat<Page> {
        let (phys, virt) = p.page_dma(droits)?;
        if phys & 0xfff != 0 || virt.is_null() {
            return Err("page DMA non alignee");
        }
        let page = Page { phys, virt };
        page.effacer();
        Ok(page)
    }

    fn attendre(&self, delai_ms: u64, mut fini: impl FnMut(&Self) -> bool) -> bool {
        let debut = self.p.ms();
        loop {
            if fini(self) {
                return true;
            }
            if self.p.ms().wrapping_sub(debut) > delai_ms {
                return fini(self);
            }
            self.p.pause();
        }
    }

    fn op_lire(&self, o: usize) -> u32 {
        self.p.lire32(self.op + o)
    }
    fn op_ecrire(&mut self, o: usize, v: u32) {
        self.p.ecrire32(self.op + o, v)
    }
    fn op_ecrire64(&mut self, o: usize, v: u64) {
        self.p.ecrire32(self.op + o, v as u32);
        self.p.ecrire32(self.op + o + 4, (v >> 32) as u32);
    }
    fn ir_ecrire64(&mut self, o: usize, v: u64) {
        self.p.ecrire32(self.rt + 0x20 + o, v as u32);
        self.p.ecrire32(self.rt + 0x20 + o + 4, (v >> 32) as u32);
    }
    pub fn portsc(&self, port: u8) -> u32 {
        self.op_lire(0x400 + 0x10 * (usize::from(port) - 1))
    }
    fn ecrire_portsc(&mut self, port: u8, v: u32) {
        self.op_ecrire(0x400 + 0x10 * (usize::from(port) - 1), v)
    }
    /// Parcourt les capacités étendues. `visiter` reçoit le décalage et le premier mot.
    fn capacites(p: &P, xecp: usize, mut visiter: impl FnMut(&P, usize, u32) -> bool) {
        let mut o = xecp;
        for _ in 0..256 {
            if o == 0 {
                return;
            }
            let v = p.lire32(o);
            if v == u32::MAX || !visiter(p, o, v) {
                return;
            }
            let suivant = ((v >> 8) & 0xff) as usize * 4;
            if suivant == 0 {
                return;
            }
            o += suivant;
        }
    }

    /// Indique si le port appartient à une capacité de protocole USB 3.
    pub fn port_usb3(&self, xecp: usize, port: u8) -> Option<bool> {
        let mut r = None;
        Self::capacites(&self.p, xecp, |p, o, v| {
            if v & 0xff == 2 {
                let majeur = v >> 24;
                let w2 = p.lire32(o + 8);
                let premier = (w2 & 0xff) as u8;
                let nombre = ((w2 >> 8) & 0xff) as u8;
                if premier != 0 && port >= premier && u16::from(port) < u16::from(premier) + u16::from(nombre) {
                    r = Some(majeur >= 3);
                    return false;
                }
            }
            true
        });
        r
    }

    /// Prend le contrôleur au firmware, le réinitialise et le démarre sans interruption.
    pub fn demarrer(mut p: P) -> Resultat<Self> {
        let cap0 = p.lire32(0);
        if cap0 == u32::MAX {
            return Err("registres xHCI illisibles");
        }
        let caplength = (cap0 & 0xff) as usize;
        let version = (cap0 >> 16) as u16;
        let hcs1 = p.lire32(4);
        let hcs2 = p.lire32(8);
        let hcc1 = p.lire32(0x10);
        let db = (p.lire32(0x14) & !3) as usize;
        let rt = (p.lire32(0x18) & !0x1f) as usize;
        if caplength < 0x20 || caplength % 4 != 0 || db == 0 || rt == 0 {
            return Err("geometrie xHCI incoherente");
        }
        let ports = (hcs1 >> 24) as u8;
        let slots = (hcs1 & 0xff) as u8;
        if ports == 0 || slots == 0 {
            return Err("xHCI sans port ou sans slot");
        }
        // Les adresses accordées par VT-d sont hors de toute mémoire, donc au-delà de 4 Gio.
        if hcc1 & 1 == 0 {
            return Err("controleur USB limite a 32 bits non pris en charge");
        }
        let ctx = if hcc1 & 4 != 0 { 64 } else { 32 };
        let xecp = ((hcc1 >> 16) as usize) * 4;
        let scratchpads = ((hcs2 >> 27) & 0x1f) | (((hcs2 >> 21) & 0x1f) << 5);

        // 1. Transfert de propriété BIOS -> OS (capacité 1, USB Legacy Support).
        let mut legacy = None;
        Self::capacites(&p, xecp, |_, o, v| {
            if v & 0xff == 1 {
                legacy = Some(o);
                return false;
            }
            true
        });
        let mut prise_bios = "sans capacite legacy";
        if let Some(o) = legacy {
            let v = p.lire32(o);
            if v & (1 << 16) != 0 || v & (1 << 24) == 0 {
                p.ecrire32(o, v | (1 << 24));
                let debut = p.ms();
                loop {
                    let v = p.lire32(o);
                    if v & (1 << 16) == 0 && v & (1 << 24) != 0 {
                        prise_bios = "propriete OS obtenue";
                        break;
                    }
                    if p.ms().wrapping_sub(debut) > 1000 {
                        // Le firmware n'a pas répondu. Forcer comme Linux et le noter.
                        p.ecrire32(o, (v & !(1 << 16)) | (1 << 24));
                        prise_bios = "BIOS muet | propriete forcee";
                        break;
                    }
                    p.pause();
                }
            } else {
                prise_bios = "deja propriete OS";
            }
            // Désactiver les SMI USB et acquitter les événements en attente.
            let ctl = p.lire32(o + 4);
            p.ecrire32(o + 4, (ctl & !0x0000_e011) | 0xe000_0000);
        }

        // 2. Arrêt puis réinitialisation.
        let op = caplength;
        let cmd = p.lire32(op);
        if cmd & 1 != 0 {
            p.ecrire32(op, cmd & !1);
        }
        let debut = p.ms();
        while p.lire32(op + 4) & 1 == 0 {
            if p.ms().wrapping_sub(debut) > 100 {
                return Err("xHCI ne s'arrete pas (HCH)");
            }
            p.pause();
        }
        p.ecrire32(op, 1 << 1);
        let debut = p.ms();
        // Contrôleurs Intel : aucun registre ne doit être lu pendant 1 ms après
        // HCRST, sinon la machine peut se figer. 2 à 3 ms au compteur ici.
        while p.ms().wrapping_sub(debut) < 3 {
            p.pause();
        }
        loop {
            p.pause();
            if p.lire32(op) & (1 << 1) == 0 && p.lire32(op + 4) & (1 << 11) == 0 {
                break;
            }
            if p.ms().wrapping_sub(debut) > 1000 {
                return Err("reinitialisation xHCI expiree (HCRST/CNR)");
            }
        }
        if p.lire32(op + 8) & 1 == 0 {
            return Err("pages de 4 Kio non prises en charge par le xHCI");
        }

        // 3. Structures en mémoire.
        use Droits::{Deux, Ecriture, Lecture};
        let dcbaa = Self::page(&mut p, Lecture)?;
        let commandes = Anneau::nouveau(Self::page(&mut p, Lecture)?);
        let evenements = Self::page(&mut p, Deux)?;
        let erst = Self::page(&mut p, Lecture)?;
        let entree_ctx = Self::page(&mut p, Lecture)?;
        let sortie_ctx = Self::page(&mut p, Deux)?;
        let recu = Self::page(&mut p, Ecriture)?;
        let envoi = Self::page(&mut p, Lecture)?;
        if scratchpads > 0 {
            if scratchpads > 512 {
                return Err("trop de pages scratchpad");
            }
            let tableau = Self::page(&mut p, Lecture)?;
            for i in 0..scratchpads as usize {
                let s = Self::page(&mut p, Deux)?;
                tableau.ecrire64(i * 2, s.phys);
            }
            dcbaa.ecrire64(0, tableau.phys);
        }
        erst.ecrire64(0, evenements.phys);
        erst.ecrire(2, TRB_PAR_ANNEAU as u32);
        erst.ecrire(3, 0);

        let mut x = Self {
            p,
            op,
            rt,
            db,
            ports,
            ctx,
            dcbaa,
            commandes,
            evenements,
            ev_index: 0,
            ev_cycle: 1,
            slot: 0,
            entree_ctx,
            sortie_ctx,
            ep0: None,
            bulk_sortie: None,
            bulk_entree: None,
            recu,
            envoi,
            vitesse: None,
            port: 0,
            mps0: 0,
            manque: 0,
            version,
            scratchpads,
            prise_bios,
        };
        // Structures en place, contrôleur vierge : accès ouvert avant les
        // adresses, car le contrôleur peut lire la table des événements dès
        // l'écriture de ERSTBA, avant même son démarrage.
        barriere();
        x.p.ouvrir_dma()?;
        // Un seul slot activé.
        let config = x.op_lire(0x38);
        x.op_ecrire(0x38, (config & !0xff) | 1);
        x.op_ecrire(0x14, 0);
        let dcbaa = x.dcbaa.phys;
        x.op_ecrire64(0x30, dcbaa);
        let crcr = x.commandes.dequeue();
        x.op_ecrire64(0x18, crcr);
        // Interrupteur 0 : un segment, interruptions masquées, scrutation.
        let rt = x.rt;
        x.p.ecrire32(rt + 0x20, 1); // IMAN : acquitter IP, IE = 0
        x.p.ecrire32(rt + 0x24, 0);
        x.p.ecrire32(rt + 0x28, 1); // ERSTSZ
        let erdp = x.evenements.phys;
        x.ir_ecrire64(0x18, erdp);
        x.ir_ecrire64(0x10, erst.phys);
        // Acquitter les états du contrôleur puis démarrer (RS=1, INTE=0, HSEE=1).
        x.op_ecrire(4, (1 << 2) | (1 << 3) | (1 << 4) | (1 << 10));
        x.op_ecrire(0, 1 | (1 << 3));
        if !x.attendre(100, |x| x.op_lire(4) & 1 == 0) {
            return Err("xHCI ne demarre pas (HCH reste a 1)");
        }
        if x.op_lire(4) & ((1 << 2) | (1 << 12)) != 0 {
            return Err("erreur systeme hote xHCI (HSE/HCE)");
        }
        Ok(x)
    }

    /// Prochain événement, en avançant le pointeur de consommation.
    fn evenement(&mut self, delai_ms: u64) -> Resultat<Evenement> {
        let debut = self.p.ms();
        loop {
            let b = self.ev_index * 4;
            let d3 = self.evenements.lire(b + 3);
            if d3 & 1 == self.ev_cycle {
                barriere();
                if !self.p.dma_sain() {
                    return Err("acces memoire interdit tente par le controleur USB");
                }
                let d0 = self.evenements.lire(b);
                let d1 = self.evenements.lire(b + 1);
                let d2 = self.evenements.lire(b + 2);
                self.ev_index += 1;
                if self.ev_index == TRB_PAR_ANNEAU {
                    self.ev_index = 0;
                    self.ev_cycle ^= 1;
                }
                let erdp = self.evenements.phys + (self.ev_index * 16) as u64;
                // EHB (bit 3) s'acquitte en écrivant 1.
                self.ir_ecrire64(0x18, erdp | (1 << 3));
                return Ok(Evenement {
                    trb: u64::from(d0) | (u64::from(d1) << 32),
                    code: d2 >> 24,
                    reste: d2 & 0x00ff_ffff,
                    slot: (d3 >> 24) as u8,
                    genre: (d3 >> 10) & 0x3f,
                });
            }
            if self.op_lire(4) & ((1 << 2) | (1 << 12)) != 0 {
                return Err("erreur systeme hote xHCI (HSE/HCE)");
            }
            if self.p.ms().wrapping_sub(debut) > delai_ms {
                if !self.p.dma_sain() {
                    return Err("acces memoire interdit tente par le controleur USB");
                }
                return Err("delai d'evenement xHCI expire");
            }
            self.p.pause();
        }
    }

    /// Attend l'événement d'achèvement d'un TRB précis. Les autres sont ignorés
    /// (changements de port) ou refusés (transfert d'un autre TRB).
    fn attendre_trb(&mut self, genre: u32, trb: u64, delai_ms: u64) -> Resultat<Evenement> {
        let debut = self.p.ms();
        loop {
            let passe = self.p.ms().wrapping_sub(debut);
            // Un contrôleur qui émet sans fin ne prolonge pas l'attente.
            if passe > delai_ms {
                return Err("delai d'evenement xHCI expire");
            }
            let e = self.evenement((delai_ms - passe).max(1))?;
            if e.genre == genre && e.trb == trb {
                return Ok(e);
            }
            if e.genre == E_TRANSFERT && genre == E_TRANSFERT && e.slot == self.slot {
                // Un TRB antérieur sans IOC a échoué (ex. phase de données courte ou STALL).
                if e.code != CC_SUCCES && e.code != CC_COURT {
                    return Ok(e);
                }
                self.manque = e.reste;
            }
        }
    }

    fn commande(&mut self, trb: [u32; 4]) -> Resultat<Evenement> {
        let adresse = self.commandes.pousser(trb);
        let db = self.db;
        self.p.ecrire32(db, 0);
        let e = self.attendre_trb(E_COMMANDE, adresse, 2000)?;
        Ok(e)
    }

    /// Attend une connexion sur le port puis l'active (reset USB 2 ou contrôle USB 3).
    pub fn preparer_port(&mut self, port: u8, usb3: Option<bool>) -> Resultat<Vitesse> {
        if port == 0 || port > self.ports {
            return Err("port racine hors du controleur");
        }
        let v = self.portsc(port);
        if v & P_PP == 0 {
            self.ecrire_portsc(port, neutre(v) | P_PP);
            let p = &self.p;
            let d = p.ms();
            while p.ms().wrapping_sub(d) < 40 {
                p.pause();
            }
        }
        // Après HCRST, l'appareil doit réapparaître sur le même port.
        if !self.attendre(2500, |x| x.portsc(port) & P_CCS != 0) {
            return Err("aucun appareil sur le port d'origine apres reinitialisation");
        }
        let usb3 = usb3.unwrap_or(false);
        if usb3 {
            // Le lien USB 3 s'entraîne seul. Sinon, reset à chaud.
            if !self.attendre(1000, |x| x.portsc(port) & P_PED != 0) {
                let v = self.portsc(port);
                self.ecrire_portsc(port, neutre(v) | P_WPR);
                if !self.attendre(1000, |x| x.portsc(port) & (P_WRC | P_PRC) != 0) {
                    return Err("reset a chaud USB 3 expire");
                }
            }
        } else {
            let v = self.portsc(port);
            self.ecrire_portsc(port, neutre(v) | P_PR);
            if !self.attendre(1000, |x| x.portsc(port) & P_PRC != 0) {
                return Err("reset du port USB 2 expire");
            }
        }
        let v = self.portsc(port);
        self.ecrire_portsc(port, neutre(v) | (v & P_CHANGEMENTS));
        // Délai de récupération après reset (USB 2.0 §7.1.7.3 : 10 ms).
        let d = self.p.ms();
        while self.p.ms().wrapping_sub(d) < 20 {
            self.p.pause();
        }
        let v = self.portsc(port);
        if v & P_CCS == 0 {
            return Err("appareil deconnecte apres reset");
        }
        if v & P_PED == 0 {
            return Err("port non active apres reset");
        }
        let vitesse = Vitesse::depuis((v >> 10) & 0xf).ok_or("vitesse de port inconnue")?;
        self.port = port;
        self.vitesse = Some(vitesse);
        Ok(vitesse)
    }

    fn ctx_entree(&self, i: usize) -> usize {
        // Mot de 32 bits du contexte i (0 = contrôle d'entrée, 1 = slot, 2.. = endpoints).
        i * self.ctx / 4
    }
    fn ctx_sortie(&self, i: usize) -> usize {
        // 0 = slot, n = DCI n.
        i * self.ctx / 4
    }

    /// Enable Slot puis Address Device avec l'anneau du endpoint 0.
    pub fn adresser(&mut self) -> Resultat<u8> {
        let vitesse = self.vitesse.ok_or("port non prepare")?;
        let e = self.commande([0, 0, 0, T_ENABLE_SLOT << 10])?;
        // Un seul emplacement est activé : le contrôleur ne peut rendre que le premier.
        if e.code != CC_SUCCES || e.slot != 1 {
            return Err("Enable Slot refuse");
        }
        self.slot = e.slot;
        let slot = usize::from(e.slot);
        self.sortie_ctx.effacer();
        let dcbaa = self.dcbaa;
        dcbaa.ecrire64(slot * 2, self.sortie_ctx.phys);
        let ep0 = Anneau::nouveau(Self::page(&mut self.p, Droits::Lecture)?);
        let mps0 = vitesse.mps0();
        self.mps0 = mps0;
        let c = self.entree_ctx;
        c.effacer();
        c.ecrire(self.ctx_entree(0) + 1, 0b11); // A0 | A1
        let s = self.ctx_entree(1);
        let code_vitesse = match vitesse {
            Vitesse::Pleine => 1,
            Vitesse::Basse => 2,
            Vitesse::Haute => 3,
            Vitesse::Super => 4,
            Vitesse::SuperPlus => 5,
        };
        c.ecrire(s, (1 << 27) | (code_vitesse << 20));
        c.ecrire(s + 1, u32::from(self.port) << 16);
        let e0 = self.ctx_entree(2);
        c.ecrire(e0 + 1, (3 << 1) | (4 << 3) | (mps0 << 16));
        c.ecrire64(e0 + 2, ep0.dequeue());
        c.ecrire(e0 + 4, 8);
        self.ep0 = Some(ep0);
        let e = self.commande([
            c.phys as u32,
            (c.phys >> 32) as u32,
            0,
            (T_ADDRESS << 10) | (u32::from(self.slot) << 24),
        ])?;
        if e.code != CC_SUCCES {
            return Err("Address Device refuse");
        }
        Ok(self.slot)
    }

    fn sonner(&mut self, cible: u32) {
        let db = self.db + 4 * usize::from(self.slot);
        barriere();
        self.p.ecrire32(db, cible);
    }

    /// Transfert de contrôle sur le endpoint 0. `donnees` : (sens IN, longueur) dans le tampon.
    pub fn controle(
        &mut self,
        requete: [u8; 8],
        entree: bool,
        longueur: u16,
    ) -> Resultat<usize> {
        if usize::from(longueur) > 4096 {
            return Err("transfert de controle trop long");
        }
        let tampon = if entree { self.recu } else { self.envoi };
        let setup = u64::from_le_bytes(requete);
        let trt = if longueur == 0 { 0 } else if entree { 3 } else { 2 };
        // Rien d'un transfert précédent ne doit passer pour cette réponse.
        if entree {
            self.recu.effacer();
        }
        self.manque = 0;
        let anneau = self.ep0.as_mut().ok_or("endpoint 0 absent")?;
        anneau.pousser([
            setup as u32,
            (setup >> 32) as u32,
            8,
            (T_SETUP << 10) | (1 << 6) | (trt << 16),
        ]);
        if longueur > 0 {
            anneau.pousser([
                tampon.phys as u32,
                (tampon.phys >> 32) as u32,
                u32::from(longueur),
                // ISP : une réponse courte est signalée, avec ce qui manque.
                (T_DATA << 10) | (u32::from(entree) << 16) | (1 << 2),
            ]);
        }
        let statut_entree = longueur == 0 || !entree;
        let dernier = anneau.pousser([0, 0, 0, (T_STATUS << 10) | (1 << 5) | (u32::from(statut_entree) << 16)]);
        self.sonner(1);
        let e = self.attendre_trb(E_TRANSFERT, dernier, 2000)?;
        if e.code == CC_STALL {
            self.reprendre_endpoint(1)?;
            return Err("requete de controle refusee (STALL)");
        }
        if e.code != CC_SUCCES {
            return Err("transfert de controle en erreur");
        }
        Ok(usize::from(longueur).saturating_sub(self.manque as usize))
    }

    /// Lit un descripteur standard.
    pub fn descripteur(&mut self, genre: u8, longueur: u16) -> Resultat<alloc::vec::Vec<u8>> {
        let l = longueur.to_le_bytes();
        let n = self.controle([0x80, 6, 0, genre, 0, 0, l[0], l[1]], true, longueur)?;
        if n != usize::from(longueur) {
            return Err("descripteur USB plus court qu'annonce");
        }
        Ok(self.recu.octets()[..n].to_vec())
    }

    /// Corrige le MPS du endpoint 0 d'un appareil pleine vitesse (Evaluate Context).
    pub fn corriger_mps0(&mut self, mps: u32) -> Resultat<()> {
        if mps == self.mps0 {
            return Ok(());
        }
        if !matches!(mps, 8 | 16 | 32 | 64) {
            return Err("MPS du endpoint 0 invalide");
        }
        let c = self.entree_ctx;
        c.effacer();
        c.ecrire(self.ctx_entree(0) + 1, 0b10);
        let e0 = self.ctx_entree(2);
        c.ecrire(e0 + 1, (3 << 1) | (4 << 3) | (mps << 16));
        let e = self.commande([
            c.phys as u32,
            (c.phys >> 32) as u32,
            0,
            (T_EVALUATE << 10) | (u32::from(self.slot) << 24),
        ])?;
        if e.code != CC_SUCCES {
            return Err("Evaluate Context refuse");
        }
        self.mps0 = mps;
        Ok(())
    }

    fn dci(adresse: u8) -> u8 {
        (adresse & 0xf) * 2 + u8::from(adresse & 0x80 != 0)
    }

    /// SET_CONFIGURATION, SET_INTERFACE si besoin, puis Configure Endpoint pour les deux bulk.
    pub fn configurer(&mut self, i: &Interface) -> Resultat<()> {
        self.controle([0, 9, i.configuration, 0, 0, 0, 0, 0], false, 0)?;
        if i.alternatif != 0 {
            self.controle([1, 11, i.alternatif, 0, i.numero, 0, 0, 0], false, 0)?;
        }
        let sortie = Anneau::nouveau(Self::page(&mut self.p, Droits::Lecture)?);
        let entree = Anneau::nouveau(Self::page(&mut self.p, Droits::Lecture)?);
        let ds = Self::dci(i.sortie.adresse);
        let de = Self::dci(i.entree.adresse);
        if ds < 2 || de < 2 || ds == de {
            return Err("endpoints bulk incoherents");
        }
        let c = self.entree_ctx;
        c.effacer();
        c.ecrire(self.ctx_entree(0) + 1, 1 | (1 << ds) | (1 << de));
        // Recopier le contexte de slot courant et ajuster le nombre d'entrées.
        let s = self.ctx_entree(1);
        let so = self.ctx_sortie(0);
        for k in 0..4 {
            c.ecrire(s + k, self.sortie_ctx.lire(so + k));
        }
        let entrees = u32::from(ds.max(de));
        c.ecrire(s, (c.lire(s) & !(0x1f << 27)) | (entrees << 27));
        c.ecrire(s + 3, 0);
        for (dci, b, genre, anneau) in [(ds, i.sortie, 2u32, &sortie), (de, i.entree, 6u32, &entree)] {
            let e = self.ctx_entree(usize::from(dci) + 1);
            let mps = u32::from(b.mps.max(8));
            c.ecrire(e + 1, (3 << 1) | (genre << 3) | (u32::from(b.rafale) << 8) | (mps << 16));
            c.ecrire64(e + 2, anneau.dequeue());
            c.ecrire(e + 4, 2048);
        }
        let e = self.commande([
            c.phys as u32,
            (c.phys >> 32) as u32,
            0,
            (T_CONFIGURE << 10) | (u32::from(self.slot) << 24),
        ])?;
        if e.code != CC_SUCCES {
            return Err("Configure Endpoint refuse");
        }
        self.bulk_sortie = Some((ds, sortie));
        self.bulk_entree = Some((de, entree));
        Ok(())
    }

    /// Après un STALL : Reset Endpoint puis Set TR Dequeue sur la position courante.
    fn reprendre_endpoint(&mut self, dci: u8) -> Resultat<()> {
        let slot = u32::from(self.slot) << 24;
        let e = self.commande([0, 0, 0, (T_RESET_EP << 10) | slot | (u32::from(dci) << 16)])?;
        if e.code != CC_SUCCES {
            return Err("Reset Endpoint refuse");
        }
        let deq = if dci == 1 {
            self.ep0.as_ref().map(Anneau::dequeue)
        } else if self.bulk_sortie.as_ref().is_some_and(|(d, _)| *d == dci) {
            self.bulk_sortie.as_ref().map(|(_, a)| a.dequeue())
        } else {
            self.bulk_entree.as_ref().map(|(_, a)| a.dequeue())
        }
        .ok_or("anneau inconnu")?;
        let e = self.commande([
            deq as u32,
            (deq >> 32) as u32,
            0,
            (T_SET_DEQUEUE << 10) | slot | (u32::from(dci) << 16),
        ])?;
        if e.code != CC_SUCCES {
            return Err("Set TR Dequeue refuse");
        }
        Ok(())
    }

    /// Lève le STALL d'un endpoint bulk : commandes xHCI puis CLEAR_FEATURE(ENDPOINT_HALT).
    pub fn lever_stall(&mut self, entree: bool) -> Resultat<()> {
        let (dci, adresse) = if entree {
            let d = self.bulk_entree.as_ref().ok_or("bulk absent")?.0;
            (d, (d / 2) | 0x80)
        } else {
            let d = self.bulk_sortie.as_ref().ok_or("bulk absent")?.0;
            (d, d / 2)
        };
        self.reprendre_endpoint(dci)?;
        self.controle([2, 1, 0, 0, adresse, 0, 0, 0], false, 0)?;
        Ok(())
    }

    /// Transfert bulk d'au plus une page. Retourne le code de complétion et le reste.
    pub fn bulk(&mut self, entree: bool, octets: &mut [u8]) -> Resultat<(u32, u32)> {
        let n = octets.len();
        if n == 0 || n > 4096 {
            return Err("transfert bulk hors page");
        }
        let tampon = if entree { self.recu } else { self.envoi };
        if !entree {
            tampon.octets()[..n].copy_from_slice(octets);
        }
        let (dci, anneau) = if entree {
            let (d, a) = self.bulk_entree.as_mut().ok_or("bulk absent")?;
            (*d, a)
        } else {
            let (d, a) = self.bulk_sortie.as_mut().ok_or("bulk absent")?;
            (*d, a)
        };
        let trb = anneau.pousser([
            tampon.phys as u32,
            (tampon.phys >> 32) as u32,
            n as u32,
            (T_NORMAL << 10) | (1 << 5) | (1 << 2),
        ]);
        self.sonner(u32::from(dci));
        let e = self.attendre_trb(E_TRANSFERT, trb, 5000)?;
        if e.code == CC_SUCCES || e.code == CC_COURT {
            if entree {
                let recu = n - (e.reste as usize).min(n);
                octets[..recu].copy_from_slice(&tampon.octets()[..recu]);
            }
        }
        Ok((e.code, e.reste))
    }

    /// Arrêt propre : endpoints arrêtés puis RS=0. La plate-forme reprend les pages.
    pub fn arreter(&mut self) -> Resultat<()> {
        let slot = u32::from(self.slot) << 24;
        for dci in [self.bulk_sortie.as_ref().map(|x| x.0), self.bulk_entree.as_ref().map(|x| x.0)]
            .into_iter()
            .flatten()
        {
            let _ = self.commande([0, 0, 0, (T_STOP_EP << 10) | slot | (u32::from(dci) << 16)]);
        }
        let c = self.op_lire(0);
        self.op_ecrire(0, c & !1);
        if !self.attendre(100, |x| x.op_lire(4) & 1 != 0) {
            return Err("xHCI ne s'arrete pas");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_bulk_only() {
        // Configuration typique d'une clé USB 3 : interface 08/06/50, deux bulk et compagnons SS.
        let d = [
            9, 2, 44, 0, 1, 1, 0, 0x80, 50, //
            9, 4, 0, 0, 2, 8, 6, 0x50, 0, //
            7, 5, 0x81, 2, 0, 4, 0, //
            6, 0x30, 15, 0, 0, 0, //
            7, 5, 0x02, 2, 0, 4, 0, //
            6, 0x30, 7, 0, 0, 0,
        ];
        let i = analyser_configuration(&d).unwrap();
        assert_eq!(i.configuration, 1);
        assert_eq!((i.entree.adresse, i.entree.mps, i.entree.rafale), (0x81, 1024, 15));
        assert_eq!((i.sortie.adresse, i.sortie.mps, i.sortie.rafale), (0x02, 1024, 7));
    }

    #[test]
    fn uas_seul_refuse_bot_alternatif_retenu() {
        // Alt 0 BOT, alt 1 UAS : retenir BOT.
        let d = [
            9, 2, 60, 0, 1, 1, 0, 0x80, 50, //
            9, 4, 0, 0, 2, 8, 6, 0x50, 0, //
            7, 5, 0x81, 2, 0, 2, 0, //
            7, 5, 0x02, 2, 0, 2, 0, //
            9, 4, 0, 1, 4, 8, 6, 0x62, 0, //
            7, 5, 0x83, 2, 0, 2, 0, //
            7, 5, 0x04, 2, 0, 2, 0,
        ];
        let i = analyser_configuration(&d).unwrap();
        assert_eq!((i.alternatif, i.entree.adresse, i.sortie.adresse), (0, 0x81, 0x02));
        let uas = [
            9, 2, 32, 0, 1, 1, 0, 0x80, 50, //
            9, 4, 0, 0, 2, 8, 6, 0x62, 0, //
            7, 5, 0x81, 2, 0, 2, 0, //
            7, 5, 0x02, 2, 0, 2, 0,
        ];
        assert!(analyser_configuration(&uas).is_err());
    }

    #[test]
    fn ecriture_neutre_du_port() {
        // PED, PR et les bits RW1C ne doivent jamais être recopiés.
        let v = P_CCS | P_PED | P_PP | P_CSC | P_PRC | (4 << 10) | (5 << 5);
        let n = neutre(v);
        assert_eq!(n & (P_PED | P_PR | P_CHANGEMENTS), 0);
        assert_ne!(n & P_PP, 0);
    }
}
