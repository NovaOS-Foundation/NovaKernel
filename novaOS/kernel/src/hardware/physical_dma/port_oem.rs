// SPDX-License-Identifier: MIT
//! Accès privés du courtier. Aucune entrée syscall, aucun offset fourni
//! par le pilote. Le BSP passif ne construit jamais une liaison inscriptible.
#[path = "../../../../user/ethernet-pci/lecture_bornee.rs"]
pub(super) mod lecture;
use lecture::{Mac, gestion_suspecte, profil};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ordre {
    Prendre,
    Arreter(usize),
    Rendre,
}

#[derive(PartialEq, Eq, Debug)]
enum Etat {
    Libre,
    Pris(usize),
    Rendu,
    Quarantaine,
}

// Instrumentation du Port exercé sur la RAM du banc Darwin. Les indices
// désignent les gestes réellement effectués, y compris les écritures à zéro.
#[cfg(all(test, target_os = "macos"))]
#[allow(dead_code)]
pub(super) mod trace_froide {
    use core::cell::Cell;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Trace {
        pub pci: usize,
        pub lectures: usize,
        pub premiere: Option<usize>,
        pub ecritures: usize,
        pub ordres: [(usize, u32); 5],
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Perte {
        Apres(usize),
        Retour,
    }
    std::thread_local! {
        static TRACE: Cell<Option<Trace>> = const { Cell::new(None) };
        static PERTE: Cell<Option<Perte>> = const { Cell::new(None) };
    }
    pub(super) fn interrompre() -> bool {
        TRACE
            .get()
            .is_some_and(|t| PERTE.get() == Some(Perte::Apres(t.pci + t.lectures + t.ecritures)))
    }
    pub(super) fn au_retour() -> bool {
        TRACE.get().is_some() && PERTE.get() == Some(Perte::Retour)
    }
    pub(crate) fn debut(perte: Option<Perte>) {
        PERTE.set(perte);
        TRACE.set(Some(Trace::default()));
    }
    pub(crate) fn fin() -> Trace {
        TRACE.take().unwrap()
    }
    pub(super) fn noter(o: usize, pci: bool, ecriture: Option<u32>) {
        if let Some(mut t) = TRACE.get() {
            if pci {
                t.pci += 1;
            } else if let Some(v) = ecriture {
                t.ordres[t.ecritures] = (o, v);
                t.ecritures += 1;
            } else {
                t.premiere.get_or_insert(o);
                t.lectures += 1;
            }
            TRACE.set(Some(t));
        }
    }
}

// Données épinglées du même détenteur. Le signal est local au noyau.
// Son état ne peut que retirer l'usage des faits, jamais établir leur origine.
pub(super) struct VeilleTgp {
    pub(super) commande_statut: u32,
    pub(super) pmcsr: u16,
    pub(super) mots: [u32; 8],
    etat: core::sync::atomic::AtomicU8,
}

impl VeilleTgp {
    const DISPONIBLE: u8 = 0;
    const EN_COURS: u8 = 1;
    const TERMINEE: u8 = 2;

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn temoin(commande_statut: u32, pmcsr: u16, mots: [u32; 8]) -> Self {
        Self {
            commande_statut,
            pmcsr,
            mots,
            etat: core::sync::atomic::AtomicU8::new(Self::DISPONIBLE),
        }
    }

    fn avancer(&self, avant: u8, apres: u8) -> Option<()> {
        use core::sync::atomic::Ordering::{AcqRel, Acquire};
        self.etat
            .compare_exchange(avant, apres, AcqRel, Acquire)
            .ok()
            .map(|_| ())
    }
    pub(super) fn commencer(&self) -> Option<()> {
        self.avancer(Self::DISPONIBLE, Self::EN_COURS)
    }
    pub(super) fn verifier(&self) -> Option<()> {
        #[cfg(all(test, target_os = "macos"))]
        if trace_froide::interrompre() {
            self.rompre();
        }
        (self.etat.load(core::sync::atomic::Ordering::Acquire) == Self::EN_COURS).then_some(())
    }
    pub(super) fn conclure(&self) -> Option<()> {
        #[cfg(all(test, target_os = "macos"))]
        if trace_froide::au_retour() {
            self.rompre();
        }
        self.avancer(Self::EN_COURS, Self::TERMINEE)
    }
    pub(super) fn rompre(&self) {
        self.etat
            .store(Self::TERMINEE, core::sync::atomic::Ordering::Release);
    }
}

/// Identité opaque du bail côté courtier. Elle comprend l'incarnation et
/// l'époque. Pas de restauration, duplication ou changement de titulaire.
pub struct Port<'a, K> {
    titres: &'a [(u16, u32)],
    cle: K,
    cfg: usize,
    bar: usize,
    taille: usize,
    bus: u64,
    id: u32,
    cr: u32,
    mac: Mac,
    etat: Etat,
    initial: u32,
    // Première paire FWSM/MANC stable, conservée jusqu'au retour du port TGP.
    gestion_initiale: Option<(u32, u32)>,
    veille: Option<&'a VeilleTgp>,
    // Trace par instance des accès PCI, MAC et MDIO du trajet d'identification.
    #[cfg(test)]
    pub(super) io_locales: core::sync::atomic::AtomicUsize,
}
/// Vue opaque bornée à un accès d'identification. Le prêt partagé du Port
/// ne remplace jamais l'exclusivité du moteur détenue par le canal.
pub(crate) struct Moteur<'a, 'p, K>(&'a Port<'p, K>);

/// Vue bornée par l'emprunt du Port pris. Seule la prescription du noyau
/// construit la liste de mots. Aucun accès au PHY, aux causes ou aux moteurs.
pub(super) struct RegistresAnneaux<'a, 'p, K> {
    port: &'a Port<'p, K>,
    plan: super::suivi_irq::files::anneaux::PlanAnneaux,
}

impl<K: Eq> RegistresAnneaux<'_, '_, K> {
    fn adresse(&self, offset: u16) -> Option<*mut u32> {
        self.port.prise_initiale()?;
        let o = usize::from(offset);
        (o % 4 == 0 && o.checked_add(4)? <= self.port.taille).then_some(())?;
        Some(self.port.bar.checked_add(o)? as *mut u32)
    }

    pub(super) fn deposer(&self, mot: (u16, u8, u32)) -> Option<()> {
        (mot.1 == 32 && self.plan.contains(&mot)).then_some(())?;
        // Mapping UC/NX exclusif garanti pendant l'emprunt par Port::lier.
        unsafe { self.adresse(mot.0)?.write_volatile(mot.2) };
        Some(())
    }

    pub(super) fn observer(&self, offset: u16) -> Option<u32> {
        // La dernière commande ALX est une impulsion, sans relecture par écho.
        let n = if self.port.mac == Mac::Alx { 9 } else { 10 };
        self.plan[..n].iter().find(|m| m.0 == offset && m.1 == 32)?;
        Some(unsafe { self.adresse(offset)?.read_volatile() })
    }
}

/// Origine construite sous UNITES depuis la route et le journal du lot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct OrigineCause {
    pub cible: acquits::Cible,
    pub destination: u32,
    pub rang: u64,
    pub rx: bool,
    /// Rang absolu justifié du sens opposé, sur cette même route et ce lot.
    /// Uniquement après contrôle des deux fins par le noyau.
    #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
    pub autre_rang: Option<u64>,
}

impl OrigineCause {
    pub(super) fn rang_pour(&self, rx: bool) -> Option<u64> {
        if self.rx == rx {
            return Some(self.rang);
        }
        #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
        return self.autre_rang;
        #[cfg(not(any(test, feature = "ethernet-oem-mixte-ram")))]
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct CaptureCause {
    pub origine: OrigineCause,
    pub masque: u32,
    pub brut: u32,
    #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
    pub avant_w1c: Option<u32>,
    pub w1c: Option<u32>,
    pub residu: Option<u32>,
    pub terminee: bool,
}

/// L'autorisation porte uniquement sur la fenêtre interceptée du profil.
/// Les implémentants de production n'ont pas accès au sceau.
mod droit_causes {
    pub trait Scelle {}
}
#[cfg(any(test, feature = "ethernet-oem-ram"))]
pub(crate) use droit_causes::Scelle as SceauCauses;

pub(crate) trait InterceptionCauses: droit_causes::Scelle {
    /// Lie le titre et la source aux deux mots alignés du même BAR UC/NX.
    /// Borné, sans allocation, emprunt utilisateur, IPC ni réentrée.
    fn verifier(
        &self,
        origine: OrigineCause,
        bus: u64,
        va: usize,
        delta_masque: usize,
    ) -> Option<()>;
    /// Effets du contrôleur RAM sur la valeur effectivement lue ou déposée.
    fn lecture_destructive(&self, brut: u32);
    fn ecriture_w1c(&self, brut: u32, mot: u32);
    // Observation indépendante des causes en attente, sans relire un ICR destructif.
    fn reste(&self) -> Option<u32>;
}

impl<'a, K: Eq> Port<'a, K> {
    pub(super) fn traiter_cause(
        &self,
        cle: &K,
        bar: (u64, usize),
        origine: OrigineCause,
        droit: &impl InterceptionCauses,
        trace: &mut Option<CaptureCause>,
        mut ouvert: impl FnMut() -> bool,
    ) -> Option<()> {
        self.prise_initiale()?;
        let c = origine.cible;
        (&self.cle == cle
            && (self.id, self.cr) == c.pci
            && (self.bus, self.taille) == bar
            && trace.as_ref().is_none_or(|x| {
                x.terminee
                    && x.origine.cible == c
                    && x.origine.destination == origine.destination
            }))
        .then_some(())?;
        let (offset, delta, tx, rx): (usize, usize, u32, u32) = match self.mac {
            Mac::Tgp => (0xc0, 0x10, 1, 0x80),
            Mac::Alx => (0x1600, 4, 0x8000, 0x10000),
        };
        (offset.checked_add(delta)?.checked_add(4)? <= self.taille).then_some(())?;
        let bus = self.bus.checked_add(u64::try_from(offset).ok()?)?;
        let va = self.bar.checked_add(offset)?;
        let ptr = va as *mut u32;
        let masque_ptr = va.checked_add(delta)? as *const u32;
        // Chaque sens avance par rapport à sa dernière attribution visible.
        // Le journal et le droit scellé conservent le suivi entre les captures.
        let mut attendu = 0;
        for (sens, bit) in [(false, tx), (true, rx)] {
            if let Some(rang) = origine.rang_pour(sens) {
                let ancien = trace.as_ref().and_then(|x| x.origine.rang_pour(sens));
                (rang > ancien.unwrap_or(0)).then_some(())?;
                attendu |= bit;
            }
        }
        let mut verifier = || {
            ouvert().then_some(())?;
            droit.verifier(origine, bus, va, delta)
        };
        verifier()?;
        let masque = unsafe { masque_ptr.read_volatile() };
        (masque == tx | rx).then_some(())?;
        verifier()?;
        let brut = unsafe { ptr.read_volatile() };
        // Attribuer le mot à sa source avant toute borne faillible. Le domaine
        // conserve cette capture en cas d'incertitude ; aucun second ICR.
        *trace = Some(CaptureCause {
            origine,
            masque,
            brut,
            #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
            avant_w1c: None,
            w1c: None,
            residu: None,
            terminee: false,
        });
        let capture = trace.as_mut()?;
        if self.mac == Mac::Tgp {
            droit.lecture_destructive(brut);
        }
        verifier()?;
        (brut == attendu).then_some(())?;
        if self.mac == Mac::Alx {
            // Garder le premier mot et refuser tout changement visible.
            // La réaffirmation d'un bit déjà présent reste indiscernable.
            (unsafe { masque_ptr.read_volatile() } == masque).then_some(())?;
            verifier()?;
            #[cfg(any(test, feature = "ethernet-oem-mixte-ram"))]
            if cfg!(feature = "ethernet-oem-mixte-ram") || origine.autre_rang.is_some() {
                let avant = unsafe { ptr.read_volatile() };
                capture.avant_w1c = Some(avant);
                (avant == brut).then_some(())?;
                verifier()?;
            }
            // W1C limité aux bits réellement observés et tous justifiés.
            unsafe { ptr.write_volatile(brut) };
            capture.w1c = Some(brut);
            droit.ecriture_w1c(brut, brut);
            verifier()?;
            let residu = unsafe { ptr.read_volatile() };
            capture.residu = Some(residu);
            (residu == 0 && droit.reste()? == residu).then_some(())?;
        } else {
            let residu = droit.reste()?;
            capture.residu = Some(residu);
            (residu == 0).then_some(())?;
        }
        verifier()?;
        capture.terminee = true;
        Some(())
    }

    pub(super) fn registres_anneaux(
        &self,
        cle: &K,
        pci: (u32, u32),
        bar: (u64, usize),
        bases: super::suivi_irq::files::anneaux::Bases,
    ) -> Option<RegistresAnneaux<'_, 'a, K>> {
        use super::suivi_irq::files::anneaux;
        self.prise_initiale()?;
        (&self.cle == cle && (self.id, self.cr) == pci && (self.bus, self.taille) == bar)
            .then_some(())?;
        let mac = match self.mac {
            Mac::Tgp => anneaux::Mac::Tgp,
            Mac::Alx => anneaux::Mac::Alx,
        };
        Some(RegistresAnneaux {
            port: self,
            plan: anneaux::prescription(mac, bases)?,
        })
    }

    /// # Safety
    /// Uniquement sous garde de plateforme, après preuve indépendante des
    /// SID, ponts, IRQ, RMRR, D0, absence de gestion concurrente, remise
    /// MAC/PHY et attribution exclusive de ces deux mappings UC/NX épinglés.
    /// Le détenteur maintient mappings et exclusion jusqu'à destruction,
    /// vérifie jeton, phase et droits sous verrou à chaque appel. En cas de
    /// perte, bloquer toute réentrée et conserver les pages en quarantaine.
    /// Aucun appel depuis un message brut. Le banc utilise de la RAM alignée.
    pub unsafe fn lier(
        cle: K,
        cfg: usize,
        bar: usize,
        taille: usize,
        bus: u64,
        id: u32,
        cr: u32,
        titres: &'a [(u16, u32)],
    ) -> Option<Self> {
        unsafe { Self::lier_surveille(cle, cfg, bar, taille, bus, id, cr, titres, None) }
    }

    /// # Safety
    /// Même contrat que lier. Le courtier froid fournit de plus la veille
    /// du détenteur TGP. Elle ne modifie aucun droit du Port.
    pub(super) unsafe fn lier_surveille(
        cle: K,
        cfg: usize,
        bar: usize,
        taille: usize,
        bus: u64,
        id: u32,
        cr: u32,
        titres: &'a [(u16, u32)],
        veille: Option<&'a VeilleTgp>,
    ) -> Option<Self> {
        let mac = profil(id, cr)?;
        if (veille.is_some() && mac != Mac::Tgp)
            || cfg == 0
            || bar == 0
            || cfg % 4096 != 0
            || bar % 4096 != 0
            || !taille.is_power_of_two()
            || taille < mac.minimum()
            || bus == 0
            || bus % taille as u64 != 0
            || (cfg < bar.checked_add(taille)? && bar < cfg.checked_add(4096)?)
        {
            return None;
        }
        bus.checked_add(taille as u64)?;
        let mut s = Self {
            titres,
            cle,
            cfg,
            bar,
            taille,
            bus,
            id,
            cr,
            mac,
            etat: Etat::Libre,
            initial: 0,
            gestion_initiale: None,
            veille,
            #[cfg(test)]
            io_locales: core::sync::atomic::AtomicUsize::new(0),
        };
        s.gestion_initiale = s.relever_commande(false)?.1;
        Some(s)
    }
    #[cfg(test)]
    fn noter_io(&self) {
        self.io_locales
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    fn surveiller(&self) -> Option<()> {
        if let Some(v) = self.veille {
            v.verifier()?;
        }
        Some(())
    }
    fn pci(&self, o: usize) -> u32 {
        #[cfg(all(test, target_os = "macos"))]
        trace_froide::noter(o, true, None);
        #[cfg(test)]
        self.noter_io();
        unsafe { ((self.cfg + o) as *const u32).read_volatile() }
    }
    fn cmd(&self) -> u16 {
        #[cfg(test)]
        self.noter_io();
        unsafe { ((self.cfg + 4) as *const u16).read_volatile() }
    }
    fn mot(&self, o: usize) -> Option<u32> {
        #[cfg(test)]
        self.noter_io();
        let page = o & !4095;
        if o.checked_add(4)? > self.taille {
            return None;
        }
        self.surveiller()?;
        #[cfg(all(test, target_os = "macos"))]
        trace_froide::noter(o, false, None);
        unsafe { self.mac.lire(self.bar + page, page, o) }
    }
    fn verifier(&self) -> Option<()> {
        self.verifier_commande(false)
    }
    // Profil actif strictement borné au modèle. Seul BME peut différer du
    // relevé fermé. INTx reste masqué, MSI/MSI-X désactivés (sondage).
    fn verifier_commande(&self, actif: bool) -> Option<()> {
        self.relever_commande(actif).map(|_| ())
    }
    fn relever_commande(&self, actif: bool) -> Option<(lecture::Config, Option<(u32, u32)>)> {
        let bme = if actif { 4 } else { 0 };
        let mut precedent = None;
        for _ in 0..2 {
            // La liste ECAM déjà qualifiée limite chaque relecture. Seul
            // PMCSR est dérivé, après exclusion des chaînes ambiguës.
            let vu = |o: usize| {
                let mut it = self.titres.iter().filter(|x| usize::from(x.0) == o);
                let x = it.next()?.1;
                it.next()
                    .is_none()
                    .then_some(if o == 4 { x | bme } else { x })
            };
            let c = lecture::config(self.id, self.cr, vu, |o| {
                self.surveiller()?;
                let mot = self.pci(o);
                if o == 4 && self.veille.is_some_and(|v| v.commande_statut != mot) {
                    return None;
                }
                // Interrupt Status peut rester signalé sous masque INTx,
                // même si le relevé et la relecture PCI concordent.
                (self.mac != Mac::Tgp || o != 4 || mot & (1 << 19) == 0).then_some(mot)
            })
            .ok()?;
            if c.base != self.bus
                || self.veille.is_some_and(|v| v.pmcsr != c.pm)
                || c.commande & 0x407 != (0x402 | bme as u16)
                || c.msi.is_some_and(|v| v & 1 != 0)
                || c.msix.is_some_and(|v| v & 0x8000 != 0)
            {
                return None;
            }
            let gestion = if self.mac == Mac::Tgp {
                let g = (self.mot(0x5b54)?, self.mot(0x5820)?);
                if gestion_suspecte(g.0, g.1)
                    || self.veille.is_some_and(|v| (v.mots[6], v.mots[5]) != g)
                    || self.gestion_initiale.is_some_and(|v| v != g)
                {
                    return None;
                }
                Some(g)
            } else {
                None
            };
            let etat = (c, gestion);
            if precedent.replace(etat).is_some_and(|x| x != etat) {
                return None;
            }
        }
        precedent
    }
    fn valeur(&self) -> Option<u32> {
        match self.mac {
            Mac::Alx => Some(self.cmd().into()),
            Mac::Tgp => self.mot(0xf00),
        }
    }
    fn repos(&self) -> Option<()> {
        // Hors transition, le contrôle intervient sous détention.
        self.repos_attendu(self.initial | 32)
    }
    fn repos_attendu(&self, ext_attendu: u32) -> Option<()> {
        let ok = match self.mac {
            Mac::Alx => {
                self.mot(0x1604)? == 0
                    && self.mot(0x1410)? & 15 == 0
                    && self.mot(0x15a0)? >> 31 == 0
                    && self.mot(0x1590)? & 32 == 0
                    && self.mot(0x1480)? & 3 == 0
            }
            Mac::Tgp => {
                let mut mots = [0; 8];
                for (m, &o) in mots.iter_mut().zip(Mac::Tgp.mots()) {
                    *m = self.mot(o)?;
                }
                let t = lecture::indices_tgp(mots)?;
                let [_, _, _, _, ext, manc, fwsm, _] = mots;
                ext == ext_attendu
                    && self.gestion_initiale == Some((fwsm, manc))
                    && !t.gestion
                    && t.irq_masquees
                    && t.rx_tx_arretes
                    && t.vidange_observee
            }
        };
        ok.then_some(())
    }
    fn ecrire(&mut self, o: usize, x: u32) -> Option<()> {
        self.surveiller()?;
        #[cfg(all(test, target_os = "macos"))]
        trace_froide::noter(o, false, Some(x));
        #[cfg(test)]
        self.noter_io();
        // Uniquement depuis les branches constantes ci-dessous.
        unsafe { ((self.bar + o) as *mut u32).write_volatile(x) }
        Some(())
    }
    fn transition(&mut self, prise: bool, a: u32, z: u32) -> Option<()> {
        // ALX n'a pas de sémaphore équivalent. La garde exclusive vient
        // de la plateforme. Ne jamais lever le masque INTx pour la simuler.
        let (bit, position) = match self.mac {
            Mac::Alx => (0, false),
            Mac::Tgp => (32, prise),
        };
        if a ^ z != bit
            || (z & bit != 0) != position
            || (!prise && z != self.initial)
            || (prise && self.veille.is_some_and(|v| v.mots[4] != a))
        {
            return None;
        }
        for _ in 0..2 {
            self.verifier()?;
            self.repos_attendu(a)?;
            if self.valeur()? != a {
                return None;
            }
        }
        match self.mac {
            Mac::Alx => {}
            Mac::Tgp => self.ecrire(0xf00, z)?,
        }
        for _ in 0..2 {
            self.verifier()?;
            if self.valeur()? != z {
                return None;
            }
            self.repos_attendu(z)?;
        }
        if prise {
            self.initial = a;
        }
        Some(())
    }
    fn detention(&self) -> Option<()> {
        self.verifier()?;
        match self.mac {
            Mac::Alx if u32::from(self.cmd()) != self.initial => return None,
            Mac::Tgp if self.valeur()? != self.initial | 32 => return None,
            _ => (),
        }
        Some(())
    }
    fn arreter(&mut self, i: usize) -> Option<()> {
        self.detention()?;
        let (o, masque) = match (self.mac, i) {
            (Mac::Tgp, 0) => {
                // IMC commande uniquement. Relire STATUS, jamais ICR.
                self.ecrire(0xd8, u32::MAX)?;
                self.mot(8)?;
                return self.detention();
            }
            (Mac::Alx, 0) => (0x1604, u32::MAX),
            (Mac::Alx, 1) => (0x15a0, 1 << 31),
            (Mac::Alx, 2) => (0x1590, 32),
            (Mac::Alx, 3) => (0x1480, 3),
            (Mac::Tgp, 1) => (0x100, 2),
            (Mac::Tgp, 2) => (0x400, 2),
            _ => return None,
        };
        if i > 0 && self.mot(if self.mac == Mac::Tgp { 0xd0 } else { 0x1604 })? != 0 {
            return None;
        }
        let v = self.mot(o)?;
        if v != self.mot(o)? {
            return None;
        }
        self.detention()?;
        if self.mot(o)? != v {
            return None;
        }
        self.ecrire(o, v & !masque)?;
        if self.mot(o)? != v & !masque {
            return None;
        }
        self.detention()
    }

    // Le titre de prise et les vues actives sont contrôlés séparément
    // du titre passif. Ne jamais étendre la liste de lecture de Mac.
    #[allow(dead_code)]
    pub(super) fn pages_anneaux(
        &self,
        cle: &K,
        pci: (u32, u32),
        bar: (u64, usize),
        mut verifier: impl FnMut(u64, usize) -> Option<()>,
    ) -> Option<()> {
        if &self.cle != cle || (self.id, self.cr) != pci || (self.bus, self.taille) != bar {
            return None;
        }
        let pages: &[usize] = match self.mac {
            Mac::Tgp => &[0x2000, 0x3000],
            Mac::Alx => &[0x1000],
        };
        for &page in pages {
            (page.checked_add(4096)? <= self.taille).then_some(())?;
            verifier(
                self.bus.checked_add(page as u64)?,
                self.bar.checked_add(page)?,
            )?;
        }
        Some(())
    }

    #[cfg(test)]
    pub(super) fn moteur_identification(&self) -> Moteur<'_, 'a, K> {
        Moteur(self)
    }

    // Adresse du seul mot de commande sur le Port pris. Cette vue décrit
    // le registre ; l'autorité distincte du dialogue doit autoriser son usage.
    pub(super) fn registre_identification(
        &self,
        cle: &K,
        pci: (u32, u32),
        bar: (u64, usize),
    ) -> Option<(u64, usize)> {
        self.prise_initiale()?;
        if &self.cle != cle || (self.id, self.cr) != pci || (self.bus, self.taille) != bar {
            return None;
        }
        let offset: usize = match self.mac {
            Mac::Tgp => 0x20,
            Mac::Alx => 0x1414,
        };
        (offset.checked_add(4)? <= self.taille).then_some(())?;
        Some((
            self.bus.checked_add(offset as u64)?,
            self.bar.checked_add(offset)?,
        ))
    }

    #[allow(dead_code)]
    pub(super) fn prise_initiale(&self) -> Option<()> {
        // État logiciel uniquement. Aucune lecture de configuration ou de MAC.
        (self.etat == Etat::Pris(0)).then_some(())
    }

    #[allow(dead_code)]
    pub(super) fn detenu_au_repos(&self) -> Option<()> {
        self.prise_initiale()?;
        self.detention()?;
        self.repos()
    }

    // Même transition pour le domaine à froid et la prise sous bail.
    // Les vérifications encadrent la lecture initiale et précèdent l'ordre.
    pub(super) fn prendre_sous_garde(
        &mut self,
        cle: &K,
        garde: &mut impl FnMut() -> Option<()>,
    ) -> Option<([u32; 2], usize)> {
        garde()?;
        let (prise, n) = transition_initiale(self)?;
        garde()?;
        self.appliquer(cle, Ordre::Prendre, Some(prise))?;
        Some((prise, n))
    }

    /// Le courtier conserve le domaine en quarantaine jusqu'au succès complet.
    /// Sous son verrou, il revalide unité et traduction à chaque borne. Aucun
    /// accès compensatoire après un refus, même si le port a déjà été rendu.
    /// Ces contrôles ponctuels présupposent la garde continue de la plateforme.
    pub(super) fn cycle_ferme(
        mut self,
        cle: &K,
        mut garde: impl FnMut() -> Option<()>,
    ) -> Option<()> {
        let (prise, n) = self.prendre_sous_garde(cle, &mut garde)?;
        for i in 0..n {
            garde()?;
            self.appliquer(cle, Ordre::Arreter(i), None)?;
        }
        garde()?;
        self.appliquer(cle, Ordre::Rendre, Some([prise[1], prise[0]]))?;
        garde()
    }

    /// Rendre n'est appelé qu'après retrait, drainage, invalidations, purge
    /// et rapprochement des prêts par l'autorité. Aucun droit ni cadre rendu ici.
    /// Le défaut, y compris une commande répétée, est irréversible pour ce port.
    #[must_use]
    pub fn appliquer(&mut self, cle: &K, ordre: Ordre, transition: Option<[u32; 2]>) -> Option<()> {
        let e = core::mem::replace(&mut self.etat, Etat::Quarantaine);
        if cle != &self.cle {
            return None;
        }
        self.etat = match (e, ordre, transition) {
            (Etat::Libre, Ordre::Prendre, Some([a, z])) => {
                self.transition(true, a, z)?;
                Etat::Pris(0)
            }
            (Etat::Pris(n), Ordre::Arreter(i), None) if n == i => {
                self.arreter(i)?;
                Etat::Pris(i + 1)
            }
            (Etat::Pris(n), Ordre::Rendre, Some([a, z]))
                if n == if self.mac == Mac::Alx { 4 } else { 3 } =>
            {
                self.transition(false, a, z)?;
                Etat::Rendu
            }
            _ => return None,
        };
        Some(())
    }
}

pub fn transition_initiale<K: Eq>(p: &Port<K>) -> Option<([u32; 2], usize)> {
    if p.etat != Etat::Libre {
        return None;
    }
    p.verifier()?;
    let a = p.valeur()?;
    match p.mac {
        Mac::Alx if a & 0x400 != 0 => Some(([a, a], 4)),
        Mac::Tgp if a & 32 == 0 => Some(([a, a | 32], 3)),
        _ => None,
    }
}

/// Preuves internes de fin de commandes VT-d legacy. Aucun constructeur
/// depuis un message pilote. Les objets de progression sont consommés une fois.
/// Le test hôte substitue le transport et les lectures, jamais les critères.
pub(crate) mod acquits {

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) struct Cible {
        pub boot: [u8; 16],
        pub titulaire: u64,
        pub incarnation: u64,
        pub epoque: u64,
        pub unite: u64,
        pub segment: u16,
        pub sid: u16,
        pub pci: (u32, u32),
        pub did: u16,
        pub index: u16,
        pub vecteur: u8,
        // Racine, IRTA complète, file et page WAIT épinglées.
        pub service: [u64; 4],
    }

    pub(crate) struct Vue<'a> {
        pub cible: Cible,
        pub alias: &'a [u16],
        pub destination: Option<u32>,
        pub present: bool,
        pub sequence: u32,
    }

    #[derive(Clone, Copy)]
    pub(crate) struct Lecture {
        pub faute: u32,
        pub tete: u64,
        pub queue: u64,
        pub statut: u32,
    }

    // WAIT avec écriture de statut et barrière, sous propriété exclusive
    // de la file. Le délai ne fournit jamais d'acquittement. Relire même
    // après le réveil. Un statut non nul étranger rend l'origine ambiguë.
    pub(crate) struct Recu {
        origine: (u64, [u64; 4]),
        sequence: u32,
        premier: u64,
        second: Option<u64>,
        nombre: usize,
    }

    pub(crate) fn achever(
        origine: (u64, [u64; 4]),
        commandes: &[u64],
        sequence: u32,
        fin: u64,
        mut lire: impl FnMut() -> Lecture,
        attendre: impl FnOnce(&mut dyn FnMut() -> bool) -> bool,
    ) -> Option<Recu> {
        if sequence == 0 || fin >= 4096 || fin & 15 != 0 || commandes.is_empty() {
            return None;
        }
        let mut invalide = false;
        let mut vu = false;
        let mut pret = || {
            let v = lire();
            invalide |= v.faute != 0
                || v.queue != fin
                || v.tete >= 4096
                || v.tete & 15 != 0
                || (v.statut != 0 && v.statut != sequence);
            vu = v.tete == fin && v.statut == sequence;
            invalide || vu
        };
        if !attendre(&mut pret) || !vu || invalide {
            return None;
        }
        let v = lire();
        if v.faute != 0 || v.queue != fin || v.tete != fin || v.statut != sequence {
            return None;
        }
        Some(Recu {
            origine,
            sequence,
            premier: commandes[0],
            second: commandes.get(1).copied(),
            nombre: commandes.len(),
        })
    }

    /// Sous le verrou de l'unité, conserver les tables, les pages, les
    /// réservations et le compteur monotone même sur échec. La vue décrit
    /// la réservation détenue. Elle ne lit pas le PHY après remise locale.
    pub(crate) trait File {
        fn vue(&self) -> Option<Vue<'_>>;
        fn enlever_route(&mut self) -> Option<()>;
        fn enlever_contextes(&mut self) -> Option<()>;
        fn soumettre(&mut self, commandes: &[u64]) -> Option<Recu>;
    }

    struct Operation<A> {
        cible: Cible,
        alias: A,
        sequence: u32,
    }
    impl<A: AsRef<[u16]>> Operation<A> {
        fn verifier(&self, file: &impl File, present: bool) -> Option<()> {
            let v = file.vue()?;
            (v.cible == self.cible
                && v.alias == self.alias.as_ref()
                && v.destination.is_none()
                && v.present == present
                && v.sequence == self.sequence)
                .then_some(())
        }
        fn ordre(&mut self, file: &mut impl File, present: bool, cmd: &[u64]) -> Option<()> {
            self.verifier(file, present)?;
            let suivant = self.sequence.checked_add(1)?;
            let r = file.soumettre(cmd)?;
            if r.origine != (self.cible.unite, self.cible.service)
                || r.sequence != suivant
                || r.nombre != cmd.len()
                || r.premier != cmd[0]
                || r.second != cmd.get(1).copied()
                || cmd.len() > 2
            {
                return None;
            }
            self.sequence = suivant;
            self.verifier(file, present)
        }
        fn contexte(&mut self, file: &mut impl File, present: bool) -> Option<()> {
            let did = u64::from(self.cible.did) << 16;
            for i in 0..self.alias.as_ref().len() {
                let cc = (u64::from(self.alias.as_ref()[i]) << 32) | did | 0x31;
                if i + 1 == self.alias.as_ref().len() {
                    self.ordre(file, present, &[cc, did | 0xe2])?;
                } else {
                    self.ordre(file, present, &[cc])?;
                }
            }
            Some(())
        }
    }

    // IEC ne prouve ni purge LAPIC, ni arrêt MAC, ni fin du DMA.
    pub(crate) struct Irq<A> {
        op: Operation<A>,
        destination: u32,
        iec: u32,
    }
    impl<A> Irq<A> {
        // Le reçu doit porter sur la destination réservée et une
        // séquence postérieure, même si un voisin a avancé la file.
        pub(super) fn suit(&self, origine: (u32, u32)) -> bool {
            self.destination == origine.0 && self.iec > origine.1
        }
    }

    pub(super) fn admise(file: &impl File, cible: Cible, alias: &mut [u16]) -> Option<(u32, u32)> {
        let v = file.vue()?;
        let destination = v.destination?;
        if v.cible != cible
            || !v.present
            || destination == u32::MAX
            || cible.did == 0
            || cible.epoque == 0
            || cible.incarnation == 0
            || !v.alias.contains(&cible.sid)
            || v.alias.len() > usize::from(u16::MAX) + 1
        {
            return None;
        }
        // Taille découverte. Rejeter les doublons en conservant l'ordre de
        // publication, même pour des SID discontinus. Aucun quota arbitraire.
        if v.alias != alias {
            return None;
        }
        alias.sort_unstable();
        if alias.windows(2).any(|p| p[0] == p[1]) {
            return None;
        }
        alias.copy_from_slice(v.alias);
        Some((destination, v.sequence))
    }

    pub(crate) fn retirer_irq<A: AsRef<[u16]> + AsMut<[u16]>>(
        file: &mut impl File,
        cible: Cible,
        mut alias: A,
    ) -> Option<Irq<A>> {
        let (destination, sequence) = admise(file, cible, alias.as_mut())?;
        let mut op = Operation {
            cible,
            alias,
            sequence,
        };
        file.enlever_route()?;
        op.ordre(file, true, &[(u64::from(cible.index) << 32) | 0x14])?;
        Some(Irq {
            iec: op.sequence,
            op,
            destination,
        })
    }

    pub(crate) struct Fin<A> {
        irq: Irq<A>,
        avant_retrait: u32,
    }
    pub(crate) fn retirer_dma<A: AsRef<[u16]>>(
        file: &mut impl File,
        cible: Cible,
        mut irq: Irq<A>,
    ) -> Option<Fin<A>> {
        let op = &mut irq.op;
        // Pendant la purge du LAPIC un voisin peut avancer la file commune.
        // Le domaine et son index restent réservés au même bail sous garde.
        let courant = file.vue()?.sequence;
        if op.cible != cible || courant < irq.iec {
            return None;
        }
        op.sequence = courant;
        op.verifier(file, true)?;
        op.contexte(file, true)?;
        let avant_retrait = op.sequence;
        file.enlever_contextes()?;
        op.contexte(file, false)?;
        Some(Fin { irq, avant_retrait })
    }
    impl<A: AsRef<[u16]>> Fin<A> {
        pub(crate) fn verifier(&self, file: &impl File, cible: Cible) -> Option<()> {
            (self.irq.op.cible == cible).then_some(())?;
            self.irq.op.verifier(file, false)
        }
        // Diagnostic seulement. Aucun chemin de reconstruction depuis ces nombres.
        pub(crate) fn mesures(self) -> (Cible, usize, u32, [u32; 3]) {
            (
                self.irq.op.cible,
                self.irq.op.alias.as_ref().len(),
                self.irq.destination,
                [self.irq.iec, self.avant_retrait, self.irq.op.sequence],
            )
        }
    }
}

/// Fin d'un bail déjà pris. Aucun constructeur de titre, aucune entrée Live.
/// Les méthodes sont celles du gestionnaire privilégié sous exclusion continue.
/// Elles doivent vérifier les effets achevés, refuser tout délai ou doute et
/// conserver les réservations dans le registre durable (y compris sur abandon).
/// Une réponse du client ne peut qu'opposer un veto.
#[allow(dead_code)]
pub(crate) mod retrait {
    use super::super::suivi_irq::Suivi;
    use super::{Etat, Mac, Ordre, Port, acquits};

    use super::super::suivi_irq::files::anneaux::{self, programmer};
    pub(crate) use super::super::suivi_irq::files::anneaux::{
        Bases, CanalAnneaux, MotAnneau, PlanAnneaux,
    };

    /// Seul le banc RAM implémente cette interface. Aucun ordre MMIO ou
    /// droit supplémentaire. Le producteur maintient exclusion, domaine,
    /// identité, état des voisins et journal aux bornes et entre elles.
    pub(crate) trait ActiviteModele<K>: Autorite<K> {
        fn preparer_modele(
            &mut self,
            cle: &K,
            transmettre: &mut dyn FnMut(
                &mut Self,
                &dyn CanalAnneaux<acquits::Cible>,
                acquits::Cible,
                PlanAnneaux,
            ) -> Option<()>,
        ) -> Option<()>;
        fn ouvrir_modele(&mut self, cle: &K) -> Option<()>;
        fn echanger_modele(&mut self, cle: &K) -> Option<()>;
        fn fermer_modele(&mut self, cle: &K) -> Option<()>;
    }

    /// Transport de laboratoire, en lecture Clause 22 uniquement. La page,
    /// l'exclusion, l'identité et la génération doivent rester acquises.
    /// Aucun appel MMIO et aucun droit BAR pour le pilote.
    pub(crate) trait CanalPhy {
        fn garde(&self, cible: acquits::Cible, numero: u64) -> Option<()>;
        fn demander(&mut self, numero: u64, registre: u8, commande: u32) -> Option<()>;
        fn relire(&mut self) -> Option<(u64, u32)>;
    }
    fn commande_lecture(alx: bool, registre: u8) -> Option<u32> {
        (matches!(registre, 1..=3) || alx && matches!(registre, 17 | 19))
            .then_some((if alx { 0x07a0_0000 } else { 0x0840_0000 }) | (u32::from(registre) << 16))
    }

    pub(crate) fn lire_phy(
        canal: &mut impl CanalPhy,
        cible: acquits::Cible,
        numero: u64,
        registre: u8,
        commande: u32,
        essais: usize,
    ) -> Option<u32> {
        let alx = match super::profil(cible.pci.0, cible.pci.1)? {
            Mac::Tgp => false,
            Mac::Alx => true,
        };
        if numero == 0 || essais == 0 {
            return None;
        }
        let attendu = commande_lecture(alx, registre)?;
        if commande != attendu {
            return None;
        }
        canal.garde(cible, numero)?;
        canal.demander(numero, registre, attendu)?;
        for _ in 0..essais {
            canal.garde(cible, numero)?;
            let (n, v) = canal.relire()?;
            canal.garde(cible, numero)?;
            if n != numero || v == u32::MAX {
                return None;
            }
            let pret = if alx {
                v & ((1 << 27) | (1 << 23)) == 0
            } else {
                v & (1 << 28) != 0
            };
            if pret {
                let echo = if alx {
                    attendu & !(1 << 23)
                } else {
                    attendu | (1 << 28)
                };
                return (v & 0xffff_0000 == echo && v as u16 != u16::MAX).then_some(v);
            }
        }
        None
    }

    /// Le contrôleur intercepté consomme les mots déposés dans la fenêtre du
    /// Port et y fait progresser le résultat. Il fournit la corrélation avec
    /// la transaction, jamais les données lues par le courtier. Le numéro 0
    /// atteste ici la remise sans commande héritée, indépendamment du registre.
    pub(crate) trait TransportIdentite {
        fn garde(&self, cible: acquits::Cible, numero: u64) -> Option<()>;
        fn derniere_fin(&mut self) -> Option<u64>;
        fn apres_depot(&mut self, numero: u64, registre: u8) -> Option<()>;
        fn progresser(&mut self) -> Option<u64>;
    }

    enum MotPhy<'a> {
        Deposer(u32),
        Lire(&'a mut Option<u32>),
    }
    struct CommandeIdentite<'a, T, F, H> {
        canal: &'a mut T,
        verifier: F,
        acces: H,
    }
    impl<T: TransportIdentite, F: FnMut() -> Option<()>, H: FnMut(MotPhy<'_>) -> Option<()>>
        CommandeIdentite<'_, T, F, H>
    {
        fn lire(&mut self) -> Option<u32> {
            (self.verifier)()?;
            let mut mot = None;
            (self.acces)(MotPhy::Lire(&mut mot))?;
            (self.verifier)()?;
            mot
        }
    }
    impl<T: TransportIdentite, F: FnMut() -> Option<()>, H: FnMut(MotPhy<'_>) -> Option<()>>
        CanalPhy for CommandeIdentite<'_, T, F, H>
    {
        fn garde(&self, c: acquits::Cible, n: u64) -> Option<()> {
            self.canal.garde(c, n)
        }
        fn demander(&mut self, n: u64, r: u8, cmd: u32) -> Option<()> {
            // lire_phy a vérifié la commande canonique pour la variante.
            matches!((n, r), (1, 2) | (2, 3)).then_some(())?;
            (self.verifier)()?;
            (self.acces)(MotPhy::Deposer(cmd))?;
            self.canal.apres_depot(n, r)?;
            (self.verifier)()
        }
        fn relire(&mut self) -> Option<(u64, u32)> {
            (self.verifier)()?;
            let n = self.canal.progresser()?;
            Some((n, self.lire()?))
        }
    }

    pub(in super::super) fn identifier_phy<K: Eq>(
        canal: &mut impl TransportIdentite,
        cle: &K,
        cible: acquits::Cible,
        bar: (u64, usize),
        registre_pris: (u64, usize),
        verifier: impl FnMut() -> Option<()>,
        mut avec_moteur: impl FnMut(
            &mut dyn FnMut(super::Moteur<'_, '_, K>) -> Option<()>,
        ) -> Option<()>,
    ) -> Option<u32> {
        // Le canal garde l'exclusivité du moteur même entre deux accès.
        // Aucun appel à la régie depuis l'emprunt borné du Port pris.
        let acces = |mot: MotPhy<'_>| {
            let mut demande = Some(mot);
            avec_moteur(&mut |m| {
                let p = m.0;
                let adresse = p.registre_identification(cle, cible.pci, bar)?;
                (adresse == registre_pris && adresse.1 % 4 == 0).then_some(())?;
                p.detenu_au_repos()?;
                // Vue UC/NX détenue par le Port, mot de 32 bits borné par
                // registre_identification. Seul le banc fournit ce prêt.
                let ptr = adresse.1 as *mut u32;
                let mot = demande.take()?;
                #[cfg(test)]
                p.noter_io();
                match mot {
                    MotPhy::Deposer(cmd) => unsafe { ptr.write_volatile(cmd) },
                    MotPhy::Lire(retour) => *retour = Some(unsafe { ptr.read_volatile() }),
                }
                Some(())
            })?;
            demande.is_none().then_some(())
        };
        let mut op = CommandeIdentite {
            canal,
            verifier,
            acces,
        };
        let alx = super::profil(cible.pci.0, cible.pci.1)? == Mac::Alx;
        let mut precedent = None;
        let mut id = 0u32;
        // Deux commandes par incarnation et quatre lectures par commande :
        // bornes du profil intercepté, sans hypothèse sur le temps du silicium.
        for (numero, registre) in [(1, 2), (2, 3)] {
            (op.verifier)()?;
            op.garde(cible, numero)?;
            let n = op.canal.derniere_fin()?;
            let etat = op.lire()?;
            let libre = if alx {
                etat & ((1 << 27) | (1 << 23)) == 0
            } else {
                etat & ((1 << 28) | (1 << 30)) == 1 << 28
            };
            if n != numero - 1
                || !libre
                || etat == u32::MAX
                || precedent.is_some_and(|mot| mot != etat)
            {
                return None;
            }
            let cmd = commande_lecture(alx, registre)?;
            let v = lire_phy(&mut op, cible, numero, registre, cmd, 4)?;
            precedent = Some(v);
            id = (id << 16) | u32::from(v as u16);
        }
        (op.verifier)()?;
        (!matches!(id >> 4, 0 | 0x0fff_ffff)).then_some(id)
    }

    /// Observations supplémentaires du chemin actif RAM. Les deux lectures
    /// encadrent la barrière de transactions. Ni délai ni reset compensatoire.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum ReposActif {
        Tgp { anneaux: u16, mdic: u32 },
        Alx { mac: u32, mdio: u32 },
    }
    impl ReposActif {
        pub(in super::super) fn conforme(self, mac: Mac) -> Option<Self> {
            match (self, mac) {
                (Self::Tgp { anneaux, mdic }, Mac::Tgp)
                    if anneaux != u16::MAX
                        && anneaux & 0x100 == 0
                        && mdic & ((1 << 28) | (1 << 30)) == 1 << 28 =>
                {
                    Some(self)
                }
                (Self::Alx { mac, mdio }, Mac::Alx)
                    if mac & 15 == 0 && mdio & ((1 << 27) | (1 << 23)) == 0 =>
                {
                    Some(self)
                }
                _ => None,
            }
        }
    }

    use super::super::suivi_irq::files::Constat as ConstatFiles;
    pub(crate) trait Autorite<K> {
        // Réservé au retrait actif. Lecture privilégiée indépendante du
        // rapport pilote, sous la garde de la même cible et du même lot.
        // Après Rendre, ne consulter que les observations déjà épinglées
        // et les sources RAM fermées, jamais reprendre le PHY.
        fn files(&self, _: &K, _: acquits::Cible) -> Option<ConstatFiles<acquits::Cible>> {
            None
        }
        // Absence bloquante pour tout cycle actif. Aucun changement de la
        // voie historique fermée qui ne consulte pas ce constat.
        fn repos_actif(&self, _: &K) -> Option<ReposActif> {
            None
        }
        // Titre unique non copiable, sans libération implicite. La table reste
        // propriétaire des allocations même si le titre est perdu.
        type Lot;
        type Alias: AsRef<[u16]> + AsMut<[u16]>;
        fn alias(&self, cle: &K, lot: &Self::Lot) -> Option<Self::Alias>;
        // Même fonction, incarnation, domaine, pages et voisins à chaque borne.
        // Après restitution, ce contrôle ne doit pas nécessiter le PHY.
        fn garde(&self, cle: &K, lot: &Self::Lot, pci: (u32, u32), bar: (u64, usize))
        -> Option<()>;
        // Fermer aussi les délégations CPU et attendre leurs utilisateurs.
        fn revoquer(&mut self, cle: &K) -> Option<()>;
        // Même compteur pour toute l'incarnation. Aucun recyclage du compteur.
        fn irq(&self) -> &Suivi;
        fn masquer_irq(&mut self, cle: &K) -> Option<()>;
        // Barrière après chaque commande du port. Sur RAM seulement, le
        // modèle reproduit ici l'effet IMC sur IMS.
        fn apres_ordre(&mut self, cle: &K, indice: usize) -> Option<()>;
        // Inclut les écritures postées et prêts. Le repos du MAC ne suffit pas.
        fn drainer(&mut self, cle: &K) -> Option<()>;
        fn purger_irq(&mut self, cle: &K) -> Option<()>;
        // Identité réservée dans le registre du gestionnaire. Refuser si la
        // garde héritée est inconnue. Aucun WAIT terminal ne peut la créer.
        fn cible(&self, cle: &K, lot: &Self::Lot) -> Option<acquits::Cible>;
        fn unite(&mut self) -> impl acquits::File + '_;
        // Deux observations par famille et rapprochement des prêts du gestionnaire.
        type Constat: Eq;
        fn corroborer(&self, cle: &K) -> Option<Self::Constat>;
        // Établir la fin de toute production jusque dans les files et les
        // gestionnaires concurrents. Tenir cette exclusion jusqu'au transfert
        // du lot. Aucun échantillonnage final ne remplace cette obligation.
        fn fermer_sources(&mut self, cle: &K) -> Option<()>;
        // Vérifier chaque prêt et l'absence de tout autre utilisateur sous
        // exclusion. Aucun retour de page ici. Le lot reste épinglé jusqu'au
        // transfert final, y compris si un contrôle ultérieur échoue.
        fn solder_prets(
            &mut self,
            cle: &K,
            avant: &Self::Constat,
            fin: &acquits::Fin<Self::Alias>,
        ) -> Option<()>;
        // Après restitution locale, sans reprendre la main sur le PHY.
        fn confirme_scellement(&self, cle: &K, avant: &Self::Constat) -> Option<()>;
        // Interdire toute nouvelle utilisation dans la table, même si les
        // délégations antérieures n'ont pas toutes pu être retirées. Conserver
        // aussi les dépendances des mappings et la garde. Aucun accès matériel.
        fn isoler(&mut self, cle: &K);
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Refus {
        Perime,
        Quarantaine,
        DejaRendu,
    }

    /// Le propriétaire conserve cette entrée dans sa table. Seul Ok transfère
    /// les réservations. Un jeton périmé ne peut pas fermer le bail courant.
    #[must_use]
    pub(crate) struct Retenue<'a, K, R: Autorite<K>> {
        port: Port<'a, K>,
        regie: R,
        lot: Option<R::Lot>,
        origine: Option<(acquits::Cible, R::Alias)>,
        route_prise: Option<(u32, u32)>,
        bloque: bool,
    }

    impl<K, R: Autorite<K>> Drop for Retenue<'_, K, R> {
        fn drop(&mut self) {
            // Si le gestionnaire abandonne un bail ouvert, verrouiller son
            // entrée. Le titre n'a pas de destructeur pouvant libérer les
            // réservations, qui restent inscrites dans le registre externe.
            if self.lot.is_some() && !self.bloque {
                self.regie.irq().bloquer();
                self.regie.isoler(&self.port.cle);
            }
        }
    }

    impl<'a, K: Eq, R: Autorite<K>> Retenue<'a, K, R> {
        /// La clé n'est jamais recyclée. Sous exclusion continue, le
        /// gestionnaire transfère le port déjà pris et le titre unique du lot.
        /// Les pages et droits sont épinglés indépendamment dans sa table.
        pub(crate) fn lier(port: Port<'a, K>, regie: R, lot: R::Lot) -> Self {
            const {
                assert!(!core::mem::needs_drop::<R::Lot>());
            }
            let origine = regie
                .cible(&port.cle, &lot)
                .zip(regie.alias(&port.cle, &lot));
            Self {
                origine,
                route_prise: None,
                port,
                regie,
                lot: Some(lot),
                bloque: false,
            }
        }

        /// Prise sous le verrou du courtier, après réservation du lot et
        /// installation vérifiée des traductions. Le port reste privé et
        /// fermé jusqu'au dernier contrôle. Aucun titre issu du pilote.
        ///
        /// # Safety
        /// Même exclusion et mêmes mappings que Port::lier. En particulier
        /// une délégation de lecture passive ne convient jamais. L'autorité
        /// conserve le lot hors de cet objet, y compris si la prise échoue.
        pub(crate) unsafe fn prendre(
            cle: K,
            mut regie: R,
            lot: R::Lot,
            pci: (u32, u32),
            bar: (u64, usize),
            cfg: usize,
            vue: usize,
            titres: &'a [(u16, u32)],
        ) -> Result<Self, Refus>
        where
            K: Copy,
        {
            const {
                assert!(!core::mem::needs_drop::<R::Lot>());
            }
            let prise = (|| {
                regie.irq().disponible_pour_prise().then_some(())?;
                let c = regie.cible(&cle, &lot)?;
                let mut alias = regie.alias(&cle, &lot)?;
                let mut route = None;
                let mut controle = || {
                    if !regie.irq().disponible_pour_prise() || c.pci != pci {
                        return None;
                    }
                    regie.garde(&cle, &lot, pci, bar)?;
                    (regie.cible(&cle, &lot)? == c).then_some(())?;
                    let v = acquits::admise(&regie.unite(), c, alias.as_mut())?;
                    prolonger(&mut route, v)?;
                    regie.irq().disponible_pour_prise().then_some(())
                };
                // Aucun déréférencement de cfg ou vue avant cette borne.
                controle()?;
                let mut port =
                    unsafe { Port::lier(cle, cfg, vue, bar.1, bar.0, pci.0, pci.1, titres)? };
                port.prendre_sous_garde(&cle, &mut controle)?;
                controle()?;
                regie.irq().ouvrir_pour_prise().then_some(())?;
                Some((port, c, alias, route?))
            })();
            let Some((port, c, alias, route)) = prise else {
                regie.irq().bloquer();
                regie.isoler(&cle);
                return Err(Refus::Quarantaine);
            };
            let mut r = Self {
                origine: Some((c, alias)),
                route_prise: Some(route),
                port,
                regie,
                lot: Some(lot),
                bloque: false,
            };
            if r.interdit(&cle) {
                return Err(Refus::Quarantaine);
            }
            Ok(r)
        }

        /// Veto supplémentaire pour toute utilisation sous le même verrou.
        /// Aucun résultat ne dispense de contrôler les droits et la garde.
        pub(crate) fn interdit(&mut self, cle: &K) -> bool {
            if *cle != self.port.cle || self.bloque {
                return true;
            }
            let Some(lot) = self.lot.as_ref() else {
                return true;
            };
            if self.port.etat != Etat::Pris(0)
                || !self.regie.irq().ouvert()
                || self.origine.as_mut().is_none_or(|(c, a)| {
                    borne(&self.port, &self.regie, cle, lot, *c).is_none()
                        || acquits::admise(&self.regie.unite(), *c, a.as_mut())
                            .and_then(|v| match self.route_prise {
                                Some(_) => prolonger(&mut self.route_prise, v),
                                None => Some(()),
                            })
                            .is_none()
                })
            {
                self.isoler();
                return true;
            }
            false
        }

        fn isoler(&mut self) {
            self.bloque = true;
            self.port.etat = Etat::Quarantaine;
            self.regie.irq().bloquer();
            self.regie.isoler(&self.port.cle);
        }

        pub(crate) fn en_quarantaine(&self) -> bool {
            self.bloque && self.lot.is_some()
        }

        /// Un cycle sous exclusion unique. Ne rendre le titre qu'après
        /// le même retrait terminal que pour le chemin fermé.
        pub(crate) fn cycle_modele(&mut self, cle: &K) -> Result<R::Lot, Refus>
        where
            R: ActiviteModele<K>,
        {
            if *cle != self.port.cle {
                return Err(Refus::Perime);
            }
            if self.lot.is_none() {
                return Err(Refus::DejaRendu);
            }
            if self.bloque {
                return Err(Refus::Quarantaine);
            }
            let Some(route) = self.activite(cle) else {
                self.isoler();
                return Err(Refus::Quarantaine);
            };
            self.retirer_avec(cle, Some(route), |p, r, k, l, c| {
                borne(p, r, k, l, c)?;
                p.verifier_commande(true)?;
                r.fermer_modele(k)?;
                p.detention()
            })
        }

        fn activite(&mut self, cle: &K) -> Option<(u32, u32)>
        where
            R: ActiviteModele<K>,
        {
            let lot = self.lot.as_ref()?;
            let (c, a) = self.origine.as_mut()?;
            let p = &self.port;
            let r = &mut self.regie;
            let mut controle = |r: &mut R, actif: bool| {
                borne(p, r, cle, lot, *c)?;
                if p.etat != Etat::Pris(0) || !r.irq().ouvert() {
                    return None;
                }
                if actif {
                    p.verifier_commande(true)?;
                    if p.mac == Mac::Tgp && p.valeur()? != p.initial | 32 {
                        return None;
                    }
                } else {
                    p.detention()?;
                    p.repos()?;
                }
                acquits::admise(&r.unite(), *c, a.as_mut())
            };
            let origine = controle(r, false)?;
            // Une liaison historique déjà prise ne suffit pas à autoriser
            // une activité. Conserver la destination observée dès la prise.
            self.route_prise?;
            prolonger(&mut self.route_prise, origine)?;
            let mut dernier = origine;
            let mut tente = false;
            let mut acquis = false;
            r.preparer_modele(cle, &mut |regie, canal, source, plan| {
                acquis = false;
                if core::mem::replace(&mut tente, true) || source != *c {
                    return None;
                }
                let mac = match super::profil(c.pci.0, c.pci.1)? {
                    Mac::Tgp => anneaux::Mac::Tgp,
                    Mac::Alx => anneaux::Mac::Alx,
                };
                programmer(mac, *c, p.taille, canal, plan, || {
                    let v = controle(regie, false)?;
                    (v.0 == dernier.0 && v.1 >= dernier.1).then_some(())?;
                    dernier = v;
                    Some(())
                })?;
                acquis = true;
                Some(())
            })?;
            acquis.then_some(())?;
            let pret = controle(r, false)?;
            (pret.0 == dernier.0 && pret.1 >= dernier.1).then_some(())?;
            r.ouvrir_modele(cle)?;
            let avant = controle(r, true)?;
            (avant.0 == pret.0 && avant.1 >= pret.1).then_some(())?;
            r.echanger_modele(cle)?;
            let apres = controle(r, true)?;
            (apres.0 == avant.0 && apres.1 >= avant.1).then_some(apres)
        }

        pub(crate) fn retirer(&mut self, cle: &K) -> Result<R::Lot, Refus> {
            if self.route_prise.is_some()
                && self.lot.is_some()
                && *cle == self.port.cle
                && self.interdit(cle)
            {
                return Err(Refus::Quarantaine);
            }
            self.retirer_avec(cle, None, |_, _, _, _, _| Some(()))
        }
        fn retirer_avec(
            &mut self,
            cle: &K,
            route_active: Option<(u32, u32)>,
            fermer: impl FnOnce(&Port<'_, K>, &mut R, &K, &R::Lot, acquits::Cible) -> Option<()>,
        ) -> Result<R::Lot, Refus> {
            if *cle != self.port.cle {
                return Err(Refus::Perime);
            }
            let lot = self.lot.as_ref().ok_or(Refus::DejaRendu)?;
            if self.bloque {
                return Err(Refus::Quarantaine);
            }
            self.bloque = true;
            if self
                .origine
                .take()
                .and_then(|(c, a)| {
                    terminer(
                        &mut self.port,
                        cle,
                        &mut self.regie,
                        lot,
                        c,
                        a,
                        route_active.or(self.route_prise),
                        route_active.is_some(),
                        Historique,
                        fermer,
                    )
                })
                .is_none()
            {
                self.isoler();
                return Err(Refus::Quarantaine);
            }
            self.lot.take().ok_or(Refus::Quarantaine)
        }
    }

    fn prolonger(route: &mut Option<(u32, u32)>, v: (u32, u32)) -> Option<()> {
        if route.is_some_and(|(d, s)| d != v.0 || v.1 < s) {
            return None;
        }
        *route = Some(v);
        Some(())
    }

    fn borne<K, R: Autorite<K>>(
        p: &Port<'_, K>,
        r: &R,
        cle: &K,
        lot: &R::Lot,
        cible: acquits::Cible,
    ) -> Option<()> {
        (!r.irq().incident()).then_some(())?;
        r.garde(cle, lot, (p.id, p.cr), (p.bus, p.taille))?;
        (r.cible(cle, lot)? == cible && cible.pci == (p.id, p.cr)).then_some(())?;
        (!r.irq().incident()).then_some(())
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum BorneRetrait {
        Entree,
        Revocation,
        Masque,
        Arret(usize),
        Repos,
        Drainage,
        PurgeAvant,
        Iec,
        PurgeApres,
        DmaAvant,
        DmaApres,
        Sources,
        Prets,
        AvantRetour,
        RetourPort,
        Rendre,
    }

    // La voie historique emprunte la file à la régie. Sous UNITES, la voie
    // programmée utilise exclusivement la file de l'unité déjà verrouillée.
    pub(in super::super) trait Chemin<K, R: Autorite<K>> {
        fn file<'a>(&'a mut self, r: &'a mut R) -> impl acquits::File + 'a
        where
            K: 'a;
        fn verifier(&mut self, r: &R, b: BorneRetrait) -> Option<()>;
    }

    struct Historique;
    impl<K, R: Autorite<K>> Chemin<K, R> for Historique {
        fn file<'a>(&'a mut self, r: &'a mut R) -> impl acquits::File + 'a
        where
            K: 'a,
        {
            r.unite()
        }
        // Pas de droit de programmation sur ce chemin. Seules les obligations
        // originelles de Retenue s'appliquent, sans acquittement additionnel.
        fn verifier(&mut self, _: &R, _: BorneRetrait) -> Option<()> {
            Some(())
        }
    }

    pub(in super::super) fn terminer<K: Eq, R: Autorite<K>>(
        p: &mut Port<'_, K>,
        cle: &K,
        r: &mut R,
        lot: &R::Lot,
        cible: acquits::Cible,
        mut alias: R::Alias,
        // Même sans activité, la route constatée lors de la prise
        // reste contraignante jusqu'au reçu de retrait de l'IRTE.
        route_attendue: Option<(u32, u32)>,
        actif: bool,
        mut chemin: impl Chemin<K, R>,
        fermer: impl FnOnce(&Port<'_, K>, &mut R, &K, &R::Lot, acquits::Cible) -> Option<()>,
    ) -> Option<()> {
        borne(p, r, cle, lot, cible)?;
        use BorneRetrait::*;
        chemin.verifier(r, Entree)?;
        let debut = acquits::admise(&chemin.file(r), cible, alias.as_mut())?;
        if let Some((destination, minimum)) = route_attendue {
            (debut.0 == destination && debut.1 >= minimum).then_some(())?;
        }
        if p.etat != Etat::Pris(0) || !r.irq().ouvert() {
            return None;
        }
        r.revoquer(cle)?;
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, Revocation)?;
        r.masquer_irq(cle)?;
        r.irq().geler().then_some(())?;
        let avis_geles = r.irq().nombre();
        chemin.verifier(r, Masque)?;
        fermer(p, r, cle, lot, cible)?;
        // La première opération Arreter exige de nouveau la détention
        // fermée, y compris BME éteint et le titre de la MAC.
        let (nombre, acquis) = match p.mac {
            Mac::Tgp => (3, p.initial | 32),
            Mac::Alx => (4, p.initial), // INTx reste masqué, y compris au retour.
        };
        for i in 0..nombre {
            borne(p, r, cle, lot, cible)?;
            chemin.verifier(r, Arret(i))?;
            p.appliquer(cle, Ordre::Arreter(i), None)?;
            borne(p, r, cle, lot, cible)?;
            r.apres_ordre(cle, i)?;
        }
        borne(p, r, cle, lot, cible)?;
        p.detention()?;
        p.repos()?;
        let repos = if actif {
            Some(r.repos_actif(cle)?.conforme(p.mac)?)
        } else {
            None
        };
        chemin.verifier(r, Repos)?;
        r.drainer(cle)?;
        borne(p, r, cle, lot, cible)?;
        // La régie ne remplace pas l'observation du Port pris. Même sans
        // trafic, refuser une perte de SWFLAG, du masque INTx ou du repos
        // avant de poursuivre le retrait de la route et des traductions.
        p.detention()?;
        p.repos()?;
        if let Some(avant) = repos {
            (r.repos_actif(cle)?.conforme(p.mac)? == avant).then_some(())?;
            borne(p, r, cle, lot, cible)?;
        }
        chemin.verifier(r, Drainage)?;
        r.purger_irq(cle)?;
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, PurgeAvant)?;
        let avant = if route_attendue.is_some() {
            let v = acquits::admise(&chemin.file(r), cible, alias.as_mut())?;
            (v.0 == debut.0 && v.1 >= debut.1).then_some(())?;
            Some(v)
        } else {
            None
        };
        let irq = acquits::retirer_irq(&mut chemin.file(r), cible, alias)?;
        if let Some(v) = avant {
            irq.suit(v).then_some(())?
        }
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, Iec)?;
        // La purge antérieure ne couvre pas la fenêtre de retrait de l'IRTE.
        r.purger_irq(cle)?;
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, PurgeApres)?;
        let fin = acquits::retirer_dma(&mut chemin.file(r), cible, irq)?;
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, DmaApres)?;
        let avant = r.corroborer(cle)?;
        let files = if actif {
            Some(r.files(cle, cible)?.pour(&cible)?)
        } else {
            None
        };
        let verifier_files = |r: &R| {
            if let Some(attendu) = files {
                (r.files(cle, cible)?.pour(&cible)? == attendu).then_some(())?;
            }
            Some(())
        };
        borne(p, r, cle, lot, cible)?;
        r.fermer_sources(cle)?;
        borne(p, r, cle, lot, cible)?;
        // Dernière observation locale après fermeture des sources, avant
        // scellement. Le retour du Port interdit ensuite toute reprise.
        p.detention()?;
        p.repos()?;
        if let Some(debut) = repos {
            (r.repos_actif(cle)?.conforme(p.mac)? == debut).then_some(())?;
        }
        chemin.verifier(r, Sources)?;
        r.irq().sceller().then_some(())?;
        borne(p, r, cle, lot, cible)?;
        r.confirme_scellement(cle, &avant)?;
        borne(p, r, cle, lot, cible)?;
        (r.corroborer(cle)? == avant).then_some(())?;
        borne(p, r, cle, lot, cible)?;
        fin.verifier(&chemin.file(r), cible)?;
        verifier_files(r)?;
        r.solder_prets(cle, &avant, &fin)?;
        chemin.verifier(r, Prets)?;
        verifier_files(r)?;
        borne(p, r, cle, lot, cible)?;
        fin.verifier(&chemin.file(r), cible)?;
        chemin.verifier(r, AvantRetour)?;
        // Un nouveau gel peut conserver le même compteur sans le scellement.
        r.irq().scelle_avec(avis_geles).then_some(())?;
        p.appliquer(cle, Ordre::Rendre, Some([acquis, p.initial]))?;
        borne(p, r, cle, lot, cible)?;
        r.confirme_scellement(cle, &avant)?;
        fin.verifier(&chemin.file(r), cible)?;
        verifier_files(r)?;
        borne(p, r, cle, lot, cible)?;
        chemin.verifier(r, RetourPort)?;
        r.irq().scelle_avec(avis_geles).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[repr(align(4096))]
    struct Banc {
        pci: [u32; 1024],
        bar: [u32; 8192],
    }
    fn banc(tgp: bool) -> (Box<Banc>, Vec<(u16, u32)>) {
        let (id, cr) = if tgp {
            (0x15fc8086, 0x02000020)
        } else {
            (0xe0a11969, 0x02000010)
        };
        let t = vec![
            (0, id),
            (4, 0x80100402),
            (8, cr),
            (12, 0),
            (16, 0x8000),
            (52, 128),
            (128, 0x30001),
        ];
        let mut b = Box::new(Banc {
            pci: [0; 1024],
            bar: [0; 8192],
        });
        for &(o, v) in &t {
            b.pci[usize::from(o) / 4] = v;
        }
        b.bar[0x5f04 / 4] = 4096;
        b.bar[0xf00 / 4] = 0x12340000;
        (b, t)
    }
    // Mappings alignés de RAM. Ne jamais fournir une adresse PCI réelle.
    unsafe fn ouvrir<'a>(b: *mut Banc, t: &'a [(u16, u32)]) -> Option<Port<'a, u64>> {
        unsafe {
            Port::lier(
                7,
                core::ptr::addr_of_mut!((*b).pci) as usize,
                core::ptr::addr_of_mut!((*b).bar) as usize,
                32768,
                0x8000,
                t[0].1,
                t[2].1,
                t,
            )
        }
    }
    #[test]
    fn port_pris_borne_les_mots_du_plan() {
        use super::super::suivi_irq::files::anneaux::Bases;
        for tgp in [true, false] {
            let (mut b, titres) = banc(tgp);
            let mut p = unsafe { ouvrir(&raw mut *b, &titres) }.unwrap();
            let pci = (titres[0].1, titres[2].1);
            let bar = (0x8000, 32768);
            let bases = Bases {
                tx: 4096,
                rx: 8192,
                retour: (!tgp).then_some(12288),
            };
            assert!(p.registres_anneaux(&7, pci, bar, bases).is_none());
            p.prendre_sous_garde(&7, &mut || Some(())).unwrap();
            assert!(p.registres_anneaux(&8, pci, bar, bases).is_none());
            let mots = p.registres_anneaux(&7, pci, bar, bases).unwrap();
            let off = if tgp { 0x3800 } else { 0x1580 };
            let avant = b.bar;
            for mot in [
                (off, 16, 4096),
                (off, 32, 8192),
                (off + 1, 32, 4096),
                (0x20, 32, 4096),
                (0x1600, 32, 1),
            ] {
                assert!(mots.deposer(mot).is_none());
            }
            assert_eq!(b.bar, avant);
            assert!(mots.observer(0x1534).is_none());
            mots.deposer((off, 32, 4096)).unwrap();
            assert_eq!(b.bar[usize::from(off) / 4], 4096);
            b.bar[usize::from(off) / 4] = 8192;
            assert_eq!(mots.observer(off), Some(8192));
        }
    }

    struct CauseRam {
        origine: OrigineCause,
        va: usize,
        offset: usize,
        delta: usize,
        effets: core::cell::Cell<(u32, u32)>,
        arrivee: u32,
    }
    impl SceauCauses for CauseRam {}
    impl InterceptionCauses for CauseRam {
        fn verifier(&self, o: OrigineCause, bus: u64, va: usize, delta: usize) -> Option<()> {
            (o == self.origine
                && va == self.va
                && bus == 0x8000 + self.offset as u64
                && delta == self.delta)
                .then_some(())
        }
        fn lecture_destructive(&self, brut: u32) {
            assert_eq!(self.effets.replace((1, brut)), (0, 0));
            unsafe { (self.va as *mut u32).write_volatile(self.arrivee) }
        }
        fn ecriture_w1c(&self, brut: u32, mot: u32) {
            let p = self.va as *mut u32;
            assert_eq!(unsafe { p.read_volatile() }, mot);
            assert_eq!(self.effets.replace((2, mot)), (0, 0));
            unsafe { p.write_volatile((brut & !mot) | self.arrivee) }
        }
        fn reste(&self) -> Option<u32> {
            Some(self.arrivee)
        }
    }

    fn origine_cause(titres: &[(u16, u32)]) -> OrigineCause {
        OrigineCause {
            cible: acquits::Cible {
                boot: [17; 16],
                titulaire: 7,
                incarnation: 2,
                epoque: 3,
                unite: 4096,
                segment: 0,
                sid: 31,
                pci: (titres[0].1, titres[2].1),
                did: 8,
                index: 4,
                vecteur: 72,
                service: [4096, 8192, 12288, 16384],
            },
            destination: 1,
            rang: 1,
            rx: false,
            autre_rang: None,
        }
    }

    #[test]
    fn causes_attribuees_et_conservees_aux_bornes() {
        for tgp in [true, false] {
            let (mut b, titres) = banc(tgp);
            let mut p = unsafe { ouvrir(&raw mut *b, &titres) }.unwrap();
            p.prendre_sous_garde(&7, &mut || Some(())).unwrap();
            let origine = origine_cause(&titres);
            let (offset, delta, tx, rx) = if tgp {
                (0xc0, 16, 1, 128)
            } else {
                (0x1600, 4, 0x8000, 0x10000)
            };
            for cas in 0..9 {
                let masque = if cas == 1 { rx } else { tx | rx };
                let brut = if cas == 5 { tx | 4 } else { tx };
                b.bar[offset / 4] = brut;
                b.bar[(offset + delta) / 4] = masque;
                let droit = CauseRam {
                    origine,
                    offset,
                    delta,
                    va: b.bar.as_mut_ptr() as usize + offset,
                    effets: core::cell::Cell::new((0, 0)),
                    arrivee: if cas == 6 { rx } else { 0 },
                };
                let mut o = origine;
                if cas == 2 {
                    o.cible.incarnation += 1;
                }
                if cas == 8 {
                    o.destination += 1;
                }
                let mut trace = None;
                let mut borne = 0;
                let ok = p.traiter_cause(&7, (0x8000, 32768), o, &droit, &mut trace, || {
                    borne += 1;
                    !matches!((cas, borne), (3, 2) | (4, 3) | (7, 4))
                });
                if matches!(cas, 1 | 2 | 3 | 8) {
                    assert!(ok.is_none() && trace.is_none());
                    assert_eq!((b.bar[offset / 4], droit.effets.get()), (brut, (0, 0)));
                    continue;
                }
                let preuve = trace.unwrap();
                assert_eq!(
                    (preuve.origine, preuve.masque, preuve.brut),
                    (o, masque, brut)
                );
                if tgp {
                    assert_eq!(droit.effets.get(), (1, brut));
                    assert_eq!(b.bar[offset / 4], droit.arrivee);
                    assert_eq!(preuve.w1c, None);
                    assert_eq!(ok.is_some(), cas == 0);
                } else if matches!(cas, 4 | 5 | 7) {
                    assert!(ok.is_none() && preuve.w1c.is_none());
                    assert_eq!(droit.effets.get(), (0, 0));
                    assert_eq!(b.bar[offset / 4], brut);
                } else {
                    assert_eq!(droit.effets.get(), (2, tx));
                    assert_eq!((preuve.w1c, preuve.residu), (Some(tx), Some(droit.arrivee)));
                    assert_eq!(ok.is_some(), cas == 0);
                }
                assert_eq!(preuve.terminee, ok.is_some());
                // Une tentative de réutiliser le même rang, ou une capture
                // interrompue, est refusée avant un second effet.
                assert!(
                    p.traiter_cause(&7, (0x8000, 32768), o, &droit, &mut trace, || true)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn deux_fins_une_capture_et_deux_rangs_non_rejouables() {
        for tgp in [true, false] {
            let (mut b, titres) = banc(tgp);
            let mut p = unsafe { ouvrir(&raw mut *b, &titres) }.unwrap();
            p.prendre_sous_garde(&7, &mut || Some(())).unwrap();
            let bar = (0x8000, 32768);
            let (offset, delta, tx, rx) = if tgp {
                (0xc0, 16, 1, 128)
            } else {
                (0x1600, 4, 0x8000, 0x10000)
            };
            let deux = tx | rx;
            b.bar[(offset + delta) / 4] = deux;
            let mixte = OrigineCause {
                rang: 257,
                autre_rang: Some(19),
                ..origine_cause(&titres)
            };
            let mut droit = CauseRam {
                origine: mixte,
                offset,
                delta,
                va: b.bar.as_mut_ptr() as usize + offset,
                effets: core::cell::Cell::new((0, 0)),
                arrivee: 0,
            };
            let mut trace = None;
            b.bar[offset / 4] = deux;
            p.traiter_cause(&7, bar, mixte, &droit, &mut trace, || true).unwrap();
            let valide = trace.unwrap();
            assert_eq!((valide.origine, valide.brut, valide.masque), (mixte, deux, deux));
            assert_eq!(valide.avant_w1c, (!tgp).then_some(deux));
            assert_eq!(valide.w1c, (!tgp).then_some(deux));
            assert_eq!(valide.residu, Some(0));
            assert!(valide.terminee);
            assert_eq!(droit.effets.take(), (if tgp { 1 } else { 2 }, deux));
            // Le rang du sens opposé appartient lui aussi à la capture.
            b.bar[offset / 4] = deux;
            for (sens, rang, autre_rang) in [
                (false, 257, Some(20)),
                (false, 258, Some(19)),
                (true, 19, None),
                (true, 20, Some(257)),
                (true, 20, Some(0)),
            ] {
                let o = OrigineCause { rx: sens, rang, autre_rang, ..mixte };
                droit.origine = o;
                assert!(p.traiter_cause(&7, bar, o, &droit, &mut trace, || true).is_none());
                assert_eq!((trace, droit.effets.get()), (Some(valide), (0, 0)));
            }
            // Mot incomplet, bit étranger, ou deux bits pour une seule origine.
            for (brut, autre_rang) in [
                (tx, Some(19)),
                (rx, Some(19)),
                (deux | 4, Some(19)),
                (deux, None),
            ] {
                let o = OrigineCause { autre_rang, ..mixte };
                droit.origine = o;
                trace = None;
                b.bar[offset / 4] = brut;
                assert!(p.traiter_cause(&7, bar, o, &droit, &mut trace, || true).is_none());
                let rejet = trace.unwrap();
                assert_eq!((rejet.origine, rejet.brut), (o, brut));
                assert!(!rejet.terminee && rejet.w1c.is_none());
                assert_eq!(droit.effets.take(), if tgp { (1, brut) } else { (0, 0) });
            }
            // Fermeture à chaque borne. Dès la première lecture, l'attribution
            // reste disponible même si la confirmation finale manque.
            droit.origine = mixte;
            for fermer in 1..=if tgp { 4 } else { 7 } {
                trace = None;
                b.bar[offset / 4] = deux;
                let mut borne = 0;
                let resultat = p.traiter_cause(&7, bar, mixte, &droit, &mut trace, || {
                    borne += 1;
                    borne != fermer
                });
                assert!(resultat.is_none());
                assert_eq!(trace.is_some(), fermer >= 3);
                if let Some(rejet) = trace {
                    assert_eq!((rejet.origine, rejet.brut), (mixte, deux));
                    assert!(!rejet.terminee);
                    assert_eq!(rejet.w1c, (fermer >= 6).then_some(deux));
                }
                let effet = if tgp { fermer >= 3 } else { fermer >= 6 };
                assert_eq!(droit.effets.take() != (0, 0), effet);
            }
        }
    }

    #[test]
    fn alx_intercalation_avant_et_apres_acquittement_mixte() {
        let (mut b, titres) = banc(false);
        let mut p = unsafe { ouvrir(&raw mut *b, &titres) }.unwrap();
        p.prendre_sous_garde(&7, &mut || Some(())).unwrap();
        let origine = OrigineCause {
            rang: 11,
            autre_rang: Some(513),
            ..origine_cause(&titres)
        };
        let mut droit = CauseRam {
            origine,
            offset: 0x1600,
            delta: 4,
            va: b.bar.as_mut_ptr() as usize + 0x1600,
            effets: core::cell::Cell::new((0, 0)),
            arrivee: 0,
        };
        let deux = 0x18000;
        b.bar[0x1604 / 4] = deux;
        for (avant, apres) in [(4, 0), (0, 0x8000), (0x10000, 0)] {
            b.bar[0x1600 / 4] = deux;
            droit.arrivee = apres;
            let mut trace = None;
            let mut borne = 0;
            let ok = p.traiter_cause(&7, (0x8000, 32768), origine, &droit, &mut trace, || {
                borne += 1;
                if borne == 3 {
                    b.bar[0x1600 / 4] |= avant;
                }
                true
            });
            let capture = trace.unwrap();
            assert_eq!((capture.origine, capture.brut), (origine, deux));
            assert_eq!(capture.avant_w1c, Some(deux | avant));
            let stable = (deux | avant) == deux;
            assert_eq!(capture.w1c, stable.then_some(deux));
            assert_eq!(capture.residu, stable.then_some(apres));
            assert_eq!(droit.effets.take(), if stable { (2, deux) } else { (0, 0) });
            // Une réaffirmation antérieure au dépôt sur le même bit est invisible.
            assert_eq!(ok.is_some(), stable && apres == 0);
            assert_eq!(capture.terminee, ok.is_some());
        }
        // Une seule fin TX justifiée à l'entrée, puis RX intercalé. L'édition
        // historique n'acquitte que TX et refuse le résidu. La variante mixte
        // voit le changement dès la relecture et ne dépose aucun W1C.
        let simple = OrigineCause { autre_rang: None, ..origine };
        droit.origine = simple;
        droit.arrivee = 0x10000;
        b.bar[0x1600 / 4] = 0x8000;
        let mut trace = None;
        let mut borne = 0;
        let ok = p.traiter_cause(&7, (0x8000, 32768), simple, &droit, &mut trace, || {
            borne += 1;
            if borne == 3 {
                b.bar[0x1600 / 4] |= droit.arrivee;
            }
            true
        });
        let capture = trace.unwrap();
        assert!(ok.is_none() && !capture.terminee);
        assert_eq!((capture.origine, capture.brut), (simple, 0x8000));
        if cfg!(feature = "ethernet-oem-mixte-ram") {
            assert_eq!(capture.avant_w1c, Some(deux));
            assert_eq!((capture.w1c, capture.residu), (None, None));
            assert_eq!((borne, droit.effets.get(), b.bar[0x1600 / 4]), (4, (0, 0), deux));
        } else {
            assert_eq!(capture.avant_w1c, None);
            assert_eq!((capture.w1c, capture.residu), (Some(0x8000), Some(0x10000)));
            assert_eq!(borne, 5);
            assert_eq!((droit.effets.get(), b.bar[0x1600 / 4]), ((2, 0x8000), 0x10000));
        }
    }

    #[test]
    fn traductions_exactes_sans_mapper_les_trous() {
        let pages = [(0, 0x20000), (0x5000, 0x25000)];
        let ok = |pa: u64, va: usize| pa + 0x10000 == va as u64;
        for mac in [Mac::Alx, Mac::Tgp] {
            assert!(
                mac.mots()
                    .iter()
                    .all(|o| mac.pages().contains(&(o & !4095)))
            );
        }
        assert_eq!(
            Mac::Alx.vue(0x10000, 32768, &[(4096, 0x21000)], ok),
            Some(0x20000)
        );
        assert_eq!(Mac::Tgp.vue(0x10000, 32768, &pages, ok), Some(0x20000));
        assert!(
            Mac::Tgp
                .vue(0x10000, 32768, &pages, |_, v| v != 0x25000)
                .is_none()
        );
        assert!(Mac::Tgp.vue(0x10000, 32768, &pages[..1], ok).is_none());
        assert!(Mac::Tgp.vue(0x10000, 32768, &[pages[0]; 2], ok).is_none());
        assert!(
            Mac::Tgp
                .vue(0x10000, 32768, &[pages[0], (0x5000, 0x26000)], |_, _| true)
                .is_none()
        );
        assert!(
            Mac::Tgp
                .vue(u64::MAX - 32767, 32768, &pages, |_, _| true)
                .is_none()
        );
    }
    #[test]
    fn deux_familles_arret_borne_sans_activer_intx() {
        for intel in [false, true] {
            let (mut b, t) = banc(intel);
            let ptr = &raw mut *b;
            let mut p = unsafe { ouvrir(ptr, &t) }.unwrap();
            let (paire, n) = transition_initiale(&p).unwrap();
            p.appliquer(&7, Ordre::Prendre, Some(paire)).unwrap();
            assert_eq!(b.pci[1], 0x80100402);
            assert_eq!(b.bar[0xf00 / 4], 0x12340000 + if intel { 32 } else { 0 });
            let champs = if intel {
                &[(0x100, 2), (0x400, 2)][..]
            } else {
                &[(0x15a0, 1 << 31), (0x1590, 32), (0x1480, 3)][..]
            };
            for &(o, m) in champs {
                b.bar[o / 4] = m | 0x1000;
            }
            let masque = if intel { 0xd0 } else { 0x1604 };
            b.bar[masque / 4] = 7;
            for i in 0..n {
                p.appliquer(&7, Ordre::Arreter(i), None).unwrap();
                if intel && i == 0 {
                    assert_eq!(b.bar[0xd8 / 4], u32::MAX);
                    b.bar[0xd0 / 4] = 0; // effet IMC simulé
                }
            }
            for &(o, _) in champs {
                assert_eq!(b.bar[o / 4], 0x1000);
            }
            p.appliquer(&7, Ordre::Rendre, Some([paire[1], paire[0]]))
                .unwrap();
            assert_eq!(p.etat, Etat::Rendu);
            assert_eq!(b.bar[0xf00 / 4], 0x12340000);
            assert_eq!(b.pci[1], 0x80100402);
            assert!(p.appliquer(&7, Ordre::Prendre, Some(paire)).is_none());
            assert!(p.mot(0xc0).is_none() && p.mot(0x1600).is_none());
        }
    }
    #[test]
    fn cycle_ferme_au_repos_et_cle_incorrecte() {
        for intel in [false, true] {
            for cle in [7, 8] {
                let (mut b, t) = banc(intel);
                let mut attendu = (b.pci, b.bar);
                let port = unsafe { ouvrir(&raw mut *b, &t) }.unwrap();
                let mut appels = 0;
                let resultat = port.cycle_ferme(&cle, || {
                    appels += 1;
                    Some(())
                });
                assert_eq!(resultat.is_some(), cle == 7);
                assert_eq!(
                    appels,
                    match (cle == 7, intel) {
                        (false, _) => 2,
                        (true, true) => 7,
                        (true, false) => 8,
                    }
                );
                if intel && cle == 7 {
                    attendu.1[0xd8 / 4] = u32::MAX;
                }
                assert_eq!(b.pci, attendu.0);
                assert!(b.bar == attendu.1);
            }
        }
    }

    // Trace RAM des bornes du véritable enchaînement. Après prise, rendre
    // les écritures d'arrêt observables en armant des bits fictifs sur RAM
    // seulement. Aucun effet de silicium ni événement IRQ n'est simulé.
    #[test]
    fn cycle_ferme_ordre_et_refus_a_chaque_borne() {
        for intel in [false, true] {
            let commandes: &[(usize, u32)] = if intel {
                &[(0xd8, u32::MAX), (0x100, 2), (0x400, 2)]
            } else {
                &[(0x1604, 7), (0x15a0, 1 << 31), (0x1590, 32), (0x1480, 3)]
            };
            let fin = commandes.len() + 3;
            // Une exécution jusqu'au bout puis un refus à chacune des bornes,
            // y compris après Rendre, quand les registres semblent déjà rendus.
            for refus in (0..=fin + 1).rev() {
                let (mut b, t) = banc(intel);
                let mut attendu = (b.pci, b.bar);
                let ptr = &raw mut *b;
                let port = unsafe { ouvrir(ptr, &t) }.unwrap();
                let mut borne = 0;
                let resultat = port.cycle_ferme(&7, || {
                    assert!(borne <= fin && borne <= refus);
                    // Même thread, entre deux opérations volatiles, sans
                    // conserver de référence à la RAM pendant ces opérations.
                    let ram = unsafe { &mut *ptr };
                    if intel {
                        attendu.1[0xf00 / 4] = if (2..fin).contains(&borne) {
                            0x12340020
                        } else {
                            0x12340000
                        };
                    }
                    if (3..fin).contains(&borne) {
                        let (o, _) = commandes[borne - 3];
                        attendu.1[o / 4] = if intel && o == 0xd8 { u32::MAX } else { 0 };
                    }
                    assert_eq!(ram.pci, attendu.0);
                    assert!(ram.bar == attendu.1, "borne {borne}");
                    if borne == 2 && refus != borne {
                        for &(o, v) in commandes {
                            if !intel || o != 0xd8 {
                                ram.bar[o / 4] = v;
                                attendu.1[o / 4] = v;
                            }
                        }
                    }
                    let admis = borne != refus;
                    borne += 1;
                    admis.then_some(())
                });
                assert_eq!(resultat.is_some(), refus > fin);
                assert_eq!(borne, refus.min(fin) + 1);
                assert_eq!(b.pci, attendu.0);
                assert!(b.bar == attendu.1);
            }
        }
    }

    #[test]
    fn cycle_ferme_sans_compensation_si_perte_locale() {
        for intel in [false, true] {
            let (mut b, t) = banc(intel);
            let ptr = &raw mut *b;
            let port = unsafe { ouvrir(ptr, &t) }.unwrap();
            let mut appels = 0;
            let resultat = port.cycle_ferme(&7, || {
                appels += 1;
                if appels == 3 {
                    // Perturbation RAM après prise, avant la première commande.
                    unsafe { (*ptr).pci[1] |= 4 };
                }
                Some(())
            });
            assert!(resultat.is_none());
            assert_eq!(appels, 3);
            assert_eq!(b.pci[1], 0x80100406);
            assert_eq!(b.bar[0xd8 / 4], 0);
            assert_eq!(
                b.bar[0xf00 / 4],
                if intel { 0x12340020 } else { 0x12340000 }
            );
        }
    }

    #[test]
    fn indices_tgp_ne_valent_pas_remise_phy() {
        for (o, x) in [
            (8, 0x80000),
            (0xd0, 1),
            (0x100, 2),
            (0x400, 2),
            (0x5f04, 0),
            (8, u32::MAX),
        ] {
            let (mut b, t) = banc(true);
            let mut p = unsafe { ouvrir(&raw mut *b, &t) }.unwrap();
            let (paire, _) = transition_initiale(&p).unwrap();
            b.bar[o / 4] = x;
            assert!(p.appliquer(&7, Ordre::Prendre, Some(paire)).is_none());
            assert_eq!(b.bar[0xf00 / 4], paire[0]);
            assert_eq!(p.etat, Etat::Quarantaine);
        }
    }
    #[test]
    fn d5_irq_pci_sous_masque_avant_liaison() {
        let (mut b, mut titres) = banc(true);
        // Le même état est présent dans le relevé et dans la fonction.
        // L'égalité des deux sources et le masque INTx ne le soldent pas.
        b.pci[1] |= 1 << 19;
        titres[1].1 = b.pci[1];
        let avant = (b.pci, b.bar);
        if let Some(p) = unsafe { ouvrir(&raw mut *b, &titres) } {
            let mut bornes = 0;
            let rendu = p.cycle_ferme(&7, || {
                bornes += 1;
                Some(())
            });
            panic!("IRQ PCI acceptée à la liaison, bornes={bornes} rendu={rendu:?}");
        }
        assert_eq!(b.pci, avant.0);
        assert!(b.bar == avant.1);
    }

    fn changement_gestion_d5(offset: usize, bit: u32) {
        for cible in [3, 6] {
            let (mut b, titres) = banc(true);
            let ptr = &raw mut *b;
            let port = unsafe { ouvrir(ptr, &titres) }.unwrap();
            let mut bornes = 0;
            let rendu = port.cycle_ferme(&7, || {
                bornes += 1;
                if bornes == cible {
                    // Deux valeurs individuellement acceptables, avant IMC
                    // puis, dans le second cas, juste avant le retour local.
                    unsafe { (*ptr).bar[offset / 4] ^= bit };
                }
                Some(())
            });
            assert!(
                rendu.is_none(),
                "gestion modifiée, bornes={bornes} rendu={rendu:?}"
            );
            assert_eq!(bornes, cible);
            assert_eq!(b.bar[0xf00 / 4], 0x12340020);
            assert_eq!(b.bar[0xd8 / 4], if cible == 3 { 0 } else { u32::MAX });
            assert_eq!(b.pci[1], 0x80100402);
        }
    }

    #[test]
    fn d5_fwsm_change_sous_garde() {
        changement_gestion_d5(0x5b54, 0x40);
    }

    #[test]
    fn d5_manc_change_sous_garde() {
        changement_gestion_d5(0x5820, 4);
    }

    #[test]
    fn d5_selection_et_etat_courant_tgp() {
        for produit in [0x15f4u32, 0x15f5, 0x15f9, 0x15fa, 0x15fb, 0x15fc] {
            let id = (produit << 16) | 0x8086;
            for rev in 0..=255 {
                assert_eq!(
                    profil(id, 0x02000000 | rev),
                    (rev == 0x20).then_some(Mac::Tgp)
                );
            }
            // D0 stable, D1, D2, D3 et relecture indisponible.
            for pm in [0x2008, 1, 2, 3, u32::MAX] {
                let (mut b, mut titres) = banc(true);
                b.pci[0] = id;
                titres[0].1 = id;
                b.pci[33] = pm;
                // Un état initial non nul mais stable reste admissible.
                b.bar[0x5b54 / 4] = 0x40;
                b.bar[0x5820 / 4] = 4;
                let (pci, mut bar) = (b.pci, b.bar);
                let port = unsafe { ouvrir(&raw mut *b, &titres) };
                assert_eq!(port.is_some(), pm == 0x2008);
                if let Some(port) = port {
                    let mut bornes = 0;
                    port.cycle_ferme(&7, || {
                        bornes += 1;
                        Some(())
                    })
                    .unwrap();
                    assert_eq!(bornes, 7);
                    bar[0xd8 / 4] = u32::MAX;
                }
                assert_eq!(b.pci, pci);
                assert!(b.bar == bar);
            }
        }
    }

    #[test]
    fn d5_relecture_swflag_au_repos() {
        let (mut b, titres) = banc(true);
        let mut p = unsafe { ouvrir(&raw mut *b, &titres) }.unwrap();
        let (prise, _) = p.prendre_sous_garde(&7, &mut || Some(())).unwrap();
        p.detention().unwrap();
        p.repos().unwrap();
        // La lecture de repos suit la vérification de détention. Elle voit
        // ici une perte, même si la lecture suivante reprend la valeur initiale.
        b.bar[0xf00 / 4] = prise[0];
        let repos = p.repos();
        b.bar[0xf00 / 4] = prise[1];
        p.detention().unwrap();
        assert!(repos.is_none(), "SWFLAG perdu pendant la lecture de repos");
        assert_eq!(b.bar[0xd8 / 4], 0);
    }

    #[test]
    fn veto_gestion_titre_et_alimentation() {
        for (o, x) in [
            (0x5b54, 0x01000000),
            (0x5b54, 0x8000),
            (0x5b54, 0x80),
            (0x5820, 1),
            (0x5820, 0x20000),
        ] {
            let (mut b, t) = banc(true);
            b.bar[o / 4] = x;
            assert!(unsafe { ouvrir(&raw mut *b, &t) }.is_none());
        }
        for (o, x) in [
            (4, 0x80100406),
            (4, 0x80100002),
            (16, 0x10000),
            (8, 0x02000021),
            (132, 3),
            (128, 0x38401),
        ] {
            let (mut b, t) = banc(true);
            b.pci[o / 4] = x;
            assert!(unsafe { ouvrir(&raw mut *b, &t) }.is_none());
        }
        let (mut b, t) = banc(true);
        b.bar[0xf00 / 4] |= 32;
        let p = unsafe { ouvrir(&raw mut *b, &t) }.unwrap();
        assert!(transition_initiale(&p).is_none());
        for (id, ctrl) in [(5, 1u32), (17, 32768)] {
            let (mut b, mut t) = banc(true);
            t[6].1 |= 0xa000;
            t.push((160, id | (ctrl << 16)));
            for &(o, v) in &t {
                b.pci[usize::from(o) / 4] = v;
            }
            assert!(unsafe { ouvrir(&raw mut *b, &t) }.is_none());
        }
    }
    #[test]
    fn refus_irreversibles_et_verrou_conserve() {
        for cas in 0..9 {
            let (mut b, t) = banc(true);
            let mut p = unsafe { ouvrir(&raw mut *b, &t) }.unwrap();
            let ([a, z], _) = transition_initiale(&p).unwrap();
            p.appliquer(&7, Ordre::Prendre, Some([a, z])).unwrap();
            let r = match cas {
                0 => p.appliquer(&8, Ordre::Arreter(0), None),
                1 => p.appliquer(&7, Ordre::Arreter(1), None),
                2 => p.appliquer(&7, Ordre::Rendre, Some([z, a])),
                3..=5 => {
                    match cas {
                        3 => b.pci[4] = 0x10000,
                        4 => b.bar[0x5820 / 4] = 2,
                        _ => b.pci[33] = 3,
                    }
                    p.appliquer(&7, Ordre::Arreter(0), None)
                }
                6 => {
                    b.bar[0xd0 / 4] = 1;
                    p.appliquer(&7, Ordre::Arreter(0), None).unwrap();
                    p.appliquer(&7, Ordre::Arreter(1), None) // IMC sans effet
                }
                _ => {
                    for i in 0..3 {
                        p.appliquer(&7, Ordre::Arreter(i), None).unwrap();
                    }
                    if cas == 7 {
                        b.bar[0x100 / 4] = 2;
                    } else {
                        b.bar[2] = 0x80000;
                    }
                    p.appliquer(&7, Ordre::Rendre, Some([z, a]))
                }
            };
            assert!(r.is_none());
            assert_eq!(p.etat, Etat::Quarantaine);
            assert_eq!(b.bar[0xf00 / 4], z);
            let avant = b.bar;
            assert!(p.appliquer(&7, Ordre::Arreter(0), None).is_none());
            assert!(avant == b.bar);
        }
    }
    #[test]
    fn pmcsr_uniquement_apres_validation_des_bornes() {
        for (pm, suivant) in [(0x30001, 0x10010), (0x30001, 0x20010), (0x40001, 5)] {
            let mut t = banc(true).1;
            t[5].1 = 0x40;
            t.push((64, suivant | 0x5000));
            t.push((80, pm));
            let vu = |o: usize| t.iter().find(|x| usize::from(x.0) == o).map(|x| x.1);
            assert!(
                lecture::config(t[0].1, t[2].1, vu, |o| {
                    assert_ne!(o, 84);
                    vu(o)
                })
                .is_err()
            );
        }
    }
}
