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
}
impl<'a, K: Eq> Port<'a, K> {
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
        let mac = profil(id, cr)?;
        if cfg == 0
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
        let s = Self {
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
        };
        s.verifier()?;
        Some(s)
    }
    fn pci(&self, o: usize) -> u32 {
        unsafe { ((self.cfg + o) as *const u32).read_volatile() }
    }
    fn cmd(&self) -> u16 {
        unsafe { ((self.cfg + 4) as *const u16).read_volatile() }
    }
    fn mot(&self, o: usize) -> Option<u32> {
        let page = o & !4095;
        if o.checked_add(4)? > self.taille {
            return None;
        }
        unsafe { self.mac.lire(self.bar + page, page, o) }
    }
    fn verifier(&self) -> Option<()> {
        let mut precedent = None;
        for _ in 0..2 {
            // La liste ECAM déjà qualifiée limite chaque relecture. Seul
            // PMCSR est dérivé, après exclusion des chaînes ambiguës.
            let vu = |o: usize| {
                let mut it = self.titres.iter().filter(|x| usize::from(x.0) == o);
                let x = it.next()?.1;
                it.next().is_none().then_some(x)
            };
            let c = lecture::config(self.id, self.cr, vu, |o| Some(self.pci(o))).ok()?;
            if c.base != self.bus
                || c.commande & 0x407 != 0x402
                || c.msi.is_some_and(|v| v & 1 != 0)
                || c.msix.is_some_and(|v| v & 0x8000 != 0)
            {
                return None;
            }
            let gestion = if self.mac == Mac::Tgp {
                let g = (self.mot(0x5b54)?, self.mot(0x5820)?);
                if gestion_suspecte(g.0, g.1) {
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
        Some(())
    }
    fn valeur(&self) -> Option<u32> {
        match self.mac {
            Mac::Alx => Some(self.cmd().into()),
            Mac::Tgp => self.mot(0xf00),
        }
    }
    fn repos(&self) -> Option<()> {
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
                !t.gestion && t.irq_masquees && t.rx_tx_arretes && t.vidange_observee
            }
        };
        ok.then_some(())
    }
    fn ecrire(&mut self, o: usize, x: u32) {
        // Uniquement depuis les branches constantes ci-dessous.
        unsafe { ((self.bar + o) as *mut u32).write_volatile(x) }
    }
    fn transition(&mut self, prise: bool, a: u32, z: u32) -> Option<()> {
        // ALX n'a pas de sémaphore équivalent. La garde exclusive vient
        // de la plateforme. Ne jamais lever le masque INTx pour la simuler.
        let (bit, position) = match self.mac {
            Mac::Alx => (0, false),
            Mac::Tgp => (32, prise),
        };
        if a ^ z != bit || (z & bit != 0) != position || (!prise && z != self.initial) {
            return None;
        }
        for _ in 0..2 {
            self.verifier()?;
            self.repos()?;
            if self.valeur()? != a {
                return None;
            }
        }
        match self.mac {
            Mac::Alx => {}
            Mac::Tgp => self.ecrire(0xf00, z),
        }
        for _ in 0..2 {
            self.verifier()?;
            if self.valeur()? != z {
                return None;
            }
            self.repos()?;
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
                self.ecrire(0xd8, u32::MAX);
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
        self.ecrire(o, v & !masque);
        if self.mot(o)? != v & !masque {
            return None;
        }
        self.detention()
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
        garde()?;
        let (prise, n) = transition_initiale(&self)?;
        garde()?;
        self.appliquer(cle, Ordre::Prendre, Some(prise))?;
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

/// Fin d'un bail déjà pris. Aucun constructeur de titre, aucune entrée Live.
/// Les méthodes sont celles du gestionnaire privilégié sous exclusion continue.
/// Elles doivent vérifier les effets achevés, refuser tout délai ou doute et
/// conserver les réservations dans le registre durable (y compris sur abandon).
/// Une réponse du client ne peut qu'opposer un veto.
#[allow(dead_code)]
pub(crate) mod retrait {
    use super::super::suivi_irq::Suivi;
    use super::{Etat, Mac, Ordre, Port};

    pub(crate) trait Autorite<K> {
        // Titre unique non copiable, sans libération implicite. La table reste
        // propriétaire des allocations même si le titre est perdu.
        type Lot;
        // Même fonction, incarnation, domaine, pages et voisins à chaque borne.
        // Après restitution, ce contrôle ne doit pas nécessiter le PHY.
        fn garde(
            &self,
            cle: &K,
            lot: &Self::Lot,
            pci: (u32, u32),
            bar: (u64, usize),
        ) -> Option<()>;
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
        // Retirer les traductions, attendre les invalidations DMA et IRQ.
        fn invalider_irq(&mut self, cle: &K) -> Option<()>;
        fn invalider_dma(&mut self, cle: &K) -> Option<()>;
        // Deux observations par famille et rapprochement des prêts du gestionnaire.
        type Constat: Eq;
        fn corroborer(&self, cle: &K) -> Option<Self::Constat>;
        // Établir la fin de toute production jusque dans les files et les
        // gestionnaires concurrents. Tenir cette exclusion jusqu'au transfert
        // du lot. Aucun échantillonnage final ne remplace cette obligation.
        fn fermer_sources(&mut self, cle: &K) -> Option<()>;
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
            Self {
                port,
                regie,
                lot: Some(lot),
                bloque: false,
            }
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
                || borne(&self.port, &self.regie, cle, lot).is_none()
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

        pub(crate) fn retirer(&mut self, cle: &K) -> Result<R::Lot, Refus> {
            if *cle != self.port.cle {
                return Err(Refus::Perime);
            }
            let lot = self.lot.as_ref().ok_or(Refus::DejaRendu)?;
            if self.bloque {
                return Err(Refus::Quarantaine);
            }
            self.bloque = true;
            if terminer(&mut self.port, cle, &mut self.regie, lot).is_none() {
                self.isoler();
                return Err(Refus::Quarantaine);
            }
            self.lot.take().ok_or(Refus::Quarantaine)
        }
    }

    fn borne<K, R: Autorite<K>>(p: &Port<'_, K>, r: &R, cle: &K, lot: &R::Lot) -> Option<()> {
        (!r.irq().incident()).then_some(())?;
        r.garde(cle, lot, (p.id, p.cr), (p.bus, p.taille))?;
        (!r.irq().incident()).then_some(())
    }

    fn terminer<K: Eq, R: Autorite<K>>(
        p: &mut Port<'_, K>,
        cle: &K,
        r: &mut R,
        lot: &R::Lot,
    ) -> Option<()> {
        borne(p, r, cle, lot)?;
        if p.etat != Etat::Pris(0) || !r.irq().ouvert() {
            return None;
        }
        r.revoquer(cle)?;
        borne(p, r, cle, lot)?;
        r.masquer_irq(cle)?;
        r.irq().geler().then_some(())?;
        let (nombre, acquis) = match p.mac {
            Mac::Tgp => (3, p.initial | 32),
            Mac::Alx => (4, p.initial), // INTx reste masqué, y compris au retour.
        };
        for i in 0..nombre {
            borne(p, r, cle, lot)?;
            p.appliquer(cle, Ordre::Arreter(i), None)?;
            borne(p, r, cle, lot)?;
            r.apres_ordre(cle, i)?;
        }
        borne(p, r, cle, lot)?;
        p.detention()?;
        p.repos()?;
        r.drainer(cle)?;
        borne(p, r, cle, lot)?;
        r.purger_irq(cle)?;
        borne(p, r, cle, lot)?;
        r.invalider_irq(cle)?;
        borne(p, r, cle, lot)?;
        r.invalider_dma(cle)?;
        borne(p, r, cle, lot)?;
        let avant = r.corroborer(cle)?;
        borne(p, r, cle, lot)?;
        r.fermer_sources(cle)?;
        borne(p, r, cle, lot)?;
        r.irq().sceller().then_some(())?;
        borne(p, r, cle, lot)?;
        r.confirme_scellement(cle, &avant)?;
        borne(p, r, cle, lot)?;
        (r.corroborer(cle)? == avant).then_some(())?;
        borne(p, r, cle, lot)?;
        p.appliquer(cle, Ordre::Rendre, Some([acquis, p.initial]))?;
        borne(p, r, cle, lot)?;
        r.confirme_scellement(cle, &avant)?;
        borne(p, r, cle, lot)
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
