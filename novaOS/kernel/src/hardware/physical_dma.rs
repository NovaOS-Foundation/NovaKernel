//! Domaines DMA privés du noyau. Le fournisseur VT-d ne peut délivrer un bail
//! que sur une unité dont la racine et les cadres sont sous sa garde.

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
#[path = "physical_dma/natif.rs"]
pub(crate) mod natif;
#[cfg(all(target_os = "none", target_arch = "x86_64", feature = "vtd-natif-q35"))]
#[path = "physical_dma/banc_q35.rs"]
pub(crate) mod banc_q35;
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64", feature = "vtd-natif-q35")))]
#[path = "physical_dma/fermeture.rs"]
mod fermeture;
#[cfg(all(target_os="none",target_arch="x86_64",feature="vtd-natif-q35"))]
mod contention_q35;
#[cfg(all(target_os="none",target_arch="x86_64",feature="vtd-natif-q35"))]
mod port_82574;
#[cfg(all(target_os="none",target_arch="x86_64"))]
#[allow(dead_code)]
#[path="physical_dma/port_oem.rs"]
mod port_oem;
#[cfg(any(all(target_os = "none", target_arch = "x86_64"), feature = "ethernet-net3-ram"))]
#[allow(dead_code)]
#[path = "physical_dma/suivi_irq.rs"]
mod suivi_irq;
#[cfg(feature = "ethernet-net3-ram")]
pub(crate) use suivi_irq::files;
#[path = "physical_dma/interruptions.rs"]
pub(crate) mod interruptions;
#[cfg(any(test, all(target_arch = "x86_64", feature = "live-admission-a8")))]
#[path = "physical_dma/iec.rs"]
pub(crate) mod iec;
#[cfg(any(test, all(target_arch = "x86_64", any(feature = "live-admission-a8", feature = "vtd-natif-q35"))))]
#[path = "physical_dma/lecture.rs"]
pub(crate) mod lecture;
#[path = "physical_dma/tables.rs"]
pub(crate) mod tables;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Group {
    pub unit: u64,
    /// Identifie tout le groupe d'isolation, alias et fonctions inséparables inclus.
    pub group: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Direction {
    ReadByDevice,
    WrittenByDevice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Token {
    incarnation: u64,
    demarrage: [u8; 16],
    group: Group,
    owner: u64,
    epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Denied,
    Busy,
    Geometry,
    Exhausted,
    Quarantined,
}

type Result<T> = core::result::Result<T, Error>;

/// Réserve un domaine fermé. La création du bail ne démasque aucune source.
pub(crate) fn physical_domain(group: Group, owner: u64) -> Result<Token> {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    { natif::ouvrir(group, owner) }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    { let _ = (group, owner); Err(Error::Denied) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Page {
    /// Identité d'une allocation détenue par le noyau. Jamais une adresse client.
    pub frame: u64,
    pub iova: u64,
    pub direction: Direction,
}

/// Reçus internes fournis après achèvement, liés au titulaire et à l'époque du groupe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Retrait {
    Drainage,
    Interruptions,
    Traductions,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Confirmation {
    pub token: Token,
    pub etape: Retrait,
}

/// Produit uniquement après relecture du cliché complet de l'unité et du lot épinglé.
/// Le fournisseur sérialise la mesure, la vérification et l'ouverture sous la même autorité.
pub(crate) struct Preparation(Token);
/// Entrée du registre indépendant du superviseur, établie lors de la prise
/// de propriété du groupe. Les adresses de la table et les routes proviennent
/// de ce registre, jamais du demandeur Ring 3.
pub(crate) struct AttributionVtd<'a> {
    pub titulaire: Token,
    pub rid: u16,
    pub did: u16,
    /// FSTS de la même unité avant et après le cliché, sous propriété exclusive.
    /// Une lecture manquante ou une faute en cours interdit une nouvelle admission.
    pub fsts: Option<(u32, u32)>,
    pub mode_irq: interruptions::ModeDestination,
    pub interruptions: interruptions::TableIrq<'a>,
}
pub(crate) fn verifier_preparation_vtd(
    token: Token,
    pages: &[Option<Page>],
    attribution: AttributionVtd<'_>,
    r: tables::Registres,
    memoire: &[tables::Table<'_>],
    contextes: &[tables::Contexte],
    feuilles: &[tables::Feuille],
) -> Result<Preparation> {
    let AttributionVtd {
        titulaire,
        rid,
        did,
        fsts,
        mode_irq,
        interruptions,
    } = attribution;
    if titulaire != token
        || !matches!(fsts, Some((debut, fin)) if debut == fin && fin & !0xff00 == 0)
        || r.gsts != interruptions.gsts
        || !interruptions.verifier_mode(r.bits_physiques, mode_irq)
        || !interruptions.routes.iter().any(|route| route.rid == rid)
        || interruptions
            .routes
            .iter()
            .any(|route| !contextes.iter().any(|c| c.rid == route.rid))
        || memoire
            .iter()
            .any(|t| interruptions.contient_cadre(t.cadre))
        || feuilles
            .iter()
            .any(|f| interruptions.contient_cadre(f.cadre))
    {
        return Err(Error::Denied);
    }
    tables::verifier(r, memoire, contextes, feuilles).map_err(|_| Error::Denied)?;
    if !contextes.iter().any(|c| (c.rid, c.did) == (rid, did))
        || feuilles.iter().filter(|f| f.did == did).count() != pages.len()
        || !pages.iter().all(|slot| {
            slot.is_some_and(|p| {
                feuilles.iter().any(|f| {
                    (f.did, f.iova, f.cadre, f.droits)
                        == (
                            did,
                            p.iova,
                            p.frame,
                            match p.direction {
                                Direction::ReadByDevice => 1,
                                Direction::WrittenByDevice => 2,
                            },
                        )
                })
            })
        })
    {
        return Err(Error::Denied);
    }
    Ok(Preparation(token))
}

/// Contrat d'une unité qualifiée. Un échec peut survenir après un effet partiel,
/// sauf pour pin() dont l'échec doit garantir l'absence de nouvel épinglage.
pub(crate) trait Unit {
    /// Décision pure, incluant couverture de tous les alias, IRQ/DMA bypass exclus.
    fn permits_group(&self, group: Group, owner: u64) -> bool;
    /// Associer l'ensemble du groupe fermé, DMA arrêté, sans traduction héritée.
    fn attach_closed(&mut self, token: Token) -> Result<()>;
    /// Établir le propriétaire, les droits, la RAM ordinaire de ce cadre puis
    /// l'épingler atomiquement pour la durée de l'instance.
    fn pin(&mut self, token: Token, page: Page) -> Result<()>;
    /// La traduction ne peut conférer que le sens demandé. Le groupe garde son
    /// admission fermée. Réaliser la maintenance cache avant accès du périphérique.
    fn configure_page(&mut self, token: Token, page: Page) -> Result<()>;
    /// Relire les traductions sous le verrou du fournisseur. Comparer les cadres,
    /// sens et autres domaines au registre indépendant (tables::verifier pour VT-d).
    /// Une lecture non attribuable ou un alias non résolu interdit l'ouverture.
    fn verifier_preparation(&self, token: Token, pages: &[Option<Page>]) -> Result<Preparation>;
    /// Publier tables et invalidations, achever leur synchronisation, ensuite
    /// seulement autoriser la source. Aucun appel ultérieur n'ajoute de page.
    fn publish_and_open(&mut self, token: Token) -> Result<()>;
    /// Idempotent par époque, même après un attach/configure/publish partiel.
    /// Fermer les soumissions, arrêter la source, drainer les transactions, retirer
    /// mappings et domaines, invalider IOTLB et ATC si présents, attendre leur
    /// acquittement et assurer la cohérence CPU. L'absence de preuve rend Err.
    fn confirmer_retrait(&mut self, token: Token, etape: Retrait) -> Result<Confirmation>;
    /// Appelé exclusivement après confirmation. L'épinglage est unique par cadre.
    fn unpin(&mut self, token: Token, page: Page);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Preparing,
    Running,
    Quarantined,
}

/// Un emplacement par groupe servi ; le constructeur du futur superviseur devra
/// conserver un singleton par groupe d'isolation et inclure ses alias de requester.
pub(crate) struct Domain<B: Unit, const N: usize> {
    unit: B,
    group: Group,
    demarrage: [u8; 16],
    incarnation: u64,
    epoch: u64,
    active: Option<(Token, State)>,
    pinned: [Option<Page>; N],
    used: usize,
}

impl<B: Unit, const N: usize> Domain<B, N> {
    pub(crate) fn new(group: Group, unit: B, demarrage: [u8; 16], incarnation: u64) -> Self {
        Self {
            unit,
            group,
            demarrage,
            incarnation,
            epoch: 0,
            active: None,
            pinned: [None; N],
            used: 0,
        }
    }

    pub(crate) fn attach(&mut self, owner: u64) -> Result<Token> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if owner == 0
            || self.incarnation == 0
            || self.demarrage == [0; 16]
            || !self.unit.permits_group(self.group, owner)
        {
            return Err(Error::Denied);
        }
        self.epoch = self.epoch.checked_add(1).ok_or(Error::Exhausted)?;
        let token = Token {
            demarrage: self.demarrage,
            incarnation: self.incarnation,
            group: self.group,
            owner,
            epoch: self.epoch,
        };
        self.active = Some((token, State::Preparing));
        if self.unit.attach_closed(token).is_err() {
            self.active = Some((token, State::Quarantined));
            return Err(Error::Quarantined);
        }
        Ok(token)
    }

    fn authorize(&self, owner: u64, token: Token) -> Result<State> {
        match self.active {
            Some((current, state)) if current == token && token.owner == owner => Ok(state),
            _ => Err(Error::Denied),
        }
    }

    pub(crate) fn map(&mut self, owner: u64, token: Token, page: Page) -> Result<()> {
        if self.authorize(owner, token)? != State::Preparing {
            return Err(Error::Denied);
        }
        if (page.iova | page.frame) & 4095 != 0
            || page.iova == 0
            || page.frame == 0
            || page.iova.checked_add(4095).is_none()
            || page.frame.checked_add(4095).is_none()
        {
            return Err(Error::Geometry);
        }
        if self.pinned[..self.used]
            .iter()
            .flatten()
            .any(|p| p.frame == page.frame || p.iova == page.iova)
        {
            return Err(Error::Busy);
        }
        let slot = self.pinned.get_mut(self.used).ok_or(Error::Exhausted)?;
        self.unit.pin(token, page)?;
        *slot = Some(page);
        self.used += 1;
        if self.unit.configure_page(token, page).is_err() {
            self.active = Some((token, State::Quarantined));
            return Err(Error::Quarantined);
        }
        Ok(())
    }

    pub(crate) fn publish(&mut self, owner: u64, token: Token) -> Result<()> {
        if self.authorize(owner, token)? != State::Preparing || self.used == 0 {
            return Err(Error::Denied);
        }
        let preuve = self
            .unit
            .verifier_preparation(token, &self.pinned[..self.used]);
        if !matches!(preuve,Ok(Preparation(t)) if t==token)
            || self.unit.publish_and_open(token).is_err()
        {
            self.active = Some((token, State::Quarantined));
            return Err(Error::Quarantined);
        }
        self.active = Some((token, State::Running));
        Ok(())
    }

    pub(crate) fn revoke(&mut self, owner: u64, token: Token) -> Result<()> {
        self.authorize(owner, token)?;
        self.retire()
    }

    /// Privé au superviseur. Permet la reprise même si attach_closed a échoué
    /// avant remise du token ou si le pilote n'existe plus.
    pub(crate) fn retire(&mut self) -> Result<()> {
        let (token, _) = self.active.ok_or(Error::Denied)?;
        self.active = Some((token, State::Quarantined));
        // Les trois opérations ciblées sont idempotentes pour cette incarnation.
        // Un acquittement ancien ou relatif à un autre groupe conserve les épinglages.
        for etape in [
            Retrait::Drainage,
            Retrait::Interruptions,
            Retrait::Traductions,
        ] {
            let attendu = Confirmation { token, etape };
            if self.unit.confirmer_retrait(token, etape) != Ok(attendu) {
                return Err(Error::Quarantined);
            }
        }
        for page in &mut self.pinned[..self.used] {
            self.unit.unpin(token, page.take().expect("cadre épinglé"));
        }
        self.used = 0;
        self.active = None;
        Ok(())
    }
}

#[cfg(test)]
#[path = "physical_dma/tests.rs"]
mod tests;

/// Aucun fournisseur enregistré ne peut attribuer les ressources physiques sur ce profil.
#[cfg(feature = "live-admission-a8")]
pub(crate) fn motif_physique() -> &'static str {
    "Activation refusee : domaine, IRQ, PHY et drainage non prouves"
}

#[cfg(all(target_os="none",target_arch="x86_64",feature="vtd-natif-q35"))]
pub(crate) use port_82574::{Source82574, source_ethernet, compteur_ethernet, signaler as signaler_ethernet, deces as deces_ethernet, titulaire as titulaire_ethernet, reconnait as reconnait_ethernet, commande as commande_ethernet};
#[cfg(all(target_os="none",target_arch="x86_64",feature="vtd-natif-q35"))]
pub(crate) const VECTEUR_ETHERNET:u8=natif::VECTEUR;
