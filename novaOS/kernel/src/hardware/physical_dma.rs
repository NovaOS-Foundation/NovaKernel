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
#[cfg(any(test, all(target_arch = "x86_64", any(feature = "live-admission-a8", feature = "vtd-natif-q35", feature = "ethernet-oem-ferme-ram"))))]
#[path = "physical_dma/lecture.rs"]
pub(crate) mod lecture;
#[path = "physical_dma/tables.rs"]
pub(crate) mod tables;

// Remise fermée : même texte dans la projection hôte et dans la cible A8.
// Aucune construction de provenance dans les produits Live.
#[cfg(all(
    target_os = "none",
    target_arch = "x86_64",
    any(feature = "live-admission-a8", feature = "ethernet-oem-ferme-ram")
))]
#[allow(dead_code)]
pub(in crate::hardware) mod continuite {
    use super::{Token, natif::reservation as r};
    #[cfg(not(feature = "ethernet-oem-ferme-ram"))]
    use crate::memory::firmware::mmio;
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    use crate::projection_fermee::mmio;
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    pub(in crate::hardware) mod invitee {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vtd_natif/remise_invitee.rs"));
    }
    use mmio::mac_passif::{
        RemiseMac,
        delegation::{Enfant, Epoque},
    };
    use core::cell::Cell;
    use novaos_vtd_multi::{Inventaire, Mapping, PontIsole, remise_plateforme::partage as p};
    use p::cooperation as c;

    type Controle<T> = core::result::Result<T, &'static str>;

    // Entrées de l'émetteur de provenance indépendant. Une égalité, notamment
    // celle du préfixe imposé par partage, ne constitue pas cette pièce.
    pub(super) struct Designation<'a> {
        pub epoque: Epoque,
        pub carte: &'a [u8],
        pub pas: usize,
        pub enfant: Enfant,
        pub agents: c::Cible,
        pub patrimoine: p::Patrimoine<'a>,
        pub bail: p::Bail,
        pub lot: &'a [Mapping],
        pub destination: u32,
        pub canal: u64,
    }

    // Le dépositaire conserve l'exclusion de l'origine à la sortie du rappel
    // et mémorise toute interruption, même si les valeurs sont rétablies.
    pub(super) struct Periode {
        perdue: Cell<bool>,
        emise: Cell<bool>,
    }
    impl Periode {
        #[cfg(feature = "ethernet-oem-ferme-ram")]
        pub(super) fn piece_emise(&self) -> bool { self.emise.get() }

        #[cfg(feature = "ethernet-oem-ferme-ram")]
        pub(super) fn continue_jusque_ici(&self) -> bool {
            !self.perdue.get() && self.emise.get()
        }

        pub(super) fn rompre(&self) {
            self.perdue.set(true);
        }
    }
    pub(super) struct Piece<'a> {
        designation: Designation<'a>,
        periode: &'a Periode,
        #[cfg(feature = "ethernet-oem-amont-ram")]
        amont: &'a crate::amont::Lien,
    }
    #[cfg(any(all(test, not(target_os = "none")), feature = "ethernet-oem-ferme-ram"))]
    impl Periode {
        pub(super) fn laboratoire() -> Self {
            Self {
                perdue: Cell::new(false),
                emise: Cell::new(false),
            }
        }
        pub(super) fn simuler<'a>(
            &'a self,
            designation: Designation<'a>,
            #[cfg(feature = "ethernet-oem-amont-ram")]
            amont: &'a crate::amont::Lien,
        ) -> Option<Piece<'a>> {
            (!self.emise.replace(true) && !self.perdue.get()).then_some(Piece {
                designation,
                periode: self,
                #[cfg(feature = "ethernet-oem-amont-ram")]
                amont,
            })
        }
    }

    // Aucun résultat transportable vers publier, installer, ouvrir ou armer.
    pub(super) struct Suivi<'a, S: c::Destinataire> {
        piece: Piece<'a>,
        garde: p::GardeRam<'a, S>,
        recu: &'a r::Recu,
        token: Token,
    }

    pub(super) fn recevoir<'a, S: c::Destinataire>(
        origine: &mut Option<Piece<'a>>,
        inv: &Inventaire<'_>,
        preuve: c::Remise<'_>,
        sorties: &[(u64, [u8; 32], bool)],
        notifications: usize,
        source: &'a mut S,
        patrimoine: p::Patrimoine<'a>,
        ponts: &[PontIsole],
        x2: bool,
        token: Token,
        recu: &'a r::Recu,
    ) -> Controle<Suivi<'a, S>> {
        // Retrait du guichet même sur refus. Pas de nouvelle tentative avec
        // une autre clé, carte, incarnation ou réservation.
        let piece = origine.take().ok_or("provenance absente ou consommee")?;
        let d = &piece.designation;
        let l = patrimoine.vue.lien;
        let e = d.epoque;
        let b = d.bail;
        let (cible, destination, lot) = recu.vue(token).map_err(|_| "reservation fermee")?;
        if piece.periode.perdue.get()
            || d.patrimoine != patrimoine
            || e.boot != l.boot
            || e.generation != l.generation
            || e.producteur == [0; 32]
            || e.generation == 0
            || d.carte.is_empty()
            || d.pas < 40
            || d.carte.len() % d.pas != 0
            || sorties.last().copied()
                != Some((
                    u64::try_from(e.cle_efi).map_err(|_| "cle EFI")?,
                    l.carte_finale,
                    true,
                ))
        {
            return Err("origine, periode ou sortie EFI");
        }
        let (segment, bus, devfn) = d.enfant.adresse;
        if d.canal == 0
            || d.destination != destination
            || d.lot != lot
            || crate::boot_id::current() != Some(b.demarrage)
            || b.demarrage != cible.boot
            || b.incarnation != cible.incarnation
            || b.titulaire != cible.titulaire
            || b.epoque != cible.epoque
            || b.epoque != e.generation
            || b.source.segment != segment
            || b.source.rid != u16::from_be_bytes([bus, devfn])
            || (segment, b.source.rid, l.unite) != (cible.segment, cible.sid, cible.unite)
            || b.pci != (d.enfant.ident, d.enfant.classe)
            || b.pci != cible.pci
            || (b.bar.debut, b.bar.octets) != d.enfant.bar
            || b.service != cible.service
            || b.did != cible.did
            || b.index != cible.index
            || b.vecteur != cible.vecteur
        {
            return Err("enfant, titulaire ou ressources");
        }
        let preuve = preuve
            .recouper_sorties(sorties, notifications)
            .ok_or("journal EFI")?;
        let garde = inv
            .reprendre_cooperative_ram(preuve, d.agents, source, patrimoine, b, lot, ponts, x2)
            .map_err(|_| "cooperation sans continuite")?;
        if piece.periode.perdue.get() {
            return Err("periode rompue");
        }
        Ok(Suivi {
            piece,
            garde,
            recu,
            token,
        })
    }

    // Le seul accès au rapprochement final passe par la désignation du
    // gestionnaire, puis par le Gel couvrant effectivement le même enfant.
    pub(super) struct Confronte<'a, S: c::Destinataire>(Suivi<'a, S>);

    impl<'a, S: c::Destinataire> Suivi<'a, S> {
        pub(super) fn confronter(
            mut self,
            etat: &mmio::mac_passif::delegation::Etat<'_>,
        ) -> Controle<Confronte<'a, S>> {
            let d = &self.piece.designation;
            if self.piece.periode.perdue.get()
                || etat.epoque != d.epoque
                || etat.enfant != d.enfant
                || etat.carte != d.carte
                || etat.pas != d.pas
            {
                return Err("designation du gestionnaire");
            }
            let (_, _, pages) = self
                .recu
                .vue(self.token)
                .map_err(|_| "reservation perdue")?;
            self.garde
                .verifier_pour(Some(d.patrimoine.vue.lien), d.bail, pages)
                .map_err(|_| "historique avant transfert")?;
            if self.piece.periode.perdue.get() {
                return Err("periode rompue");
            }
            Ok(Confronte(self))
        }
    }

    impl<S: c::Destinataire> Confronte<'_, S> {
        // Appelé sous le Gel exclusif, après retrait des fenêtres CPU.
        // Aucune allocation du moniteur ni relecture du gestionnaire sous UNITES.
        pub(super) fn controler<K, A: r::Publication<K>>(
            self,
            mac: &RemiseMac<'_>,
            canal: u64,
            cle: &K,
            regie: &mut A,
            lot: &mut A::Lot,
        ) -> Controle<()> {
            let Suivi {
                piece,
                mut garde,
                recu,
                token,
            } = self.0;
            let d = &piece.designation;
            let e = mac.enfant();
            let lien = d.patrimoine.vue.lien;
            if piece.periode.perdue.get()
                || d.canal != canal
                || d.epoque != mac.epoque()
                || d.enfant != e
                || lien.unite != mac.unite()
            {
                return Err("transfert et domaine discordants");
            }
            mac.verifier_carte(d.carte, d.pas)?;
            let (_, _, pages) = recu.vue(token).map_err(|_| "lot perime")?;
            garde
                .verifier_pour(Some(lien), d.bail, pages)
                .map_err(|_| "historique interrompu")?;
            mac.verifier()?;
            let remise = r::RemiseFermee {
                boot: d.bail.demarrage,
                unite: mac.unite(),
                adresse: e.adresse,
                pci: (e.ident, e.classe),
                bar: e.bar,
            };
            let cap = mac.capacites;
            if cap.gsts != lien.gsts
                || cap.fsts != 0
                || !cap.racine
                || cap.mode_racine != 0
                || cap.file != Some(true)
                || cap.interruptions != Some(true)
            {
                return Err("etat DRHD discordant");
            }
            let periode = piece.periode;
            let bail = d.bail;
            // La dernière comparaison sous UNITES consomme la pièce. Aucun
            // rappel du producteur, changement d'objet ou second titre possible.
            r::verifier_remise_fermee(
                token,
                recu,
                &remise,
                canal,
                cle,
                regie,
                lot,
                move |unite, commande| {
                    let piece = piece;
                    #[cfg(feature = "ethernet-oem-amont-ram")]
                    {
                        let d = &piece.designation;
                        if !piece.amont.consommer(
                            d.bail.demarrage, d.epoque.boot, d.bail.pci,
                            d.patrimoine.vue.lien.unite, d.bail.titulaire, d.canal,
                        ) {
                            return false;
                        }
                    }
                    commande & 0x407 == 0x402
                        && (unite.version, unite.cap, unite.ecap)
                            == (cap.version, cap.cap, cap.ecap)
                        && !piece.periode.perdue.get()
                        && crate::boot_id::current() == Some(piece.designation.bail.demarrage)
                },
            )
            .map_err(|_| "veto du domaine ferme")?;
            garde
                .verifier_pour(Some(lien), bail, pages)
                .map_err(|_| "historique au retour")?;
            mac.verifier()?;
            if periode.perdue.get() {
                return Err("periode rompue au retour");
            }
            Ok(())
        }
    }
}
// Fin de la remise fermée.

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
