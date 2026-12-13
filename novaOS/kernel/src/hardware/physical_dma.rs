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
#[cfg(not(feature = "ethernet-oem-froid-ram"))]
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

// Le banc Darwin extrait le bloc délimité ci-dessous dans sa projection
// contrôlée. Dans le noyau, seul le laboratoire fermé voit ces types.
#[cfg(all(
    target_os = "none",
    target_arch = "x86_64",
    feature = "ethernet-oem-froid-ram"
))]
mod controle_froid {
    use super::{Token, lecture, natif};
    pub(in crate::hardware) mod remise_froide {
        use super::{Token, natif};
        #[cfg(not(feature = "ethernet-oem-froid-ram"))]
        use crate::memory::firmware::mmio;
        #[cfg(feature = "ethernet-oem-froid-ram")]
        use crate::projection_fermee::mmio;
        use core::cell::Cell;
        use mmio::mac_passif::{
            TitreFroid,
            delegation::{Enfant, Epoque, Etat},
        };
        use novaos_vtd_multi::remise_plateforme::partage::cooperation as c;

        type Controle<T> = core::result::Result<T, &'static str>;

        // Le premier producteur connaît l'enfant PCI et les agents du modèle EFI.
        // Aucun Child du noyau, Token, DID, canal ou numéro de bail anticipé.
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(crate) struct Origine<'a> {
            pub epoque: Epoque,
            pub carte: &'a [u8],
            pub pas: usize,
            pub enfant: Enfant,
            pub unite: u64,
            pub agents: c::Cible,
        }

        impl Origine<'_> {
            fn renseignee(&self) -> bool {
                let a = self.agents;
                // Une image peut aussi porter son propre Driver Binding. Comme
                // pour Cible, aucun des deux agents ne représente l'autre.
                let roles = [a.racine, a.nic, a.enfant, a.bus.binding, a.pilote.binding];
                let e = self.epoque;
                e.boot != [0; 32]
                    && e.producteur != [0; 32]
                    && e.generation != 0
                    && !self.carte.is_empty()
                    && (40..=256).contains(&self.pas)
                    && self.pas % 8 == 0
                    && self.carte.len() % self.pas == 0
                    && self.unite != 0
                    && self.unite % 4096 == 0
                    && self.unite.checked_add(4096).is_some()
                    && roles
                        .iter()
                        .enumerate()
                        .all(|(i, r)| *r != 0 && !roles[..i].contains(r))
                    && a.bus.image != a.pilote.image
                    && [a.bus, a.pilote].iter().all(|r| {
                        r.mesure != [0; 32]
                            && r.image != 0
                            && (r.image == r.binding || !roles.contains(&r.image))
                    })
            }
        }

        #[cfg(feature = "ethernet-oem-froid-ram")]
        pub(crate) use provenance::Fournisseur;

        #[cfg(feature = "ethernet-oem-froid-ram")]
        mod provenance {
            use super::*;
            use crate::liaison::{Demande, EnfantEfi, PieceLiee};
            use Etape::*;

            // Propriétaire du seul modèle RAM. Il naît au BSP avant la prise
            // du canal. Il ne répond de rien avant ce point. Les trois faits
            // d'usage décrivent exclusivement l'arbre fictif sans autre agent.
            pub(crate) struct Fournisseur {
                alx: bool,
                unite: u64,
                courte: [u8; 16],
                sortie: Option<u64>,
                utilisateur_boot: Option<u64>,
                persistant: Option<u64>,
            }

            const CIBLE: c::Cible = c::Cible {
                racine: 1,
                nic: 2,
                enfant: 3,
                bus: c::Agent {
                    binding: 4,
                    image: 4,
                    mesure: [40; 32],
                },
                pilote: c::Agent {
                    binding: 5,
                    image: 6,
                    mesure: [60; 32],
                },
            };
            const PRODUCTEUR: [u8; 32] = [3; 32];
            const CLE: u64 = 40;

            // Le canal possède l'import déjà vérifié. Ni page NVS empruntée
            // ni adresse de réponse Limine ne traverse le changement de garde.
            pub(super) struct Canal {
                proprietaire: Fournisseur,
                demande: Demande,
                piece: PieceLiee,
                courte: [u8; 16],
                longue: [u8; 32],
                etape: Cell<Etape>,
                clos: Cell<bool>,
            }

            // Même budget de pile que Passage et Lien. Aucune duplication de
            // PieceLiee pour les relectures sous UNITES ou sous Core.
            const _: () = assert!(core::mem::size_of::<Periode>() <= 512);

            #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
            enum Etape {
                Recue,
                Emise,
                Retiree,
                Liee,
                Rapprochee,
                Relue,
                Controlee,
                Decidee,
                Confirmee,
                Terminee,
            }

            impl Fournisseur {
                pub(crate) fn laboratoire(alx: bool, unite: u64) -> Controle<Self> {
                    let courte = crate::boot_id::current().ok_or("demarrage froid absent")?;
                    if courte == [0; 16] || unite != 0xfed9_1000 {
                        return Err("perimetre froid");
                    }
                    Ok(Self {
                        alx,
                        unite,
                        courte,
                        sortie: Some(CLE),
                        utilisateur_boot: None,
                        persistant: None,
                    })
                }

                pub(crate) fn recevoir(
                    self,
                    passage: &mut crate::amont::Passage,
                ) -> Controle<Periode> {
                    let (demande, piece, courte, longue) = passage.retirer_froid()?;
                    let canal = Canal {
                        proprietaire: self,
                        demande,
                        piece,
                        courte,
                        longue,
                        etape: Cell::new(Recue),
                        clos: Cell::new(false),
                    };
                    canal.verifier()?;
                    Ok(Periode {
                        emise: Cell::new(false),
                        rompue: Cell::new(false),
                        canal,
                    })
                }
            }

            impl Canal {
                // Le transport est un veto. La comparaison des étendues PI,
                // détenteurs et attributs de chaque page demeure obligatoire
                // contre le gestionnaire pendant le gel. L'import vérifie déjà
                // l'ordre, les bornes, la couverture et le défi des deux pages.
                pub(super) fn verifier(&self) -> Controle<()> {
                    if self.clos.get() {
                        return Err("canal froid clos");
                    }
                    let f = &self.proprietaire;
                    let d = &self.demande;
                    let e = self.piece.enfant();
                    let pci = if f.alx {
                        (0xe0a1_1969, 0x0200_0010)
                    } else {
                        (0x15fc_8086, 0x0200_0020)
                    };
                    if self.courte != f.courte
                        || self.longue == [0; 32]
                        || crate::boot_id::current() != Some(f.courte)
                        || d.dxe
                        || d.ouvertures
                        || d.agents
                        || !self.piece.correspond(d)
                        || d.defi == [0; 16]
                        || e.defi != d.defi
                        || d.generation == 0
                        || e.generation != d.generation
                    {
                        return Err("canal froid discordant");
                    }
                    if d.famille != if f.alx { 2 } else { 1 }
                        || e.usage != *b"ENFANT01"
                        || e.producteur != PRODUCTEUR
                        || e.epoque != 1
                        || e.racine != (0x6a00_0000, 0x1a42_0000)
                        || e.adresse != (0, 0, 8)
                        || (e.ident, e.classe) != pci
                        || e.bar != (0x8000_0000, 0x20000)
                        || e.plages
                            .iter()
                            .any(|t| t.detenteur != 4097 || t.attributs != 1)
                        || f.sortie != Some(CLE)
                        || f.utilisateur_boot.is_some()
                        || f.persistant.is_some()
                    {
                        return Err("perimetre froid discordant");
                    }
                    Ok(())
                }
            }

            impl Periode {
                pub(crate) fn longue(&self) -> [u8; 32] {
                    self.canal.longue
                }
                pub(crate) fn generation(&self) -> u64 {
                    self.canal.demande.generation
                }
                pub(crate) fn variante(&self) -> u8 {
                    self.canal.demande.variante
                }
                pub(crate) fn enfant(&self) -> &EnfantEfi {
                    self.canal.piece.enfant()
                }

                pub(crate) fn usages(&self) -> Controle<(Option<u64>, bool, bool)> {
                    self.verifier()?;
                    let f = &self.canal.proprietaire;
                    Ok((
                        f.sortie,
                        f.utilisateur_boot.is_none(),
                        f.persistant.is_none(),
                    ))
                }

                fn avancer(&self, avant: Etape, apres: Etape) -> Controle<()> {
                    self.verifier()?;
                    if self.canal.etape.get() != avant {
                        self.rompre();
                        return Err("ordre de remise froide");
                    }
                    self.canal.etape.set(apres);
                    Ok(())
                }

                fn corroborer(&self, d: &Origine<'_>) -> Controle<()> {
                    let e = self.enfant();
                    // Carte privée de la projection. Ni clé ni carte du dernier
                    // ExitBootServices ne sont inférées des deux relevés du PE.
                    let carte = [0u64, 0xfed9_0000, 0, 1, 0].map(u64::to_le_bytes);
                    if d.epoque.boot != self.longue()
                        || d.epoque.generation != e.epoque
                        || d.epoque.producteur != e.producteur
                        || d.epoque.cle_efi != CLE as usize
                        || d.pas != 40
                        || d.carte != carte.as_flattened()
                        || d.enfant.racine != e.racine
                        || d.enfant.bar != e.bar
                        || d.enfant.adresse != e.adresse
                        || d.enfant.ident != e.ident
                        || d.enfant.classe != e.classe
                        || d.agents != CIBLE
                        || d.unite != self.canal.proprietaire.unite
                    {
                        self.rompre();
                        return Err("origine hors garde froide");
                    }
                    Ok(())
                }

                pub(super) fn verifier_emission(&self, d: &Origine<'_>) -> Controle<()> {
                    self.corroborer(d)?;
                    self.avancer(Recue, Emise)
                }

                pub(super) fn retirer(&self) -> Controle<()> {
                    self.avancer(Emise, Retiree)
                }

                pub(crate) fn lier<'a>(
                    &'a self,
                    origine: Origine<'a>,
                    token: Token,
                    did: u16,
                    titre: TitreTardif,
                ) -> Controle<Liaison<'a>> {
                    // Même contrôle sur la seconde désignation, issue cette
                    // fois de l'état détenu après la création du titulaire.
                    self.corroborer(&origine)?;
                    self.avancer(Retiree, Liee)?;
                    Ok(Liaison {
                        periode: self,
                        origine,
                        token,
                        did,
                        titre,
                    })
                }

                pub(super) fn rapprochement(&self) -> Controle<()> {
                    self.avancer(Liee, Rapprochee)
                }

                pub(super) fn relecture(&self) -> Controle<()> {
                    self.avancer(Rapprochee, Relue)
                }

                pub(super) fn domaine(&self) -> Controle<()> {
                    self.avancer(Relue, Controlee)
                }

                // Deux validations sérialisées externes. Le titulaire et son
                // titre sont contrôlés dans la table par le superviseur. Cette
                // fonction locale n'entre ni dans Core ni dans UNITES.
                pub(crate) fn verifier_garde(&self) -> Controle<()> {
                    if self.canal.etape.get() == Controlee {
                        self.avancer(Controlee, Decidee)
                    } else {
                        self.avancer(Decidee, Confirmee)
                    }
                }

                pub(crate) fn retour(&self) -> Controle<()> {
                    let resultat = self.avancer(Confirmee, Terminee);
                    self.canal.clos.set(true);
                    resultat
                }

                // Historique des seuls franchissements acceptés. Aucun compteur
                // n'est relu pour autoriser une transition.
                pub(crate) fn bornes(&self) -> [u8; 6] {
                    let passe = |b| u8::from(self.canal.etape.get() >= b);
                    [
                        passe(Emise),
                        passe(Liee),
                        passe(Rapprochee) + passe(Relue),
                        passe(Controlee),
                        passe(Decidee) + passe(Confirmee),
                        passe(Terminee),
                    ]
                }
            }
        }

        // Un seul propriétaire dans le banc. Rupture mémorisée même en cas
        // de retour à la même carte, aux mêmes valeurs ou au même titulaire.
        pub(crate) struct Periode {
            emise: Cell<bool>,
            rompue: Cell<bool>,
            #[cfg(feature = "ethernet-oem-froid-ram")]
            canal: provenance::Canal,
        }

        impl Periode {
            #[cfg(not(feature = "ethernet-oem-froid-ram"))]
            pub(crate) fn laboratoire() -> Self {
                Self {
                    emise: Cell::new(false),
                    rompue: Cell::new(false),
                }
            }

            pub(crate) fn rompre(&self) {
                self.rompue.set(true);
            }

            pub(crate) fn continuer(&self) -> bool {
                self.verifier().is_ok()
            }

            fn verifier(&self) -> Controle<()> {
                if self.rompue.get() {
                    return Err("continuite froide rompue");
                }
                #[cfg(feature = "ethernet-oem-froid-ram")]
                self.canal.verifier().inspect_err(|_| self.rompre())?;
                Ok(())
            }

            pub(crate) fn emettre<'a>(&'a self, origine: Origine<'a>) -> Controle<Piece<'a>> {
                if self.emise.replace(true) {
                    return Err("origine froide deja emise");
                }
                self.verifier()?;
                if !origine.renseignee() {
                    return Err("origine froide invalide");
                }
                #[cfg(feature = "ethernet-oem-froid-ram")]
                self.verifier_emission(&origine)?;
                Ok(Piece {
                    periode: self,
                    origine,
                })
            }
        }

        pub(crate) struct Piece<'a> {
            periode: &'a Periode,
            origine: Origine<'a>,
        }
        pub(crate) struct Prise<'a>(Piece<'a>);
        pub(crate) struct Confronte<'a>(Piece<'a>);

        // Appelé avant d'interroger le dépôt, y compris si le titre a disparu.
        pub(crate) fn prendre<'a>(source: &mut Option<Piece<'a>>) -> Controle<Prise<'a>> {
            let piece = source.take().ok_or("origine froide absente ou consommee")?;
            piece.periode.verifier()?;
            #[cfg(feature = "ethernet-oem-froid-ram")]
            piece.periode.retirer()?;
            Ok(Prise(piece))
        }

        impl<'a> Prise<'a> {
            pub(crate) fn confronter(self, etat: &Etat<'_>) -> Controle<Confronte<'a>> {
                let d = self.0.origine;
                self.0.periode.verifier()?;
                if d.epoque != etat.epoque
                    || d.carte != etat.carte
                    || d.pas != etat.pas
                    || d.enfant != etat.enfant
                {
                    return Err("designation PI discordante");
                }
                // Les concurrents, le parent, chaque page et les cinq protections
                // restent contrôlés par la délégation. Ce résultat ne vaut pas Gel.
                Ok(Confronte(self.0))
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(crate) struct TitreTardif {
            pub titulaire: u64,
            pub incarnation: u64,
            pub canal: u64,
            pub noeud: u64,
            pub endpoint: u64,
        }

        // Seconde source du laboratoire après apparition du titulaire. Établit
        // explicitement le lien entre les deux identités intégrales. Ne représente
        // ni un inventaire d'usages, ni un ticket SEND, ni une autorité physique.
        #[cfg(feature = "ethernet-oem-froid-ram")]
        pub(crate) struct Liaison<'a> {
            periode: &'a Periode,
            origine: Origine<'a>,
            token: Token,
            did: u16,
            titre: TitreTardif,
        }

        #[cfg(not(feature = "ethernet-oem-froid-ram"))]
        pub(crate) struct Liaison<'a> {
            pub periode: &'a Periode,
            pub origine: Origine<'a>,
            pub token: Token,
            pub did: u16,
            pub titre: TitreTardif,
        }

        // Sur l'échantillon seulement, conserver le masque de partage de la
        // remise fermée. Le profil en mémoire du domaine ne contient pas GSTS.
        fn verifier_drhd(cap: super::lecture::Capacites) -> Controle<()> {
            if cap.gsts & 0xc780_0000 != 0xc700_0000
                || cap.fsts != 0
                || !cap.racine
                || cap.mode_racine != 0
                || cap.file != Some(true)
                || cap.interruptions != Some(true)
            {
                return Err("etat DRHD discordant");
            }
            Ok(())
        }

        impl Confronte<'_> {
            // Le même veto s'applique avant de solliciter le gel, puis après
            // sa remise. Tout échec détruit le passage, même avant le transfert.
            pub(crate) fn rapprocher(
                self,
                lien: Option<&Liaison<'_>>,
                token: Token,
                did: u16,
                titre: TitreTardif,
            ) -> Controle<Self> {
                let suivi = self.comparer(lien, token, did, titre)?;
                #[cfg(feature = "ethernet-oem-froid-ram")]
                suivi.0.periode.rapprochement()?;
                Ok(suivi)
            }

            fn comparer(
                self,
                lien: Option<&Liaison<'_>>,
                token: Token,
                did: u16,
                titre: TitreTardif,
            ) -> Controle<Self> {
                let piece = &self.0;
                piece.periode.verifier()?;
                let lien = lien.ok_or("liaison tardive absente")?;
                if !core::ptr::eq(piece.periode, lien.periode) {
                    return Err("autre periode de remise");
                }
                if piece.origine != lien.origine {
                    return Err("origine tardive discordante");
                }
                if lien.token != token
                    || lien.did != did
                    || did == 0
                    || token.group.unit != piece.origine.unite
                    || token.epoch == 0
                    || token.demarrage == [0; 16]
                    || crate::boot_id::current() != Some(token.demarrage)
                {
                    return Err("domaine tardif discordant");
                }
                if titre != lien.titre
                    || titre.incarnation == 0
                    || titre.titulaire == 0
                    || titre.titulaire != token.owner
                    || titre.incarnation != token.incarnation
                    || titre.canal == 0
                    || titre.noeud == 0
                    || titre.endpoint == 0
                {
                    return Err("titre tardif discordant");
                }
                Ok(self)
            }

            // Le superviseur a lu le titre dans la table et le recontrôlera au
            // retour. Ici seules ses identités sont comparées, sans emprunt de Core.
            pub(crate) fn controler(
                self,
                mac: &TitreFroid<'_>,
                lien: Option<Liaison<'_>>,
                token: Token,
                did: u16,
                titre: TitreTardif,
            ) -> Controle<()> {
                let piece = self.comparer(lien.as_ref(), token, did, titre)?.0;
                #[cfg(feature = "ethernet-oem-froid-ram")]
                piece.periode.relecture()?;
                let d = piece.origine;
                let enfant = d.enfant;
                mac.confronter(d.epoque, enfant, d.unite, d.carte, d.pas)?;
                let cap = mac.capacites;
                verifier_drhd(cap)?;
                let (segment, bus, devfn) = enfant.adresse;
                let periode = piece.periode;
                periode.verifier()?;
                // Aucun appel au gestionnaire sous UNITES. Ces trois mots
                // rapprochent le profil de l'unité, sans certifier son état actuel.
                natif::precontroler_oem_ferme(
                    token,
                    segment,
                    u16::from_be_bytes([bus, devfn]),
                    enfant.ident,
                    enfant.classe,
                    did,
                    |profil| {
                        profil == (cap.version, cap.cap, cap.ecap)
                            && crate::boot_id::current() == Some(token.demarrage)
                            && periode.continuer()
                    },
                )
                .map_err(|_| "veto du domaine froid")?;
                mac.verifier()?;
                #[cfg(feature = "ethernet-oem-froid-ram")]
                periode.domaine()?;
                periode.verifier()
            }
        }

        #[cfg(all(test, not(feature = "ethernet-oem-froid-ram")))]
        mod tests {
            use super::*;

            #[test]
            fn formes_de_racine_dans_le_releve_drhd() {
                let cap = super::super::lecture::Capacites {
                    version: 0x10,
                    cap: (47 << 16) | (3 << 54) | (1 << 10),
                    ecap: 11,
                    gsts: 0xc700_0000,
                    fsts: 0,
                    racine: true,
                    mode_racine: 0,
                    file: Some(true),
                    interruptions: Some(true),
                };
                assert_eq!(verifier_drhd(cap), Ok(()));
                for bit in [31, 30, 26, 25, 24, 23] {
                    let mut autre = cap;
                    autre.gsts ^= 1 << bit;
                    assert_eq!(verifier_drhd(autre), Err("etat DRHD discordant"));
                }
            }

            fn source(carte: &[u8]) -> Origine<'_> {
                Origine {
                    epoque: Epoque {
                        boot: [9; 32],
                        generation: 11,
                        cle_efi: 45,
                        producteur: [1; 32],
                    },
                    carte,
                    pas: 40,
                    enfant: Enfant {
                        racine: (0x7000_0000, 0x2000_0000),
                        bar: (0x8000_0000, 0x20000),
                        adresse: (0, 0, 8),
                        ident: 0x15fc_8086,
                        classe: 0x0200_0020,
                    },
                    unite: 0xfed9_1000,
                    agents: c::Cible {
                        racine: 1,
                        nic: 2,
                        enfant: 3,
                        bus: c::Agent {
                            binding: 4,
                            image: 4,
                            mesure: [5; 32],
                        },
                        pilote: c::Agent {
                            binding: 6,
                            image: 7,
                            mesure: [8; 32],
                        },
                    },
                }
            }

            #[test]
            fn origine_incomplete_ou_ambigue_non_remplacable() {
                let d = source(&[1; 40]);
                for i in 0..10 {
                    let periode = Periode::laboratoire();
                    let mut v = d;
                    match i {
                        0 => v.carte = &[],
                        1 => v.pas = 0,
                        2 => v.epoque.generation = 0,
                        3 => v.epoque.producteur = [0; 32],
                        4 => v.epoque.boot = [0; 32],
                        5 => v.unite += 1,
                        6 => v.agents.enfant = v.agents.racine,
                        7 => v.agents.pilote.image = v.agents.bus.image,
                        8 => v.agents.bus.mesure = [0; 32],
                        _ => v.agents.bus.image = v.agents.nic,
                    }
                    assert_eq!(periode.emettre(v).err(), Some("origine froide invalide"));
                    assert_eq!(periode.emettre(d).err(), Some("origine froide deja emise"));
                }
            }

            #[test]
            fn retrait_du_guichet_avant_toute_comparaison() {
                let d = source(&[1; 40]);
                for rupture in [true, false] {
                    let periode = Periode::laboratoire();
                    let mut piece = Some(periode.emettre(d).unwrap());
                    if rupture {
                        periode.rompre();
                        assert_eq!(prendre(&mut piece).err(), Some("continuite froide rompue"));
                    } else {
                        let mut epoque = d.epoque;
                        epoque.boot[31] ^= 1;
                        let autre = Etat {
                            epoque,
                            carte: d.carte,
                            pas: d.pas,
                            enfant: d.enfant,
                            concurrents: &[],
                        };
                        assert_eq!(
                            prendre(&mut piece).unwrap().confronter(&autre).err(),
                            Some("designation PI discordante")
                        );
                    }
                    assert_eq!(
                        prendre(&mut piece).err(),
                        Some("origine froide absente ou consommee")
                    );
                    assert!(periode.emettre(d).is_err());
                }
            }
        }
    }
    // Fin de la remise froide.
}

#[cfg(all(
    target_os = "none",
    target_arch = "x86_64",
    feature = "ethernet-oem-froid-ram"
))]
pub(crate) mod remise_froide {
    pub(crate) use super::controle_froid::remise_froide::*;
}
