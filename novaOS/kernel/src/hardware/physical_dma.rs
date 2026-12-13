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

// Le produit nvme-lab partage seulement la lecture et les conditions de
// complétude. La projection hôte reprend le même bloc, sans compiler le
// relais des tests ni ses constructeurs dans le noyau invité.
#[cfg(all(target_os = "none", target_arch = "x86_64", feature = "nvme-lab"))]
// Debut superviseur NVMe.
pub(crate) mod superviseur_nvme {
    #[cfg(feature = "nvme-lab")]
    use crate::hardware::{
        attribution_pci::{Attribution, Emprunt as Titres, PreuveBar, Refus},
        nvme_domain::{Domain, Emprunt},
    };
    use novaos_vtd_multi::{Adresse, Plage};

    type Origine = ([u8; 32], [u8; 32]);
    type Route = (u16, u8, u32);

    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub(crate) enum Motif {
        Domaine,
        TitresAbsents,
        #[cfg(feature = "nvme-lab")]
        TitresInvalides(Refus),
        SansAffectation,
        #[cfg(feature = "nvme-lab")]
        AffectationInvalide(Refus),
        Origine,
        Route,
    }

    #[cfg(feature = "nvme-lab")]
    impl From<Refus> for Motif {
        fn from(r: Refus) -> Self {
            match r {
                Refus::TitresAbsents => Self::TitresAbsents,
                autre => Self::TitresInvalides(autre),
            }
        }
    }

    // T conserve l'emprunt du gestionnaire ou le motif de son refus.
    // P provient d'une passe PCI distincte. L'emprunt de T ne la crée pas.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) struct Dossier<T, P> {
        pub adresse: Adresse,
        pub unite: (u64, u8),
        pub bail: (u64, u64),
        pub did: Option<u16>,
        pub bar: Plage,
        // Longueur du préfixe depuis la base PCI, jamais une VA.
        pub mapping: Plage,
        pub route: Option<Route>,
        pub titres: Option<T>,
        pub preuve_bar: Option<P>,
        pub origine: Option<Origine>,
    }

    impl<T, P> Dossier<T, P> {
        // Garder le premier refus, même si plusieurs données manquent.
        // La couverture intégrale précède la preuve d'affectation.
        // La route n'est examinée qu'après la corroboration de la période.
        pub(super) fn exiger<E: From<Motif>>(
            &self,
            couvrir: impl FnOnce(u16, &T) -> Result<(), E>,
            corroborer: impl FnOnce(&P, Origine) -> Result<(), E>,
        ) -> Result<(u16, &T, Origine, Route), E> {
            let did = self.did.ok_or(Motif::Domaine)?;
            let titres = self.titres.as_ref().ok_or(Motif::TitresAbsents)?;
            couvrir(did, titres)?;
            let preuve = self.preuve_bar.as_ref().ok_or(Motif::SansAffectation)?;
            let origine = self.origine
                .filter(|(b, p)| *b != [0; 32] && *p != [0; 32])
                .ok_or(Motif::Origine)?;
            corroborer(preuve, origine)?;
            let route = self.route.ok_or(Motif::Route)?;
            Ok((did, titres, origine, route))
        }
    }

    // Le contexte appartient au moteur de stockage. Aucune appartenance
    // au registre UNITES du réseau n'en découle.
    #[cfg(feature = "nvme-lab")]
    pub(crate) struct Constat<'a>(Emprunt<'a>, Option<&'a PreuveBar<'a>>);

    #[cfg(feature = "nvme-lab")]
    fn relever<'a>(d: &'a Domain, preuve: Option<&'a PreuveBar<'a>>) -> Option<Constat<'a>> {
        let vue = d.emprunter_voisin()?;
        (vue.identite().3 == 0x010802).then_some(Constat(vue, preuve))
    }

    #[cfg(feature = "nvme-lab")]
    pub(crate) fn observer(d: &Domain) -> Option<Constat<'_>> {
        relever(d, None)
    }

    // Seule la jonction hôte peut réunir les deux emprunts. Le constat
    // expire au plus tard au retour du rappel de la passe.
    #[cfg(feature = "nvme-lab")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn observer_avec<'a>(
        d: &'a Domain,
        preuve: &'a PreuveBar<'a>,
    ) -> Option<Constat<'a>> {
        relever(d, Some(preuve))
    }

    #[cfg(feature = "nvme-lab")]
    impl Constat<'_> {
        pub(crate) fn vue(&self) -> &Emprunt<'_> {
            &self.0
        }

        // Même emprunt pour l'identité, les deux étendues et le bail.
        // Aucune affectation indépendante déduite des seules données PCI.
        fn decrire<T, P>(&self, titres: Option<T>, preuve_bar: Option<P>) -> Dossier<T, P> {
            let vue = self.vue();
            let (segment, rid, _, _) = vue.identite();
            let (debut, octets) = vue.bar_pci();
            Dossier {
                adresse: Adresse { segment, rid },
                unite: vue.unite(),
                bail: vue.bail(),
                did: vue.did(),
                bar: Plage { debut, octets },
                mapping: Plage { debut, octets: vue.mapping().1 },
                route: vue.route(),
                titres,
                preuve_bar,
                origine: None,
            }
        }

        fn dossier(&self) -> Dossier<Result<Titres<'_>, Refus>, &PreuveBar<'_>> {
            // Une erreur d'emprunt n'est pas une absence. Conserver
            // son motif jusqu'au contrôle des titres, après le DID.
            self.decrire(self.vue().titres().transpose(), self.1)
        }

        // Un seul emprunt pour le diagnostic et sa décision. L'étendue à
        // couvrir est celle du BAR0 admis, jamais celle du préfixe CPU.
        // L'époque courte identifie le démarrage de la réservation locale.
        // Elle ne peut pas renseigner l'origine de la remise Ethernet.
        pub(crate) fn examiner(&self) -> ((bool, bool, bool, bool), Result<(), Motif>) {
            let d = self.dossier();
            let mut sans_titres = true;
            let mut sans_affectation = true;
            let decision = d.exiger::<Motif>(
                |did, emprunt| {
                    let titres = emprunt.as_ref().map_err(|r| *r)?;
                    let (_, _, id, classe) = self.vue().identite();
                    let attendu = Attribution {
                        demarrage: crate::boot_id::current().ok_or(Refus::Demarrage)?,
                        identite: (d.adresse.segment, d.adresse.rid, id, classe),
                        index: 0,
                        bar: (d.bar.debut, d.bar.octets),
                        unite: d.unite,
                        did,
                        bail: d.bail,
                    };
                    titres.confronter(attendu)?;
                    sans_titres = false;
                    // Revalider sur ce même bail avant le contrôle d'origine.
                    // Sans pièce de la passe, exiger renvoie SansAffectation.
                    if let Some(preuve) = d.preuve_bar {
                        preuve
                            .confronter(titres, attendu)
                            .map_err(Motif::AffectationInvalide)?;
                        sans_affectation = false;
                    }
                    Ok(())
                },
                // Aucune autorité ne corrobore ici la garde antérieure,
                // même si des identités seules étaient renseignées.
                |_, _| Err(Motif::Origine),
            );
            let manques = (
                sans_titres,
                sans_affectation,
                d.origine.is_none(),
                d.route.is_none(),
            );
            (manques, decision.map(|_| ()))
        }

        #[cfg(any(test, feature = "nvme-titulaire-lab"))]
        pub(crate) fn completude(&self) -> Result<(), Motif> {
            self.examiner().1
        }

        #[cfg(test)]
        pub(crate) fn manques(&self) -> (bool, bool, bool, bool) {
            self.examiner().0
        }

        // Le témoin historique peut fournir ses propres pièces uniquement
        // sur sa fixture sans source. Aucun remplacement après refus.
        #[cfg(test)]
        pub(super) fn projection<T, P>(&self) -> Option<Dossier<T, P>> {
            if self.1.is_some() || !matches!(self.vue().titres(), Ok(None)) {
                return None;
            }
            Some(self.decrire(None, None))
        }
    }

    // Entrées inertes du banc PCI/DMAR. Les titres sont fournis séparément
    // du BAR et du bail observés, sans recopier la réservation du domaine.
    #[cfg(all(test, target_os = "macos", feature = "nvme-lab"))]
    mod tests {
        use super::{Adresse, Motif, Plage, Refus, observer};
        use crate::hardware::{
            EcartEmprunt::{Actif, Prepare, Quarantaine, Retire},
            block::io,
            nvme_domain::{Domain, exemple, exemple_avec_titres, revoquer},
            physical_dma::remise_froide::relais_froid::{Attribution as Projection, Superviseur},
        };
        use novaos_vtd_multi::remise_plateforme::partage::voisin::TitreBar;

        fn titre(decalage: u64, octets: u64) -> TitreBar {
            TitreBar {
                adresse: Adresse {
                    segment: 0,
                    rid: 48,
                },
                did: 1,
                proprietaire: 83,
                generation: 7,
                plage: Plage {
                    debut: 0xc0_0000_0000 + decalage,
                    octets,
                },
            }
        }

        fn verifier(d: &Domain, sans_titres: bool, motif: Motif) {
            io::figer();
            let c = observer(d).unwrap();
            assert_eq!(c.vue().mapping().1, 8192);
            assert_eq!(c.vue().bar_pci().1, 16384);
            assert!(c.dossier().preuve_bar.is_none());
            assert_eq!(c.examiner(), ((sans_titres, true, true, true), Err(motif)));
            assert_eq!(c.completude(), Err(motif));
            assert!(d.observer().is_none());
            assert_eq!(io::bilan(), (0, 0));
        }

        #[test]
        fn dossier_sans_delegation() {
            io::initialiser();
            let ancien = exemple(Prepare);
            verifier(&ancien, true, Motif::TitresAbsents);
            assert!(Projection::du_domaine(&ancien).is_some());
            let local = exemple_avec_titres(Prepare, None);
            verifier(&local, true, Motif::TitresAbsents);
            assert!(Projection::du_domaine(&local).is_none());
            let constat = observer(&local).unwrap();
            let mut dossier = constat.dossier();
            assert!(matches!(&dossier.titres, Some(Ok(_))));
            dossier.did = None;
            let refus = dossier.exiger::<Motif>(|_, _| panic!(), |_, _| panic!());
            assert_eq!(refus.err(), Some(Motif::Domaine));
        }

        #[test]
        fn dossier_titres_du_bar_entier() {
            io::initialiser();
            let debut = titre(0, 8192);
            let milieu = titre(8192, 4096);
            let fin = titre(12288, 4096);
            let autre = TitreBar {
                proprietaire: 82,
                ..fin
            };
            let ancien = TitreBar {
                generation: 6,
                ..fin
            };
            for titres in [
                &[debut][..],
                &[debut, fin],
                &[debut, milieu, autre],
                &[debut, milieu, ancien],
            ] {
                let d = exemple_avec_titres(Prepare, Some(titres));
                verifier(&d, true, Motif::TitresInvalides(Refus::TitresInvalides));
                assert!(Projection::du_domaine(&d).is_none());
            }
            for cas in [Prepare, Actif] {
                let d = exemple_avec_titres(cas, Some(&[debut, milieu, fin]));
                verifier(&d, false, Motif::SansAffectation);
                assert!(Projection::du_domaine(&d).is_none());
            }
        }

        #[test]
        fn dossier_retrait_sans_reemploi() {
            io::initialiser();
            let mut d = exemple_avec_titres(Actif, Some(&[titre(0, 16384)]));
            verifier(&d, false, Motif::SansAffectation);
            revoquer(&mut d);
            verifier(&d, true, Motif::TitresInvalides(Refus::Conservee));
            assert!(Projection::du_domaine(&d).is_none());
            for cas in [Retire, Quarantaine] {
                let ferme = exemple(cas);
                assert!(observer(&ferme).is_none());
                assert!(ferme.observer().is_none());
            }
        }
    }
}

// Projet de vue du seul laboratoire de lecture. Le pilote reste l'unique
// source des décalages. Aucune consultation du BAR ni de la table des pages.
#[cfg(feature = "nvme-vues-lab")]
pub(super) fn plan_tgp(id: u32, classe: u32, taille: u64) -> Option<[usize; 2]> {
    use port_oem::lecture::{Mac, profil};
    if classe > 0x00ff_ffff {
        return None;
    }
    let mac = profil(id, classe << 8 | 0x20)?;
    if mac != Mac::Tgp || usize::try_from(taille).ok()? < mac.minimum() {
        return None;
    }
    mac.pages().try_into().ok()
}
// Fin superviseur NVMe.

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

        // Seule la projection hôte reçoit les deux relevés et les mesures
        // indépendantes de la transition. Aucune entrée dans un produit invité.
        #[cfg(all(test, not(feature = "ethernet-oem-froid-ram")))]
        pub(crate) mod relais_froid {
            use super::{
                Confronte, Controle, Epoque, Etat, Periode, Prise, TitreFroid, TitreTardif, Token,
                partage_froid::{Continuite, Releve, Source},
            };
            use crate::hardware::physical_dma::superviseur_nvme;
            #[cfg(emprunt_nvme)]
            use crate::rapport::natives;
            use novaos_vtd_multi::{
                Adresse, Inventaire, Perimetre, ProfilUnite,
                remise_plateforme::{
                    Liaison, Vue,
                    partage::{
                        AffectationBar, Chronique, Evenement, Fenetre, Mesure, RegistresBar,
                        verifier_affectation_nvme,
                        voisin::{CouvertureBar, Detention, Ressources, TitreBar, couverture_bar},
                    },
                },
            };

            pub(crate) struct Entree<'a> {
                pub unite: u64,
                pub profil: ProfilUnite,
                pub largeur: u8,
                pub x2apic: bool,
                // Deux lectures du mot Command, une paire par fonction de la DRHD.
                pub commandes: &'a [(Adresse, u16, u16)],
                // None désigne la voie vierge, jamais une ancienne racine inconnue.
                pub ancienne: Option<u64>,
            }

            // Emprunt de la détention déjà acquise par le stockage, sans
            // installation ni accès au contrôleur. Aucune implémentation PC.
            // Le registre UNITES seul ne connaît ni la longueur PCI du BAR
            // ni les titres de ses pages. Une vue partielle reste absente.
            pub(crate) trait Superviseur {
                fn observer(&self) -> Option<Detention<'_>>;

                // Le témoin étendu exige que la source conserve le lien
                // entre identité, fenêtre et détention lors du même emprunt.
                #[cfg(vues_voisines)]
                fn observer_decodeur(&self) -> Option<(Detention<'_>, (u32, u32), Fenetre)> {
                    None
                }
            }

            // Ce veto après vérification de la détention ne délivre aucun titre.
            // Le même registre reste emprunté du premier contrôle au retour.
            #[cfg(vues_voisines)]
            pub(crate) mod vues {
                use super::super::Enfant;
                use super::{Controle, Detention, Fenetre};
                pub(crate) use crate::hardware::pci_inventory::resources::lab::vues::{
                    Affectation, Demande, Refus, RegistreVues, Reservation,
                };
                use crate::hardware::physical_dma::port_oem::lecture;
                use crate::memory::{self, PAGE};
                pub(crate) use lecture::Mac;

                pub(crate) struct Plans<'a> {
                    pub registre: &'a RegistreVues,
                    pub reseau: Reservation<'a>,
                    pub stockage: Reservation<'a>,
                    pub pages_reseau: &'a [(usize, u64, usize)],
                    pub pages_stockage: &'a [(usize, u64, usize)],
                    pub base_reseau: usize,
                    pub base_stockage: usize,
                }

                pub(crate) trait Observateur {
                    fn relever(&self) -> Option<Plans<'_>>;
                    fn correspond(&self, bus: u64, pa: u64, va: usize) -> bool;
                }

                pub(crate) enum Chemin<'a> {
                    Historique,
                    Voisinage(&'a dyn Observateur),
                }

                pub(super) struct Suivi<'a> {
                    observateur: &'a dyn Observateur,
                    enfant: Enfant,
                    initial: Option<(&'a RegistreVues, usize, usize, Affectation, u32)>,
                }

                fn motif(r: Refus) -> &'static str {
                    match r {
                        Refus::Identite => "vues Identite",
                        Refus::Indice => "vues Indice",
                        Refus::Plage => "vues Plage",
                        Refus::ConflitPci => "vues ConflitPci",
                        Refus::Translation => "vues Translation",
                        Refus::Provenance => "vues Provenance",
                        Refus::Affectation => "vues Affectation",
                        Refus::Pages => "vues Pages",
                        Refus::ConflitVirtuel => "vues ConflitVirtuel",
                        Refus::Memoire => "vues Memoire",
                    }
                }

                impl<'a> Suivi<'a> {
                    pub(super) fn ouvrir(chemin: Chemin<'a>, enfant: Enfant) -> Option<Self> {
                        match chemin {
                            Chemin::Historique => None,
                            Chemin::Voisinage(observateur) => Some(Self {
                                observateur,
                                enfant,
                                initial: None,
                            }),
                        }
                    }

                    // L'enfant vient de la prise, le décodeur et les mots d'identité
                    // du même emprunt que la détention. Ne jamais les tirer des plans.
                    pub(super) fn verifier(
                        &mut self,
                        d: &Detention<'_>,
                        (id, classe_revision): (u32, u32),
                        fenetre: Fenetre,
                    ) -> Controle<()> {
                        let e = self.enfant;
                        let (segment, bus, devfn) = e.adresse;
                        let mac = lecture::profil(e.ident, e.classe).ok_or("vues Identite")?;
                        // Le relais suivi ici est réservé au couple TGP et NVMe.
                        // Le témoin ALX garde son contrôle de feuilles et son voisin AHCI.
                        if mac != Mac::Tgp {
                            return Err("vues Identite");
                        }
                        let nic = Affectation {
                            fonction: (
                                segment,
                                u16::from_be_bytes([bus, devfn]),
                                e.ident,
                                e.classe >> 8,
                            ),
                            index: 0,
                            bus: e.bar.0,
                            physique: e.bar.0,
                            octets: e.bar.1,
                            parent: e.racine,
                        };
                        let r = d.ressources;
                        let nvme = Affectation {
                            fonction: (r.adresse.segment, r.adresse.rid, id, classe_revision >> 8),
                            index: 0,
                            bus: r.bar.debut,
                            physique: d.mapping.debut,
                            octets: r.bar.octets,
                            parent: (fenetre.pci.debut, fenetre.pci.octets),
                        };
                        if fenetre.cpu != fenetre.pci.debut || nvme.physique != nvme.bus {
                            return Err("vues Translation");
                        }
                        let p = self.observateur.relever().ok_or("vues absentes")?;
                        if p.registre.largeur() != d.largeur {
                            return Err("vues Plage");
                        }
                        if let Some((registre, base_r, base_s, affectation, cr)) = self.initial {
                            if !core::ptr::eq(p.registre, registre) {
                                return Err("registre remplace");
                            }
                            if (p.base_reseau, p.base_stockage) != (base_r, base_s) {
                                return Err("bases virtuelles remplacees");
                            }
                            if (nvme, classe_revision) != (affectation, cr) {
                                return Err("vues Affectation");
                            }
                        }
                        // Les deux seules fenêtres UC admises sont celles du profil
                        // NVMe existant. Leur taille n'est pas celle de la réservation.
                        let page = usize::try_from(PAGE).map_err(|_| "vues Pages")?;
                        if d.mapping.octets != 2 * PAGE
                            || Some(p.base_stockage) != crate::hardware::nvme_domain::base_vues()
                        {
                            return Err("vues Pages");
                        }
                        p.registre
                            .separer(
                                Demande {
                                    reservation: p.reseau,
                                    attendu: nic,
                                    base_cpu: p.base_reseau,
                                    offsets: mac.pages(),
                                    pages: p.pages_reseau,
                                },
                                Demande {
                                    reservation: p.stockage,
                                    attendu: nvme,
                                    base_cpu: p.base_stockage,
                                    offsets: &[0, page],
                                    pages: p.pages_stockage,
                                },
                            )
                            .map_err(motif)?;

                        // Aucune interrogation de feuille avant la validation des deux
                        // plans. Le rappel du banc peut opposer un veto, jamais remplacer
                        // la vérification du descripteur déjà présent dans l'arène.
                        let feuille = |bus, pa, va| {
                            self.observateur.correspond(bus, pa, va) && memory::vue_io_exacte(pa, va)
                        };
                        let taille = usize::try_from(nic.octets).map_err(|_| "vues Plage")?;
                        if mac.vue_cpu(nic.bus, nic.physique, taille, p.pages_reseau, feuille)
                            != Some(p.base_reseau)
                        {
                            return Err("feuille Ethernet discordante");
                        }
                        for &(offset, pa, va) in p.pages_stockage {
                            let bus = u64::try_from(offset)
                                .ok()
                                .and_then(|o| nvme.bus.checked_add(o))
                                .ok_or("vues Plage")?;
                            if !feuille(bus, pa, va) {
                                return Err("feuille NVMe discordante");
                            }
                        }
                        self.initial = Some((
                            p.registre,
                            p.base_reseau,
                            p.base_stockage,
                            nvme,
                            classe_revision,
                        ));
                        Ok(())
                    }
                }
            }

            // Le gestionnaire fournit son propre relevé de la fonction et
            // de ses ressources. L'emprunt ne complète aucun de ces champs
            // à partir du BAR annoncé, des titres ou du préfixe CPU.
            #[derive(Clone, Copy)]
            pub(crate) struct PreuveBar<'a> {
                pub mots: [u32; 6],
                pub fonction: Adresse,
                pub affectation: AffectationBar,
                pub zones: &'a [Fenetre],
                pub bail: (u64, u64),
                pub origine: ([u8; 32], [u8; 32]),
            }

            // Le responsable de la période doit rattacher le parcours au
            // stockage courant. Aucun de ces champs ne vient du relevé PCI.
            #[cfg(emprunt_nvme)]
            #[derive(Clone, Copy)]
            pub(crate) struct PeriodeBar {
                pub bail: (u64, u64),
                pub origine: ([u8; 32], [u8; 32]),
            }

            // Les deux sources de la projection suivent la même règle de
            // complétude. L'époque du bail local n'est pas, à elle seule,
            // l'attribution des pages de la fonction.
            pub(crate) type Attribution<'a> =
                superviseur_nvme::Dossier<&'a [TitreBar], PreuveBar<'a>>;

            #[derive(Debug, Clone, Copy, Eq, PartialEq)]
            pub(crate) enum MotifAttribution {
                Domaine,
                Titres(CouvertureBar),
                SansAffectation,
                Origine,
                Periode,
                Affectation,
                Route,
                #[cfg(emprunt_nvme)]
                PasseEtrangere,
                #[cfg(emprunt_nvme)]
                Parcours,
                #[cfg(emprunt_nvme)]
                Incertitude,
                #[cfg(emprunt_nvme)]
                Projection,
            }

            impl From<superviseur_nvme::Motif> for MotifAttribution {
                fn from(motif: superviseur_nvme::Motif) -> Self {
                    use superviseur_nvme::Motif;
                    match motif {
                        Motif::Domaine => Self::Domaine,
                        Motif::TitresAbsents => Self::Titres(CouvertureBar::Absente),
                        #[cfg(feature = "nvme-lab")]
                        Motif::TitresInvalides(_) => Self::Titres(CouvertureBar::Invalide),
                        Motif::SansAffectation => Self::SansAffectation,
                        #[cfg(feature = "nvme-lab")]
                        Motif::AffectationInvalide(_) => Self::Affectation,
                        Motif::Origine => Self::Origine,
                        Motif::Route => Self::Route,
                    }
                }
            }

            impl<'a> Attribution<'a> {
                pub(crate) fn reference(self) -> Option<Detention<'a>> {
                    self.examiner().ok()
                }

                pub(crate) fn examiner(self) -> Result<Detention<'a>, MotifAttribution> {
                    self.examiner_avec(|_| Ok(()))
                }

                // Présenter la vue déjà lue de la cible à sa seule adresse
                // dans le parcours du même inventaire. Aucun résultat de
                // visite ne sort avant le bilan global.
                #[cfg(emprunt_nvme)]
                pub(crate) fn examiner_parcours(
                    stockage: Option<(Self, (u32, u32))>,
                    periode: Option<PeriodeBar>,
                    racines: &[(u16, u8, u8)],
                    releve: natives::ReleveNvme<'_>,
                    ponts: &[(u16, u8, u8)],
                    mut lire: impl FnMut((u16, u8, u8)) -> Result<Option<natives::Vue>, &'static str>,
                ) -> Result<Detention<'a>, MotifAttribution> {
                    use self::MotifAttribution::{Incertitude, Parcours};
                    let mut visite = false;
                    let mut opaque = false;
                    let bilan =
                        natives::explorer(racines, releve.registre(), releve.fonctions(), |a| {
                            let vue = if a == releve.adresse() {
                                if visite {
                                    return Err("double visite NVMe");
                                }
                                visite = true;
                                Some(*releve.vue())
                            } else {
                                lire(a)?
                            };
                            opaque |= vue.as_ref().is_some_and(|v| v.opaque.is_some());
                            Ok(vue)
                        })
                        .map_err(|_| Parcours)?;
                    if !visite {
                        return Err(Parcours);
                    }
                    if opaque {
                        return Err(Incertitude);
                    }
                    Self::examiner_bilan(stockage, periode, &bilan, &releve, ponts)
                }

                // La clé lie le relevé et son bilan au rappel en cours de
                // recenser_nvme. Elle ne prouve pas l'époque du stockage.
                // Seule la détention déjà acquise peut ressortir, après
                // confrontation sans relire le bus ni réutiliser les traces.
                #[cfg(emprunt_nvme)]
                pub(crate) fn examiner_passe(
                    stockage: Option<(Self, (u32, u32))>,
                    periode: Option<PeriodeBar>,
                    cle: super::mmio::ClePasse<'_>,
                    passe: super::mmio::PasseNvme<'_>,
                ) -> Result<Detention<'a>, MotifAttribution> {
                    if !passe.correspond(&cle) {
                        return Err(MotifAttribution::PasseEtrangere);
                    }
                    Self::examiner_bilan(
                        stockage,
                        periode,
                        passe.bilan(),
                        passe.releve(),
                        passe.ponts(),
                    )
                }

                #[cfg(emprunt_nvme)]
                fn examiner_bilan(
                    stockage: Option<(Self, (u32, u32))>,
                    periode: Option<PeriodeBar>,
                    bilan: &natives::Bilan,
                    releve: &natives::ReleveNvme<'_>,
                    ponts: &[natives::Adresse],
                ) -> Result<Detention<'a>, MotifAttribution> {
                    use self::MotifAttribution::{Incertitude, Parcours, Projection};
                    if bilan.fonctions != releve.fonctions().len() {
                        return Err(Parcours);
                    }
                    // Bilan::retour signale une chaîne de capacités non
                    // monotone. L'énumérateur refuse lui-même les cycles.
                    if bilan.incertitudes != 0 || releve.vue().opaque.is_some() {
                        return Err(Incertitude);
                    }

                    let detail = core::cell::Cell::new(None);
                    let p =
                        natives::projeter_nvme(releve, ponts, &detail).map_err(|_| Projection)?;
                    let (actuel, identite) = stockage.ok_or(MotifAttribution::SansAffectation)?;
                    let f = p.fonction();
                    let adresse = |(segment, bus, devfn)| Adresse {
                        segment,
                        rid: u16::from_be_bytes([bus, devfn]),
                    };
                    let b = p.bar0();
                    let affectation = AffectationBar {
                        adresse: adresse(b.titulaire),
                        pci: novaos_vtd_multi::Plage {
                            debut: b.bus,
                            octets: b.octets,
                        },
                    };
                    // arbre_pci a vérifié la filiation des fenêtres imbriquées.
                    // Seule la racine est un décodeur plat pour Exclusions.
                    let r = p.racine();
                    let racine = Fenetre {
                        pci: novaos_vtd_multi::Plage {
                            debut: r.bus,
                            octets: r.octets,
                        },
                        cpu: r.cpu,
                    };
                    let registres = RegistresBar {
                        adresse: adresse(p.adresse()),
                        mots: p.mots(),
                    };
                    if identite != (f.ident, f.classe)
                        || !verifier_affectation_nvme(
                            actuel.adresse,
                            actuel.bar,
                            actuel.unite.1,
                            registres,
                            affectation,
                            &[racine],
                        )
                    {
                        return Err(Projection);
                    }
                    // La concordance géométrique ne tient lieu ni de preuve
                    // actuelle du gestionnaire ni de continuité du voisin.
                    actuel.examiner_avec(|preuve| {
                        let periode = periode.ok_or(MotifAttribution::Periode)?;
                        if periode.bail != preuve.bail || periode.origine != preuve.origine {
                            return Err(MotifAttribution::Periode);
                        }
                        if preuve.fonction != registres.adresse
                            || preuve.affectation != affectation
                            || &preuve.mots != p.mots()
                        {
                            return Err(Projection);
                        }
                        Ok(())
                    })
                }

                // L'inventaire PCI fixe l'étendue, même si la fenêtre CPU est
                // plus courte. Le gestionnaire doit fournir séparément les
                // titres de toute cette étendue, même en l'absence de route.
                // Detention::confronter reste obligatoire à chaque borne.
                fn examiner_avec(
                    self,
                    corroborer: impl FnOnce(&PreuveBar<'_>) -> Result<(), MotifAttribution>,
                ) -> Result<Detention<'a>, MotifAttribution> {
                    use self::MotifAttribution::{Affectation, Periode, Titres};
                    let (proprietaire, generation) = self.bail;
                    let (unite, largeur) = self.unite;
                    let (did, &titres, (boot, producteur), (index, vecteur, destination)) =
                        self.exiger::<MotifAttribution>(
                            |did, titres| {
                                match couverture_bar(
                                    self.adresse,
                                    did,
                                    self.bar,
                                    largeur,
                                    proprietaire,
                                    generation,
                                    Some(*titres),
                                ) {
                                    CouvertureBar::Complete => Ok(()),
                                    motif => Err(Titres(motif)),
                                }
                            },
                            |preuve, origine| {
                                if preuve.bail != self.bail || preuve.origine != origine {
                                    return Err(Periode);
                                }
                                let registres = RegistresBar {
                                    adresse: preuve.fonction,
                                    mots: &preuve.mots,
                                };
                                if !verifier_affectation_nvme(
                                    self.adresse,
                                    self.bar,
                                    largeur,
                                    registres,
                                    preuve.affectation,
                                    preuve.zones,
                                ) {
                                    return Err(Affectation);
                                }
                                corroborer(preuve)
                            },
                        )?;
                    Ok(Detention {
                        ressources: Ressources {
                            adresse: self.adresse,
                            unite,
                            did,
                            bar: self.bar,
                            index,
                            vecteur,
                            destination,
                            generation,
                        },
                        proprietaire,
                        largeur,
                        titres,
                        producteur,
                        boot,
                        mapping: self.mapping,
                    })
                }
            }

            #[cfg(feature = "nvme-lab")]
            impl<'a> Attribution<'a> {
                pub(crate) fn du_domaine(
                    d: &'a crate::hardware::nvme_domain::Domain,
                ) -> Option<Self> {
                    superviseur_nvme::observer(d)?.projection()
                }

                // Conserver l'ordre des trois indicateurs historiques.
                pub(crate) fn manques(
                    d: &'a crate::hardware::nvme_domain::Domain,
                ) -> Option<(bool, bool, bool)> {
                    let (titres, _, origine, route) = superviseur_nvme::observer(d)?.manques();
                    Some((titres, route, origine))
                }
            }

            #[cfg(feature = "nvme-lab")]
            impl Superviseur for crate::hardware::nvme_domain::Domain {
                fn observer(&self) -> Option<Detention<'_>> {
                    // Reprendre le constat réel, jamais la projection qui
                    // accepte les pièces séparées des témoins historiques.
                    superviseur_nvme::observer(self)?.completude().ok()?;
                    // Une décision de complétude seule ne confère aucun titre.
                    None
                }
            }

            // Une lecture ponctuelle de l'identité du voisin ne prouve rien
            // sur le maintien de ses ressources. L'observateur du stockage
            // répond sur tout [0, maintenant), y compris les incidents passés.
            pub(crate) struct Nvme {
                pub epoque: Epoque,
                // Identité couverte par la mesure, distincte du producteur
                // de cette mesure, du RID et du futur titulaire réseau.
                pub proprietaire: u64,
                // Le mapping détenu peut rester plus court que le BAR PCI.
                pub longueur_mappee: u64,
                pub stockage: [u8; 32],
                pub voisin: Ressources,
                pub mesure: Mesure,
            }

            pub(crate) struct Tranche {
                pub lien: Liaison,
                pub mesures: [Mesure; 4],
                pub nvme: Option<Nvme>,
            }

            // Preuve du recouvrement par un tiers du banc, indépendante des
            // observations de chaque extrémité et de la sortie de l'installateur.
            pub(crate) struct Recouvrement {
                pub avant: Liaison,
                pub apres: Liaison,
                pub garde: [u8; 32],
                pub voisin: Ressources,
                pub stockage: [u8; 32],
                pub mesure: Mesure,
                pub protection: u64,
                pub cessation: u64,
            }

            impl Entree<'_> {
                fn verifier(
                    &self,
                    inventaire: &Inventaire<'_>,
                    cible: Adresse,
                    source: &Source<'_>,
                    periode: &Periode,
                    d: impl FnMut(usize) -> u32,
                    q: impl FnMut(usize) -> u64,
                ) -> Controle<()> {
                    let l = source.vue.lien;
                    let (unite, largeur, _) = inventaire
                        .groupe_dma(cible, self.x2apic)
                        .map_err(|_| "groupe d'entree inconnu")?;
                    if unite != l.unite
                        || unite != self.unite
                        || largeur != self.largeur
                        || !self.profil.compatible(largeur, self.x2apic)
                    {
                        return Err("unite d'entree discordante");
                    }
                    self.verifier_etat(source.vue, periode, d, q)
                }

                fn verifier_etat(
                    &self,
                    vue: Vue<'_>,
                    periode: &Periode,
                    mut d: impl FnMut(usize) -> u32,
                    mut q: impl FnMut(usize) -> u64,
                ) -> Controle<()> {
                    let l = vue.lien;
                    // Ne pas réduire le contrôle au seul SID Ethernet.
                    if self.commandes.len() != vue.consommateurs.len()
                        || !vue.consommateurs.iter().all(|c| {
                            let mut mots = self
                                .commandes
                                .iter()
                                .filter(|(a, _, _)| a.segment == l.segment && a.rid == c.sid);
                            matches!(mots.next(), Some((_, a, b)) if a == b && a & 4 == 0)
                                && mots.next().is_none()
                        })
                    {
                        return Err("commandes du perimetre non fermees");
                    }
                    let (racine, gsts) = match self.ancienne {
                        None => (0, 0),
                        Some(r) if r != 0 && r & 4095 == 0 && r < 1u64 << self.largeur => (r, 1 << 30),
                        Some(_) => return Err("ancienne racine invalide"),
                    };
                    if (l.rtaddr, l.gsts) != (racine, gsts) {
                        return Err("etat d'entree discordant");
                    }
                    // Même prédicat 5U que vierge et reprise_native. Les lecteurs
                    // RAM ne permettent ni commande, ni déréférencement de RTADDR.
                    periode.verifier()?;
                    if profil(&mut d, &mut q) != Some(self.profil)
                        || !novaos_vtd_multi::repos(self.profil, racine, &mut d, &mut q)
                        || profil(&mut d, &mut q) != Some(self.profil)
                        || d(0x1c) != gsts
                    {
                        return Err("repos d'entree non confirme");
                    }
                    periode.verifier()
                }
            }

            fn profil(
                mut d: impl FnMut(usize) -> u32,
                mut q: impl FnMut(usize) -> u64,
            ) -> Option<ProfilUnite> {
                ProfilUnite::stable(|| ProfilUnite {
                    version: d(0),
                    cap: q(8),
                    ecap: q(16),
                })
            }

            #[test]
            fn commandes_et_repos_avant_le_relais() {
                use novaos_vtd_multi::remise_plateforme::Consommateur;

                // Exercer aussi les deux bits de capacité PMR sur un
                // profil synthétique distinct des registres des PC.
                let profil = ProfilUnite {
                    version: 16,
                    cap: (47 << 16) | (3 << 54) | (1 << 10) | (3 << 5),
                    ecap: 11,
                };
                let membres = [8, 24].map(|sid| Consommateur {
                    sid,
                    alias: sid,
                    domaine: if sid == 8 { 0 } else { 3 },
                    contrat: [9; 32],
                });
                let lien = Liaison {
                    boot: [17; 32],
                    carte_finale: [2; 32],
                    generation: 1,
                    titulaire: [3; 32],
                    segment: 0,
                    unite: 0xfed9_1000,
                    cible: 8,
                    rtaddr: 0,
                    gsts: 0,
                    perimetre: [4; 32],
                };
                let vue = Vue {
                    lien,
                    consommateurs: &membres,
                    irq: &[],
                    reservations: &[],
                };
                let verifier = |commandes, pmr, changement| {
                    let entree = Entree {
                        unite: lien.unite,
                        profil,
                        largeur: 48,
                        x2apic: false,
                        commandes,
                        ancienne: None,
                    };
                    let mut lectures = 0;
                    entree.verifier_etat(
                        vue,
                        &Periode::laboratoire(),
                        |o| match o {
                            0 => profil.version,
                            0x64 => pmr,
                            _ => 0,
                        },
                        |o| match o {
                            8 => {
                                lectures += 1;
                                profil.cap ^ u64::from(changement && lectures > 2)
                            }
                            16 => profil.ecap,
                            _ => 0,
                        },
                    )
                };
                let commandes = [24, 8].map(|rid| (Adresse { segment: 0, rid }, 2, 2));
                assert_eq!(verifier(&commandes, 0, false), Ok(()));
                for (pmr, changement) in [(1, false), (1 << 31, false), (0, true)] {
                    assert_eq!(
                        verifier(&commandes, pmr, changement),
                        Err("repos d'entree non confirme")
                    );
                }
                let mut ouvertes = commandes;
                ouvertes[0].1 |= 4;
                ouvertes[0].2 |= 4;
                let double = [commandes[1], commandes[1]];
                for table in [&ouvertes[..], &commandes[1..], &double[..]] {
                    assert_eq!(
                        verifier(table, 0, false),
                        Err("commandes du perimetre non fermees")
                    );
                }
            }

            // Quatre bornes de ce protocole (entrée, passage, décision, retour)
            // et une preuve de recouvrement. Le journal conserve ses propres
            // pièces et son quota. Aucune limite ajoutée au nombre de fonctions.
            struct PeriodeSuivie<'a> {
                periode: &'a Periode,
                origine: &'a Source<'a>,
                inventaire: Inventaire<'a>,
                courant: &'a Source<'a>,
                superviseur: &'a dyn Superviseur,
                #[cfg(vues_voisines)]
                vues: Option<vues::Suivi<'a>>,
                proprietaire: u64,
                longueur_mappee: u64,
                journal: &'a mut Chronique,
                maintenant: u64,
                preuves: [[u8; 32]; 5],
                profil: (ProfilUnite, u8, bool),
            }

            impl<'a> PeriodeSuivie<'a> {
                fn retenir(&mut self, piece: [u8; 32]) -> Controle<()> {
                    if piece == [0; 32]
                        || self.preuves.contains(&piece)
                        || !self
                            .journal
                            .lire(self.maintenant)
                            .is_some_and(|j| j.iter().all(|x| !x.pieces.contains(&piece)))
                    {
                        return Err("piece de continuite absente ou reutilisee");
                    }
                    let slot = self
                        .preuves
                        .iter_mut()
                        .find(|p| **p == [0; 32])
                        .ok_or("bornes de continuite epuisees")?;
                    *slot = piece;
                    Ok(())
                }

                fn couvrir(&mut self, nvme: Option<Nvme>) -> Controle<Continuite<'_>> {
                    self.periode.verifier()?;
                    let n = nvme.ok_or("continuite NVMe inconnue ou discordante")?;
                    self.retenir(n.mesure.piece)?;
                    let c = Continuite {
                        journal: self.journal,
                        maintenant: self.maintenant,
                        epoque: n.epoque,
                        stockage: n.stockage,
                        voisin: n.voisin,
                        mesure: n.mesure,
                    };
                    if !self.origine.continuite(self.origine.voisin.adresse, &c) {
                        return Err("continuite NVMe inconnue ou discordante");
                    }
                    // À chaque borne, hors UNITES, confronter le constat
                    // cumulatif à un nouvel emprunt du même superviseur.
                    // Le périmètre initial reste la référence du suivi, son
                    // équivalence après transition est vérifiée par proteger.
                    #[cfg(vues_voisines)]
                    let (d, decodeur) = if self.vues.is_some() {
                        let (d, id, f) = self.superviseur.observer_decodeur()
                            .ok_or("reference NVMe absente")?;
                        (d, Some((id, f)))
                    } else {
                        (self.superviseur.observer().ok_or("reference NVMe absente")?, None)
                    };
                    #[cfg(not(vues_voisines))]
                    let d = self.superviseur.observer().ok_or("reference NVMe absente")?;
                    self.periode.verifier()?;
                    if n.proprietaire != self.proprietaire
                        || n.longueur_mappee != self.longueur_mappee
                        || d.mapping.octets != self.longueur_mappee
                        || d.producteur != self.origine.stockage
                        || d.largeur != self.profil.1
                        || !d.confronter(
                            &self.inventaire,
                            self.courant.vue,
                            self.origine.voisin,
                            self.proprietaire,
                        )
                    {
                        return Err("detention NVMe discordante");
                    }
                    #[cfg(vues_voisines)]
                    if let Some(suivi) = self.vues.as_mut() {
                        let (id, fenetre) = decodeur.ok_or("reference NVMe absente")?;
                        suivi.verifier(&d, id, fenetre)?;
                        self.periode.verifier()?;
                    }
                    Ok(c)
                }

                fn avancer(&mut self, lien: Liaison, suite: Tranche) -> Controle<Continuite<'_>> {
                    self.periode.verifier()?;
                    if lien != suite.lien {
                        return Err("lien protege discordant");
                    }
                    if suite
                        .mesures
                        .iter()
                        .any(|m| self.preuves.contains(&m.piece))
                    {
                        return Err("piece de continuite absente ou reutilisee");
                    }
                    // Le journal reste celui de l'autorité initiale. Il suit
                    // sa garde sans réécrire la racine de départ ni annoncer
                    // une racine future. Les observations courantes sont liées
                    // séparément au lien protégé par le même producteur de test.
                    self.journal
                        .ajouter(Evenement::Controle, lien.carte_finale, suite.mesures)
                        .ok_or("prolongement de garde invalide")?;
                    self.maintenant = suite.mesures[0].fin;
                    self.couvrir(suite.nvme)
                }
            }

            pub(crate) struct Avant<'a> {
                prise: Prise<'a>,
                attendu: &'a Perimetre,
                suivi: PeriodeSuivie<'a>,
            }

            impl<'a> Avant<'a> {
                pub(crate) fn verifier(
                    prise: Prise<'a>,
                    releve: &Releve<'a>,
                    source: Option<&'a Source<'a>>,
                    attendu: Option<&'a Perimetre>,
                    entree: &Entree<'_>,
                    d: impl FnMut(usize) -> u32,
                    q: impl FnMut(usize) -> u64,
                    journal: &'a mut Chronique,
                    maintenant: u64,
                    nvme: Option<Nvme>,
                    superviseur: Option<&'a dyn Superviseur>,
                    #[cfg(vues_voisines)] chemin: vues::Chemin<'a>,
                ) -> Controle<Self> {
                    let periode = prise.0.periode;
                    periode.verifier()?;
                    releve.avant_installation(source, attendu)?;
                    let origine = source.ok_or("source de perimetre absente")?;
                    let attendu = attendu.ok_or("perimetre froid absent")?;
                    let o = prise.0.origine;
                    let (segment, bus, devfn) = o.enfant.adresse;
                    if origine.epoque != o.epoque
                        || origine.vue.lien.unite != o.unite
                        || releve.cible
                            != (Adresse {
                                segment,
                                rid: u16::from_be_bytes([bus, devfn]),
                            })
                        || o.enfant.classe >> 8 != 0x020000
                        || releve.pci != Some((o.enfant.ident, o.enfant.classe))
                        || origine.voisin.adresse != releve.nvme
                    {
                        return Err("origine hors perimetre partage");
                    }
                    let n = nvme.ok_or("continuite NVMe inconnue ou discordante")?;
                    let inventaire = Inventaire::decouvrir_groupes(&[releve.dmar], releve.fonctions)
                        .map_err(|_| "groupe d'entree inconnu")?;
                    let mut suivi = PeriodeSuivie {
                        periode,
                        origine,
                        inventaire,
                        courant: origine,
                        superviseur: superviseur.ok_or("reference NVMe absente")?,
                        #[cfg(vues_voisines)]
                        vues: vues::Suivi::ouvrir(chemin, o.enfant),
                        proprietaire: n.proprietaire,
                        longueur_mappee: n.longueur_mappee,
                        journal,
                        maintenant,
                        preuves: [[0; 32]; 5],
                        profil: (entree.profil, entree.largeur, entree.x2apic),
                    };
                    suivi.couvrir(Some(n))?;
                    origine.verifier_barres(o.enfant.bar)?;
                    entree.verifier(&suivi.inventaire, releve.cible, origine, periode, d, q)?;
                    Ok(Self {
                        prise,
                        attendu,
                        suivi,
                    })
                }

                pub(crate) fn proteger(
                    mut self,
                    etat: &Etat<'_>,
                    releve: &Releve<'_>,
                    apres: &'a Source<'a>,
                    recouvrement: Option<Recouvrement>,
                    suite: Tranche,
                ) -> Controle<Suivi<'a>> {
                    self.suivi.periode.verifier()?;
                    let origine = self.suivi.origine;
                    // Refaire l'égalité avec le périmètre indépendant. Une
                    // liste de SID identique ne garantit ni classes ni largeur.
                    releve.avant_installation(Some(origine), Some(self.attendu))?;
                    if !origine.meme_perimetre(apres) {
                        return Err("perimetre de transition discordant");
                    }
                    let r = recouvrement.ok_or("recouvrement absent")?;
                    let debut = self.suivi.maintenant;
                    let fin = suite.mesures[0].fin;
                    let lien = apres.vue.lien;
                    if r.avant != origine.vue.lien
                        || r.apres != lien
                        || r.avant.perimetre == [0; 32]
                        || r.apres.perimetre == [0; 32]
                        || lien.rtaddr == r.avant.rtaddr
                        || lien.rtaddr >= 1u64 << self.suivi.profil.1
                        || r.garde != origine.garde
                        || r.voisin != origine.voisin
                        || r.stockage != origine.stockage
                        || r.mesure.debut != debut
                        || r.mesure.fin != fin
                        || r.mesure.generation != lien.generation
                        || r.mesure.incidents != 0
                        || !(debut <= r.protection && r.protection < r.cessation && r.cessation <= fin)
                    {
                        return Err("recouvrement absent ou discordant");
                    }
                    self.suivi.retenir(r.mesure.piece)?;
                    // Contrôler aussi les conflits de la racine qui prend le
                    // relais, sans réécrire le lien du journal d'origine.
                    self.suivi.courant = apres;
                    let c = self.suivi.avancer(lien, suite)?;
                    let passage = Passage {
                        initial: r.avant,
                        apres,
                    };
                    let confronte = self.prise.confronter_partage(
                        etat,
                        releve,
                        Some(apres),
                        Some(&c),
                        Some(passage),
                    )?;
                    let did = apres
                        .vue
                        .consommateurs
                        .iter()
                        .find(|c| c.sid == lien.cible)
                        .map(|c| c.domaine)
                        .ok_or("registre protege discordant")?;
                    Ok(Suivi {
                        suivi: self.suivi,
                        lien,
                        did,
                        phase: Phase::Protegee(confronte),
                    })
                }
            }

            // Non duplicable, construit seulement après les deux contrôles
            // précédents. Le lien du journal ne remplace jamais l'état courant.
            pub(crate) struct Passage<'a> {
                initial: Liaison,
                apres: &'a Source<'a>,
            }

            impl Passage<'_> {
                pub(super) fn ouvrir(self, courant: &Source<'_>) -> Controle<Liaison> {
                    core::ptr::eq(self.apres, courant)
                        .then_some(self.initial)
                        .ok_or("autre source de partage")
                }
            }

            // Ne jamais laisser sortir Confronte sans le suivi de la période.
            enum Phase<'a> {
                Protegee(Confronte<'a>),
                Rapprochee(Confronte<'a>, Token, TitreTardif),
                Decision,
                Fermee,
            }

            pub(crate) struct Suivi<'a> {
                suivi: PeriodeSuivie<'a>,
                lien: Liaison,
                did: u16,
                phase: Phase<'a>,
            }

            impl Suivi<'_> {
                pub(crate) fn proprietaire(&self) -> u64 {
                    self.suivi.proprietaire
                }

                pub(crate) fn profil(&self) -> (ProfilUnite, u8, bool) {
                    self.suivi.profil
                }

                pub(crate) fn rapprocher(
                    mut self,
                    lien: &super::Liaison<'_>,
                    token: Token,
                    did: u16,
                    titre: TitreTardif,
                ) -> Controle<Self> {
                    let Phase::Protegee(c) = self.phase else {
                        return Err("rapprochement deja consomme");
                    };
                    if did != self.did
                        || token.owner == self.suivi.proprietaire
                        || token.group.group
                            != (u32::from(self.lien.segment) << 16 | u32::from(self.lien.cible))
                    {
                        return Err("registre protege discordant");
                    }
                    let c = c.rapprocher(Some(lien), token, did, titre)?;
                    self.phase = Phase::Rapprochee(c, token, titre);
                    Ok(self)
                }

                // Avancer le journal hors UNITES. Seul controler entre dans
                // le registre et n'y appelle aucun observateur de plateforme.
                pub(crate) fn decider(
                    &mut self,
                    tranche: Tranche,
                    mac: &TitreFroid<'_>,
                    lien: super::Liaison<'_>,
                    token: Token,
                    did: u16,
                    titre: TitreTardif,
                ) -> Controle<()> {
                    let phase = core::mem::replace(&mut self.phase, Phase::Fermee);
                    let periode = self.suivi.periode;
                    let decision = || {
                        let Phase::Rapprochee(c, precedent, droit) = phase else {
                            return Err("decision hors periode");
                        };
                        if (precedent, self.did, droit) != (token, did, titre) {
                            return Err("registre protege discordant");
                        }
                        self.suivi.avancer(self.lien, tranche)?;
                        c.controler(mac, Some(lien), token, did, titre)
                    };
                    decision().inspect_err(|_| periode.rompre())?;
                    self.phase = Phase::Decision;
                    Ok(())
                }

                // Le titulaire conserve l'obligation de revalider SEND et le
                // registre au retour. Aucune reprise après un doute.
                pub(crate) fn retour(mut self, tranche: Tranche) -> Controle<()> {
                    let periode = self.suivi.periode;
                    if !matches!(self.phase, Phase::Decision) {
                        periode.rompre();
                        return Err("decision non controlee");
                    }
                    self.suivi
                        .avancer(self.lien, tranche)
                        .inspect_err(|_| periode.rompre())?;
                    Ok(())
                }
            }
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
            fn verifier_pi(&self, etat: &Etat<'_>) -> Controle<()> {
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
                Ok(())
            }

            pub(crate) fn confronter(self, etat: &Etat<'_>) -> Controle<Confronte<'a>> {
                self.verifier_pi(etat)?;
                // Seule la fonction fictive déjà fixée par le banc historique
                // emprunte cette voie. Son adresse ne confère aucune autorité.
                if self.0.origine.enfant.adresse != (0, 0, 8) {
                    return Err("perimetre partage requis");
                }
                Ok(Confronte(self.0))
            }
        }

        // Cette branche reçoit deux vues distinctes avant le gel. L'inventaire
        // PCI et la DMAR ne créent ni titulaire, ni preuve de non-interférence.
        // Aucun fournisseur dans les entrées physiques ou le banc Q35 actuel.
        #[cfg_attr(feature = "ethernet-oem-froid-ram", allow(dead_code))]
        pub(crate) mod partage_froid {
            use super::{Confronte, Controle, Epoque, Etat, Prise};
            use novaos_vtd_multi::{
                Adresse, Fonction, Inventaire, Perimetre, Refus,
                remise_plateforme::{
                    Liaison, Vue,
                    partage::{Chronique, Mesure, voisin::Ressources},
                },
            };

            // La vue de l'autorité doit avoir été établie indépendamment de
            // Releve. Elle désigne les usagers en place, pas de futur bail.
            pub(crate) struct Source<'a> {
                pub epoque: Epoque,
                pub vue: Vue<'a>,
                pub garde: [u8; 32],
                pub stockage: [u8; 32],
                pub voisin: Ressources,
            }

            // L'observateur du stockage couvre [0, maintenant), y compris
            // remplacements et retours aux mêmes valeurs. La mesure distincte
            // ne peut être tirée de la seule chronique de l'unité.
            pub(crate) struct Continuite<'a> {
                pub epoque: Epoque,
                pub journal: &'a Chronique,
                pub maintenant: u64,
                pub stockage: [u8; 32],
                pub voisin: Ressources,
                pub mesure: Mesure,
            }

            pub(crate) struct Releve<'a> {
                pub dmar: &'a [u8],
                pub fonctions: &'a [Fonction],
                pub cible: Adresse,
                pub pci: Option<(u32, u32)>,
                pub nvme: Adresse,
                pub epoque: Option<Epoque>,
            }

            #[derive(Debug, PartialEq, Eq)]
            pub(crate) struct Diagnostic {
                pub unite: u64,
                pub fonctions: usize,
                pub irq: usize,
                pub reservations: usize,
                pub source: bool,
                pub alias: bool,
                pub couverture: Option<bool>,
                pub epoque: Option<bool>,
                pub nvme: Option<bool>,
            }

            impl Diagnostic {
                fn motif_ensembles(&self) -> Option<&'static str> {
                    if !self.source {
                        Some("source de perimetre absente")
                    } else if self.epoque != Some(true) {
                        Some("epoque de partage inconnue ou discordante")
                    } else if !self.alias {
                        Some("titulaires inconnus ou discordants")
                    } else if self.couverture != Some(true) {
                        Some("couverture de partage incomplete")
                    } else {
                        None
                    }
                }

                pub(crate) fn motif(&self) -> Option<&'static str> {
                    self.motif_ensembles().or_else(|| {
                        (self.nvme != Some(true))
                            .then_some("continuite NVMe inconnue ou discordante")
                    })
                }
            }

            // Comparer des multiensembles sans dépendre de l'ordre des lignes,
            // sans nouvelle allocation et sans masquer des doublons.
            fn memes<T: PartialEq>(a: impl Iterator<Item = T> + Clone, b: &[T]) -> bool {
                a.clone().count() == b.len()
                    && b.iter().all(|x| {
                        a.clone().filter(|y| y == x).count() == b.iter().filter(|&y| y == x).count()
                    })
            }

            fn derniere_adresse(debut: u64, octets: u64) -> Option<u64> {
                if debut == 0 || (debut | octets) & 4095 != 0 {
                    return None;
                }
                debut.checked_add(octets.checked_sub(1)?)
            }

            impl Source<'_> {
                pub(super) fn verifier_barres(&self, (debut, octets): (u64, u64)) -> Controle<()> {
                    let v = self.voisin.bar;
                    derniere_adresse(debut, octets)
                        .zip(derniere_adresse(v.debut, v.octets))
                        .is_some_and(|(fin, fin_v)| fin < v.debut || fin_v < debut)
                        .then_some(())
                        .ok_or("barres du partage incompatibles")
                }

                fn couvre(&self, f: &Fonction, nvme: Adresse) -> bool {
                    let sid = f.adresse.rid;
                    let v = self.vue;
                    let Some(a) = v.consommateurs.iter().find(|a| a.sid == sid) else {
                        return false;
                    };
                    f.adresse.segment == v.lien.segment
                        && f.titulaire == Some(Adresse { segment: v.lien.segment, rid: a.alias })
                        && (sid == v.lien.cible) == (a.alias == v.lien.cible)
                        && (f.adresse != nvme || a.alias == sid)
                        // Avant installation, la NIC isolée peut ne pas avoir
                        // de DID. L'examen protégé exige tous les DID présents.
                        && (a.domaine != 0 || sid == v.lien.cible)
                        && a.contrat != [0; 32]
                        && v.consommateurs
                            .iter()
                            .all(|b| (b.alias == a.alias) == (b.domaine == a.domaine))
                }

                // Identités et contrats du cédant, jamais ceux d'un Child
                // futur. L'ordre des lignes est libre. L'accord entre les
                // deux bornes n'établit aucune continuité entre elles.
                pub(crate) fn meme_perimetre(&self, apres: &Source<'_>) -> bool {
                    let a = self.vue;
                    let b = apres.vue;
                    let mut lien = a.lien;
                    lien.gsts = b.lien.gsts;
                    lien.rtaddr = b.lien.rtaddr;
                    // L'empreinte inclut les tables. La preuve de recouvrement
                    // contrôle les deux liaisons complètes, empreintes incluses.
                    lien.perimetre = b.lien.perimetre;
                    let Some(nic) = b.consommateurs.iter().find(|c| c.sid == lien.cible) else {
                        return false;
                    };
                    let attendus = a.consommateurs.iter().copied().map(|mut c| {
                        if c.sid == lien.cible && c.domaine == 0 {
                            c.domaine = nic.domaine;
                        }
                        c
                    });
                    self.epoque == apres.epoque
                        && a.lien.perimetre != [0; 32]
                        && b.lien.perimetre != [0; 32]
                        && self.garde == apres.garde
                        && self.stockage == apres.stockage
                        && self.voisin == apres.voisin
                        && lien == b.lien
                        && memes(attendus, b.consommateurs)
                        && memes(a.irq.iter().copied(), b.irq)
                        && memes(a.reservations.iter().copied(), b.reservations)
                }

                pub(super) fn continuite(&self, nvme: Adresse, c: &Continuite<'_>) -> bool {
                    self.continuite_depuis(nvme, c, &self.vue.lien)
                }

                fn continuite_depuis(
                    &self,
                    nvme: Adresse,
                    c: &Continuite<'_>,
                    initial: &Liaison,
                ) -> bool {
                    let r = self.voisin;
                    let m = c.mesure;
                    c.epoque == self.epoque
                        && self.stockage != [0; 32]
                        && self.stockage == c.stockage
                        && r == c.voisin
                        && r.adresse == nvme
                        && r.unite == self.vue.lien.unite
                        && r.did != 0
                        && r.index < 256 // profil IRTA de partage
                        && (32..255).contains(&r.vecteur)
                        && r.destination != u32::MAX
                        && derniere_adresse(r.bar.debut, r.bar.octets).is_some()
                        && self.vue.consommateurs.iter().any(|a| a.sid == nvme.rid && a.domaine == r.did)
                        && m.debut == 0
                        && m.fin == c.maintenant
                        && r.generation != 0
                        && m.generation == r.generation
                        && m.incidents == 0
                        && m.piece != [0; 32]
                        && c.journal.lire(c.maintenant).is_some_and(|lignes| {
                            lignes.iter().all(|x| {
                                x.lien == *initial
                                    && x.garde == self.garde
                                    && !x.pieces.contains(&m.piece)
                            })
                        })
                }
            }

            impl Releve<'_> {
                fn inventaire(&self) -> Result<Option<Inventaire<'_>>, Refus> {
                    // Conserver le diagnostic des pièces partielles. Ne jamais
                    // remplacer le titulaire inconnu d'une fonction par son RID.
                    if self.fonctions.iter().any(|f| f.titulaire.is_none()) {
                        return Ok(None);
                    }
                    match Inventaire::decouvrir_groupes(&[self.dmar], self.fonctions) {
                        Ok(i) => Ok(Some(i)),
                        Err(Refus::Alias) => Ok(None),
                        Err(e) => Err(e),
                    }
                }

                fn ensembles(
                    &self,
                    source: Option<&Source<'_>>,
                ) -> Result<(Diagnostic, Option<Inventaire<'_>>), Refus> {
                    let d = novaos_vtd_multi::decrire(self.dmar, self.fonctions)?;
                    let unite_de = |adresse, classe| {
                        self.fonctions
                            .iter()
                            .zip(&d.affectations)
                            .find(|(f, _)| {
                                f.adresse == adresse && f.classe == classe && f.pont.is_none()
                            })
                            .map(|(_, u)| *u)
                    };
                    let unite = unite_de(self.cible, 0x020000).ok_or(Refus::Role)?;
                    if self.nvme.segment != self.cible.segment
                        || unite_de(self.nvme, 0x010802) != Some(unite)
                    {
                        return Err(Refus::Stockage);
                    }
                    let membres = self
                        .fonctions
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| d.affectations[*i] == unite);
                    let irq = d.sources_irq.iter().filter(|s| s.unite == unite).copied();
                    let reservations = membres.clone().flat_map(|(i, f)| {
                        d.reservations
                            .iter()
                            .filter_map(move |(g, p)| g.contient(i).then_some((f.adresse.rid, *p)))
                    });
                    let fonctions = membres.clone().count();
                    let couverture = source.map(|s| {
                        let v = s.vue;
                        let l = v.lien;
                        l.unite == unite
                            && l.segment == self.cible.segment
                            && l.cible == self.cible.rid
                            && ![l.carte_finale, l.titulaire, l.perimetre].contains(&[0; 32])
                            && v.consommateurs.len() == fonctions
                            && membres.clone().all(|(_, f)| s.couvre(f, self.nvme))
                            && !irq
                                .clone()
                                .any(|i| membres.clone().any(|(_, f)| f.adresse == i.adresse))
                            && !reservations.clone().any(|(sid, _)| sid == l.cible)
                            && memes(irq.clone(), v.irq)
                            && memes(reservations.clone(), v.reservations)
                    });
                    // Ne pas conserver les deux résolutions DMAR en mémoire.
                    let irq = irq.count();
                    let reservations = reservations.count();
                    drop(d);
                    let inventaire = self.inventaire()?;
                    let diagnostic = Diagnostic {
                        unite,
                        fonctions,
                        irq,
                        reservations,
                        source: source.is_some(),
                        alias: inventaire.is_some(),
                        couverture,
                        epoque: self.epoque.zip(source).map(|(e, s)| {
                            e == s.epoque
                                && e.boot != [0; 32]
                                && e.producteur != [0; 32]
                                && e.generation != 0
                                && s.vue.lien.boot == e.boot
                                && s.vue.lien.generation == e.generation
                        }),
                        nvme: None,
                    };
                    Ok((diagnostic, inventaire))
                }

                // Le périmètre attendu relève de la source antérieure. Il
                // n'est pas produit par ce relevé ni par l'installation. La
                // voie froide 5U interdit toujours ponts et réservations sur
                // l'unité, même avec deux listes concordantes. Le contrôle
                // d'état vierge ou dormant et le maintien restent distincts.
                pub(crate) fn avant_installation(
                    &self,
                    source: Option<&Source<'_>>,
                    attendu: Option<&Perimetre>,
                ) -> Controle<()> {
                    let s = source.ok_or("source de perimetre absente")?;
                    let (d, i) = self
                        .ensembles(Some(s))
                        .map_err(|_| "inventaire de partage invalide")?;
                    if let Some(motif) = d.motif_ensembles() {
                        return Err(motif);
                    }
                    let attendu = attendu.ok_or("perimetre froid absent")?;
                    let observe = i
                        .ok_or("titulaires inconnus ou discordants")?
                        .perimetre_froid(self.cible)
                        .map_err(|_| "perimetre froid inadmissible")?;
                    if observe != *attendu {
                        return Err("perimetre froid discordant");
                    }
                    Ok(())
                }

                fn protege(&self, source: Option<&Source<'_>>) -> Result<Diagnostic, Refus> {
                    let (mut d, _) = self.ensembles(source)?;
                    if let Some(s) = source {
                        let l = s.vue.lien;
                        d.couverture = d.couverture.map(|accord| {
                            accord
                                && l.rtaddr != 0
                                && l.rtaddr & 4095 == 0
                                && l.gsts & 0xc780_0000 == 0xc700_0000
                                && s.vue.consommateurs.iter().all(|c| c.domaine != 0)
                        });
                    }
                    Ok(d)
                }

                pub(crate) fn examiner(
                    &self,
                    source: Option<&Source<'_>>,
                    continuite: Option<&Continuite<'_>>,
                ) -> Result<Diagnostic, Refus> {
                    let mut d = self.protege(source)?;
                    d.nvme = source
                        .zip(continuite)
                        .map(|(s, c)| s.continuite(self.nvme, c));
                    Ok(d)
                }
            }

            impl<'a> Prise<'a> {
                pub(crate) fn confronter_partage(
                    self,
                    etat: &Etat<'_>,
                    releve: &Releve<'_>,
                    source: Option<&Source<'_>>,
                    continuite: Option<&Continuite<'_>>,
                    #[cfg(all(test, not(feature = "ethernet-oem-froid-ram")))]
                    passage: Option<super::relais_froid::Passage<'_>>,
                ) -> Controle<Confronte<'a>> {
                    self.verifier_pi(etat)?;
                    let ordinaire = || {
                        releve
                            .examiner(source, continuite)
                            .map_err(|_| "inventaire de partage invalide")
                    };
                    #[cfg(any(not(test), feature = "ethernet-oem-froid-ram"))]
                    let d = ordinaire()?;
                    // Seul le passage consommé ici permet de garder le journal
                    // initial. Le contrôle protégé porte sur la nouvelle racine.
                    #[cfg(all(test, not(feature = "ethernet-oem-froid-ram")))]
                    let d = if let Some(passage) = passage {
                        let s = source.ok_or("source de perimetre absente")?;
                        let initial = passage.ouvrir(s)?;
                        let mut d = releve
                            .protege(Some(s))
                            .map_err(|_| "inventaire de partage invalide")?;
                        d.nvme = continuite
                            .map(|c| s.continuite_depuis(releve.nvme, c, &initial));
                        d
                    } else {
                        ordinaire()?
                    };
                    if let Some(motif) = d.motif() {
                        return Err(motif);
                    }
                    let o = self.0.origine;
                    let (segment, bus, devfn) = o.enfant.adresse;
                    if d.unite != o.unite
                        || releve.epoque != Some(o.epoque)
                        || releve.cible.segment != segment
                        || releve.cible.rid != u16::from_be_bytes([bus, devfn])
                        || o.enfant.classe >> 8 != 0x020000
                        || releve.pci != Some((o.enfant.ident, o.enfant.classe))
                    {
                        return Err("origine hors perimetre partage");
                    }
                    // Seuls le périmètre et le chevauchement sont vérifiés
                    // ici. Les détenteurs et attributs de chaque page restent
                    // à établir par la délégation sous gel.
                    source
                        .ok_or("source de perimetre absente")?
                        .verifier_barres(o.enfant.bar)?;
                    self.0.periode.verifier()?;
                    Ok(Confronte(self.0))
                }
            }

            #[cfg(all(test, not(feature = "ethernet-oem-froid-ram")))]
            mod tests {
                use super::*;
                use novaos_vtd_multi::{
                    Plage, SourceInterruption,
                    remise_plateforme::{Consommateur, partage::Evenement::*},
                };

                #[test]
                fn ensembles_froids_sans_anticiper_le_domaine_reseau() {
                    // Unité fictive sans pont ni RMRR. La déclaration est
                    // distincte du relevé PCI. Aucun résultat de l'installateur.
                    let adresse = |rid| Adresse { segment: 0, rid };
                    let fonction = |rid, classe| Fonction {
                        adresse: adresse(rid),
                        titulaire: Some(adresse(rid)),
                        classe,
                        pont: None,
                    };
                    let table = |bits| {
                        let mut t = [0u8; 64];
                        t[..4].copy_from_slice(b"DMAR");
                        t[4] = 64;
                        t[8] = 1;
                        t[36] = bits;
                        t[37] = 1;
                        t[50] = 16;
                        t[52] = 1;
                        t[56..].copy_from_slice(&0xfed9_1000u64.to_le_bytes());
                        t[9] = 0u8.wrapping_sub(t.iter().copied().fold(0u8, u8::wrapping_add));
                        t
                    };
                    let declaration = [
                        fonction(24, 0x0c0330),
                        fonction(0xfe, 0x020000),
                        fonction(16, 0x010802),
                    ];
                    let fourni = |bits| {
                        Inventaire::decouvrir_groupes(&[&table(bits)], &declaration)
                            .unwrap()
                            .perimetre_froid(adresse(0xfe))
                            .unwrap()
                    };
                    let attendu = fourni(47);
                    let epoque =
                        Epoque { boot: [17; 32], generation: 1, cle_efi: 40, producteur: [8; 32] };
                    let lien = Liaison {
                        boot: [17; 32],
                        carte_finale: [2; 32],
                        generation: 1,
                        titulaire: [3; 32],
                        segment: 0,
                        unite: 0xfed9_1000,
                        cible: 0xfe,
                        rtaddr: 0,
                        gsts: 0,
                        perimetre: [4; 32],
                    };
                    let membres = [(0xfe, 0), (16, 2), (24, 3)].map(|(sid, domaine)| {
                        Consommateur { sid, alias: sid, domaine, contrat: [9; 32] }
                    });
                    let vue = Vue { lien, consommateurs: &membres, irq: &[], reservations: &[] };
                    let voisin = Ressources {
                        adresse: adresse(16),
                        unite: 0xfed9_1000,
                        did: 2,
                        bar: Plage { debut: 0x9000, octets: 4096 },
                        index: 4,
                        vecteur: 0x51,
                        destination: 3,
                        generation: 7,
                    };
                    let s = Source { vue, epoque, garde: [5; 32], stockage: [6; 32], voisin };
                    let pci = [
                        fonction(0xfe, 0x020000),
                        fonction(16, 0x010802),
                        fonction(24, 0x0c0330),
                    ];
                    let r = Releve {
                        dmar: &table(47),
                        fonctions: &pci,
                        cible: adresse(0xfe),
                        nvme: adresse(16),
                        pci: Some((0x15fc_8086, 0x0200_0020)),
                        epoque: Some(epoque),
                    };
                    assert_eq!(r.avant_installation(None, None), Err("source de perimetre absente"));
                    assert_eq!(r.avant_installation(Some(&s), None), Err("perimetre froid absent"));
                    assert_eq!(r.avant_installation(Some(&s), Some(&attendu)), Ok(()));
                    assert_eq!(
                        r.avant_installation(Some(&s), Some(&fourni(38))),
                        Err("perimetre froid discordant")
                    );
                    // Une même couverture n'établit ni activité ni repos.
                    let couverture = |x: &Source<'_>| r.examiner(Some(x), None).unwrap().couverture;
                    assert_eq!(couverture(&s), Some(false));
                    let protegee = Liaison {
                        gsts: 0xc700_0000,
                        rtaddr: 0x1000,
                        perimetre: [7; 32],
                        ..lien
                    };
                    let zero = Source { vue: Vue { lien: protegee, ..vue }, ..s };
                    assert_eq!(couverture(&zero), Some(false));
                    let mut apres = [membres[1], membres[2], membres[0]];
                    apres[2].domaine = 1;
                    let actif = Source { vue: Vue { consommateurs: &apres, ..zero.vue }, ..s };
                    assert!(s.meme_perimetre(&actif));
                    assert_eq!(couverture(&actif), Some(true));
                    let mut autre = apres;
                    autre[0].domaine = 4;
                    assert!(!s.meme_perimetre(&Source {
                        vue: Vue { consommateurs: &autre, ..actif.vue },
                        ..s
                    }));
                    autre[0].domaine = 0;
                    assert_eq!(
                        r.avant_installation(
                            Some(&Source { vue: Vue { consommateurs: &autre, ..vue }, ..s }),
                            Some(&attendu)
                        ),
                        Err("couverture de partage incomplete")
                    );
                    // Le pont est bien déclaré et la fonction réseau est
                    // inchangée. Le veto 5U reste indépendant des titulaires.
                    let mut ponts = pci;
                    ponts[2].classe = 0x060400;
                    ponts[2].pont = Some((1, 1));
                    let pont = Releve { fonctions: &ponts, ..r };
                    assert_eq!(
                        pont.avant_installation(Some(&s), Some(&attendu)),
                        Err("perimetre froid inadmissible")
                    );
                    let mut sans_titulaire = pci;
                    sans_titulaire[2].titulaire = None;
                    let lacune = Releve { fonctions: &sans_titulaire, ..r };
                    assert_eq!(
                        lacune.avant_installation(Some(&s), None),
                        Err("titulaires inconnus ou discordants")
                    );
                }

                #[test]
                fn admission_avant_gel_du_perimetre_partage() {
                    // Seulement des entrées de test du décodeur et du journal
                    // existants. Ni titulaires ni chronologie des PC réels.
                    let adresse = |rid| Adresse { segment: 0, rid };
                    let pci = [(0xfe, 0xfe), (16, 16), (24, 24)].map(|(rid, maitre)| Fonction {
                        adresse: adresse(rid),
                        titulaire: Some(adresse(maitre)),
                        classe: match rid {
                            0xfe => 0x020000,
                            16 => 0x010802,
                            _ => 0x0c0330,
                        },
                        pont: None,
                    });
                    let e =
                        Epoque { boot: [17; 32], generation: 1, cle_efi: 40, producteur: [8; 32] };
                    let mut dmar = [0u8; 104];
                    dmar[..4].copy_from_slice(b"DMAR");
                    dmar[4] = 104;
                    dmar[8] = 1;
                    dmar[36] = 47;
                    dmar[37] = 1;
                    dmar[50] = 24;
                    dmar[52] = 1;
                    dmar[56..64].copy_from_slice(&0xfed9_1000u64.to_le_bytes());
                    dmar[64..72].copy_from_slice(&[3, 8, 0, 0, 2, 0, 30, 7]);
                    dmar[72] = 1;
                    dmar[74] = 32;
                    dmar[80..88].copy_from_slice(&0x7000u64.to_le_bytes());
                    dmar[88..96].copy_from_slice(&0x7fffu64.to_le_bytes());
                    dmar[96..].copy_from_slice(&[1, 8, 0, 0, 0, 0, 3, 0]);
                    dmar[9] = 0u8.wrapping_sub(dmar.iter().copied().fold(0u8, u8::wrapping_add));
                    let releve = Releve {
                        dmar: &dmar,
                        fonctions: &pci,
                        cible: adresse(0xfe),
                        nvme: adresse(16),
                        pci: Some((0x15fc_8086, 0x0200_0020)),
                        epoque: Some(e),
                    };
                    let lien = Liaison {
                        boot: [17; 32],
                        carte_finale: [2; 32],
                        generation: 1,
                        titulaire: [3; 32],
                        segment: 0,
                        unite: 0xfed9_1000,
                        cible: 0xfe,
                        rtaddr: 0x1000,
                        gsts: 0xc700_0000,
                        perimetre: [4; 32],
                    };
                    let membres = [(24, 3), (16, 2), (0xfe, 1)].map(|(sid, domaine)| {
                        Consommateur { sid, alias: sid, domaine, contrat: [domaine as u8; 32] }
                    });
                    let irq = [SourceInterruption {
                        adresse: adresse(0xf7),
                        pci_visible: false,
                        type_portee: 3,
                        numero: 2,
                        unite: 0xfed9_1000,
                    }];
                    let reservations = [(24, Plage { debut: 0x7000, octets: 4096 })];
                    let vue = Vue {
                        lien,
                        consommateurs: &membres,
                        irq: &irq,
                        reservations: &reservations,
                    };
                    let voisin = Ressources {
                        adresse: adresse(16),
                        unite: 0xfed9_1000,
                        did: 2,
                        bar: Plage { debut: 0x9000, octets: 4096 },
                        index: 4,
                        vecteur: 0x51,
                        destination: 3,
                        generation: 7,
                    };
                    let s = Source { vue, epoque: e, garde: [5; 32], stockage: [6; 32], voisin };
                    let mut j =
                        Chronique::nouvelle(Liaison { carte_finale: [0; 32], ..lien }, [5; 32]);
                    for (i, phase) in [Initial { cle: 40 }, Sortie { cle: 40 }, Relais, Controle]
                        .into_iter()
                        .enumerate()
                    {
                        j.ajouter(
                            phase,
                            [2; 32],
                            [1, 2, 3, 4].map(|n| Mesure {
                                debut: i as u64,
                                fin: i as u64 + 1,
                                generation: 1,
                                incidents: 0,
                                piece: [4 * i as u8 + n; 32],
                            }),
                        )
                        .unwrap();
                    }
                    let c = Continuite {
                        journal: &j,
                        maintenant: 4,
                        voisin,
                        epoque: e,
                        stockage: [6; 32],
                        mesure: Mesure {
                            debut: 0,
                            fin: 4,
                            generation: 7,
                            incidents: 0,
                            piece: [21; 32],
                        },
                    };
                    let controler = |r: &Releve<'_>,
                                     s: Option<&Source<'_>>,
                                     c: Option<&Continuite<'_>>| {
                        use super::super::{Enfant, Periode, prendre, tests::source};
                        // Guichet à usage unique et désignation PI indépendante
                        // pour chaque appel. Aucun accès à une ressource.
                        let periode = Periode::laboratoire();
                        let mut origine = source(&[1; 40]);
                        origine.epoque = e;
                        origine.enfant.adresse = (0, 0, 0xfe);
                        let mut piece = Some(periode.emettre(origine).unwrap());
                        let etat = Etat {
                            epoque: e,
                            carte: &[1; 40],
                            pas: 40,
                            concurrents: &[],
                            enfant: Enfant {
                                racine: (0x7000_0000, 0x2000_0000),
                                bar: (0x8000_0000, 0x20000),
                                adresse: (0, 0, 0xfe),
                                ident: 0x15fc_8086,
                                classe: 0x0200_0020,
                            },
                        };
                        let refus = prendre(&mut piece)
                            .unwrap()
                            .confronter_partage(&etat, r, s, c, None)
                            .err();
                        assert!(prendre(&mut piece).is_err());
                        refus
                    };
                    let verifier =
                        |s: &Source<'_>, c: Option<&Continuite<'_>>| controler(&releve, Some(s), c);
                    assert_eq!(verifier(&s, Some(&c)), None);
                    assert_eq!(
                        controler(&releve, None, Some(&c)),
                        Some("source de perimetre absente")
                    );
                    assert_eq!(verifier(&s, None), Some("continuite NVMe inconnue ou discordante"));
                    let autre = Releve { pci: Some((0x15fc_8086, 0x0200_0021)), ..releve };
                    assert_eq!(
                        controler(&autre, Some(&s), Some(&c)),
                        Some("origine hors perimetre partage")
                    );
                    let mut incomplet = membres;
                    incomplet[0] = membres[1]; // même cardinal et même NIC
                    let fausse_irq = [SourceInterruption { numero: 1, ..irq[0] }];
                    let autre_portee = [(16, reservations[0].1)];
                    for partielle in [
                        Vue { consommateurs: &incomplet, ..vue },
                        Vue { consommateurs: &membres[1..], ..vue },
                        Vue { irq: &fausse_irq, ..vue },
                        Vue { reservations: &autre_portee, ..vue },
                        Vue { irq: &[], ..vue },
                        Vue { reservations: &[], ..vue },
                    ] {
                        assert_eq!(
                            verifier(&Source { vue: partielle, ..s }, Some(&c)),
                            Some("couverture de partage incomplete")
                        );
                    }
                    // Alias valide pour le décodeur mais le NVMe n'est
                    // plus le titulaire de sa propre fonction. Même domaine.
                    let mut autre_pci = pci;
                    autre_pci[1].titulaire = Some(adresse(24));
                    let mut autres = membres;
                    autres[1].alias = 24;
                    autres[0].domaine = 2;
                    let autre = Releve { fonctions: &autre_pci, ..releve };
                    let confus = Source { vue: Vue { consommateurs: &autres, ..vue }, ..s };
                    let alias = controler(&autre, Some(&confus), Some(&c));
                    let croise =
                        Ressources { bar: Plage { debut: 0x8001_f000, octets: 8192 }, ..voisin };
                    let bar = verifier(
                        &Source { voisin: croise, ..s },
                        Some(&Continuite { voisin: croise, ..c }),
                    );
                    assert_eq!(
                        (alias, bar),
                        (
                            Some("couverture de partage incomplete"),
                            Some("barres du partage incompatibles")
                        )
                    );
                    let contigu =
                        Ressources { bar: Plage { debut: 0x8002_0000, octets: 4096 }, ..voisin };
                    assert_eq!(
                        verifier(
                            &Source { voisin: contigu, ..s },
                            Some(&Continuite { voisin: contigu, ..c })
                        ),
                        None
                    );
                    let mut sans_alias = pci;
                    sans_alias[2].titulaire = None;
                    assert_eq!(
                        Releve { fonctions: &sans_alias, ..releve }
                            .examiner(Some(&s), Some(&c))
                            .unwrap()
                            .motif(),
                        Some("titulaires inconnus ou discordants")
                    );
                    let mut autre = e;
                    autre.cle_efi += 1;
                    assert_eq!(
                        verifier(&Source { epoque: autre, ..s }, Some(&c)),
                        Some("epoque de partage inconnue ou discordante")
                    );
                    for incertaine in [
                        Continuite { stockage: [10; 32], ..c },
                        Continuite { epoque: autre, ..c },
                        Continuite { voisin: Ressources { did: 1, ..voisin }, ..c },
                        Continuite { mesure: Mesure { incidents: 1, ..c.mesure }, ..c },
                        Continuite { mesure: Mesure { debut: 1, ..c.mesure }, ..c },
                        Continuite { mesure: Mesure { fin: 3, ..c.mesure }, ..c },
                        Continuite { mesure: Mesure { piece: [1; 32], ..c.mesure }, ..c },
                    ] {
                        assert_eq!(
                            verifier(&s, Some(&incertaine)),
                            Some("continuite NVMe inconnue ou discordante")
                        );
                    }
                    let autre_garde = Source { garde: [18; 32], ..s };
                    assert!(verifier(&autre_garde, Some(&c)).is_some());
                    let mesure = c.mesure;
                    j.perdre();
                    let perdu = Continuite {
                        journal: &j,
                        maintenant: 4,
                        voisin,
                        epoque: e,
                        stockage: [6; 32],
                        mesure,
                    };
                    assert!(verifier(&s, Some(&perdu)).is_some());
                }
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

            pub(super) fn source(carte: &[u8]) -> Origine<'_> {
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
