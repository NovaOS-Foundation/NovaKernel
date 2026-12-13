//! Inventaire de configuration PCI en lecture seule. Les BAR décrivent les adresses
//! annoncées par le firmware ; leur taille et leur attribution relèvent de la plateforme.
//! PCI-SIG, PCI Express Base Specification, chapitre 7 (espaces de configuration).
//! UEFI PI 1.9, volume V, chapitre 10 (plages de bus des ponts hôtes).

#[path = "pci_inventory/resources.rs"]
pub mod resources;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// La plateforme atteste le bus racine et sa fenêtre de configuration accessible.
#[derive(Clone, Copy, Debug)]
pub struct BusRange {
    pub segment: u16,
    pub first: u8,
    pub last: u8,
}

pub trait ConfigRead {
    /// Dword aligné du domaine de configuration autorisé. Une fonction absente
    /// rend le Vendor ID 0xffff. None indique un accès matériel impossible.
    fn read32(&mut self, address: Address, offset: u16) -> Option<u32>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarKind {
    Io,
    Memory32,
    MemoryBelow1M,
    Memory64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bar {
    pub kind: BarKind,
    pub base: u64,
    pub prefetchable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Function {
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
    pub interface: u8,
    pub header: u8,
    pub bars: [Option<Bar>; 6],
    pub msi: bool,
    pub msix: bool,
    pub pcie: bool,
    pub irq_pin: u8,
    pub irq_line: u8,
    pub bus_master: bool,
    pub command: u16,
    pub msi_armed: bool,
    pub rom_enabled: bool,
    pub bridge_windows: Option<resources::BridgeWindows>,
    pub secondary: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Range,
    Read,
    Identity,
    NotReady,
    UnsupportedHeader,
    Bridge,
    AmbiguousBridge,
    Bar,
    Capability,
    InterruptPin,
    Changed,
    Budget,
}

// Une fenêtre très peuplée reste inventoriable. Le résultat global signale toute
// troncature avant de laisser considérer l'inventaire comme complet.
const MAX_READS: u32 = 131_072;

struct Reader<'a, C> {
    config: &'a mut C,
    remaining: u32,
}

impl<C: ConfigRead> Reader<'_, C> {
    fn get(&mut self, addr: Address, offset: u16) -> Result<u32, Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Budget)?;
        self.config.read32(addr, offset).ok_or(Error::Read)
    }
}

fn read_bars<C: ConfigRead>(
    reader: &mut Reader<'_, C>,
    addr: Address,
    count: usize,
) -> Result<([Option<Bar>; 6], u8), Error> {
    let mut bars = [None; 6];
    let mut non_memory_slots = 0;
    let mut i = 0;
    while i < count {
        let low = reader.get(addr, 0x10 + 4 * i as u16)?;
        if low == u32::MAX {
            return Err(Error::Bar);
        }
        let (kind, base, prefetchable) = if low & 1 != 0 {
            if low & 2 != 0 {
                return Err(Error::Bar);
            }
            non_memory_slots |= 1 << i;
            (BarKind::Io, u64::from(low & !3), false)
        } else {
            let base = u64::from(low & !15);
            let (kind, base) = match (low >> 1) & 3 {
                0 => (BarKind::Memory32, base),
                1 if base < 1 << 20 => (BarKind::MemoryBelow1M, base),
                2 if i + 1 < count => {
                    let high = reader.get(addr, 0x14 + 4 * i as u16)?;
                    non_memory_slots |= 1 << (i + 1);
                    (BarKind::Memory64, u64::from(high) << 32 | base)
                }
                _ => return Err(Error::Bar),
            };
            (kind, base, low & 8 != 0)
        };
        if base != 0 {
            bars[i] = Some(Bar {
                kind,
                base,
                prefetchable,
            });
        }
        i += if kind == BarKind::Memory64 { 2 } else { 1 };
    }
    Ok((bars, non_memory_slots))
}

fn capabilities<C: ConfigRead>(
    reader: &mut Reader<'_, C>,
    addr: Address,
    function: &mut Function,
    bar_count: usize,
    non_memory_slots: u8,
) -> Result<(), Error> {
    let mut pointer = (reader.get(addr, 0x34)? & 0xff) as u16;
    if pointer == 0 {
        return Err(Error::Capability);
    }
    let mut occupied = 0u64;
    while pointer != 0 {
        if !(0x40..=0xfc).contains(&pointer) || pointer % 4 != 0 {
            return Err(Error::Capability);
        }
        let slot = pointer / 4;
        if occupied & (1u64 << slot) != 0 {
            return Err(Error::Capability);
        }
        let head = reader.get(addr, pointer)?;
        let id = head as u8;
        let control = (head >> 16) as u16;
        let mut words: u16 = 1;
        match id {
            5 => {
                let capable = (control >> 1) & 7;
                if function.msi || capable > 5 || (control >> 4) & 7 > capable {
                    return Err(Error::Capability);
                }
                words =
                    3 + u16::from(control & (1 << 7) != 0) + 2 * u16::from(control & (1 << 8) != 0);
                function.msi = true;
                function.msi_armed = control & 1 != 0;
            }
            0x10 => {
                if function.pcie || control & 15 == 0 {
                    return Err(Error::Capability);
                }
                // En-tête, Device Capabilities et Device Control/Status sont communs.
                words = 3;
                function.pcie = true;
            }
            0x11 => {
                if function.msix || pointer > 0xf4 {
                    return Err(Error::Capability);
                }
                let table = reader.get(addr, pointer + 4)?;
                let pba = reader.get(addr, pointer + 8)?;
                for descriptor in [table, pba] {
                    let index = (descriptor & 7) as usize;
                    if index >= bar_count || non_memory_slots & (1 << index) != 0 {
                        return Err(Error::Capability);
                    }
                }
                let vectors = u64::from((control & 0x7ff) + 1);
                if table & 7 == pba & 7 {
                    let start = u64::from(table & !7);
                    let pending = u64::from(pba & !7);
                    if start < pending + vectors.div_ceil(64) * 8 && pending < start + vectors * 16
                    {
                        return Err(Error::Capability);
                    }
                }
                words = 3;
                function.msix = true;
            }
            0xff => return Err(Error::Capability),
            _ => (),
        }
        if slot + words > 64 {
            return Err(Error::Capability);
        }
        let mask = ((1u64 << words) - 1) << slot;
        if occupied & mask != 0 {
            return Err(Error::Capability);
        }
        occupied |= mask;
        pointer = ((head >> 8) & 0xff) as u16;
    }
    Ok(())
}

struct Topology {
    // Pour chaque numéro de bus, le pont parent qui a réservé sa fenêtre.
    // La limite est renseignée uniquement pour les bus secondaires à explorer.
    parent: [Option<u8>; 256],
    limit: [Option<u8>; 256],
}

impl Topology {
    fn attach(&mut self, bus: u8, reg: u32) -> Result<Option<u8>, Error> {
        let primary = reg as u8;
        let secondary = (reg >> 8) as u8;
        let last = (reg >> 16) as u8;
        if secondary == 0 && last == 0 {
            return Ok(None); // Pont non configuré.
        }
        if primary != bus
            || secondary <= bus
            || last < secondary
            || last > self.limit[usize::from(bus)].ok_or(Error::Bridge)?
        {
            return Err(Error::Bridge);
        }
        let upstream = self.parent[usize::from(bus)];
        let child = &mut self.parent[usize::from(secondary)..=usize::from(last)];
        if child.iter().any(|parent| *parent != upstream) {
            // Le cycle de configuration pourrait être revendiqué par deux ponts.
            return Err(Error::AmbiguousBridge);
        }
        child.fill(Some(bus));
        self.limit[usize::from(secondary)] = Some(last);
        Ok(Some(secondary))
    }
}

fn inspect<C: ConfigRead>(
    reader: &mut Reader<'_, C>,
    topology: &mut Topology,
    addr: Address,
    id: u32,
    header: u8,
) -> Result<Function, Error> {
    let class = reader.get(addr, 8)?;
    let command_status = reader.get(addr, 4)?;
    let header = header & 0x7f;
    let bar_count = match header {
        0 => 6,
        1 if class >> 16 == 0x0604 => 2,
        1 => return Err(Error::Bridge),
        _ => return Err(Error::UnsupportedHeader),
    };
    if header == 0 && class >> 16 == 0x0604 {
        return Err(Error::Bridge);
    }
    let irq = reader.get(addr, 0x3c)?;
    let irq_pin = (irq >> 8) as u8;
    if irq_pin > 4 {
        return Err(Error::InterruptPin);
    }
    let (bars, non_memory_slots) = read_bars(reader, addr, bar_count)?;
    let mut function = Function {
        vendor: id as u16,
        device: (id >> 16) as u16,
        class: (class >> 24) as u8,
        subclass: (class >> 16) as u8,
        interface: (class >> 8) as u8,
        header,
        bars,
        msi: false,
        msix: false,
        pcie: false,
        irq_pin,
        irq_line: irq as u8,
        bus_master: command_status & 4 != 0,
        command: command_status as u16,
        msi_armed: false,
        rom_enabled: reader.get(addr, if header == 1 { 0x38 } else { 0x30 })? & 1 != 0,
        bridge_windows: if header == 1 {
            Some(resources::bridge_windows(reader, addr)?)
        } else {
            None
        },
        secondary: None,
    };
    if command_status & (1 << 20) != 0 {
        capabilities(reader, addr, &mut function, bar_count, non_memory_slots)?;
    }
    let bridge = if header == 1 {
        Some(reader.get(addr, 0x18)?)
    } else {
        None
    };
    if reader.get(addr, 0)? != id {
        return Err(Error::Changed);
    }
    if let Some(register) = bridge {
        function.secondary = topology.attach(addr.bus, register)?;
    }
    Ok(function)
}

/// Le callback reçoit les fonctions présentes, même celles dont la description
/// est refusée. Une erreur globale signale un relevé incomplet (transport,
/// budget ou routage de pont invalide).
/// Les erreurs locales n'autorisent ni la visite d'un pont invalide, ni un pilote.
pub fn enumerate(
    config: &mut impl ConfigRead,
    range: BusRange,
    mut report: impl FnMut(Address, Result<Function, Error>),
) -> Result<usize, Error> {
    if range.first > range.last {
        return Err(Error::Range);
    }
    let mut reader = Reader {
        config,
        remaining: MAX_READS,
    };
    let mut topology = Topology {
        parent: [None; 256],
        limit: [None; 256],
    };
    topology.limit[usize::from(range.first)] = Some(range.last);
    let mut count = 0;
    for bus in range.first..=range.last {
        if topology.limit[usize::from(bus)].is_none() {
            continue;
        }
        for device in 0..32 {
            for function in 0..8 {
                let addr = Address {
                    segment: range.segment,
                    bus,
                    device,
                    function,
                };
                let id = reader.get(addr, 0)?;
                if id as u16 == 0xffff {
                    if function == 0 {
                        break;
                    }
                    continue;
                }
                // Le Vendor ID réservé CRS indique un périphérique en initialisation.
                if id as u16 <= 1 {
                    report(
                        addr,
                        Err(if id == 0xffff_0001 {
                            Error::NotReady
                        } else {
                            Error::Identity
                        }),
                    );
                    if function == 0 {
                        break;
                    }
                    continue;
                }
                let header = (reader.get(addr, 0xc)? >> 16) as u8;
                let result = inspect(&mut reader, &mut topology, addr, id, header);
                match result {
                    Err(error @ (Error::Budget | Error::Read)) => return Err(error),
                    Err(error) if header & 0x7f != 0 || error == Error::Bridge => {
                        // Un pont refusé peut encore router des cycles vers la
                        // fenêtre d'un frère. N'accéder à aucun bus en aval.
                        report(addr, result);
                        return Err(error);
                    }
                    Ok(_) => count += 1,
                    Err(_) => (),
                }
                report(addr, result);
                if function == 0 && header & 0x80 == 0 {
                    break;
                }
            }
        }
    }
    Ok(count)
}

/// Attribution interne du BAR de stockage. Le gestionnaire arbitre les
/// réservations de NovaKernel en coordonnées PCI. Ni la possession du BAR
/// ni celle du domaine n'établit l'exclusion des agents de la plateforme.
#[cfg(any(
    all(target_arch = "x86_64", target_os = "none"),
    all(test, target_os = "macos", feature = "nvme-lab")
))]
#[allow(dead_code)]
pub(crate) mod attribution_pci {
    extern crate alloc;
    use alloc::vec::Vec;
    use core::{
        cell::Cell,
        sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    };
    use novaos_vtd_multi::{
        Adresse, Plage,
        remise_plateforme::partage::voisin::{CouvertureBar, TitreBar, couverture_bar},
    };

    type Identite = (u16, u16, u32, u32); // segment, RID, DID:VID PCI, classe sur 24 bits
    type Unite = (u64, u8); // DRHD et largeur physique
    type Bail = (u64, u64); // propriétaire et génération

    #[derive(Debug, Clone, Copy, Eq, PartialEq)]
    pub(crate) enum Refus {
        Demarrage,
        Conflit,
        Ressource,
        Epuise,
        SansReservation,
        Conservee,
        SansBail,
        Generation,
        Discordance,
        TitresAbsents,
        TitresInvalides,
        PasseRevoquee,
    }

    /// Une description ne permet ni d'importer les titres ni de retirer la réservation.
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(crate) struct Attribution {
        pub(crate) demarrage: [u8; 16],
        pub(crate) identite: Identite,
        pub(crate) index: u8,
        pub(crate) bar: (u64, u64),
        pub(crate) unite: Unite,
        pub(crate) did: u16,
        pub(crate) bail: Bail,
    }

    /// Conservé par l'admission puis le domaine. L'abandon du jeton ne
    /// libère rien. Le numéro identifie la réservation, jamais un bail.
    pub(crate) struct Jeton(u64);

    /// Enveloppe indépendante du détenteur des titres. Un futur producteur
    /// doit lier ces titres à la réservation et à la période exactes et
    /// maintenir l'exclusion pendant l'emprunt. Aucun constructeur natif.
    pub(crate) struct Delegation {
        numero: u64,
        emission: u64,
        description: Attribution,
        titres: Vec<TitreBar>,
    }

    #[cfg(test)]
    impl Delegation {
        fn essai(
            jeton: &Jeton,
            description: Attribution,
            titres: &[TitreBar],
        ) -> Result<Self, Refus> {
            let mut pages = Vec::new();
            pages
                .try_reserve_exact(titres.len())
                .map_err(|_| Refus::Epuise)?;
            pages.extend_from_slice(titres);
            Ok(Self {
                numero: jeton.0,
                emission: suivant()?,
                description,
                titres: pages,
            })
        }
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Ressource {
        identite: Identite,
        index: u8,
        bar: (u64, u64),
        unite: Unite,
    }

    impl Ressource {
        fn dernier(&self) -> Result<u64, Refus> {
            let (_, _, pci, classe) = self.identite;
            let (base, taille) = self.bar;
            let (drhd, bits) = self.unite;
            if matches!(pci as u16, 0 | 1 | 0xffff)
                || classe != 0x010802
                || self.index != 0
                || drhd == 0
                || drhd & 4095 != 0
                || !(12..=64).contains(&bits)
                || base == 0
                || taille < 4096
                || !taille.is_power_of_two()
                || base % taille != 0
            {
                return Err(Refus::Ressource);
            }
            // Dernier octet inclus. Une fin à u64::MAX reste représentable.
            let dernier = base.checked_add(taille - 1).ok_or(Refus::Ressource)?;
            if (bits < 64 && dernier.max(drhd) >= 1u64 << bits) || (base..=dernier).contains(&drhd)
            {
                return Err(Refus::Ressource);
            }
            Ok(dernier)
        }
    }

    // Une délégation doit rester la même à chaque contrôle, y compris si
    // deux pièces successives décriraient exactement les mêmes valeurs.
    #[derive(Clone, Copy)]
    enum Suivi {
        Initial,
        Emission(u64),
        Perdu(Refus),
    }

    fn perdre(suivi: &Cell<Suivi>, motif: Refus) -> Refus {
        if let Suivi::Perdu(premier) = suivi.get() {
            return premier;
        }
        suivi.set(Suivi::Perdu(motif));
        motif
    }

    enum Etat {
        Libre,
        Reservee,
        Liee {
            bail: Bail,
            did: u16,
            // Veto mémorisé propre à cette liaison. La fin du stockage
            // suit toujours son protocole, même si les titres divergent.
            suivi: Cell<Suivi>,
            piece: Option<Delegation>,
        },
        // Garder le titulaire et le DID éventuels pour la dette locale.
        // La révocation retire immédiatement toute possibilité d'emprunt.
        Conservee(Option<(Bail, u16)>),
    }

    struct Reservation {
        numero: u64,
        ressource: Ressource,
        dernier: u64,
        generation: u64,
        etat: Etat,
    }

    impl Reservation {
        fn retenir(&mut self) {
            let titulaire = match self.etat {
                Etat::Liee { bail, did, .. } => Some((bail, did)),
                Etat::Reservee => None,
                Etat::Libre | Etat::Conservee(_) => return,
            };
            self.etat = Etat::Conservee(titulaire);
        }
    }

    /// Un seul gestionnaire de démarrage. L'appelant déplace sa garde
    /// avec l'admission et sérialise les mutations par emprunt exclusif.
    pub(crate) struct Source {
        demarrage: Cell<Option<[u8; 16]>>,
        reservations: Vec<Reservation>,
    }

    fn demarrage() -> Result<[u8; 16], Refus> {
        crate::boot_id::current()
            .filter(|id| *id != [0; 16])
            .ok_or(Refus::Demarrage)
    }

    fn suivant() -> Result<u64, Refus> {
        static SUIVANT: AtomicU64 = AtomicU64::new(1);
        SUIVANT
            .try_update(Relaxed, Relaxed, |n| n.checked_add(1))
            .map_err(|_| Refus::Epuise)
    }

    impl Source {
        pub(crate) fn prendre() -> Result<Self, Refus> {
            static PRIS: AtomicBool = AtomicBool::new(false);
            let demarrage = demarrage()?;
            // Aucun réarmement, même si l'appelant perd le gestionnaire.
            PRIS.compare_exchange(false, true, Relaxed, Relaxed)
                .map_err(|_| Refus::Conflit)?;
            Ok(Self {
                demarrage: Cell::new(Some(demarrage)),
                reservations: Vec::new(),
            })
        }

        #[cfg(test)]
        pub(crate) fn essai() -> Result<Self, Refus> {
            Ok(Self {
                demarrage: Cell::new(Some(demarrage()?)),
                reservations: Vec::new(),
            })
        }

        fn actuelle(&self) -> Result<[u8; 16], Refus> {
            match (self.demarrage.get(), demarrage()) {
                (Some(initial), Ok(courant)) if initial == courant => Ok(initial),
                _ => {
                    // Toutes les réservations demeurent détenues jusqu'à l'arrêt.
                    self.demarrage.set(None);
                    Err(Refus::Demarrage)
                }
            }
        }

        /// Réservé au périmètre à translation PCI → PA déjà établie nulle
        /// (aujourd'hui le profil fermé). Les bornes DRHD sont physiques.
        /// Aucun résultat ici ne prouve la translation ni son absence.
        pub(crate) fn reserver(
            &mut self,
            identite: Identite,
            index: u8,
            bar: (u64, u64),
            unite: Unite,
        ) -> Result<Jeton, Refus> {
            self.actuelle()?;
            let ressource = Ressource {
                identite,
                index,
                bar,
                unite,
            };
            let dernier = ressource.dernier()?;
            let mut ancienne = None;
            for (i, r) in self.reservations.iter().enumerate() {
                let id = r.ressource.identite;
                let meme = (id.0, id.1) == (identite.0, identite.1);
                if matches!(r.etat, Etat::Libre) {
                    if meme {
                        ancienne = Some(i);
                    }
                } else if meme
                    || (bar.0 <= r.dernier && r.ressource.bar.0 <= dernier)
                    || (bar.0..=dernier).contains(&r.ressource.unite.0)
                    || (r.ressource.bar.0..=r.dernier).contains(&unite.0)
                {
                    return Err(Refus::Conflit);
                }
            }

            // Numéros disjoints même entre les gestionnaires du banc.
            // La source garde le dernier rang par fonction, sans tableau
            // de capacité fixe ni croissance au fil des baux successifs.
            let numero = suivant()?;
            let mut r = Reservation {
                numero,
                ressource,
                dernier,
                generation: 0,
                etat: Etat::Reservee,
            };
            if let Some(i) = ancienne {
                r.generation = self.reservations[i].generation;
                self.reservations[i] = r;
            } else {
                self.reservations
                    .try_reserve(1)
                    .map_err(|_| Refus::Epuise)?;
                self.reservations.push(r);
            }
            Ok(Jeton(numero))
        }

        fn chercher(&self, jeton: &Jeton) -> Result<usize, Refus> {
            self.actuelle()?;
            self.reservations
                .iter()
                .position(|r| r.numero == jeton.0 && !matches!(r.etat, Etat::Libre))
                .ok_or(Refus::SansReservation)
        }

        pub(crate) fn reservee(
            &self,
            jeton: &Jeton,
            identite: Identite,
            index: u8,
            bar: (u64, u64),
            unite: Unite,
        ) -> bool {
            self.chercher(jeton).is_ok_and(|i| {
                let r = &self.reservations[i];
                matches!(r.etat, Etat::Reservee)
                    && r.ressource
                        == Ressource {
                            identite,
                            index,
                            bar,
                            unite,
                        }
            })
        }

        /// Le superviseur fournit le bail et le DID effectivement publiés.
        pub(crate) fn lier(
            &mut self,
            jeton: &Jeton,
            bail: Bail,
            did: Option<u16>,
        ) -> Result<(), Refus> {
            let i = self.chercher(jeton)?;
            let r = &mut self.reservations[i];
            match r.etat {
                Etat::Reservee => (),
                Etat::Conservee(_) => return Err(Refus::Conservee),
                _ => return Err(Refus::Conflit),
            }
            let did = did.filter(|d| *d != 0).ok_or(Refus::SansBail)?;
            if bail.0 == 0 || bail.1 <= r.generation {
                return Err(Refus::Generation);
            }
            r.generation = bail.1;
            r.etat = Etat::Liee {
                bail,
                did,
                suivi: Cell::new(Suivi::Initial),
                piece: None,
            };
            Ok(())
        }

        /// À appeler uniquement après confirmation par le moteur de stockage.
        /// La fonction PCI reste réservée pendant le stationnement du domaine.
        pub(crate) fn retirer_confirme(&mut self, jeton: &Jeton, bail: Bail) -> Result<(), Refus> {
            let i = self.chercher(jeton)?;
            let r = &mut self.reservations[i];
            match r.etat {
                Etat::Liee { bail: b, .. } if b == bail => r.etat = Etat::Reservee,
                Etat::Liee { .. } => return Err(Refus::Discordance),
                Etat::Conservee(_) => return Err(Refus::Conservee),
                _ => return Err(Refus::SansBail),
            }
            Ok(())
        }

        /// Seul le dépositaire qui a confirmé le retrait de tous les alias
        /// peut abandonner l'affectation. Un doute conserve l'exclusion.
        pub(crate) fn liberer_confirme(&mut self, jeton: Jeton) -> Result<(), Refus> {
            let i = self.chercher(&jeton)?;
            let r = &mut self.reservations[i];
            if !matches!(r.etat, Etat::Reservee) {
                r.retenir();
                return Err(Refus::Conservee);
            }
            r.etat = Etat::Libre;
            Ok(())
        }

        pub(crate) fn revoquer(&mut self, jeton: &Jeton) -> Result<(), Refus> {
            let i = self.chercher(jeton)?;
            self.reservations[i].retenir();
            Ok(())
        }

        pub(crate) fn conserver(&mut self, jeton: &Jeton) {
            let _ = self.revoquer(jeton);
        }

        pub(crate) fn emprunter<'a>(&'a self, jeton: &'a Jeton) -> Result<Emprunt<'a>, Refus> {
            self.vue(jeton, None)
        }

        fn vue<'a>(
            &'a self,
            jeton: &'a Jeton,
            recue: Option<&'a Delegation>,
        ) -> Result<Emprunt<'a>, Refus> {
            let r = &self.reservations[self.chercher(jeton)?];
            match &r.etat {
                Etat::Liee {
                    bail,
                    did,
                    suivi,
                    piece,
                } => {
                    let piece = match (piece.as_ref(), recue) {
                        (Some(_), Some(_)) => return Err(perdre(suivi, Refus::Conflit)),
                        (detenue, fournie) => detenue.or(fournie),
                    };
                    let Ressource {
                        identite,
                        index,
                        bar,
                        unite,
                    } = r.ressource;
                    Ok(Emprunt {
                        local: Attribution {
                            demarrage: self.demarrage.get().ok_or(Refus::Demarrage)?,
                            identite,
                            index,
                            bar,
                            unite,
                            did: *did,
                            bail: *bail,
                        },
                        source: self,
                        numero: r.numero,
                        suivi,
                        piece,
                    })
                }
                Etat::Conservee(_) => Err(Refus::Conservee),
                _ => Err(Refus::SansBail),
            }
        }

        /// L'emprunt expire au plus tard avec la pièce ou avec la réservation.
        /// Ni l'import ni la simple présence d'une pièce ne valent validation.
        pub(crate) fn importer<'a>(
            &'a self,
            jeton: &'a Jeton,
            piece: &'a Delegation,
        ) -> Result<Emprunt<'a>, Refus> {
            self.vue(jeton, Some(piece))
        }

        /// Les seules pièces construites ici sont réservées aux essais.
        #[cfg(test)]
        pub(crate) fn deleguer_essai(
            &mut self,
            jeton: &Jeton,
            description: Attribution,
            titres: &[TitreBar],
        ) -> Result<(), Refus> {
            self.recevoir(jeton, Delegation::essai(jeton, description, titres)?)
        }

        /// Le détenteur remet une pièce scellée, sans pouvoir déduire une
        /// délégation de nos occupations. Une remise tardive ou concurrente
        /// ne remplace jamais un premier constat. La couverture sera examinée
        /// contre les champs du domaine au moment de chaque emprunt.
        pub(crate) fn recevoir(&mut self, jeton: &Jeton, remise: Delegation) -> Result<(), Refus> {
            let i = self.chercher(jeton)?;
            let Etat::Liee { piece, suivi, .. } = &mut self.reservations[i].etat else {
                return Err(Refus::SansBail);
            };
            if piece.is_some() || !matches!(suivi.get(), Suivi::Initial) {
                return Err(perdre(suivi, Refus::Conflit));
            }
            if remise.numero != jeton.0 {
                return Err(perdre(suivi, Refus::TitresInvalides));
            }
            *piece = Some(remise);
            Ok(())
        }
    }

    pub(crate) struct Emprunt<'a> {
        local: Attribution,
        numero: u64,
        source: &'a Source,
        suivi: &'a Cell<Suivi>,
        piece: Option<&'a Delegation>,
    }

    impl Emprunt<'_> {
        pub(crate) fn local(&self) -> Attribution {
            self.local
        }

        pub(crate) fn confronter(&self, attendu: Attribution) -> Result<(), Refus> {
            if let Suivi::Perdu(motif) = self.suivi.get() {
                return Err(motif);
            }
            self.verifier(attendu)
                .map_err(|motif| perdre(self.suivi, motif))
        }

        fn verifier(&self, attendu: Attribution) -> Result<(), Refus> {
            let a = self.local;
            if self.source.actuelle()? != a.demarrage || a.demarrage != attendu.demarrage {
                return Err(Refus::Demarrage);
            }
            if a != attendu {
                return Err(Refus::Discordance);
            }
            let piece = self.piece.ok_or(Refus::TitresAbsents)?;
            if piece.description.demarrage != a.demarrage {
                return Err(Refus::Demarrage);
            }
            if piece.numero != self.numero
                || piece.description != a
                || matches!(self.suivi.get(), Suivi::Emission(n) if n != piece.emission)
            {
                return Err(Refus::TitresInvalides);
            }
            let couverture = couverture_bar(
                Adresse {
                    segment: a.identite.0,
                    rid: a.identite.1,
                },
                a.did,
                Plage {
                    debut: a.bar.0,
                    octets: a.bar.1,
                },
                a.unite.1,
                a.bail.0,
                a.bail.1,
                Some(&piece.titres),
            );
            if couverture != CouvertureBar::Complete {
                return Err(Refus::TitresInvalides);
            }
            self.suivi.set(Suivi::Emission(piece.emission));
            Ok(())
        }
    }

    /// La preuve reste dans le rappel de fin de passe. Le contrôle réemprunte
    /// les six mots et le chemin corroboré. Aucune valeur autonome, même en
    /// cas de succès, ne peut remplacer le rappel ou la réservation initiale.
    pub(crate) struct PreuveBar<'p> {
        reservation: &'p Emprunt<'p>,
        verifier: &'p dyn Fn(Attribution) -> Result<(), Refus>,
        controle: Cell<Option<Result<(), Refus>>>,
    }

    impl PreuveBar<'_> {
        pub(crate) fn confronter(
            &self,
            titres: &Emprunt<'_>,
            attendu: Attribution,
        ) -> Result<(), Refus> {
            if let Some(Err(e)) = self.controle.get() {
                return Err(e);
            }
            let r = self.reservation;
            let controle = || {
                if !core::ptr::eq(r.source, titres.source)
                    || !core::ptr::eq(r.suivi, titres.suivi)
                    || r.numero != titres.numero
                    || r.local != attendu
                    || titres.local != attendu
                {
                    return Err(Refus::Discordance);
                }
                // Inclut la génération, le DID et l'émetteur de la même
                // délégation. Une révocation constatée reste définitive.
                r.confronter(attendu)?;
                (self.verifier)(attendu)
            };
            let resultat = controle();
            self.controle.set(Some(resultat));
            resultat
        }
    }

    #[cfg(any(
        all(test, target_os = "macos", feature = "nvme-lab"),
        all(target_os = "none", target_arch = "x86_64", feature = "live-admission-a8")
    ))]
    #[allow(unused_imports)]
    pub(crate) use passe::{recenser_avec_stockage, recenser_sans_stockage};

    #[cfg(any(
        all(test, target_os = "macos", feature = "nvme-lab"),
        all(target_os = "none", target_arch = "x86_64", feature = "live-admission-a8")
    ))]
    mod passe {
        use super::*;
        use crate::{admission_a8::rapport::natives, memory::firmware::mmio};
        use novaos_vtd_multi::remise_plateforme::partage::{
            AffectationBar, Fenetre, RegistresBar, verifier_affectation_nvme,
        };

        type Bilan = Result<natives::Bilan, &'static str>;

        fn adresse((segment, bus, devfn): natives::Adresse) -> Adresse {
            Adresse { segment, rid: u16::from_be_bytes([bus, devfn]) }
        }

        // L'entrée Live ne détient aujourd'hui aucun domaine du stockage.
        // La géométrie est examinée sur place puis abandonnée. Seul le
        // diagnostic de cette tentative reste accessible dans les traces.
        pub(crate) fn recenser_sans_stockage(obs: &mmio::Observation<'_>, h: &mmio::Pont) -> Bilan {
            constater_passe(obs, h, None, |_| Err("stockage absent"))
        }

        pub(crate) fn recenser_avec_stockage(
            obs: &mmio::Observation<'_>,
            h: &mmio::Pont,
            reservation: &Emprunt<'_>,
            consommer: impl for<'p> FnOnce(&PreuveBar<'p>) -> Result<(), &'static str>,
        ) -> Bilan {
            // L'appelant avec réservation exige la jonction elle-même.
            // Le seul bilan PCI reste accessible sur l'entrée passive.
            let bilan = constater_passe(obs, h, Some(reservation), consommer)?;
            obs.traces.corroboration_nvme().ok_or("cible NVMe absente")??;
            Ok(bilan)
        }

        // La réservation, lorsqu'elle existe, est déjà empruntée avant la
        // visite. La fin de recenser_stockage révoque la passe y compris
        // lorsque le diagnostic passif historique peut encore être rendu.
        fn constater_passe(
            obs: &mmio::Observation<'_>,
            h: &mmio::Pont,
            reservation: Option<&Emprunt<'_>>,
            consommer: impl for<'p> FnOnce(&PreuveBar<'p>) -> Result<(), &'static str>,
        ) -> Bilan {
            let debut = demarrage();
            obs.recenser_stockage(h, |cle, passe| {
                let p = passe.projeter(&cle)?;
                let a = adresse(p.adresse());
                let b = p.bar0();
                let registres = RegistresBar { adresse: a, mots: p.mots() };
                // L'offset physique vient de l'inventaire. Aucun index PI
                // n'est déduit de cet offset. chemin a validé chaque étage.
                if p.emplacement() != 0
                    || b.titulaire != p.adresse()
                    || b.bus != b.cpu
                    || registres.bases().ok() != Some([Some(b.bus), None, None, None, None, None])
                {
                    return Err("BAR0 du stockage discordant");
                }
                let Some(r) = reservation else {
                    return Ok(());
                };
                let f = p.fonction();
                let racine = p.racine();
                let verifier = |attendu: Attribution| {
                    if !passe.correspond(&cle) {
                        return Err(Refus::PasseRevoquee);
                    }
                    if debut? != attendu.demarrage || demarrage()? != attendu.demarrage {
                        return Err(Refus::Demarrage);
                    }
                    // Les fenêtres imbriquées des ponts ne constituent pas
                    // des décodeurs racine supplémentaires pour 5U.
                    if attendu.identite != (a.segment, a.rid, f.ident, f.classe >> 8)
                        || attendu.index != p.emplacement()
                        || !verifier_affectation_nvme(
                            a,
                            Plage { debut: attendu.bar.0, octets: attendu.bar.1 },
                            attendu.unite.1,
                            registres,
                            AffectationBar {
                                adresse: adresse(b.titulaire),
                                pci: Plage { debut: b.bus, octets: b.octets },
                            },
                            &[Fenetre {
                                pci: Plage { debut: racine.bus, octets: racine.octets },
                                cpu: racine.cpu,
                            }],
                        )
                    {
                        return Err(Refus::Discordance);
                    }
                    Ok(())
                };
                let preuve = PreuveBar {
                    reservation: r,
                    verifier: &verifier,
                    controle: Cell::new(None),
                };
                consommer(&preuve)?;
                // Un rappel vide ou arrêté dès les titres ne valide rien.
                match preuve.controle.get() {
                    None => return Err("affectation NVMe non examinee"),
                    Some(Err(_)) => return Err("affectation NVMe refusee"),
                    Some(Ok(())) => {}
                }
                preuve.confronter(r, r.local()).map_err(|_| "affectation NVMe invalide au retour")
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const PCI: Identite = (3, 0x104, 0x1234_5678, 0x010802);
        const AUTRE: Identite = (3, 0x105, 0x2234_5678, 0x010802);
        const BAR: (u64, u64) = (0x1_0000_0000, 0x4000);
        const UNITE: Unite = (0xfed9_0000, 48);
        const BAIL: Bail = (51, 7);

        fn contrat() -> Attribution {
            Attribution {
                demarrage: crate::boot_id::current().unwrap(),
                identite: PCI,
                bar: BAR,
                unite: UNITE,
                index: 0,
                did: 9,
                bail: BAIL,
            }
        }

        // L'inventaire et les deux plages sont fixés séparément. La seconde
        // contient la page terminale, hors des deux premières vues CPU.
        fn pages() -> [TitreBar; 2] {
            [0x1_0000_0000, 0x1_0000_2000].map(|debut| TitreBar {
                adresse: Adresse {
                    segment: 3,
                    rid: 0x104,
                },
                plage: Plage {
                    debut,
                    octets: 8192,
                },
                did: 9,
                proprietaire: 51,
                generation: 7,
            })
        }

        fn liee() -> (Source, Jeton) {
            let mut s = Source::essai().unwrap();
            let j = s.reserver(PCI, 0, BAR, UNITE).unwrap();
            s.lier(&j, BAIL, Some(9)).unwrap();
            (s, j)
        }

        #[test]
        fn exclusivite_sans_bouclage_ni_reprise_par_abandon() {
            let mut s = Source::prendre().unwrap();
            let j = s.reserver(PCI, 0, BAR, UNITE).unwrap();
            assert!(s.reservee(&j, PCI, 0, BAR, UNITE));
            assert!(!s.reservee(&j, PCI, 1, BAR, UNITE));
            assert!(matches!(s.emprunter(&j), Err(Refus::SansBail)));
            let fin = (0x1_0000_3000, 4096);
            let adjacente = (0x1_0000_4000, 4096);
            assert!(matches!(
                s.reserver(PCI, 0, adjacente, UNITE),
                Err(Refus::Conflit)
            ));
            assert!(matches!(
                s.reserver(AUTRE, 0, fin, UNITE),
                Err(Refus::Conflit)
            ));
            let _voisin = s.reserver(AUTRE, 0, adjacente, UNITE).unwrap();
            drop(j);
            assert!(matches!(
                s.reserver(PCI, 0, BAR, UNITE),
                Err(Refus::Conflit)
            ));
            drop(s);
            assert!(matches!(Source::prendre(), Err(Refus::Conflit)));
        }

        #[test]
        fn bornes_et_unites_connues() {
            let mut s = Source::essai().unwrap();
            for plage in [
                (0, 4096),
                (0x1000, 0),
                (0x3000, 8192),
                (BAR.0, 0x3000),
                (UNITE.0, 4096),
            ] {
                assert!(matches!(
                    s.reserver(PCI, 0, plage, UNITE),
                    Err(Refus::Ressource)
                ));
            }
            assert!(matches!(
                s.reserver(PCI, 1, BAR, UNITE),
                Err(Refus::Ressource)
            ));
            assert!(matches!(
                s.reserver(PCI, 0, BAR, (UNITE.0, 32)),
                Err(Refus::Ressource)
            ));
            let haut = (u64::MAX - 4095, 4096);
            let _j = s.reserver(PCI, 0, haut, (UNITE.0, 64)).unwrap();
            assert!(matches!(
                s.reserver(AUTRE, 0, BAR, (haut.0, 64)),
                Err(Refus::Conflit)
            ));
            assert!(matches!(
                s.reserver(AUTRE, 0, (UNITE.0, 4096), (0x4000, 64)),
                Err(Refus::Conflit)
            ));
        }

        #[test]
        fn retrait_et_nouvelle_generation() {
            let (mut s, j) = liee();
            assert_eq!(s.retirer_confirme(&j, (52, 7)), Err(Refus::Discordance));
            assert_eq!(s.lier(&j, (52, 8), Some(9)), Err(Refus::Conflit));
            s.retirer_confirme(&j, BAIL).unwrap();
            assert!(s.reservee(&j, PCI, 0, BAR, UNITE));
            assert!(matches!(s.emprunter(&j), Err(Refus::SansBail)));
            assert_eq!(s.lier(&j, BAIL, Some(9)), Err(Refus::Generation));
            assert_eq!(s.lier(&j, (52, 8), None), Err(Refus::SansBail));
            s.liberer_confirme(j).unwrap();
            let k = s.reserver(PCI, 0, BAR, UNITE).unwrap();
            assert_eq!(s.lier(&k, BAIL, Some(9)), Err(Refus::Generation));
            s.lier(&k, (52, 8), Some(11)).unwrap();
            assert_eq!(s.emprunter(&k).unwrap().local().did, 11);
            s.conserver(&k);
            s.conserver(&k);
            assert!(matches!(
                s.reservations[s.chercher(&k).unwrap()].etat,
                Etat::Conservee(Some(((52, 8), 11)))
            ));
            assert!(matches!(s.emprunter(&k), Err(Refus::Conservee)));
            assert_eq!(s.retirer_confirme(&k, (52, 8)), Err(Refus::Conservee));
            assert_eq!(s.liberer_confirme(k), Err(Refus::Conservee));
            assert!(matches!(
                s.reserver(AUTRE, 0, BAR, UNITE),
                Err(Refus::Conflit)
            ));
        }

        #[test]
        fn gestionnaires_distincts_et_perte_de_demarrage() {
            let (s, j) = liee();
            let (autre, k) = liee();
            assert!(matches!(autre.emprunter(&j), Err(Refus::SansReservation)));
            let p = Delegation::essai(&k, contrat(), &pages()).unwrap();
            assert_eq!(
                s.importer(&j, &p).unwrap().confronter(contrat()),
                Err(Refus::TitresInvalides)
            );
            let (s, j) = liee();
            s.demarrage.set(Some([0; 16]));
            assert!(matches!(s.emprunter(&j), Err(Refus::Demarrage)));
            assert!(s.demarrage.get().is_none());
            assert!(matches!(s.emprunter(&j), Err(Refus::Demarrage)));
        }

        #[test]
        fn ancienne_piece_sur_meme_reservation() {
            let (mut s, j) = liee();
            let precedent = contrat();
            let p = Delegation::essai(&j, precedent, &pages()).unwrap();
            s.importer(&j, &p).unwrap().confronter(precedent).unwrap();
            s.retirer_confirme(&j, BAIL).unwrap();
            let a = Attribution {
                bail: (51, 8),
                ..precedent
            };
            s.lier(&j, a.bail, Some(a.did)).unwrap();
            assert_eq!(
                s.importer(&j, &p).unwrap().confronter(a),
                Err(Refus::TitresInvalides)
            );
        }

        #[test]
        fn depot_unique_sur_reservation_active() {
            let (mut s, j) = liee();
            let (_, autre) = liee();
            let a = contrat();
            let p = Delegation::essai(&autre, a, &pages()).unwrap();
            assert_eq!(s.recevoir(&j, p), Err(Refus::TitresInvalides));
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            assert_eq!(s.recevoir(&j, p), Err(Refus::TitresInvalides));
            let (mut s, j) = liee();
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            s.recevoir(&j, p).unwrap();
            s.emprunter(&j).unwrap().confronter(a).unwrap();
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            assert_eq!(s.recevoir(&j, p), Err(Refus::Conflit));
            assert_eq!(s.emprunter(&j).unwrap().confronter(a), Err(Refus::Conflit));
        }

        #[test]
        fn piece_absente_puis_tardive() {
            let (s, j) = liee();
            let a = contrat();
            assert_eq!(
                s.emprunter(&j).unwrap().confronter(a),
                Err(Refus::TitresAbsents)
            );
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            assert_eq!(
                s.importer(&j, &p).unwrap().confronter(a),
                Err(Refus::TitresAbsents)
            );
        }

        #[test]
        fn rupture_meme_si_les_valeurs_reviennent() {
            let (s, j) = liee();
            let a = contrat();
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            let autre = Delegation::essai(&j, a, &pages()).unwrap();
            let initial = s.importer(&j, &p).unwrap();
            initial.confronter(a).unwrap();
            s.importer(&j, &p).unwrap().confronter(a).unwrap();
            assert_eq!(
                s.importer(&j, &autre).unwrap().confronter(a),
                Err(Refus::TitresInvalides)
            );
            assert_eq!(initial.confronter(a), Err(Refus::TitresInvalides));
        }

        #[test]
        fn double_piece_et_titre_terminal_etranger() {
            let (mut s, j) = liee();
            let a = contrat();
            s.deleguer_essai(&j, a, &pages()).unwrap();
            let premiere = s.emprunter(&j).unwrap();
            premiere.confronter(a).unwrap();
            let p = Delegation::essai(&j, a, &pages()).unwrap();
            assert!(matches!(s.importer(&j, &p), Err(Refus::Conflit)));
            assert_eq!(premiere.confronter(a), Err(Refus::Conflit));
            let (s, j) = liee();
            let mut t = pages();
            t[1].plage.octets = 4096;
            let p = Delegation::essai(
                &j,
                a,
                &[
                    t[0],
                    t[1],
                    TitreBar {
                        plage: Plage {
                            debut: 0x1_0000_3000,
                            octets: 4096,
                        },
                        proprietaire: 52,
                        ..t[1]
                    },
                ],
            )
            .unwrap();
            assert_eq!(
                s.importer(&j, &p).unwrap().confronter(a),
                Err(Refus::TitresInvalides)
            );
        }
    }
}

#[cfg(test)]
#[path = "pci_inventory/tests.rs"]
mod tests;
