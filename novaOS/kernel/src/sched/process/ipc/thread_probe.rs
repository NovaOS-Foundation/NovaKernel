//! Contrôleur du seul ELF admis par le profil thread-probe. L'application
//! effectue elle-même les appels natifs et les vérifications dans CPL3/EL0.
use super::*;
#[cfg(feature = "ethernet-vitesses-ram")]
#[path = "../../../../../tests/vtd_natif/vitesses.rs"]
mod vitesses;

fn launch(mode: u64, argument: u64) -> Child {
    let mut data = [0u8; 16];
    data[..8].copy_from_slice(&mode.to_le_bytes());
    data[8..].copy_from_slice(&argument.to_le_bytes());
    spawn::launch_thread_witness(&data).expect("chargement du témoin")
}

fn word(pid: Pid, index: usize, write: Option<u64>) -> u64 {
    with(|s| {
        let p = s.processes.get(pid);
        assert!(
            p.outcome.is_none(),
            "témoin terminé trop tôt {:?}",
            p.outcome
        );
        let space = p.space.as_ref().unwrap();
        heap::with_pages(|m| {
            if let Some(value) = write {
                space.write_data(m, index, value);
            }
            Ok(space.read_data(m, index))
        })
        .unwrap()
    })
}

fn until(mut pred: impl FnMut() -> bool) {
    let deadline = ticks() + 12 * u64::from(HZ);
    while !pred() {
        assert!(ticks() < deadline, "délai de la sonde des threads");
        sleep(1);
    }
}

fn observe_compute() {
    let child = launch(1, 0);
    let pid = child.0;
    until(|| word(pid, 4, None) > 0 && word(pid, 5, None) > 0);
    let ids = [word(pid, 2, None), word(pid, 3, None)];
    assert_ne!(ids[0], ids[1]);
    let cpus = crate::smp::count();
    let mut switches = [0; 2];
    for target in [0, cpus - 1].into_iter().take(if cpus > 1 { 2 } else { 1 }) {
        // Les deux calculateurs sans yield se disputent le même cœur. En SMP,
        // déplacer ensuite les DEUX threads (mêmes générations et même racine).
        let begin = [word(pid, 4, None), word(pid, 5, None)];
        let initial = with(|s| {
            ids.map(|id| {
                let t = s
                    .slots
                    .iter_mut()
                    .flatten()
                    .find(|t| t.owner == Some(pid) && t.id.generation == id)
                    .unwrap();
                t.cpu_mask = 1 << target;
                t.user.as_ref().unwrap().preemptions
            })
        });
        until(|| {
            let advanced = (0..2).all(|i| word(pid, 4 + i, None) > begin[i]);
            with(|s| {
                (0..2).all(|i| {
                    let t = s
                        .slots
                        .iter()
                        .flatten()
                        .find(|t| t.owner == Some(pid) && t.id.generation == ids[i])
                        .unwrap();
                    let member = t.user.as_ref().unwrap();
                    switches[i] = member.preemptions;
                    advanced
                        && t.last_cpu == target
                        && member.preempted_on & (1 << target) != 0
                        && member.preemptions >= initial[i] + 2
                })
            })
        });
    }
    // Le même ELF voit son propre DATA ; un autre processus reçoit uniquement
    // le numéro de génération et ne peut annuler ni joindre la cible vivante.
    assert_eq!(launch(4, ids[0]).join(), Outcome::Exit(0));
    assert_eq!(word(pid, 14, None), 0);
    word(pid, 1, Some(1));
    assert_eq!(child.join(), Outcome::Exit(0));
    assert_eq!(launch(4, ids[0]).join(), Outcome::Exit(0));
    hal::log(format_args!(
        "THREAD calcul cpu=0->{} preemptions={},{} migrations={} isolation=OK",
        cpus - 1,
        switches[0],
        switches[1],
        if cpus > 1 { 2 } else { 0 }
    ));
}

fn guard_page() {
    let child = launch(2, 0);
    let pid = child.0;
    until(|| word(pid, 2, None) != 0);
    let id = word(pid, 2, None);
    let guard = with(|s| {
        let t = s
            .slots
            .iter()
            .flatten()
            .find(|t| t.owner == Some(pid) && t.id.generation == id)
            .unwrap();
        t.user.as_ref().unwrap().layout.bottom - 1
    });
    word(pid, 1, Some(guard));
    let Outcome::Fault(fault) = child.join() else {
        panic!("page de garde accessible")
    };
    assert_eq!(
        (fault.address, fault.access, fault.cause),
        (guard, "ecriture", "absente")
    );
    hal::log(format_args!(
        "THREAD garde adresse={guard:#x} faute=confirmee"
    ));
}

/// Un fil pose la restriction, l'autre fil la subit à son appel suivant.
fn shared_filter() {
    let Outcome::Fault(fault) = launch(20, 0).join() else {
        panic!("filtre non partagé entre fils")
    };
    assert_eq!(
        (fault.trap, fault.cause, fault.address),
        ("ABI", "filtre", crate::abi::THREAD_YIELD)
    );
    hal::log(format_args!("THREAD filtre partage entre fils OK"));
}

fn wait_for_two_words(pid: Pid) {
    until(|| {
        with(|s| {
            s.slots
                .iter()
                .flatten()
                .filter(|t| {
                    t.owner == Some(pid) && matches!(t.state, State::Blocked(Wait::UserWord { .. }))
                })
                .count()
                == 2
        })
    });
}

fn parked_join(pid: Pid) -> Option<Id> {
    with(|s| {
        s.slots
            .iter()
            .flatten()
            .find_map(|thread| match thread.state {
                State::Blocked(Wait::Join(id))
                    if thread.owner == Some(pid)
                        && matches!(
                            s.thread(id.slot).state,
                            State::Blocked(Wait::UserWord { .. })
                        ) =>
                {
                    Some(id)
                }
                _ => None,
            })
    })
}

fn cancelled_join() {
    let child = launch(9, 0);
    let pid = child.0;
    until(|| parked_join(pid).is_some());
    let old = parked_join(pid).unwrap();
    word(pid, 1, Some(1));
    until(|| word(pid, 2, None) != 0);
    let replacement = word(pid, 2, None);
    assert_ne!(old.generation, replacement);
    until(|| {
        with(|s| {
            let t = s.thread(old.slot);
            assert_eq!((t.owner, t.id.generation), (Some(pid), replacement));
            matches!(t.state, State::Blocked(Wait::UserWord { .. }))
        })
    });
    word(pid, 1, Some(2));
    assert_eq!(child.join(), Outcome::Exit(0));
    hal::log(format_args!(
        "THREAD slot={} generations={},{} attente et join annules",
        old.slot, old.generation, replacement
    ));
}

fn destroy_waiters() {
    let child = launch(3, 0);
    let pid = child.0;
    wait_for_two_words(pid);
    until(|| {
        with(|s| {
            s.slots
                .iter()
                .flatten()
                .any(|t| t.owner == Some(pid) && matches!(t.state, State::Blocked(Wait::Ipc(_))))
        })
    });
    until(|| parked_join(pid).is_some());
    until(|| word(pid, 5, None) > 0);
    word(pid, 1, Some(1));
    assert_eq!(child.join(), Outcome::Exit(33));
    assert!(with(|s| s
        .slots
        .iter()
        .flatten()
        .all(|t| t.owner != Some(pid))));
    hal::log(format_args!(
        "THREAD destruction attentes=2 ipc=1 calcul=1 join=1 survivants=0"
    ));
}

fn concurrent_exits() {
    let child = launch(10, 0);
    let pid = child.0;
    until(|| {
        reap();
        word(pid, 2, None) == 2 && with(|s| s.processes.get(pid).threads == 2)
    });
    // Le principal est collecté, les deux derniers membres attendent le même feu vert.
    word(pid, 1, Some(1));
    let Outcome::Exit(result @ (71 | 73)) = child.join() else {
        panic!("résultat du dernier membre");
    };
    assert!(with(|s| s
        .slots
        .iter()
        .flatten()
        .all(|t| t.owner != Some(pid))));
    hal::log(format_args!(
        "THREAD sorties concurrentes=2 dernier={result} survivants=0"
    ));
}

fn withdraw_receive_page() {
    let child = launch(7, 0);
    let pid = child.0;
    until(|| {
        with(|s| {
            s.slots
                .iter()
                .flatten()
                .any(|t| t.owner == Some(pid) && matches!(t.state, State::Blocked(Wait::Ipc(_))))
        })
    });
    // Retrait supervisé dans la racine du témoin mono-thread endormi. La
    // transaction emprunte les mêmes opérations que le retrait normal du tas.
    with(|s| {
        let space = s.processes.get_mut(pid).space.as_mut().unwrap();
        let (base, end) = heap::with_pages(|m| {
            let end = space.resize_heap(m, 0, 0)?;
            let base = end - crate::memory::PAGE;
            assert!(space.atomic_word(m, base).is_some());
            assert_eq!(space.resize_heap(m, end, base)?, base);
            assert!(space.atomic_word(m, base).is_none());
            Ok((base, end))
        })
        .unwrap();
        threads::invalidate_range(s, pid, base, end);
    });
    assert_eq!(child.join(), Outcome::Exit(0));
}

/// Exécute l’ELF public sans protocole de test ni délégation de service.
pub(crate) fn run_example() {
    let initial = heap::audit(true);
    let slots = with(|s| s.audit());
    let app = spawn::launch_thread_witness(&[]).expect("exemple admis au catalogue");
    assert_eq!(app.join(), Outcome::Exit(0));
    assert!(with(
        |s| s.processes.slots.iter().all(Option::is_none) && s.audit() == slots
    ));
    assert_eq!(heap::audit(true), initial);
    hal::log(format_args!("SDK exemple admis sortie=0 restitution=OK"));
}

pub(crate) fn run() {
    let initial = heap::audit(true);
    let slots = with(|s| s.audit());
    let denied = spawn_image(spawn::thread_witness(), &8u64.to_le_bytes(), None, None).unwrap();
    assert_eq!(denied.join(), Outcome::Exit(0));
    assert_eq!(launch(0, 0).join(), Outcome::Exit(0));
    cancelled_join();
    withdraw_receive_page();
    let notifying = launch(5, 0);
    wait_for_two_words(notifying.0);
    word(notifying.0, 1, Some(1));
    assert_eq!(notifying.join(), Outcome::Exit(0));
    observe_compute();
    guard_page();
    shared_filter();
    destroy_waiters();
    concurrent_exits();
    let last = launch(6, 0);
    until(|| {
        reap();
        with(|s| {
            let p = s.processes.get(last.0);
            p.threads == 1
                && s.slots.iter().flatten().any(|t| {
                    t.owner == Some(last.0)
                        && t.user.as_ref().is_some_and(|member| member.secondary)
                })
        })
    });
    word(last.0, 1, Some(1));
    assert_eq!(last.join(), Outcome::Exit(19));
    hal::log(format_args!(
        "THREAD principal collecte dernier resultat=19"
    ));
    assert!(with(
        |s| s.processes.slots.iter().all(Option::is_none) && s.audit() == slots
    ));
    let current = heap::audit(true);
    assert_eq!(initial, current);
    hal::log(format_args!(
        "THREAD restitution avant={} apres={} blocs={} tcb={} OK",
        initial.free_pages, current.free_pages, current.blocks, slots
    ));
}

// Banc privé. Un seul échange en vol par bail. Aucun accès PCI, aucun prêt DMA.
// Le pair synthétique ne fournit jamais une attestation de retrait matériel.
#[cfg(feature = "ethernet-bail-ram")]
pub(crate) mod ethernet {
    use super::*;
    use crate::memory::KernelFrame;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Phase {
        Libre,
        Soumis,
        Livre,
        Arret,
        ArretIncomplet,
        Ferme,
        Incertain,
    }

    pub(in crate::sched::process::ipc) struct Bail {
        #[cfg(feature = "ethernet-net3-ram")]
        suivi: Option<commun::Suivi>,
        titulaire: Pid,
        cle: u64,
        noeud: Reference,
        generation: u64,
        intel: bool,
        cas: u64,
        etape: u8,
        horloge: u64,
        en_vol: u8,
        // Fenêtre logique du banc, indépendante des 256 indices matériels.
        // Un prêt supplémentaire reste à résoudre au retrait.
        offres: u64,
        livres: u64,
        prets: [Option<u64>; 2],
        // Registre Command du modèle privé. Aucune opération ne peut lever le masque.
        commande_ram: u16,
        cadre: KernelFrame,
        phase: Phase,
        mort: bool,
        tiers: bool,
        rappel: bool,
    }

    impl Bail {
        #[cfg(feature = "ethernet-net4-ram")]
        pub(in crate::sched::process::ipc) fn signal_prive(&mut self, signal: SignalPrive) {
            if let Some(d) = self.suivi.as_mut().and_then(|v| v.depot.as_mut()) {
                d.signal(signal);
            }
        }

        pub(in crate::sched::process::ipc) fn depart(&mut self, p: Pid) {
            #[cfg(feature = "ethernet-net3-ram")]
            if self
                .suivi
                .as_ref()
                .is_some_and(|v| v.roles.iter().any(|r| r.0 == p))
                && self.phase != Phase::Ferme
            {
                self.phase = Phase::Incertain;
            }
            if p == self.titulaire {
                self.mort = true;
                if self.phase != Phase::Ferme {
                    self.phase = Phase::Incertain;
                }
            }
        }
        fn page(&mut self) -> &mut [u8; 128] {
            // Le cadre reste possédé exclusivement sous le verrou du domaine.
            // Aucune référence ne survit à ce prêt ou à la restitution.
            unsafe { &mut *(self.cadre.alias() as *mut [u8; 128]) }
        }
        // Profil RAM uniquement. Les valeurs sont celles de la carte fixe du
        // banc. Le courtier compare les propositions, sans interpréter une
        // adresse comme un pointeur ni déléguer d'accès au matériel.
        fn preparer(&mut self, w: &mut [u8; 128]) -> Res<()> {
            let mot = |i: usize| u32::from_le_bytes(w[i..i + 4].try_into().unwrap());
            match (self.etape, w[0]) {
                (0, 4) if w[24..].iter().all(|&x| x == 0) => {
                    let (a, b, x, y) = if self.intel {
                        (0x5400, 0x5404, 2u32, 0x80000100u32)
                    } else {
                        (0x1488, 0x148c, 1, 0x0200)
                    };
                    if (mot(16), mot(20)) != (a, b) {
                        return Err(REFUSED);
                    }
                    w[24..28].copy_from_slice(&x.to_le_bytes());
                    w[28..32].copy_from_slice(&y.to_le_bytes());
                }
                (1, 5) if w[96..].iter().all(|&x| x == 0) => {
                    let plan: [(u16, u32); 10] = if self.intel {
                        [
                            (0x3800, 4096),
                            (0x3804, 0),
                            (0x3808, 4096),
                            (0x3810, 0),
                            (0x3818, 0),
                            (0x2800, 8192),
                            (0x2804, 0),
                            (0x2808, 4096),
                            (0x2810, 0),
                            (0x2818, 0),
                        ]
                    } else {
                        [
                            (0x1544, 0),
                            (0x1580, 4096),
                            (0x1584, 256),
                            (0x1540, 0),
                            (0x1550, 8192),
                            (0x1560, 256),
                            (0x1564, 2048),
                            (0x1568, 12288),
                            (0x1578, 256),
                            (0x1534, 1),
                        ]
                    };
                    for (i, (reg, val)) in plan.into_iter().enumerate() {
                        let p = 16 + 8 * i;
                        if mot(p) != u32::from(reg) | (32 << 16) || mot(p + 4) != val {
                            return Err(REFUSED);
                        }
                    }
                }
                (2..=14, 6) if w[24..].iter().all(|&x| x == 0) => {
                    // Identité fictive relue autour des deux BMSR et du statut.
                    let (reg, val) = [
                        (2, 0x1234),
                        (3, 0x5670),
                        (1, 0),
                        (1, 0x24),
                        (0, 0x1000),
                        (4, 0x1e1),
                        (5, 0x41e1),
                        (9, 0x200),
                        (10, 0x3800),
                        (17, 0xa800),
                        (2, 0x1234),
                        (3, 0x5670),
                        (1, 0x24),
                    ][usize::from(self.etape - 2)];
                    let (addr, cmd, reponse) = if self.intel && reg == 17 {
                        (8, 0, 0x83u32) // STATUS, sans transaction MDIC
                    } else if self.intel {
                        let cmd = 0x08400000 | reg << 16;
                        (0x20, cmd, cmd | (1 << 28) | val)
                    } else {
                        let cmd = 0x07a00000 | reg << 16;
                        (0x1414, cmd, (cmd & !(1 << 23)) | val)
                    };
                    if (mot(16), mot(20)) != (addr, cmd) {
                        return Err(REFUSED);
                    }
                    w[24..28].copy_from_slice(&reponse.to_le_bytes());
                }
                _ => return Err(REFUSED),
            }
            self.etape += 1;
            Ok(())
        }
        fn moteurs(&self, w: &[u8; 128], marche: bool) -> Res<()> {
            let tout = u32::MAX;
            let plan: &[(u32, u32, u32)] = match (self.intel, marche) {
                (true, true) => &[
                    (0x5008, 0x8000, 0x8000),
                    (0x100, tout, 0x04000002),
                    (0x400, tout, 0x400fa),
                    (0xd0, 0x85, 0x85),
                ],
                (false, true) => &[
                    (0x15a0, 0xac000000, 0x80000000),
                    (0x1590, 0xa0, 32),
                    (0x1480, 0x0630fcef, 0x201ce3),
                    (0x1604, tout, 0x19000),
                ],
                (true, false) => &[(0xd8, tout, tout), (0x100, 2, 0), (0x400, 2, 0)],
                (false, false) => &[
                    (0x1604, tout, 0),
                    (0x15a0, 1 << 31, 0),
                    (0x1590, 32, 0),
                    (0x1480, 3, 0),
                ],
            };
            let mut attendu = [0u8; 112];
            for (dst, (reg, masque, bits)) in attendu.chunks_exact_mut(12).zip(plan) {
                dst[..4].copy_from_slice(&reg.to_le_bytes());
                dst[4..8].copy_from_slice(&masque.to_le_bytes());
                dst[8..].copy_from_slice(&bits.to_le_bytes());
            }
            if w[16..] != attendu {
                return Err(REFUSED);
            }
            Ok(())
        }
        // Interprétation indépendante des écritures de queue proposées.
        fn porte(&self, tx: bool, numero: u64) -> [u8; 8] {
            let (reg, largeur, dernier): (u16, u8, bool) = match (self.intel, tx) {
                (true, false) => (0x2818, 32, true),
                (true, true) => (0x3818, 32, false),
                (false, false) => (0x15e0, 16, false),
                (false, true) => (0x15f2, 16, false),
            };
            let mut mot = [0; 8];
            mot[..2].copy_from_slice(&reg.to_le_bytes());
            mot[2] = largeur;
            mot[4] = ((numero - u64::from(dernier)) % 256) as u8;
            mot
        }
        fn offrir(&mut self, w: &[u8; 128]) -> Res<()> {
            let n = self.offres.checked_add(1).ok_or(REFUSED)?;
            let slot = (self.offres % 2) as usize;
            let adresse = 0x200000u64 + (self.offres % 256) * 2048;
            if self.prets[slot].is_some()
                || n.checked_sub(self.livres).ok_or(REFUSED)? > 2
                || w[16..24] != n.to_le_bytes()
                || w[24..32] != adresse.to_le_bytes()
                || w[32..40] != [0; 8]
                || w[40..48] != self.porte(false, n)
                || w[48..].iter().any(|&v| v != 0)
            {
                return Err(REFUSED);
            }
            self.prets[slot] = Some(n);
            self.offres = n;
            Ok(())
        }
        fn traiter(&mut self, w: &mut [u8; 128]) -> Res<()> {
            if w[1..8] != [0; 7] || w[8..16] != self.generation.to_le_bytes() {
                return Err(REFUSED);
            }
            if self.commande_ram & (1 << 10) == 0 {
                return Err(REFUSED);
            }
            match (self.phase, w[0]) {
                (Phase::Libre, 4..=6) => return self.preparer(w),
                (Phase::Libre, 9) if self.etape == 15 => return self.offrir(w),
                (Phase::Livre, 9) if self.cas == 0 && self.livres < 257 && self.en_vol == 1 => {
                    // Le pair RAM a fini sa transaction avant la nouvelle offre.
                    self.offrir(w)?;
                    self.en_vol = 0;
                    self.phase = Phase::Libre;
                }
                (Phase::Libre, 7) if self.etape == 15 && self.offres == 2 => {
                    self.moteurs(w, true)?;
                    self.etape = 16;
                }
                (Phase::Libre, 1) if self.etape == 16 && self.en_vol == 0 => {
                    let n = self.livres.checked_add(1).ok_or(REFUSED)?;
                    if self.prets[(self.livres % 2) as usize] != Some(n)
                        || n.checked_add(1) != Some(self.offres)
                        || w[32..40] != n.to_le_bytes()
                        || w[40..48] != [0; 8]
                        || w[70..78] != n.to_le_bytes()
                        || w[108..116] != [0; 8]
                        || w[116..124] != self.porte(true, n)
                        || w[124..] != [0; 4]
                    {
                        return Err(REFUSED);
                    }
                    let adresse = 0x100000u64 + (self.livres % 256) * 2048;
                    let mut tx = [0u8; 16];
                    if self.intel {
                        tx[..8].copy_from_slice(&adresse.to_le_bytes());
                        tx[8] = 60;
                        tx[11] = 11
                    } else {
                        tx[0] = 60;
                        tx[7] = 128;
                        tx[8..].copy_from_slice(&adresse.to_le_bytes())
                    }
                    if w[16..32] != tx
                        || w[48..62] != [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb5]
                        || w[62..70] != self.generation.to_le_bytes()
                    {
                        return Err(REFUSED);
                    }
                    *self.page() = *w;
                    // Une paire de descripteurs et une transaction de retour
                    // distincte, dont la fin peut manquer même après livraison.
                    self.en_vol = 3;
                    self.phase = Phase::Soumis;
                    w[16..].fill(0);
                }
                (Phase::Soumis, 2) if w[16..].iter().all(|v| *v == 0) => {
                    if self.cas == 3 {
                        // ALX, INTx masqué pendant toute la fixture. Consommateur
                        // avancé, aucune MSI livrée. Horloge logique du modèle.
                        if self.intel || self.horloge >= 12 {
                            return Err(REFUSED);
                        }
                        self.horloge += 1;
                        w[16] = 1;
                        w[120..].copy_from_slice(&self.horloge.to_le_bytes());
                        hal::log(format_args!(
                            "BAIL ALX t={} consommateur={} msi=absente intx=masque",
                            self.horloge, w[16]
                        ));
                        return Ok(());
                    }
                    // Le courtier construit l'événement exclusivement depuis la copie
                    // privée. Une seule livraison, associée à ce titulaire et ce bail.
                    let intel = self.intel;
                    let n = self.livres.checked_add(1).ok_or(REFUSED)?;
                    if self.prets[(self.livres % 2) as usize].take() != Some(n) {
                        return Err(REFUSED);
                    }
                    self.livres = n;
                    let index = ((n - 1) % 256) as u16;
                    let p = self.page();
                    w[16..108].copy_from_slice(&p[16..108]);
                    w[32..48].fill(0);
                    if intel {
                        w[28] = 1;
                        w[40] = 3;
                        w[44] = 60;
                        w[108..112].copy_from_slice(&0x81u32.to_le_bytes());
                    } else {
                        w[16..32].fill(0);
                        w[16] = (n % 256) as u8;
                        w[34..36].copy_from_slice(&((index << 4) | 1).to_le_bytes());
                        w[44] = 64;
                        w[47] = 128;
                        w[108..112].copy_from_slice(&0x18000u32.to_le_bytes());
                    }
                    w[112..120].copy_from_slice(&n.to_le_bytes());
                    if matches!(n, 1 | 255 | 256 | 257) {
                        hal::log(format_args!(
                            "BAIL anneau numero={n} indice={index} offres={} porte_tx={}",
                            self.offres,
                            n % 256
                        ));
                    }
                    w[53] = 1;
                    w[59] = 2;
                    for x in &mut w[70..108] {
                        *x ^= 0xa5;
                    }
                    self.en_vol = self.en_vol.checked_sub(2).ok_or(REFUSED)?;
                    self.phase = Phase::Livre;
                }
                (Phase::Soumis, 8) if !self.intel && self.cas == 3 && self.horloge == 12 => {
                    // L'arrêt reste possible. Aucun crédit ni preuve de repos.
                    self.moteurs(w, false)?;
                    self.phase = Phase::ArretIncomplet;
                }
                (Phase::Livre, 8) => {
                    self.moteurs(w, false)?;
                    if self.cas != 4 {
                        self.en_vol = self.en_vol.checked_sub(1).ok_or(REFUSED)?;
                    }
                    self.phase = Phase::Arret;
                }
                (Phase::Arret, 3)
                    if w[16..24] == self.livres.to_le_bytes()
                        && w[24..32] == self.offres.to_le_bytes()
                        && w[32..].iter().all(|v| *v == 0) =>
                {
                    // Les soldes du pilote ne suffisent pas. Une transaction
                    // résiduelle de la fixture interdit de rendre le cadre.
                    let residu = self.en_vol != 0;
                    hal::log(format_args!(
                        "BAIL retrait ram generation={} residu={}",
                        self.generation, residu
                    ));
                    if residu {
                        return Err(REFUSED);
                    }
                    // Le seul consommateur de cette file RAM est traiter(),
                    // sérialisé par le domaine. En Arret aucun nouveau retrait
                    // de descripteur par ce consommateur n'est possible.
                    // Cette annulation locale serait insuffisante pour du DMA.
                    let slot = (self.livres % 2) as usize;
                    if self.livres != 257
                        || self.offres != 258
                        || self.prets[slot] != Some(self.offres)
                        || self.prets[1 - slot].is_some()
                    {
                        return Err(REFUSED);
                    }
                    self.prets[slot] = None;
                    hal::log(format_args!(
                        "BAIL annulation ram generation={} pret={}",
                        self.generation, self.offres
                    ));
                    self.phase = Phase::Ferme
                }
                _ => return Err(REFUSED),
            }
            Ok(())
        }
    }

    pub(in crate::sched::process) fn si_actif(
        s: &mut Core,
        p: Pid,
        key: u64,
        addr: u64,
        size: u64,
    ) -> Option<Res<u64>> {
        s.ipc.bail.as_ref()?;
        #[cfg(feature = "ethernet-net3-ram")]
        if s.ipc.bail.as_ref()?.suivi.is_some() {
            return Some(commun::appel(s, p, key, addr, size));
        }
        Some(appel(s, p, key, addr, size))
    }

    fn appel(s: &mut Core, p: Pid, key: u64, addr: u64, size: u64) -> Res<u64> {
        let b = s.ipc.bail.as_ref().ok_or(DENIED)?;
        if b.titulaire != p {
            if key == b.cle && s.ipc.lookup(p, key, SEND).is_err() {
                s.ipc.bail.as_mut().unwrap().tiers = true;
            }
            return Err(DENIED);
        }
        if key != b.cle {
            return Err(DENIED);
        }
        if b.mort || matches!(b.phase, Phase::Ferme | Phase::Incertain) {
            if b.phase == Phase::Ferme && s.ipc.lookup(p, key, SEND).is_err() {
                s.ipc.bail.as_mut().unwrap().rappel = true;
            }
            return Err(REVOKED);
        }
        let n = s.ipc.lookup(p, key, SEND)?;
        if n.id != b.noeud || n.rights != SEND {
            return Err(DENIED);
        }
        let espace = s.processes.get(p).space.as_ref().ok_or(REVOKED)?;
        let b = s.ipc.bail.as_mut().unwrap();
        let mut w = [0u8; 128];
        let resultat = (|| {
            if size != 128 || addr % 8 != 0 {
                return Err(BAD_ARGUMENT);
            }
            if !heap::with_pages(|m| {
                Ok(espace.writable(m, addr, 128) && espace.copy_from_user(m, addr, &mut w))
            })
            .unwrap()
            {
                return Err(BAD_ADDRESS);
            }
            b.traiter(&mut w)?;
            if !heap::with_pages(|m| Ok(espace.copy_to_user(m, addr, &w))).unwrap() {
                return Err(BAD_ADDRESS);
            }
            Ok(128)
        })();
        if resultat.is_err() {
            b.phase = Phase::Incertain
        }
        let phase = b.phase;
        hal::log(format_args!(
            "BAIL appel pid={} op={} phase={phase:?} resultat={resultat:?}",
            p.number, w[0]
        ));
        if matches!(phase, Phase::Ferme | Phase::Incertain) {
            s.ipc.close(n);
        }
        resultat
    }

    fn reduire(d: &mut Domain, p: Pid, k: u64, r: u32) {
        let n = d.lookup(p, k, ALL).unwrap();
        d.nodes.get_mut(n.id.slot()).rights = r;
        assert!(d.lookup(p, k, GRANT).is_err() && d.lookup(p, k, MANAGE).is_err());
    }
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    pub(crate) mod ferme {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/vtd_natif/titulaire_ferme.rs"));
    }
    #[cfg(feature = "ethernet-oem-ram")]
    #[cfg_attr(feature = "ethernet-oem-ferme-ram", allow(dead_code))]
    mod oem {
        use super::*;
        // SPDX-License-Identifier: MIT
        // Profil à un BSP. L'enfant conserve sa référence forte jusqu'à join.
        // L'épingle n'est ni un reçu de domaine ni une seconde table de droits.
        use crate::hardware::physical_dma::natif::{Issue as Verdict, invite as ram};
        use alloc::sync::Arc;
        pub(crate) struct Lancement(Pid, u64, bool, bool, u64, ram::InjectionAlx,
            #[cfg(not(feature="voisin-oem-q35"))] Option<(u64, [u64; 4])>,
            #[cfg(feature="ethernet-oem-auto-ram")] ram::Stimulus);
        impl Lancement {
            #[cfg(not(feature="voisin-oem-q35"))]
            pub(crate) fn precedent(&self) -> Option<(u64, [u64; 4])> { self.6 }
            #[cfg(feature="ethernet-oem-auto-ram")]
            pub(crate) fn stimulus(&self) -> ram::Stimulus { self.7 }
            pub(crate) fn mode(&self) -> u64 { self.4 }
            pub(crate) fn injection(&self) -> ram::InjectionAlx { self.5 }
            pub(crate) fn donnees(&self) -> (u64, u64, bool, bool) {
                (self.0.number, self.1, self.2, self.3)
            }
        }
        pub(in crate::sched::process::ipc) struct Epingle {
            enfant: Arc<Child>,
            trace: Arc<ram::Trace>,
            identite: [u64; 4],
            avant_armement: bool,
            #[cfg(oem_mixte_ram)]
            fermeture_intercalee: bool,
            mode: u64,
            alx: bool,
            canal: u64,
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        struct Avis {
            rx: bool,
            rang: u64,
            cause: u64,
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Etape {
            #[cfg(oem_autonome_ram)]
            Source, // Prêt présent, aucune trame et aucun avis à ce stade.
            Verification,
            Differee,
            Envoyee,
        }
        #[derive(Clone, Copy)]
        pub(in crate::sched::process::ipc) struct LivraisonOem {
            titre: Titulaire,
            cle: u64,
            racine: Reference,
            endpoint: Reference,
            portail: Reference,
            incarnation: u64,
            epoque: u64,
            attente: Option<(Avis, Etape)>,
            // Même racine et même génération. Un bit de plus sur cet
            // unique envoi, jamais un deuxième emplacement d'attente.
            #[cfg(oem_mixte_ram)]
            autre: Option<Avis>,
            envois: u64,
            recus: u64,
            reveils: u64,
            empreintes: [u64; 2],
        }
        impl LivraisonOem {
            fn recevable(&self, a: Avis) -> bool {
                #[cfg(oem_mixte_ram)]
                if self.autre == Some(a) {
                    return matches!(self.attente, Some((_, Etape::Envoyee)));
                }
                self.attente == Some((a, Etape::Envoyee))
            }
            // Ne clôturer l'avis qu'après la dernière copie contrôlée.
            fn consommer(&mut self, a: Avis) -> Res<()> {
                if !self.recevable(a) { return Err(REVOKED); }
                #[cfg(oem_mixte_ram)]
                if let Some(autre) = self.autre.take() {
                    if a != autre { self.attente = Some((autre, Etape::Envoyee)); }
                    return Ok(());
                }
                self.recus = self.recus.checked_add(1).ok_or(REFUSED)?;
                self.attente = None;
                Ok(())
            }
            fn endpoint(&self, d: &Domain) -> Res<Node> {
                let n = d.lookup(self.titre.pid, self.cle, RECEIVE)?;
                if n.rights != RECEIVE
                    || n.id != self.racine
                    || n.endpoint != self.endpoint
                    || !d.ends.has(n.endpoint.slot())
                {
                    return Err(REVOKED);
                }
                let e = d.ends.get(n.endpoint.slot());
                if e.id != self.endpoint
                    || e.root != self.racine
                    || e.owner != self.titre.pid.number
                    || e.len != 0
                {
                    return Err(REVOKED);
                }
                Ok(n)
            }
        }
        fn courant(s: &Core, ep: &Arc<Epingle>, t: Titulaire) -> Res<LivraisonOem> {
            let d = &s.ipc;
            let l = d.livraison_oem.ok_or(REVOKED)?;
            if l.titre != t
                || t.pid != ep.enfant.0
                || !detenu_ram(s, t)
                || d.titre_prive(t.pid, ep.canal) != Some(t)
                || !d.epingle_oem.as_ref().is_some_and(|x| Arc::ptr_eq(x, ep))
                || [l.incarnation, l.epoque] != ep.identite[..2]
            {
                return Err(REVOKED);
            }
            l.endpoint(d)?;
            Ok(l)
        }
        fn bit(alx: bool, rx: bool) -> u64 {
            match (alx, rx) {
                (true, true) => 0x10000,
                (true, false) => 0x8000,
                (false, true) => 128,
                (false, false) => 1,
            }
        }
        // Deux espaces de processus et deux racines IPC unidirectionnelles.
        // Le client reçoit les deux dérivations. Aucun titre PORTAL ou IRQ.
        #[cfg(feature="ethernet-oem-novanet-ram")]
        fn installer_client(p: Pid, cle: u64, id: [u64;4], alx: bool, mode: u64,
                            #[cfg(oem_autonome_ram)] scenario: u64,
                            #[cfg(oem_observe_ram)] charge: (u64, u64),
                            #[cfg(oem_mixte_ram)] interruption: u64) -> Child {
            let _g = Guard::new();
            let enfant = create_image(spawn::thread_witness(), &[], None, None).unwrap();
            let c = enfant.0;
            let (req, rep, envoi, retour) = with(|s| {
                assert_ne!(s.processes.get(p).space.as_ref().unwrap().id(),
                           s.processes.get(c).space.as_ref().unwrap().id());
                let d = &mut s.ipc;
                let req = d.create(p).unwrap();
                let envoi = d.derive(p, req, c, u64::from(SEND)).unwrap();
                reduire(d, p, req, RECEIVE);
                let rep = d.create(p).unwrap();
                let retour = d.derive(p, rep, c, u64::from(RECEIVE)).unwrap();
                reduire(d, p, rep, SEND);
                assert!(d.lookup(c, envoi, RECEIVE).is_err() && d.lookup(c, retour, SEND).is_err()
                    && d.lookup(p, rep, RECEIVE).is_err() && d.lookup(p, req, SEND).is_err()
                    && d.lookup(c, cle, SEND).is_err() && d.titre_prive(p, cle).is_some());
                (req, rep, envoi, retour)
            });
            for (i, v) in [p.number, id[0], id[1], id[2], id[3], u64::from(alx), mode].into_iter().enumerate() {
                word(c, i+2, Some(v));
            }
            for (pid, tx, rx) in [(p, rep, req), (c, envoi, retour)] {
                word(pid, 16, Some(tx));
                word(pid, 17, Some(rx));
                #[cfg(oem_autonome_ram)]
                word(pid, 18, Some(scenario));
                #[cfg(oem_mixte_ram)]
                word(pid, 19, Some(interruption));
            }
            hal::log(format_args!("NOVA liaison pilote={} client={} inc={} epoque={} port=71",
                p.number, c.number, id[0], id[1]));
            #[cfg(oem_observe_ram)]
            {
                // Seul le générateur du client reçoit sa consigne de charge.
                word(c, 14, Some(charge.0));
                word(c, 15, Some(charge.1));
                hal::log(format_args!("OBS programme inc={} tx={} offres={}", id[0], charge.0, charge.1));
            }
            word(c, 0, Some(92));
            enfant
        }

        // Les deux espaces subsistent jusqu'au relevé. Ces données de témoin
        // ne décident ni des soldes ni du retrait.
        #[cfg(feature="ethernet-oem-novanet-ram")]
        fn bilans(p: Pid, c: Pid, mode: u64) {
            let lire = |role: &str, pid: Pid| {
                let valeurs: [u64;8] = core::array::from_fn(|i| word(pid, i+20, None));
                let [bps, tx, rx, octets_tx, octets_rx, fnv_tx, fnv_rx, etat] = valeurs;
                hal::log(format_args!("NOVA bilan role={role} pid={} bps={bps} tx={tx} rx={rx} octets_tx={octets_tx} octets_rx={octets_rx} fnv_tx={fnv_tx:016x} fnv_rx={fnv_rx:016x} etat={etat}", pid.number));
                #[cfg(oem_autonome_ram)]
                {
                    let marques: [u64;10] = core::array::from_fn(|i| word(pid, i+30, None));
                    hal::log(format_args!("NOVA fragments role={role} pid={} valeurs={marques:?}", pid.number));
                }
                valeurs
            };
            let client = lire("client", c);
            let service = lire("service", p);
            assert_eq!(client, service);
            #[cfg(oem_mixte_ram)]
            let interrompu = word(p, 19, None) != 0;
            #[cfg(not(oem_mixte_ram))]
            let interrompu = false;
            assert_eq!(client[7], if interrompu || mode == 25 || (cfg!(oem_autonome_ram) && mode == 24) {3} else {2});
            word(c, 29, Some(1));
            word(p, 29, Some(1));
        }

        fn remarquable(n: u64) -> bool {
            cfg!(feature="ethernet-oem-novanet-ram") || matches!(n, 1 | 2 | 255..=257 | 511..=513)
                || (cfg!(feature="ethernet-oem-auto-ram") && n == 3)
        }
        fn destinataire_bloque(s: &Core, l: LivraisonOem) -> Option<usize> {
            let d = &s.ipc;
            d.waits.ids().find(|&i| {
                let w = d.waits.get(i);
                w.pid == l.titre.pid
                    && w.ep == l.endpoint
                    && w.done.is_none()
                    && matches!(w.op, Operation::Receive { .. })
                    && s.slots.get(i).and_then(Option::as_ref).is_some_and(|f| {
                        f.id == w.thread
                            && f.state
                                == crate::sched::State::Blocked(crate::sched::Wait::Ipc(w.cookie))
                    })
            })
        }
        // Un seul emplacement sous Core. Aucun appel de fournisseur sous cette garde.
        fn livrer(
            s: &mut Core,
            ep: &Arc<Epingle>,
            t: Titulaire,
            a: Avis,
            differe: bool,
        ) -> Res<()> {
            let mut l = courant(s, ep, t)?;
            if l.attente != Some((a, Etape::Differee))
                || a.cause != bit(ep.alx, a.rx)
                || s.ipc.ends.get(l.endpoint.slot()).bits != 0
            {
                return Err(REFUSED);
            }
            let bloque = destinataire_bloque(s, l);
            if differe != bloque.is_some() {
                return Err(WOULD_BLOCK);
            }
            let envois = l.envois.checked_add(1).ok_or(REFUSED)?;
            let reveils = l.reveils.checked_add(u64::from(differe)).ok_or(REFUSED)?;
            let cause = a.cause;
            #[cfg(oem_mixte_ram)]
            let cause = match l.autre {
                None => cause,
                Some(autre) if !a.rx && autre.rx && autre.cause == bit(ep.alx, true)
                    && [a.rang, autre.rang] == ep.trace.conjointe() && autre.rang != 0
                    && ep.trace.cause() == cause | autre.cause => cause | autre.cause,
                Some(_) => return Err(REFUSED),
            };
            s.ipc.add_notification(l.endpoint, cause)?;
            l.attente = Some((a, Etape::Envoyee));
            l.envois = envois;
            l.reveils = reveils;
            s.ipc.livraison_oem = Some(l);
            s.ipc.signal_heads();
            s.flush_ipc();
            if bloque.is_some_and(|i| s.thread(i).state != crate::sched::State::Ready) {
                return Err(REVOKED);
            }
            if remarquable(a.rang) {
                hal::log(format_args!(
                    "OEM IPC envoi pid={} rang={} rx={} cause={} bloque_pret={differe}",
                    t.pid.number, a.rang, a.rx, cause
                ));
            }
            Ok(())
        }
        pub(in crate::sched::process::ipc) fn fermer_livraison(
            d: &mut Domain,
            signal: SignalPrive,
        ) {
            let Some(l) = d.livraison_oem else { return };
            let ferme = match signal {
                SignalPrive::Mort(p) => p == l.titre.pid,
                SignalPrive::Retrait(n) => n == l.portail || n == l.racine,
                SignalPrive::Fermeture(t) => t == l.titre,
            };
            if !ferme {
                return;
            }
            d.livraison_oem = None;
            let (mut bits, mut attentes) = (0, 0);
            if let Ok(n) = l.endpoint(d) {
                let e = d.ends.get_mut(l.endpoint.slot());
                bits = e.bits;
                e.bits = 0;
                attentes = d.cancel(n);
            }
            hal::log(format_args!(
                "OEM IPC purge pid={} attente={} bits={bits} attentes={attentes} envois={} recus={} reveils={} tx={:016x} rx={:016x}",
                l.titre.pid.number,
                l.attente.is_some(),
                l.envois,
                l.recus,
                l.reveils, l.empreintes[0], l.empreintes[1]
            ));
        }
        fn word_marque(s: &Core, pid: Pid) -> bool {
            s.processes
                .get(pid)
                .space
                .as_ref()
                .is_some_and(|e| heap::with_pages(|m| Ok(e.read_data(m, 19))).ok() == Some(1))
        }
        // Des identifiants périmés pour les refus. Aucun emprunt à Core.
        struct Ancien {
            canal: u64,
            identite: [u64; 4],
            livraison: LivraisonOem,
        }

        #[cfg(not(any(feature="voisin-oem-q35",feature="ethernet-oem-ferme-ram")))]
        pub(crate) fn campagne_oem(cas: &[u8]) {
            if let Some(ancien) = campagne_interne(cas, None) {
                assert!(campagne_interne(cas, Some(ancien)).is_none());
            }
        }

        #[cfg(feature="voisin-oem-q35")]
        pub(crate) fn campagne_voisin(cas: &[u8], stockage: &mut crate::hardware::relais::hybride::Session) {
            assert!(campagne_interne(cas, None, stockage).is_none());
        }

        #[cfg(not(feature="ethernet-oem-ferme-ram"))]
        fn campagne_interne(cas: &[u8], ancien: Option<Ancien>,
            #[cfg(feature="voisin-oem-q35")] stockage: &mut crate::hardware::relais::hybride::Session,
        ) -> Option<Ancien> {
            // Sélection par le superviseur avant création du Child. Le pilote
            // ne reçoit aucun débit attendu, seulement le dialogue PORTAL.
            #[cfg(feature="ethernet-oem-auto-ram")]
            let Some((alx, mode, stimulus)) = ram::Stimulus::scenario(cas, ancien.is_some()) else {
                hal::log(format_args!("AUTO scenario refuse avant creation titulaire"));
                return None;
            };
            #[cfg(not(feature="ethernet-oem-auto-ram"))]
            let (alx, mode) = match cas {
                b"tgp" => (false, 0),
                b"alx" => (true, 0),
                b"perte-tgp" => (false, 1),
                b"perte-alx" => (true, 1),
                b"wait" => (false, 2),
                b"revocation" => (true, 3),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"perte-active-tgp" | b"perte-active-alx" => (cas.ends_with(b"alx"), if ancien.is_some() { 27 } else { 24 }),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"perte-wait-tgp" | b"perte-wait-alx" => (cas.ends_with(b"alx"), if ancien.is_some() { 29 } else { 24 }),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"perte-due-tgp" | b"perte-due-alx" => (cas.ends_with(b"alx"), 25),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"perte-breve-tgp" | b"perte-breve-alx" => (cas.ends_with(b"alx"), 26),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"suivi-incomplet-tgp" | b"suivi-incomplet-alx" => (cas.ends_with(b"alx"), 28),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"tx-avant-tgp" | b"tx-avant-alx" => (cas.ends_with(b"alx"), 30),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"tx-sans-fin-tgp" | b"tx-sans-fin-alx" => (cas.ends_with(b"alx"), 31),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"tx-tardif-tgp" | b"tx-tardif-alx" => (cas.ends_with(b"alx"), 32),
                #[cfg(not(feature="voisin-oem-q35"))]
                b"tx-apres-tgp" | b"tx-apres-alx" => (cas.ends_with(b"alx"), 33),
                b"bmsr-final-tgp" | b"bmsr-final-alx" => (cas.ends_with(b"alx"), 23),
                b"incomplet-tgp" | b"incomplet-alx" => (cas.ends_with(b"alx"), 14),
                b"cent-tgp" | b"cent-alx" => (cas.ends_with(b"alx"), 15),
                b"proposition-tgp" | b"proposition-alx" => (cas.ends_with(b"alx"), 16),
                b"relecture-tgp" | b"relecture-alx" => (cas.ends_with(b"alx"), 17),
                b"copie-tgp" | b"copie-alx" => (cas.ends_with(b"alx"), 18),
                b"retour-tgp" | b"retour-alx" => (cas.ends_with(b"alx"), 19),
                b"resolution-tgp" | b"resolution-alx" => (cas.ends_with(b"alx"), 20),
                b"coupure-tgp" | b"coupure-alx" => (cas.ends_with(b"alx"), 21),
                b"fermeture-tgp" | b"fermeture-alx" => (cas.ends_with(b"alx"), 22),
                b"trames-tgp" | b"trames-alx" => (cas.ends_with(b"alx"), 10),
                b"intercale-meme-alx" | b"intercale-autre-alx" => (true, 10),
                b"capacite-tgp" | b"capacite-alx" => (cas.ends_with(b"alx"), 11),
                b"longueur-tgp" | b"longueur-alx" => (cas.ends_with(b"alx"), 12),
                b"mort-trames-tgp" | b"mort-trames-alx" => (cas.ends_with(b"alx"), 13),
                b"avis-tgp" | b"avis-alx" => (cas.ends_with(b"alx"), 4),
                b"257-tgp" | b"257-alx" => (cas.ends_with(b"alx"), 5),
                b"513-tgp" | b"513-alx" => (cas.ends_with(b"alx"), 6),
                b"mort-avis-tgp" | b"mort-avis-alx" => (cas.ends_with(b"alx"), 7),
                b"ferme-avis-tgp" | b"ferme-avis-alx" => (cas.ends_with(b"alx"), 8),
                b"wait-avis-tgp" | b"wait-avis-alx" => (cas.ends_with(b"alx"), 9),
                _ => panic!("scénario OEM RAM non admis"),
            };
            #[cfg(oem_mixte_ram)]
            let interruption = match cas {
                b"mix-ferme-tgp" | b"mix-ferme-alx" => 2,
                b"mix-sans-tgp" | b"mix-sans-alx" | b"mix-intercale-alx" => 1,
                _ => 0,
            };
            #[cfg(oem_mixte_ram)]
            hal::log(format_args!("MIX profil cas={}", core::str::from_utf8(cas).ok()?));
            assert_eq!(crate::smp::count(), 1);
            let (enfant, cle) = {
                let _g = Guard::new();
                let enfant =
                    Arc::new(create_image(spawn::thread_witness(), &[], None, None).unwrap());
                let cle = with(|s| {
                    assert!(s.ipc.oem.is_none() && s.ipc.epingle_oem.is_none());
                    let cle = s.ipc.create(enfant.0).unwrap();
                    reduire(&mut s.ipc, enfant.0, cle, SEND);
                    assert!(s.ipc.titre_prive(enfant.0, cle).is_some());
                    cle
                });
                (enfant, cle)
            };
            let pid = enfant.0;
            let injection = match cas {
                b"intercale-meme-alx" => ram::InjectionAlx::MemeTx,
                b"intercale-autre-alx" => ram::InjectionAlx::AutreRx,
                #[cfg(oem_mixte_ram)]
                b"mix-intercale-alx" => ram::InjectionAlx::AutreRx,
                #[cfg(oem_mixte_ram)]
                b"mix-sans-tgp" | b"mix-sans-alx" => ram::InjectionAlx::SansFin,
                _ => ram::InjectionAlx::Aucune,
            };
            let residu_rx = !cfg!(oem_mixte_ram) && injection == ram::InjectionAlx::AutreRx;
            let lancement = Lancement(pid, cle, alx, matches!(mode, 2 | 9), mode, injection,
                #[cfg(not(feature="voisin-oem-q35"))]
                ancien.as_ref().map(|x| (x.livraison.titre.pid.number, x.identite)),
                #[cfg(feature="ethernet-oem-auto-ram")] stimulus);
            hal::log(format_args!(
                "OEM debut famille={} cas={mode} pid={} canal={cle} droits=SEND",
                if alx { "ALX" } else { "TGP" },
                pid.number
            ));
            let preparation = ram::preparer(&lancement).expect("origine RAM Q35");
            let trace = preparation.trace;
            let id = preparation.identite;
            #[cfg(feature="voisin-oem-q35")]
            stockage.reference(&trace.veto).expect("référence autonome avant publication");
            if let Err(mut recu) = confier_oem(&enfant, cle, preparation.recu) {
                // Aucune publication. Un échec du contrôle d'annulation reste fatal
                // au banc et n'autorise jamais la poursuite avec un autre propriétaire.
                assert!(recu.annuler_pour(pid.number));
                panic!("titre refusé");
            }
            let publication = installer_oem(&enfant, cle, preparation.objet);
            hal::log(format_args!(
                "OEM publication pid={} issue={publication:?}",
                pid.number
            ));
            assert_eq!(publication, Verdict::Publie);
            let epingle = Arc::new(Epingle {
                enfant: enfant.clone(),
                trace: trace.clone(),
                identite: id,
                avant_armement: matches!(mode, 3 | 22),
                #[cfg(oem_mixte_ram)]
                fermeture_intercalee: interruption == 2,
                mode,
                alx,
                canal: cle,
            });
            with(|s| {
                assert!(s.ipc.epingle_oem.is_none());
                s.ipc.epingle_oem = Some(epingle);
            });
            // Le tiers connaît le numéro de canal mais n'a ni la racine SEND ni
            // le PID du titulaire. Son ELF exécute vraiment PORTAL en Ring 3.
            let mut ancienne_reception = None;
            let mut livraison_initiale = None;
            if mode >= 4 {
                let rx = with(|s| {
                    let d = &mut s.ipc;
                    let titre = d.titre_prive(pid, cle).unwrap();
                    let portail = d.lookup(pid, cle, SEND).unwrap().id;
                    let rx = d.create(pid).unwrap();
                    reduire(d, pid, rx, RECEIVE);
                    let n = d.lookup(pid, rx, RECEIVE).unwrap();
                    d.livraison_oem = Some(LivraisonOem {
                        titre,
                        cle: rx,
                        racine: n.id,
                        endpoint: n.endpoint,
                        portail,
                        incarnation: id[0],
                        epoque: id[1],
                        attente: None,
                        #[cfg(oem_mixte_ram)]
                        autre: None,
                        envois: 0,
                        recus: 0,
                        reveils: 0,
                        empreintes: [0xcbf29ce484222325;2],
                    });
                    livraison_initiale = d.livraison_oem;
                    ancienne_reception = Some((rx,n.id,n.endpoint));
                    rx
                });
                word(pid, 9, Some(rx));
            }
            #[cfg(not(feature="voisin-oem-q35"))]
            if mode >= 24 {
                assert!(ram::reprise_interdite(pid.number, id, alx));
                hal::log(format_args!("LIEN reprise prematuree refusee pid={}", pid.number));
            }
            if let Some(precedent) = ancien {
                let l = precedent.livraison;
                let nouveau = livraison_initiale.unwrap();
                assert!(l.titre.pid.number != pid.number && cle != precedent.canal
                    && nouveau.portail != l.portail && nouveau.cle != l.cle
                    && nouveau.racine != l.racine && nouveau.endpoint != l.endpoint
                    && id[2..] == precedent.identite[2..]
                    && l.incarnation.checked_add(1) == Some(id[0])
                    && l.epoque.checked_add(1) == Some(id[1]));
                with(|s| {
                    let ep = s.ipc.epingle_oem.as_ref().unwrap().clone();
                    let avis = Avis { rx: true, rang: 1, cause: bit(alx, true) };
                    assert_eq!(livrer(s, &ep, l.titre, avis, false), Err(REVOKED));
                    assert_eq!(s.ipc.ends.get(nouveau.endpoint.slot()).bits, 0);
                });
                word(pid, 10, Some(precedent.canal));
                word(pid, 11, Some(l.cle));
                word(pid, 12, Some(l.incarnation));
                word(pid, 13, Some(l.epoque));
                hal::log(format_args!(
                    "LIEN succession ancien={} pid={} inc={} epoque={} avis_perime=refuse reception=vide",
                    l.titre.pid.number, pid.number, id[0], id[1]));
            }
            let tiers = launch(99, cle);
            let tiers_pid = tiers.0.number;
            assert_eq!(tiers.join(), Outcome::Exit(0));
            assert_eq!(trace.prises(), 0);
            hal::log(format_args!(
                "OEM tiers pid={tiers_pid} titulaire={} sans_effet=1",
                pid.number
            ));
            for (i, x) in [
                cle,
                pid.number,
                id[0],
                id[1],
                id[2],
                id[3],
                u64::from(alx),
                mode,
            ]
            .into_iter()
            .enumerate()
            {
                word(pid, i + 1, Some(x));
            }
            #[cfg(oem_autonome_ram)]
            let scenario = match mode {
                10 => 1,
                24 if cas.starts_with(b"rx-coupe-tx-") => 2,
                24 => 3,
                25 => 4,
                27 => 5,
                _ => unreachable!(),
            };
            #[cfg(oem_observe_ram)]
            let charge = match cas.strip_suffix(b"-alx").or_else(|| cas.strip_suffix(b"-tgp"))? {
                #[cfg(oem_mixte_ram)]
                b"mix-rx" => (0, 1),
                #[cfg(oem_mixte_ram)]
                b"mix-due" => (0, 0),
                #[cfg(oem_mixte_ram)]
                b"mix-tour" => (257, 7),
                #[cfg(oem_mixte_ram)]
                b"mix-tt" | b"mix-tr" | b"mix-rt" | b"mix-rr" | b"mix-separe" |
                b"mix-sans" | b"mix-ferme" | b"mix-intercale" => (26, 1),
                b"obs-due" => (0, 0),
                b"obs-rx" | b"obs-absent" | b"obs-discordant" | b"obs-etranger" => (0, 1),
                b"obs-court" | b"obs-curseur" => (26, 1),
                b"obs-mini" => (31, 2),
                b"obs-asym" => (257, 7),
                b"obs-long" => (513, 7),
                _ => unreachable!(), // Stimulus::scenario avant création
            };
            #[cfg(oem_mixte_ram)]
            word(pid, 14, Some(u64::from(cas.starts_with(b"mix-tr-") || cas.starts_with(b"mix-rr-"))));
            #[cfg(feature="ethernet-oem-novanet-ram")]
            let client = installer_client(pid, cle, id, alx, mode,
                #[cfg(oem_autonome_ram)] scenario, #[cfg(oem_observe_ram)] charge,
                #[cfg(oem_mixte_ram)] interruption);
            word(pid, 0, Some(91));
            if mode == 1 {
                until(|| word(pid, 19, None) == 1);
                assert_eq!(trace.comptes(), [1, 1, 1, 1, 0, 0]);
                with(|s| {
                    assert!(s.ipc.titre_prive(pid, cle).is_some());
                    stop_process(s, pid, Outcome::Exit(125), hal::timer::counter());
                    assert!(s.ipc.titre_prive(pid, cle).is_none());
                });
                hal::log(format_args!("OEM mort imposee pid={} code=125", pid.number));
            }
            if mode >= 4 {
                let limite = ticks() + 480 * u64::from(HZ);
                while enfant.try_result().is_none() {
                    assert!(ticks() < limite, "délai OEM");
                    #[cfg(feature="ethernet-oem-novanet-ram")]
                    if word(pid, 28, None) == 1 && word(client.0, 28, None) == 1 {
                        bilans(pid, client.0, mode);
                        break;
                    }
                    #[cfg(feature="voisin-oem-q35")]
                    stockage.progresser(&trace.veto, trace.prises()==1);
                    let attente = with(|s| {
                        let l = s.ipc.livraison_oem?;
                        let (a, phase) = l.attente?;
                        if matches!(mode, 7 | 13) && a.rx && phase == Etape::Envoyee && word_marque(s, pid) {
                            stop_process(s, pid, Outcome::Exit(125), hal::timer::counter());
                            assert!(s.ipc.livraison_oem.is_none());
                            hal::log(format_args!("OEM mort avis pid={} code=125", pid.number));
                            return None;
                        }
                        #[cfg(not(oem_autonome_ram))]
                        (phase == Etape::Differee).then_some(())?;
                        #[cfg(oem_autonome_ram)]
                        (phase == Etape::Source && a.rx).then_some(())?;
                        let fil = destinataire_bloque(s, l)?;
                        let ep = s.ipc.epingle_oem.as_ref()?.clone();
                        Some((l, a, ep, fil, s.ipc.waits.get(fil).cookie))
                    });
                    if let Some((l, a, ep, fil, cookie)) = attente {
                        // Le choix du scénario intervient dans la source RAM.
                        // Toute remise différée du profil autonome passe ici.
                        #[cfg(not(feature="voisin-oem-q35"))]
                        let verdict = {
                            hal::log(format_args!("LIEN attente pid={} fil={fil} rx={}", pid.number, a.rx));
                            #[cfg(oem_autonome_ram)]
                            if mode != 25 {
                                let tx = ep.trace.comptes()[2];
                                hal::log(format_args!("NOVA attente rx={} tx={tx} bloque=1", a.rang));
                            }
                            lier_ram(&enfant, cle, ram::CommandeLien::Attente)
                        };
                        #[cfg(oem_autonome_ram)]
                        let verdict = if verdict == Verdict::Maintenu {
                            // Le prêt ne vaut pas avis. Le même dépôt vérifie
                            // maintenant le descripteur, son rang et la cause.
                            let mut w = [0; 128];
                            w[2] = ((a.rang - 1) % 256) as u8;
                            w[24..32].copy_from_slice(&a.rang.to_le_bytes());
                            let issue = appliquer_ram(&ep.enfant, cle, None,
                                Some(ram::ActionRam::Avis), true, &mut w, &mut []);
                            hal::log(format_args!("NOVA signal rx={} issue={issue:?}", a.rang));
                            issue
                        } else { verdict };
                        with(|s| {
                            let Some(d) = s.ipc.livraison_oem else { return };
                            if d.titre != l.titre || d.endpoint != l.endpoint || d.racine != l.racine
                                || d.attente != l.attente || d.incarnation != id[0] || d.epoque != id[1]
                                || s.ipc.titre_prive(pid, cle) != Some(l.titre)
                                || !s.ipc.epingle_oem.as_ref().is_some_and(|x| Arc::ptr_eq(x, &ep))
                            {
                                return;
                            }
                            let meme_attente = destinataire_bloque(s, d) == Some(fil)
                                && s.ipc.waits.get(fil).cookie == cookie;
                            #[cfg(not(feature="voisin-oem-q35"))]
                            if verdict != Verdict::Maintenu {
                                let n = s.ipc.lookup(pid, cle, SEND).unwrap();
                                s.ipc.close(n);
                                assert!(s.ipc.livraison_oem.is_none());
                                s.flush_ipc();
                                let pret = meme_attente && s.thread(fil).state == crate::sched::State::Ready;
                                hal::log(format_args!("LIEN annulation pid={} fil={fil} pret={pret} issue={verdict:?}",pid.number));
                                return;
                            }
                            if !meme_attente {
                                return;
                            }
                            #[cfg(not(feature="voisin-oem-q35"))]
                            hal::log(format_args!("LIEN attente confirmee pid={} fil={fil} rx={}", pid.number, a.rx));
                            if mode == 8 && a.rx {
                                let n = s.ipc.lookup(pid, cle, SEND).unwrap();
                                s.ipc.close(n);
                                assert!(livrer(s, &ep, l.titre, a, true).is_err());
                                s.flush_ipc();
                                hal::log(format_args!("OEM remise perimee refusee avant ajout"));
                            } else {
                                #[cfg(oem_autonome_ram)]
                                {
                                    let mut suivi = courant(s, &ep, l.titre).expect("même titulaire");
                                    if suivi.attente != Some((a, Etape::Source)) || ep.trace.cause() != a.cause {
                                        s.ipc.clore_prive(SignalPrive::Fermeture(l.titre));
                                        return;
                                    }
                                    suivi.attente = Some((a, Etape::Differee));
                                    s.ipc.livraison_oem = Some(suivi);
                                }
                                livrer(s, &ep, l.titre, a, true).expect("livraison au fil bloqué");
                                #[cfg(oem_autonome_ram)]
                                hal::log(format_args!("NOVA reveil rx={} pret={}", a.rang,
                                    u8::from(s.thread(fil).state == crate::sched::State::Ready)));
                            }
                        });
                    }
                    sleep(1);
                }
            } else {
                until(|| enfant.try_result().is_some());
            }
            #[cfg(feature="ethernet-oem-novanet-ram")]
            {
                let c = client.0;
                let resultat = client.join();
                hal::log(format_args!("NOVA client pid={} resultat={resultat:?}", c.number));
                assert_eq!(resultat, Outcome::Exit(0));
                with(|s| assert!(!s.ipc.waits.ids().any(|i| s.ipc.waits.get(i).pid == c)));
            }
            let epingle = with(|s| s.ipc.epingle_oem.take()).unwrap();
            drop(epingle);
            let issue = Arc::try_unwrap(enfant)
                .ok()
                .expect("appel encore épinglé")
                .join();
            trace.rapporter_causes(pid.number);
            hal::log(format_args!(
                "OEM collecte pid={} resultat={issue:?} comptes={:?} prises={}",
                pid.number,
                trace.comptes(),
                trace.prises()
            ));
            #[cfg(feature="voisin-oem-q35")]
            let veto_final = stockage.refus_attendu();
            #[cfg(not(any(feature="voisin-oem-q35", oem_observe_ram)))]
            let veto_final = false;
            #[cfg(oem_observe_ram)]
            let veto_final = cas.starts_with(b"obs-absent-") || cas.starts_with(b"obs-discordant-")
                || cas.starts_with(b"obs-etranger-") || cas.starts_with(b"obs-curseur-");
            assert_eq!(
                issue,
                Outcome::Exit(if residu_rx || veto_final { REFUSED } else if matches!(mode, 1 | 7 | 13 | 30..=33) { 125 } else { 0 })
            );
            assert_eq!(trace.prises(), u64::from(!matches!(mode, 3 | 14..=23)));
            // Oracle extérieur, uniquement après la collecte des deux enfants.
            #[cfg(oem_observe_ram)]
            {
                #[cfg(oem_mixte_ram)]
                let incident = interruption;
                #[cfg(not(oem_mixte_ram))]
                let incident = 0;
                let (tx, autonomes) = charge;
                let rx = if tx == 0 { autonomes } else { tx - 6 + autonomes };
                assert_eq!(trace.comptes(), match incident {
                    1 => [1,0,0,1,1,1],
                    2 => [1,1,1,2,1,1],
                    _ if mode == 25 => [0,0,0,1,0,0],
                    _ => [tx,tx,tx,rx,rx,rx],
                });
            }
            #[cfg(not(oem_observe_ram))]
            assert_eq!(
                trace.comptes(),
                match mode {
                    #[cfg(oem_autonome_ram)]
                    10 => [513, 513, 513, 514, 514, 514],
                    #[cfg(oem_autonome_ram)]
                    24 if scenario == 3 => [26, 26, 26, 22, 22, 22],
                    #[cfg(oem_autonome_ram)]
                    24 | 27 => [26, 26, 26, 21, 21, 21],
                    #[cfg(oem_autonome_ram)]
                    25 => [0, 0, 0, 1, 0, 0],
                    #[cfg(not(oem_autonome_ram))]
                    25 => [1, 1, 1, 1, 0, 0],
                    1 | 7 | 8 | 12 | 13 => [1, 1, 1, 1, 0, 0],
                    30..=33 => [2, 1, 1, 1, 1, 1],
                    11 => [1, 1, 1, 1, 1, 0],
                    #[cfg(not(oem_autonome_ram))]
                    10 if residu_rx => [1, 0, 0, 0, 0, 0],
                    #[cfg(all(feature="ethernet-oem-novanet-ram", not(oem_autonome_ram)))]
                    10 | 24 | 27 => [26, 26, 26, 20, 20, 20],
                    #[cfg(all(feature="ethernet-oem-auto-ram",not(feature="ethernet-oem-novanet-ram")))]
                    24 | 26 => [2; 6],
                    #[cfg(not(feature="ethernet-oem-novanet-ram"))]
                    10 | 27 | 29 => [2; 6],
                    4 | 9 => [2; 6],
                    5 => [257; 6],
                    6 => [513; 6],
                    3 | 14..=23 => [0; 6],
                    _ => [1; 6],
                }
            );
            let rendu = matches!(mode, 0 | 4..=6 | 10 | 24 | 26 | 27) && !residu_rx && !veto_final;
            #[cfg(oem_mixte_ram)]
            let rendu = rendu && interruption == 0;
            if rendu {
                assert!(with(|s| s.ipc.oem.is_none()));
            } else {
                assert_eq!(retenu_oem(), Some((pid, 258 + usize::from(alx))));
            }
            #[cfg(all(feature="ethernet-oem-ram", not(any(feature="voisin-oem-q35", feature="ethernet-oem-auto-ram"))))]
            if matches!(mode, 30..=33) {
                let l = livraison_initiale.unwrap();
                with(|s| {
                    let d = &s.ipc;
                    assert!(d.livraison_oem.is_none() && d.epingle_oem.is_none()
                        && d.node(l.racine).is_none() && d.node(l.portail).is_none()
                        && !d.ends.ids().any(|i| d.ends.get(i).owner == pid.number)
                        && !d.waits.ids().any(|i| d.waits.get(i).pid == pid));
                });
                let avant = journal_conserve_ram(l.titre, id).expect("dépôt conservé");
                assert_eq!(avant, trace.comptes());
                hal::log(format_args!("TX collecte pid={} inc={} epoque={} journal={avant:?} purge=true",
                    pid.number, id[0], id[1]));
                ram::apres_collecte_tx(&lancement, id, &trace).expect("case TX conservée");
                let apres = journal_conserve_ram(l.titre, id).expect("même journal après observation");
                assert_eq!(avant, apres);
                hal::log(format_args!("TX bilan pid={} journal={apres:?}", pid.number));
            }
            if matches!(mode,7 | 8 | 30..=33) {
                let (ancienne,racine,endpoint) = ancienne_reception.unwrap();
                let autre = create_image(spawn::thread_witness(), &[], None, None).unwrap();
                let nouveau = autre.0;
                let (rx, racine_reutilisee, endpoint_reutilise) = with(|s| {
                    let d = &mut s.ipc;
                    assert!(d.livraison_oem.is_none());
                    let rx = d.create(nouveau).unwrap();
                    reduire(d,nouveau,rx,RECEIVE);
                    let n = d.lookup(nouveau,rx,RECEIVE).unwrap();
                    assert!(n.id != racine && n.endpoint != endpoint && d.ends.get(n.endpoint.slot()).bits == 0);
                    (rx,n.id.slot()==racine.slot(),n.endpoint.slot()==endpoint.slot())
                });
                word(nouveau,1,Some(cle));
                word(nouveau,2,Some(ancienne));
                word(nouveau,3,Some(rx));
                word(nouveau,0,Some(98));
                assert_eq!(autre.join(),Outcome::Exit(0));
                assert_eq!(retenu_oem(),Some((pid,258 + usize::from(alx))));
                hal::log(format_args!("OEM IPC tiers apres purge pid={} ancien={} racine_meme_case={} endpoint_meme_case={} reception=vide",nouveau.number,pid.number,racine_reutilisee,endpoint_reutilise));
            }
            ram::bilan(&lancement, rendu).expect("solde du registre OEM");
            #[cfg(not(feature="voisin-oem-q35"))]
            if mode >= 24 && mode != 24 {
                assert!(ram::reprise_interdite(pid.number, id, alx));
                hal::log(format_args!("LIEN nouvelle attribution refusee pid={}",pid.number));
            }
            hal::log(format_args!("OEM fin cas={mode}"));
            if mode == 24 {
                let l = livraison_initiale.unwrap();
                with(|s| {
                    let d = &s.ipc;
                    assert!(d.oem.is_none() && d.livraison_oem.is_none() && d.epingle_oem.is_none()
                        && d.node(l.racine).is_none() && d.node(l.portail).is_none()
                        && !d.ends.ids().any(|i| d.ends.get(i).owner == pid.number)
                        && !d.waits.ids().any(|i| d.waits.get(i).pid == pid));
                });
                return Some(Ancien { canal: cle, identite: id, livraison: l });
            }
            None
        }

        pub(in crate::sched::process) fn portail_oem(
            cle: u64,
            adresse: u64,
            taille: u64,
        ) -> Res<u64> {
            use ram::ActionRam::{Avis as Signaler, Deposer, Fermer, Observer, Solder};
            let taille = usize::try_from(taille).map_err(|_| BAD_ARGUMENT)?;
            if !(128..=128 + ram::MAX_OCTETS).contains(&taille) || adresse % 8 != 0 {
                return Err(BAD_ARGUMENT);
            }
            let corps = adresse.checked_add(128).ok_or(BAD_ADDRESS)?;
            let mut capture = [0; ram::MAX_OCTETS];
            let mut retour = [0; ram::MAX_OCTETS];
            if adresse.checked_add(taille as u64).is_none() {
                return Err(BAD_ARGUMENT);
            }
            // Le canal n'est jamais conservé par référence. Seuls le Child épinglé,
            // les générations et les octets déjà copiés franchissent cette borne.
            let (ep, titre, mut w) = with(|s| -> Res<_> {
                let p = s.thread(s.current()).owner.ok_or(DENIED)?;
                let ep = s.ipc.epingle_oem.as_ref().ok_or(DENIED)?;
                if p != ep.enfant.0 {
                    return Err(DENIED);
                }
                let titre = s.ipc.titre_prive(p, cle).ok_or(DENIED)?;
                if !detenu_ram(s, titre) {
                    return Err(REVOKED);
                }
                let e = s.processes.get(p).space.as_ref().ok_or(REVOKED)?;
                let mut w = [0; 128];
                if ep.mode < 10 && taille != 128 { return Err(BAD_ARGUMENT); }
                if !heap::with_pages(|m| {
                    Ok(e.writable(m, adresse, taille) && e.copy_from_user(m, adresse, &mut w))
                })
                .unwrap_or(false)
                {
                    return Err(BAD_ADDRESS);
                }
                if ep.mode >= 10 {
                    let utile = usize::from(u16::from_le_bytes([w[4], w[5]]));
                    let capacite = usize::from(u16::from_le_bytes([w[6], w[7]]));
                    if w[0] == 1 && w[1] == 0 && !(14..=ram::MAX_OCTETS).contains(&utile) {
                        hal::log(format_args!("OEM longueur TX refusee avant depot utile={utile}"));
                        return Err(BAD_ARGUMENT);
                    }
                    let extra = match (w[0], w[1]) {
                        (1, 0) if (14..=ram::MAX_OCTETS).contains(&utile) && capacite == 0 => utile,
                        (3, 0 | 1) if utile == 0 && (1..=ram::MAX_OCTETS).contains(&capacite) => capacite,
                        (1, 1) | (2 | 4 | 5 | 6 | 8, _) if utile == 0 && capacite == 0 => 0,
                        _ => return Err(BAD_ARGUMENT),
                    };
                    if taille != 128 + extra || (w[0] == 1 && w[48..112] != [0; 64]) {
                        return Err(BAD_ARGUMENT);
                    }
                    if w[0] == 1 && w[1] == 0 && !heap::with_pages(|m| {
                        Ok(e.copy_from_user(m, corps, &mut capture[..utile]))
                    }).unwrap_or(false) {
                        return Err(BAD_ADDRESS);
                    }
                } else if w[0] == 1 {
                    capture[..64].copy_from_slice(&w[48..112]);
                }
                Ok((ep.clone(), titre, w))
            })?;
            let mot = |i: usize| u64::from_le_bytes(w[i..i + 8].try_into().unwrap());
            let op = w[0];
            let rx = w[1] == 1;
            let p = ep.enfant.0;
            if mot(8) != ep.identite[0] || mot(16) != ep.identite[1] {
                hal::log(format_args!("OEM perime pid={} avant_effet=1", p.number));
                return Err(REVOKED);
            }
            if w[1] > 1 || (ep.mode < 10 && w[4..8] != [0; 4]) || w[112..] != [0; 16] {
                return Err(BAD_ARGUMENT);
            }
            #[cfg(feature="voisin-oem-q35")]
            if !(1..=2).contains(&ep.trace.veto.phase()) { return Err(REVOKED) }
            let rang = mot(24);
            let a = Avis {
                rx,
                rang,
                cause: bit(ep.alx, rx),
            };
            let notifications = ep.mode >= 4;
            let recu = match op {
                5 if !rx && w[2] == 0 && w[3] == 0 && mot(24) == 0 => {
                    if w[102..112] != [0; 10] {
                        return Err(BAD_ARGUMENT);
                    }
                    let m = core::array::from_fn(|i| {
                        let a = 32 + 7 * i;
                        (
                            u16::from_le_bytes([w[a], w[a + 1]]),
                            w[a + 2],
                            u32::from_le_bytes(w[a + 3..a + 7].try_into().unwrap()),
                        )
                    });
                    let issue = appliquer_ram(&ep.enfant, cle, Some(m), None, false, &mut w, &mut []);
                    if issue != Verdict::Programme { return Err(REFUSED); }
                    let sortie = core::cell::Cell::new(None);
                    let lecture = lier_ram(&ep.enfant, cle, ram::CommandeLien::Observer(&sortie));
                    let (epoque,id,image) = sortie.get().filter(|_| lecture == Verdict::Maintenu).ok_or(REFUSED)?;
                    w[32..112].fill(0);
                    w[32..40].copy_from_slice(&epoque.to_le_bytes());
                    w[40..44].copy_from_slice(&id.to_le_bytes());
                    for (dst,mot) in w[44..96].chunks_exact_mut(4).zip(image) {
                        dst.copy_from_slice(&mot.to_le_bytes());
                    }
                    issue
                }
                6 if !rx && w[2..8] == [0;6] && rang == 0 && w[42] <= 1 && w[43..112] == [0;69] => {
                    let proposition = ram::CommandeLien::Preparer {epoque:mot(32),
                        mbits:u64::from(u16::from_le_bytes([w[40],w[41]])), duplex:w[42]==1};
                    lier_ram(&ep.enfant, cle, proposition)
                }
                1 | 2 | 3 | 4 | 8 => {
                    if (op == 8 && (rx || rang != 0 || w[2] != 0))
                        || (op != 8 && (rang == 0 || w[2] != ((rang - 1) % 256) as u8))
                        || (op != 1 && (w[3] != 0 || w[32..112] != [0; 80]))
                    {
                        return Err(BAD_ARGUMENT);
                    }
                    if notifications {
                        with(|s| -> Res<()> {
                            let mut l = courant(s, &ep, titre)?;
                            match op {
                                #[cfg(oem_mixte_ram)]
                                1 if l.attente.is_some() => return Err(WOULD_BLOCK),
                                2 if l.attente.is_some() => {
                                    #[cfg(oem_mixte_ram)]
                                    if let Some(autre) = l.autre {
                                        if l.attente == Some((a, Etape::Envoyee))
                                            && s.ipc.ends.get(l.endpoint.slot()).bits == 0 {
                                            hal::log(format_args!("MIX avis pid={} tx={rang} rx={} doublon=refuse",p.number, autre.rang));
                                            return Err(REFUSED);
                                        }
                                        if a == autre { return Err(REFUSED); }
                                    }
                                    return Err(if l.attente.is_some_and(|(x, _)| x == a) {
                                        REFUSED
                                    } else {
                                        WOULD_BLOCK
                                    });
                                }
                                2 => {
                                    l.attente = Some((a, Etape::Verification));
                                    s.ipc.livraison_oem = Some(l);
                                }
                                #[cfg(oem_mixte_ram)]
                                3 if ep.fermeture_intercalee && rx && l.recevable(a)
                                    && l.autre.is_none() && ep.trace.conjointe()[1] == rang => {
                                    // Injection du superviseur au changement de garde.
                                    // Fermer le vrai titre avant de lancer la seconde récolte.
                                    let n = s.ipc.lookup(p, cle, SEND)?;
                                    hal::log(format_args!("MIX fermeture pid={} comptes={:?}", p.number, ep.trace.comptes()));
                                    s.ipc.close(n);
                                    return Err(DENIED);
                                }
                                3 if !l.recevable(a)
                                    || s.ipc.ends.get(l.endpoint.slot()).bits != 0 =>
                                {
                                    return Err(WOULD_BLOCK);
                                }
                                8 if l.attente.is_some() => return Err(WOULD_BLOCK),
                                #[cfg(oem_observe_ram)]
                                8 if l.envois != l.recus || s.ipc.ends.get(l.endpoint.slot()).bits != 0 =>
                                    return Err(WOULD_BLOCK),
                                _ => {}
                            }
                            Ok(())
                        })?;
                    }
                    #[cfg(feature="voisin-oem-q35")]
                    if op == 8 {
                        // La copie de la demande et le titre sont contrôlés, aucune garde Core/UNITES
                        // détenue. Fermer ici toute nouvelle entrée avant la troisième soumission.
                        let limite = ticks()+10*u64::from(HZ);
                        while ep.trace.veto.phase()==1 && ticks()<limite { sleep(1); }
                        if !ep.trace.veto.ouvrir_retrait() { return Err(REVOKED) }
                        hal::log(format_args!("HYB debut_retrait pid={} incarnation={}",p.number, ep.identite[0]));
                        while ep.trace.veto.phase()==3 && ticks()<limite { sleep(1); }
                        // appliquer_ram revalide l'épingle et le titre. En cas de veto, le
                        // terminateur rencontre le refus sous UNITES avant sa décision de rendre.
                    }
                    #[cfg(feature="ethernet-oem-novanet-ram")]
                    if op == 1 {
                        let en_attente = ep.trace.disponible();
                        if rx {
                            let apres_tx = ep.trace.comptes()[2] == en_attente;
                            #[cfg(oem_mixte_ram)]
                            let apres_tx = apres_tx || (ep.trace.offre() == en_attente
                                && ep.trace.comptes()[0] == en_attente);
                            if (en_attente == 0 && !cfg!(oem_autonome_ram))
                                || (en_attente != 0 && !apres_tx) {
                                hal::log(format_args!("NOVA RX refuse rang={rang} reponse={en_attente}"));
                                return Err(REFUSED);
                            }
                        } else if en_attente != 0 || !ram::offre_novanet(&capture[..taille-128]) {
                            hal::log(format_args!("NOVA filtre TX refuse rang={rang} avant_effet=1"));
                            return Err(REFUSED);
                        }
                    }
                    let g = match op {
                        1 => Deposer {
                            descripteur: w[32..48].try_into().unwrap(),
                            largeur: w[3],
                            charge: if ep.mode < 10 {
                                if rx && capture[..64] == [0;64] { &[] } else { &capture[..64] }
                            } else if rx { &[] } else { &capture[..taille - 128] },
                        },
                        2 => Signaler,
                        3 => Observer,
                        4 => Solder,
                        _ => Fermer,
                    };
                    let cap = if op == 3 && ep.mode >= 10 { taille - 128 } else { 0 };
                    appliquer_ram(&ep.enfant, cle, None, Some(g), rx, &mut w, &mut retour[..cap])
                }
                _ => return Err(BAD_ARGUMENT),
            };
            let comptes = ep.trace.comptes();
            if !notifications || remarquable(rang) || matches!(op, 5 | 6 | 8) {
                hal::log(format_args!(
                    "OEM portal pid={} op={op} rx={rx} issue={recu:?} comptes={comptes:?}",
                    p.number
                ));
            }
            if !matches!(
                (op, recu),
                (5, Verdict::Programme) | (1..=4 | 6, Verdict::Maintenu) | (8, Verdict::Rendu)
            ) {
                if notifications && op == 2 && recu == Verdict::Refus {
                    #[cfg(oem_autonome_ram)]
                    {
                        let actuel = comptes[3 * usize::from(rx)];
                        if rang.checked_add(256) == Some(actuel) {
                            hal::log(format_args!("NOVA perime rx={} rang={actuel} ancien={rang} refuse=1",u8::from(rx)));
                        }
                    }
                    with(|s| {
                        if let Ok(mut l) = courant(s, &ep, titre) {
                            if l.attente == Some((a, Etape::Verification)) {
                                l.attente = None;
                                s.ipc.livraison_oem = Some(l);
                            }
                        }
                    });
                }
                return Err(REFUSED);
            }
            #[cfg(oem_autonome_ram)]
            if op == 1 && rx && ep.trace.attend_rx(rang) {
                w[120] = 1;
            }
            #[cfg(oem_mixte_ram)]
            if op == 1 && !rx && ep.trace.offre() == rang && ep.trace.disponible() == rang {
                w[120] = 1; // Offre RX, aucune fin ni crédit.
            }
            #[cfg(oem_mixte_ram)]
            if op == 4 && ep.trace.conjointe()[usize::from(rx)] == rang {
                hal::log(format_args!("MIX solde pid={} rx={} rang={rang} comptes={comptes:?}",p.number,u8::from(rx)));
            }
            if op == 2 && !notifications {
                w[32..40].copy_from_slice(&ep.trace.cause().to_le_bytes());
            }
            if op == 3 {
                w[112..120].copy_from_slice(&ep.trace.consommateur().to_le_bytes());
                #[cfg(feature="ethernet-oem-novanet-ram")]
                if !rx { w[120] = u8::from(ep.trace.disponible() == rang); }
            }
            let livres = if ep.mode >= 10 && op == 3 {
                usize::from(u16::from_le_bytes([w[6], w[7]]))
            } else { 0 };
            w[127] = 0xa5;
            let copie = with(|s| {
                if s.thread(s.current()).owner != Some(p)
                    || s.ipc.titre_prive(p, cle) != Some(titre)
                    || !s
                        .ipc
                        .epingle_oem
                        .as_ref()
                        .is_some_and(|x| Arc::ptr_eq(x, &ep))
                    || (if op == 8 {
                        s.ipc.oem.is_some()
                    } else {
                        !detenu_ram(s, titre)
                    })
                {
                    return false;
                }
                let Some(e) = s.processes.get(p).space.as_ref() else {
                    return false;
                };
                heap::with_pages(|m| {
                    // Échec imposé au point de copie. Aucun octet de réponse
                    // remis et aucune consommation de l'autorisation.
                    if op == 6 && ep.mode == 18 { return Ok(false); }
                    Ok(livres <= taille - 128 && e.writable(m, adresse, taille)
                        && e.copy_to_user(m, adresse, &w)
                        && (livres == 0 || e.copy_to_user(m, corps, &retour[..livres])))
                })
                .unwrap_or(false)
            });
            if !copie {
                if op == 6 { hal::log(format_args!("LIEN copie refusee pid={}",p.number)); }
                with(|s| s.ipc.clore_prive(SignalPrive::Fermeture(titre)));
                return Err(BAD_ADDRESS);
            }
            #[cfg(oem_autonome_ram)]
            if op == 1 && rx && w[120] == 1 {
                // Aucune attente sous UNITES. Le superviseur n'injecte
                // l'arrivée qu'une fois le destinataire réellement bloqué.
                with(|s| -> Res<()> {
                    let mut l = courant(s, &ep, titre)?;
                    if l.attente.is_some() || !ep.trace.attend_rx(rang) {
                        s.ipc.clore_prive(SignalPrive::Fermeture(titre));
                        return Err(REVOKED);
                    }
                    l.attente = Some((a, Etape::Source));
                    s.ipc.livraison_oem = Some(l);
                    Ok(())
                })?;
            }
            if notifications && matches!(op, 2 | 3) {
                let remise = with(|s| -> Res<()> {
                    let mut l = courant(s, &ep, titre)?;
                    if op == 3 {
                        if !l.recevable(a)
                            || s.ipc.ends.get(l.endpoint.slot()).bits != 0
                        {
                            return Err(REVOKED);
                        }
                        let i = usize::from(rx);
                        for octet in if ep.mode >= 10 { &retour[..livres] } else { &w[48..112] } {
                            l.empreintes[i] = (l.empreintes[i] ^ u64::from(*octet)).wrapping_mul(0x100000001b3);
                        }
                        if remarquable(rang) {
                            hal::log(format_args!("OEM IPC recolte pid={} rang={rang} index={} rx={rx} empreinte={:016x}",p.number,w[2],l.empreintes[i]));
                        }
                        l.consommer(a)?;
                        s.ipc.livraison_oem = Some(l);
                        return Ok(());
                    }
                    let cause = a.cause;
                    #[cfg(oem_mixte_ram)]
                    let cause = {
                        // Après Maintenu, la capture du Port et la seconde
                        // lecture des deux cases ont été validées sous UNITES.
                        // La trace n'est accessible qu'à cette épingle.
                        let [tx, reception] = ep.trace.conjointe();
                        if [tx, reception] == [0, 0] {
                            cause
                        } else {
                            if rx || rang != tx || reception == 0 || l.autre.is_some()
                                || comptes[0] != tx || comptes[3] != reception
                                || comptes[2].checked_add(1) != Some(tx)
                                || comptes[5].checked_add(1) != Some(reception) {
                                return Err(REVOKED);
                            }
                            let bit_rx = bit(ep.alx, true);
                            l.autre = Some(Avis { rx: true, rang: reception, cause: bit_rx });
                            cause | bit_rx
                        }
                    };
                    if l.attente != Some((a, Etape::Verification)) || ep.trace.cause() != cause {
                        return Err(REVOKED);
                    }
                    l.attente = Some((a, Etape::Differee));
                    s.ipc.livraison_oem = Some(l);
                    if rang == 1 {
                        let faux = Avis {
                            cause: a.cause ^ 2,
                            ..a
                        };
                        if livrer(s, &ep, titre, faux, false) != Err(REFUSED) {
                            return Err(REVOKED);
                        }
                    }
                    if cfg!(oem_autonome_ram) || !(rang == 1 && rx && !matches!(ep.mode, 7 | 13)) {
                        livrer(s, &ep, titre, a, false)?;
                        if rang == 1 && livrer(s, &ep, titre, a, false) != Err(REFUSED) {
                            return Err(REVOKED);
                        }
                    }
                    Ok(())
                });
                if let Err(e) = remise {
                    with(|s| s.ipc.clore_prive(SignalPrive::Fermeture(titre)));
                    return Err(e);
                }
            }
            #[cfg(feature="ethernet-oem-novanet-ram")]
            if op == 3 {
                hal::log(format_args!("NOVA remise {}={rang} index={} longueur={livres} octets={}",
                    if rx { "rx" } else { "tx" }, w[2], ram::Octets(&retour[..livres])));
            }
            if op == 5 {
                hal::log(format_args!("OEM copie pid={} programmation=128", p.number));
            }
            if op == 6 {
                hal::log(format_args!("LIEN copie configuration pid={} octets=128",p.number));
                if ep.avant_armement {
                    with(|s| {
                        if let Ok(n) = s.ipc.lookup(p, cle, SEND) {
                            s.ipc.close(n)
                        }
                    });
                }
                let issue = lier_ram(&ep.enfant, cle, ram::CommandeLien::ApresCopie);
                hal::log(format_args!(
                    "OEM armement pid={} issue={issue:?} prises={}",
                    p.number,
                    ep.trace.prises()
                ));
                if issue != Verdict::Maintenu {
                    return Err(REVOKED);
                }
            }
            Ok((128 + livres) as u64)
        }
    }
    #[cfg(all(feature = "ethernet-oem-ram", not(feature = "ethernet-oem-ferme-ram")))]
    pub(in crate::sched::process) use oem::portail_oem;
    #[cfg(feature = "ethernet-oem-ferme-ram")]
    pub(in crate::sched::process) fn portail_oem(_: u64, _: u64, _: u64) -> Res<u64> {
        Err(DENIED)
    }
    #[cfg(feature = "ethernet-oem-ram")]
    pub(in crate::sched::process::ipc) use oem::{Epingle, LivraisonOem, fermer_livraison};
    #[cfg(feature = "ethernet-oem-ram")]
    pub(crate) use oem::Lancement;
    #[cfg(all(feature="ethernet-oem-ram",not(any(feature="voisin-oem-q35",feature="ethernet-oem-ferme-ram"))))]
    pub(crate) use oem::campagne_oem;
    #[cfg(feature="voisin-oem-q35")]
    pub(crate) use oem::campagne_voisin;

    pub(crate) fn campagne() {
        // Les sept cas négatifs du plan gardent chacun leur cadre jusqu'à
        // l'arrêt de cette VM. Aucune réutilisation ni limite de production.
        let mut retenus = 0;
        let mut generation = 0u64;
        let mut ancienne = 0;
        for intel in [true, false] {
            for cas in [1u64, 2, 4, 3, 0] {
                if intel && cas == 3 {
                    continue;
                }
                generation += 1;
                let (pilote, client, cle, retour) = {
                    let _g = Guard::new();
                    let elf = spawn::thread_witness();
                    let pilote = create_image(elf, &[], None, None).unwrap();
                    let client = create_image(elf, &[], None, None).unwrap();
                    let (p, c) = (pilote.0, client.0);
                    let (cle, retour) = with(|s| {
                        assert!(s.ipc.bail.is_none());
                        let cle = s.ipc.create(p).unwrap();
                        assert_ne!(cle, ancienne);
                        reduire(&mut s.ipc, p, cle, SEND);
                        let req = s.ipc.create(p).unwrap();
                        let envoi = s.ipc.derive(p, req, c, u64::from(SEND)).unwrap();
                        reduire(&mut s.ipc, p, req, RECEIVE);
                        let rep = s.ipc.create(p).unwrap();
                        let retour = s.ipc.derive(p, rep, c, u64::from(RECEIVE)).unwrap();
                        reduire(&mut s.ipc, p, rep, SEND);
                        assert!(
                            s.ipc.lookup(c, retour, SEND).is_err()
                                && s.ipc.lookup(p, req, SEND).is_err()
                        );
                        let dp = s.processes.get(p).space.as_ref().unwrap();
                        let cp = s.processes.get(c).space.as_ref().unwrap();
                        assert_ne!(dp.id(), cp.id());
                        let cadre = heap::with_pages(|m| {
                            let cadre = m.take_kernel_frame()?;
                            for e in [dp, cp] {
                                assert!(e.sans_cadre(m, &cadre));
                                for autre in s.ipc.retenus.iter().flatten() {
                                    assert!(e.sans_cadre(m, autre));
                                }
                            }
                            for (e, role, tx, rx) in [(dp, 1, rep, req), (cp, 2, envoi, retour)] {
                                for (i, v) in [
                                    role,
                                    u64::from(intel),
                                    cas,
                                    generation,
                                    cle,
                                    tx,
                                    rx,
                                    ancienne,
                                    p.number,
                                ]
                                .into_iter()
                                .enumerate()
                                {
                                    e.write_data(m, i, v);
                                }
                            }
                            Ok(cadre)
                        })
                        .unwrap();
                        let noeud = s.ipc.lookup(p, cle, SEND).unwrap().id;
                        s.ipc.bail = Some(Bail {
                            #[cfg(feature = "ethernet-net3-ram")]
                            suivi: None,
                            titulaire: p,
                            cle,
                            noeud,
                            generation,
                            intel,
                            cas,
                            etape: 0,
                            horloge: 10,
                            en_vol: 0,
                            offres: 0,
                            livres: 0,
                            prets: [None; 2],
                            commande_ram: 1 << 10,
                            cadre,
                            phase: Phase::Libre,
                            mort: false,
                            tiers: false,
                            rappel: false,
                        });
                        hal::log(format_args!(
                            "BAIL debut profil={} cas={cas} generation={generation} pilote={} client={} racines=distinctes cadre=inaccessible",
                            if intel { "TGP" } else { "ALX" },
                            p.number,
                            c.number
                        ));
                        (cle, retour)
                    });
                    (pilote, client, cle, retour)
                };
                let (p, c) = (pilote.0, client.0);
                let issue = pilote.join();
                assert_eq!(issue, Outcome::Exit(if cas == 1 { REFUSED } else { 0 }));
                assert_eq!(client.join(), Outcome::Exit(0));
                with(|s| {
                    let mut b = s.ipc.bail.take().unwrap();
                    assert_eq!(b.commande_ram, 1 << 10);
                    assert_eq!(b.etape, 16);
                    assert_eq!(
                        (b.livres, b.offres),
                        match cas {
                            0 => (257, 258),
                            4 => (1, 2),
                            _ => (0, 2),
                        }
                    );
                    assert_eq!(
                        b.prets,
                        match cas {
                            0 => [None, None],
                            4 => [None, Some(2)],
                            _ => [Some(1), Some(2)],
                        }
                    );
                    hal::log(format_args!(
                        "BAIL soldes generation={generation} livres={} offres={} retenus_rx={}",
                        b.livres,
                        b.offres,
                        b.prets.iter().flatten().count()
                    ));
                    assert_eq!(
                        b.en_vol,
                        match cas {
                            0 => 0,
                            4 => 1,
                            _ => 3,
                        }
                    );
                    assert_eq!(b.horloge, if cas == 3 { 12 } else { 10 });
                    assert!(b.mort && b.tiers && b.rappel == (cas == 0));
                    assert!(
                        s.ipc.lookup(p, cle, 0).is_err() && s.ipc.lookup(c, retour, 0).is_err()
                    );
                    if cas == 0 {
                        assert_eq!(b.phase, Phase::Ferme);
                        b.page().fill(0);
                        heap::with_pages(|m| {
                            m.release_kernel_frame(b.cadre);
                            Ok(())
                        })
                        .unwrap();
                    } else {
                        assert_eq!(b.phase, Phase::Incertain);
                        assert_eq!(b.page()[62..70], generation.to_le_bytes());
                        assert!(s.ipc.retenus[retenus].is_none());
                        s.ipc.retenus[retenus] = Some(b.cadre);
                        retenus += 1;
                    }
                    assert_eq!(s.ipc.retenus.iter().flatten().count(), retenus);
                    hal::log(format_args!(
                        "BAIL fin generation={generation} tiers=refuse mort=revoquee rappel={} retenus={retenus} en_vol={} issue={issue:?}",
                        b.rappel, b.en_vol
                    ));
                });
                ancienne = cle;
            }
        }
        hal::log(format_args!(
            "BAIL termine cycles={generation} retenus={retenus}"
        ));
        #[cfg(feature = "ethernet-net4-ram")]
        for g in 2..10 {
            reseau(g % 2 == 0, g);
        }
        #[cfg(feature = "ethernet-net2-ram")]
        for (intel, g) in [(true, 10), (false, 11)] {
            reseau(intel, g);
        }
        #[cfg(feature = "ethernet-net3-ram")]
        for (intel, g) in [(true, 12), (false, 13)] {
            reseau(intel, g);
        }
        #[cfg(feature = "ethernet-net4-ram")]
        for g in 14..=19 {
            reseau(g % 2 == 0, g);
        }
        #[cfg(all(feature = "ethernet-net3-ram", not(feature = "ethernet-net4-ram")))]
        for g in 14..=21 {
            reseau(g % 2 == 0, g)
        }
        #[cfg(feature = "ethernet-net3-ram")]
        with(|s| {
            let attendus: &[u64] = if cfg!(feature = "ethernet-net4-ram") {
                &[12, 13, 16, 17]
            } else {
                &[12, 13]
            };
            assert_eq!(s.ipc.restes.iter().flatten().count(), 4);
            #[cfg(not(feature = "ethernet-net4-ram"))]
            for (i, b) in s.ipc.restes[2..].iter().enumerate() {
                let b = b.as_ref().unwrap();
                assert!(b.mort && b.phase == Phase::Incertain && b.generation == 20 + i as u64)
            }
            for (b, &g) in s.ipc.restes.iter_mut().flatten().zip(attendus) {
                assert!(b.mort && b.phase == Phase::Incertain && b.generation == g);
                assert!(b.suivi.as_ref().unwrap().fin(true, false));
                verifier_retenu(b);
            }
            if cfg!(feature = "ethernet-net4-ram") {
                hal::log(format_args!("NET4 fin retenus=4 anciens=7 libres=1"));
            } else {
                hal::log(format_args!("NET3 fin retenus=4 anciens=7"));
            }
            assert_eq!(s.ipc.retenus.iter().flatten().count(), 7);
        });
        #[cfg(feature = "ethernet-net4-ram")]
        {
            for g in 20..=46 {
                reseau(g % 2 == 0 && g != 34, g)
            }
            with(|s| {
                assert_eq!(s.ipc.echecs.iter().flatten().count(), 27);
                assert_eq!(admission(&s.ipc, 47), Err(REFUSED));
                for b in s.ipc.restes.iter().flatten() {
                    verifier_retenu(b)
                }
                hal::log(format_args!(
                    "ANX terminal reserves=27 voisins=4 plein=refuse"
                ));
            });
        }
    }

    // Protocole privé du seul banc RAM. Les trois rôles passent par PORTAL.
    // Les adresses de descripteurs sont des valeurs du modèle, jamais des pointeurs.
    #[cfg(feature = "ethernet-net3-ram")]
    mod commun {
        use super::*;
        use crate::hardware::physical_dma::files::{Action::*, Bilan, Journal, Sens::*};
        // La capacité du titulaire est vérifiée avec son PID et le noeud
        // avant chaque appel. L'alias désigne le cadre privé encore réservé.
        type Origine = (u64, u64, usize, bool);
        use crate::hardware::physical_dma::files::anneaux::*;
        use core::cell::{Cell, RefCell};

        // Une réservation possède le cadre, indépendamment de la traduction du
        // modèle. Seul le noyau peut obtenir un alias CPU. Le sens DMA est vu
        // depuis la carte. Les pages sont ordonnées par rôle, jamais par PFN.
        const PAGE: usize = 4096;
        pub(super) const MAX: usize = 259; // 3 files au plus + 2 * 256 demi-pages
        type Traduction = (u64, usize, u8, u64); // IOVA, alias privé, droits, génération
        pub(super) struct Carte {
            cadre: KernelFrame,
            traduction: Option<Traduction>,
        }
        type Pages = alloc::vec::Vec<Carte>;
        pub(super) fn nombre(intel: bool) -> usize {
            MAX - usize::from(intel)
        }
        fn largeur(intel: bool, i: usize) -> Option<usize> {
            match (intel, i) {
                (false, 1) => Some(8),
                (_, 0 | 1) | (false, 2) => Some(16),
                _ => None,
            }
        }
        fn geometrie(intel: bool, i: usize) -> Option<(u64, u8)> {
            let n = nombre(intel) - 256;
            if i < n {
                return Some((
                    4096 * (1 + i as u64),
                    if intel {
                        3
                    } else if i == 2 {
                        2
                    } else {
                        1
                    },
                ));
            }
            let j = i.checked_sub(n)?;
            (j < 256).then_some((
                if j < 128 { 0x100000 } else { 0x200000 } + 4096 * (j % 128) as u64,
                if j < 128 { 1 } else { 2 },
            ))
        }
        impl Carte {
            fn exacte(&self, o: Origine, i: usize) -> Option<Traduction> {
                let (a, d) = geometrie(o.3, i)?;
                Some((a, self.cadre.alias(), d, o.0))
            }
            // Alias obtenu exclusivement du KernelFrame possédé. Jamais de
            // déréférencement de l'adresse fournie par le pilote ou par la carte.
            fn lire(&self) -> &[u8; PAGE] {
                unsafe { &*(self.cadre.alias() as *const [u8; PAGE]) }
            }
            fn ecrire(&mut self) -> &mut [u8; PAGE] {
                unsafe { &mut *(self.cadre.alias() as *mut [u8; PAGE]) }
            }
            fn vierge(&self) -> bool {
                self.lire().chunks_exact(64).all(|x| x == [0; 64])
            }
        }
        pub(super) fn registre() -> Pages {
            let mut p = Pages::new();
            p.try_reserve_exact(MAX).expect("registre avant exposition");
            assert_eq!(p.capacity(), MAX);
            p
        }
        pub(super) fn reserver(
            p: &mut Pages,
            m: &mut crate::memory::Memory,
            o: Origine,
            limite: usize,
        ) -> crate::memory::Result<()> {
            use crate::memory::Error::Exhausted;
            assert!(p.is_empty() && p.capacity() == MAX);
            let avant = m.free_pages();
            for i in 0..nombre(o.3) {
                let prise = if i == limite {
                    Err(Exhausted)
                } else {
                    m.take_kernel_frame()
                };
                let cadre = match prise {
                    Ok(c) => c,
                    Err(e) => {
                        // Aucun dépôt, aucune carte publiée. Retour de ce seul préfixe.
                        let n = p.len();
                        for c in p.drain(..) {
                            m.release_kernel_frame(c.cadre)
                        }
                        assert_eq!(avant, m.free_pages());
                        hal::log(format_args!(
                            "PAG manque g={} acquis={n} rendus={n} exposes=0",
                            o.0
                        ));
                        return Err(e);
                    }
                };
                let mut c = Carte {
                    cadre,
                    traduction: None,
                };
                let a = c.cadre.alias();
                assert!(
                    a != o.2
                        && a % PAGE == 0
                        && a.checked_add(PAGE).is_some()
                        && !p.iter().any(|q| q.cadre.alias() == a)
                );
                c.ecrire().fill(0);
                c.traduction = c.exacte(o, i);
                p.push(c)
            }
            assert_eq!(avant, m.free_pages() + p.len() as u64);
            if o.0 < 10 {
                return Ok(());
            }
            // Relever les plages contiguës, y compris les ruptures et le sens.
            let mut i = 0;
            while i < p.len() {
                let a = p[i].cadre.alias();
                let delta = if p
                    .get(i + 1)
                    .is_some_and(|q| a.checked_sub(PAGE) == Some(q.cadre.alias()))
                {
                    -4096isize
                } else {
                    4096
                };
                let mut j = i + 1;
                while j < p.len()
                    && p[j - 1].cadre.alias().checked_add_signed(delta) == Some(p[j].cadre.alias())
                {
                    j += 1
                }
                hal::log(format_args!(
                    "PAG cadres g={} i={i} n={} alias={a:x} pas={delta}",
                    o.0,
                    j - i
                ));
                i = j;
            }
            hal::log(format_args!(
                "PAG reserve g={} intel={} canal={} prive={:x} cartes={} cpu=noyau",
                o.0,
                o.3,
                o.1,
                o.2,
                p.len()
            ));
            Ok(())
        }
        pub(super) fn distinct(p: &Pages, c: &KernelFrame) -> bool {
            p.iter().all(|q| q.cadre.alias() != c.alias())
        }
        pub(super) fn cadres(p: &Pages) -> impl Iterator<Item = &KernelFrame> {
            p.iter().map(|q| &q.cadre)
        }
        impl Banque {
            fn carte(&self, o: Origine, i: usize, d: u8) -> Option<&Carte> {
                self.tient(o)?;
                let c = self.pages.get(i)?;
                // Une requête périmée a déjà été écartée. La disparition ou
                // l'altération d'une traduction courante est irréversible.
                let attendu = c.exacte(o, i)?;
                if c.traduction != Some(attendu) {
                    self.garde.set(false);
                    return None;
                }
                (attendu.2 & d == d && d != 0).then_some(c)
            }
            // Vérifier la fin exclusive et chaque page traversée, y compris la
            // dernière partielle. Un changement de rôle ne prolonge jamais une zone.
            fn plage(
                &self,
                o: Origine,
                zone: usize,
                a: u64,
                n: usize,
                align: u64,
                d: u8,
            ) -> Option<(usize, usize)> {
                if n == 0 || !align.is_power_of_two() || a % align != 0 {
                    return None;
                }
                let fin = a.checked_add(u64::try_from(n).ok()?)?;
                let (i, len) = match zone {
                    0..=2 => (zone, 256usize.checked_mul(largeur(o.3, zone)?)?),
                    3 | 4 => (nombre(o.3) - 256 + (zone - 3) * 128, 256 * 2048),
                    _ => return None,
                };
                let base = geometrie(o.3, i)?.0;
                if fin > base.checked_add(len as u64)? {
                    return None;
                }
                let off = usize::try_from(a.checked_sub(base)?).ok()?;
                let end = off.checked_add(n)?;
                for j in off / PAGE..=(end - 1) / PAGE {
                    let c = self.carte(o, i.checked_add(j)?, d)?;
                    if c.traduction?.0 != base.checked_add((j * PAGE) as u64)? {
                        return None;
                    }
                }
                Some((i + off / PAGE, off % PAGE))
            }
            fn complet(&self, o: Origine) -> Option<()> {
                if self.pages.len() != nombre(o.3) {
                    return None;
                }
                for i in 0..self.pages.len() - 256 {
                    let (a, d) = geometrie(o.3, i)?;
                    self.plage(o, i, a, 256 * largeur(o.3, i)?, 4096, d)?;
                }
                for (z, a, d) in [(3, 0x100000, 1), (4, 0x200000, 2)] {
                    let debut = match (z, self.faute) {
                        (4, 12) => a + 1,
                        (4, 13) => u64::MAX - 2047,
                        _ => a,
                    };
                    self.plage(o, z, debut, 256 * 2048, 2048, d)?;
                }
                Some(())
            }
            fn propre(&self, o: Origine) -> bool {
                self.complet(o).is_some() && self.pages.iter().all(Carte::vierge)
            }
            fn tampon(
                &self,
                o: Origine,
                tx: bool,
                rang: u64,
                desc: &[u8; 16],
            ) -> Option<(usize, usize)> {
                let k = if tx && !o.3 { 8 } else { 0 };
                let a = u64::from_le_bytes(desc[k..k + 8].try_into().ok()?);
                let base: u64 = if tx { 0x100000 } else { 0x200000 };
                if a != base.checked_add((rang.checked_sub(1)? % 256) * 2048)? {
                    return None;
                }
                self.plage(
                    o,
                    if tx { 3 } else { 4 },
                    a,
                    2048,
                    2048,
                    if tx { 1 } else { 2 },
                )
            }
            // Le prêt est borné au rang engagé. Garder la référence de soumission
            // quand le retour TGP remplace le descripteur dans le même emplacement.
            fn pret(&self, o: Origine, tx: bool, rang: u64) -> Option<(usize, usize)> {
                let (r, d) = self.offres[usize::from(!tx)]?;
                if r != rang {
                    return None;
                }
                self.tampon(o, tx, rang, &d)
            }
            fn case(&self, o: Origine, op: u8, r: u64) -> Option<(usize, usize, usize, u64)> {
                self.routes(o)?;
                let (i, d) = match op {
                    21..=24 => (0, if o.3 && op >= 23 { 2 } else { 1 }),
                    25 | 26 => (1, 1),
                    27 | 28 => (if o.3 { 1 } else { 2 }, 2),
                    _ => return None,
                };
                let w = largeur(o.3, i)?;
                let bases = self.bases(o)?;
                // routes a comparé les registres relus à ces bases du courtier.
                let base = match i {
                    0 => bases.tx,
                    1 => bases.rx,
                    _ => bases.retour?,
                };
                let a = base.checked_add((r.checked_sub(1)? % 256).checked_mul(w as u64)?)?;
                let (j, k) = self.plage(o, i, a, w, w as u64, d)?;
                (j == i && k.checked_add(w)? <= PAGE).then_some((i, k, w, a))
            }
            fn descripteur(&self, i: usize, k: usize, w: usize) -> Option<[u8; 16]> {
                let mut d = [0; 16];
                d[..w].copy_from_slice(self.pages.get(i)?.lire().get(k..k.checked_add(w)?)?);
                Some(d)
            }
            fn consulter(&self, o: Origine, op: u8, r: u64) -> Option<[u8; 16]> {
                let (i, k, w, _) = self.case(o, op, r)?;
                self.pret(o, op <= 24, r)?;
                if self.engages[i] != Some(r) {
                    return None;
                }
                if i == 2 {
                    let (_, j, l, _) = self.case(o, 26, r)?;
                    if self.descripteur(1, j, l)? != self.offres[1]?.1 {
                        return None;
                    }
                }
                let d = self.descripteur(i, k, w)?;
                if !o.3 && op == 24 {
                    let (n, c) = self.consommateur?;
                    return (n == r && d == self.offres[0]?.1).then_some(c);
                }
                Some(d)
            }
            fn mouvement(&mut self, o: Origine, op: u8, r: u64, d: [u8; 16]) -> Res<()> {
                let (i, k, w, a) = self.case(o, op, r).ok_or(REFUSED)?;
                // Le format IPC conserve 16 octets même pour un RFD de 8.
                if r == 257 && matches!(op, 21 | 25) {
                    assert!(
                        self.consulter(o, if op == 21 { 24 } else { 28 }, 1)
                            .is_none()
                    )
                }
                if matches!(r, 1 | 255 | 256 | 257) {
                    hal::log(format_args!(
                        "ANX case g={} op={op} rang={r} adresse={a:x} d={d:02x?}",
                        o.0
                    ));
                }
                let tx = op <= 24;
                let s = usize::from(!tx);
                match op {
                    21 | 25 => {
                        if self.engages[i].is_some()
                            || self.offres[s].is_some()
                            || d[w..].iter().any(|x| *x != 0)
                            || self.descripteur(i, k, w) != Some([0; 16])
                        {
                            return Err(REFUSED);
                        }
                        self.tampon(o, tx, r, &d).ok_or(REFUSED)?;
                        self.offres[s] = Some((r, d));
                    }
                    23 | 27 => {
                        let (_, origine) = self.offres[s].ok_or(REFUSED)?;
                        if self.consulter(o, if tx { 22 } else { 26 }, r) != Some(origine) {
                            return Err(REFUSED);
                        }
                        if i == 2
                            && (self.engages[i].is_some()
                                || self.descripteur(i, k, w) != Some([0; 16]))
                        {
                            return Err(REFUSED);
                        }
                        if !o.3 && tx {
                            if self.consommateur.is_some() {
                                return Err(REFUSED);
                            }
                            self.consommateur = Some((r, d));
                            return Ok(());
                        }
                    }
                    _ => {
                        return if self.consulter(o, op, r) == Some(d) {
                            Ok(())
                        } else {
                            Err(REFUSED)
                        };
                    }
                }
                if self.engages[i].is_none() {
                    if self.passages[i].checked_add(1) != Some(r) {
                        return Err(REFUSED);
                    }
                    self.passages[i] = r;
                    self.engages[i] = Some(r);
                }
                self.pages[i].ecrire()[k..k + w].copy_from_slice(&d[..w]);
                if r == 257 && matches!(op, 21 | 25) {
                    let lecture = if op == 21 { 22 } else { 26 };
                    assert!(self.consulter(o, lecture, 1).is_none());
                    assert_eq!(self.consulter(o, lecture, r), Some(d));
                    hal::log(format_args!(
                        "PAG tour g={} op={op} ancien=1 refuse courant={r} largeur={w}",
                        o.0
                    ));
                }
                Ok(())
            }
            fn solder(
                &mut self,
                tx: bool,
                r: u64,
                attendu: [u8; 16],
                noter: impl FnOnce() -> Res<()>,
            ) -> Res<()> {
                let o = self.origine;
                if self.consulter(o, if tx { 24 } else { 28 }, r) != Some(attendu) {
                    self.garde.set(false);
                    return Err(REVOKED);
                }
                let (j, k) = self.pret(o, tx, r).ok_or(REFUSED)?;
                // Tous les contrôles précèdent le crédit. Le domaine reste verrouillé.
                let (i, p, w, _) = self.case(o, if tx { 22 } else { 26 }, r).ok_or(REFUSED)?;
                let retour = if !tx && !o.3 {
                    Some(self.case(o, 28, r).ok_or(REFUSED)?)
                } else {
                    None
                };
                noter()?;
                self.pages[j].ecrire()[k..k + 2048].fill(0);
                self.pages[i].ecrire()[p..p + w].fill(0);
                self.engages[i] = None;
                if let Some((i, p, w, _)) = retour {
                    self.pages[i].ecrire()[p..p + w].fill(0);
                    self.engages[i] = None;
                }
                if tx {
                    self.consommateur = None
                }
                self.offres[usize::from(!tx)] = None;
                Ok(())
            }
            fn vide(&self, o: Origine) -> bool {
                self.arme
                    && self.routes(o).is_some()
                    && self.engages == [None; 3]
                    && self.offres == [None; 2]
                    && self.consommateur.is_none()
                    && self.propre(o)
            }
        }

        struct Banque {
            pages: Pages,
            offres: [Option<(u64, [u8; 16])>; 2],
            origine: Origine,
            cartes: [Option<(u64, u8)>; 3],
            mots: RefCell<[Option<(u16, u32)>; 10]>,
            charge: Cell<Option<[u32; 9]>>,
            garde: Cell<bool>,
            cause: Cell<bool>,
            e: Cell<u8>,
            l: Cell<u8>,
            lu: Cell<u8>,
            arme: bool,
            faute: u64,
            // Le retour TX ALX est un consommateur, sans écriture sur la soumission.
            consommateur: Option<(u64, [u8; 16])>,
            engages: [Option<u64>; 3],
            passages: [u64; 3],
        }
        impl Banque {
            fn neuve(o: Origine, pages: Pages) -> Self {
                let d = if o.3 { 3 } else { 1 };
                Self {
                    origine: o,
                    cartes: [
                        Some((4096, d)),
                        Some((8192, d)),
                        (!o.3).then_some((12288, 2)),
                    ],
                    mots: RefCell::new([None; 10]),
                    charge: Cell::new(None),
                    garde: Cell::new(true),
                    cause: Cell::new(false),
                    e: Cell::new(0),
                    l: Cell::new(0),
                    lu: Cell::new(0),
                    arme: false,
                    faute: 0,
                    consommateur: None,
                    engages: [None; 3],
                    offres: [None; 2],
                    pages,
                    passages: [0; 3],
                }
            }
            fn tient(&self, o: Origine) -> Option<()> {
                (self.origine == o && self.garde.get() && !self.cause.get()).then_some(())
            }
            fn lire(&self, reg: u16) -> Option<u32> {
                self.mots
                    .borrow()
                    .iter()
                    .flatten()
                    .find(|m| m.0 == reg)
                    .map(|m| m.1)
            }
            fn image(&self) -> Option<[u32; 9]> {
                let mut v = [0; 9];
                for (x, r) in v.iter_mut().zip([
                    0x1544, 0x1580, 0x1584, 0x1540, 0x1550, 0x1560, 0x1564, 0x1568, 0x1578,
                ]) {
                    *x = self.lire(r)?;
                }
                Some(v)
            }
            fn routes(&self, o: Origine) -> Option<()> {
                let b = self.bases(o)?;
                let paire = |lo: u32, hi: u32| u64::from(lo) | (u64::from(hi) << 32);
                if o.3 {
                    (paire(self.lire(0x3800)?, self.lire(0x3804)?) == b.tx
                        && paire(self.lire(0x2800)?, self.lire(0x2804)?) == b.rx
                        && self.lire(0x3808)? == 4096
                        && self.lire(0x2808)? == 4096)
                        .then_some(())
                } else {
                    let v = self.charge.get()?;
                    (v == self.image()?
                        && paire(v[1], v[0]) == b.tx
                        && paire(v[4], v[3]) == b.rx
                        && paire(v[7], v[3]) == b.retour?
                        && (v[2], v[5], v[6], v[8]) == (256, 256, 2048, 256))
                        .then_some(())
                }
            }
        }
        impl CanalAnneaux<Origine> for Banque {
            fn bases(&self, o: Origine) -> Option<Bases> {
                self.tient(o)?;
                let d = if o.3 { 3 } else { 1 };
                let page = |i: usize, d| {
                    let (a, s) = self.cartes[i]?;
                    self.carte(o, i, d)
                        .filter(|c| c.traduction.map(|x| x.0) == Some(a))?;
                    (s == d).then_some(a)
                };
                Some(Bases {
                    tx: page(0, d)?,
                    rx: page(1, d)?,
                    retour: if o.3 {
                        self.cartes[2].is_none().then_some(())?;
                        None
                    } else {
                        Some(page(2, 2)?)
                    },
                })
            }
            fn deposer(&self, o: Origine, m: MotAnneau) -> Option<()> {
                self.tient(o)?;
                let n = self.e.get().checked_add(1)?;
                self.e.set(n);
                let mut mots = self.mots.borrow_mut();
                if m.1 != 32 || mots.iter().flatten().any(|x| x.0 == m.0) {
                    return None;
                }
                *mots.get_mut(usize::from(n - 1))? = Some((m.0, m.2));
                if self.faute == 5 && n == 5 {
                    mots[usize::from(!o.3)].as_mut()?.1 = 0
                }
                drop(mots);
                if !o.3 && m.0 == 0x1534 && m.2 == 1 && self.faute != 8 {
                    self.charge.set(Some(self.image()?))
                }
                if self.faute == 3 && n == 3 {
                    self.garde.set(false)
                }
                hal::log(format_args!("ANX W g={} r={:04x} v={:08x}", o.0, m.0, m.2));
                Some(())
            }
            fn observer(&self, o: Origine, r: u16) -> Option<u32> {
                self.tient(o)?;
                self.l.set(self.l.get().checked_add(1)?);
                let v = if self.faute == 4 && self.l.get() == 2 {
                    None
                } else {
                    self.lire(r)
                };
                hal::log(format_args!("ANX R g={} r={r:04x} v={v:?}", o.0));
                v
            }
            fn charge_alx(&self, o: Origine) -> Option<[u32; 9]> {
                self.tient(o)?;
                self.lu.set(self.lu.get().checked_add(1)?);
                let v = self.charge.get();
                hal::log(format_args!("ANX L g={} v={v:?}", o.0));
                v
            }
        }

        #[derive(Copy, Clone, PartialEq, Eq, Debug)]
        pub(super) enum Etape {
            Libre,
            Propose,
            Emis,
            Lu,
            Consomme,
            Retour,
            Pret,
            Rempli,
            RetourRx,
            Livre,
            Clos,
        }
        use Etape::*;
        const ST: usize = 0;
        const PIL: usize = 1;
        const PAIR: usize = 2;
        #[cfg(feature = "ethernet-net4-ram")]
        pub(super) type Point = (
            Etape,
            Bilan,
            (u64, u64, u64, bool, bool),
            usize,
            usize,
            Option<(u8, usize, usize)>,
            bool,
        );
        // Interruption de carte modélisée. La réception et la mise en attente
        // utilisent les IPC ordinaires. Aucun pointeur de trame dans une notification.
        #[derive(Clone, Copy)]
        pub(super) struct Livraison {
            cle: u64,
            noeud: Reference,
            ep: Reference,
            cause: u64,
            registre: u64,
            masque: bool,
            annonce: bool,
            pub(super) publiees: u64,
            pub(super) recoltes: u64,
            pub(super) silencieuses: u64,
            purge: bool,
        }

        impl Livraison {
            pub(super) fn creer(d: &mut Domain, p: Pid) -> Self {
                let cle = d.create(p).unwrap();
                reduire(d, p, cle, RECEIVE);
                let node = d.lookup(p, cle, RECEIVE).unwrap();
                assert!(d.lookup(p, cle, SEND).is_err());
                Self {
                    cle,
                    noeud: node.id,
                    ep: node.endpoint,
                    cause: 0,
                    registre: 0,
                    masque: false,
                    annonce: false,
                    publiees: 0,
                    recoltes: 0,
                    silencieuses: 0,
                    purge: false,
                }
            }
            pub(super) fn cle(&self) -> u64 {
                self.cle
            }
            fn bits(self, d: &Domain, p: Pid) -> Res<u64> {
                let n = d.lookup(p, self.cle, RECEIVE)?;
                if self.purge || n.id != self.noeud || n.endpoint != self.ep || n.rights != RECEIVE
                {
                    return Err(REVOKED);
                }
                let e = d.ends.get(self.ep.slot());
                if e.id != self.ep || e.root != self.noeud || e.owner != p.number || e.len != 0 {
                    return Err(REVOKED);
                }
                Ok(e.bits)
            }
            fn attend(self, d: &Domain, p: Pid) -> bool {
                d.waits.ids().any(|i| {
                    let w = d.waits.get(i);
                    w.pid == p
                        && w.ep == self.ep
                        && w.done.is_none()
                        && matches!(w.op, Operation::Receive { .. })
                })
            }
            pub(super) fn vide(self) -> bool {
                self.cause == 0
                    && self.registre == 0
                    && !self.masque
                    && !self.annonce
                    && self.publiees.checked_add(self.silencieuses) == Some(self.recoltes)
            }
            fn source(intel: bool, tx: bool) -> u64 {
                match (intel, tx) {
                    (true, true) => 1,
                    (true, false) => 0x80,
                    (false, true) => 0x8000,
                    (false, false) => 0x10000,
                }
            }
            // L'autorité est celle du domaine sous verrou. Le producteur relit
            // la complétion déjà inscrite, y compris le consommateur ALX.
            fn verifier(d: &Domain, o: Origine, tx: bool, source: u64) -> Res<Self> {
                #[cfg(feature = "ethernet-net4-ram")]
                actif::verifier_actif(d, o).ok_or(REVOKED)?;
                let b = d.bail.as_ref().ok_or(REVOKED)?;
                let s = b.suivi.as_ref().ok_or(REVOKED)?;
                let l = s.interruption;
                if b.mort
                    || b.phase != Phase::Libre
                    || b.commande_ram != 1024
                    || b.etape != 2
                    || s.banque.origine != o
                    || !s.banque.arme
                    || source != Self::source(b.intel, tx)
                    || (b.titulaire, b.cle, b.noeud) != s.roles[PIL]
                    || l.bits(d, b.titulaire)? != 0
                    || s.fragment.is_some()
                    || !s.lien
                {
                    return Err(REVOKED);
                }
                let (op, rang) = if tx && s.etat == Consomme && s.tx {
                    (24, s.serie)
                } else if !tx && s.etat == Livre && s.pret {
                    (28, s.rx.checked_add(1).ok_or(REFUSED)?)
                } else {
                    return Err(REFUSED);
                };
                if s.banque.consulter(o, op, rang) != Some(s.descripteur(b.intel, op, s.rx_len)) {
                    return Err(REVOKED);
                }
                Ok(l)
            }
            fn publier(d: &mut Domain, o: Origine, tx: bool, demasquer: bool) -> Res<()> {
                let g = o.0;
                let source = Self::source(o.3, tx);
                let mut l = Self::verifier(d, o, tx, source)?;
                let b = d.bail.as_ref().unwrap();
                let p = b.titulaire;
                let suivi = b.suivi.as_ref().unwrap();
                // Les retours RX ne suivent pas le rang TX en cas de perte.
                let s = if tx {
                    suivi.serie
                } else {
                    suivi.rx.checked_add(1).ok_or(REFUSED)?
                };
                let attente = l.attend(d, p);
                suivi.banque.routes(o).ok_or(REVOKED)?;
                if demasquer {
                    if !l.masque || l.registre != source || l.cause != source || l.annonce {
                        return Err(REVOKED);
                    }
                    l.masque = false;
                } else {
                    if !l.vide() {
                        return Err(REVOKED);
                    }
                    if s == 1 && tx {
                        let mut ancien = o;
                        ancien.0 = if g > 11 { g - 2 } else { g - 1 };
                        assert!(Self::verifier(d, ancien, tx, source).is_err());
                        assert!(Self::verifier(d, o, tx, Self::source(o.3, !tx)).is_err());
                        assert_eq!(l.bits(d, p), Ok(0));
                        hal::log(format_args!(
                            "NTF refus g={g} ancien={} source=refusee bits=0",
                            ancien.0
                        ));
                    }
                    l.cause = source;
                    l.registre = source;
                    // Injections du banc limitées à l'état de la livraison.
                    l.masque = tx && s == 3;
                }
                // Lecture ICR du modèle TGP à la capture. ALX attend son W1C.
                if !l.masque && o.3 {
                    l.registre = 0;
                }
                if l.masque {
                    hal::log(format_args!("NTF masque g={g} s={s} cause={source} bits=0"));
                } else if tx && s == 4 {
                    l.silencieuses = l.silencieuses.checked_add(1).ok_or(REFUSED)?;
                    hal::log(format_args!(
                        "NTF silence g={g} s={s} cause={source} bits=0"
                    ));
                } else {
                    d.add_notification(l.ep, source)?;
                    l.annonce = true;
                    l.publiees = l.publiees.checked_add(1).ok_or(REFUSED)?;
                    if tx && s == 5 {
                        let rang = d.ends.get(l.ep.slot()).notified;
                        for _ in 0..64 {
                            d.add_notification(l.ep, source)?;
                        }
                        assert_eq!(d.ends.get(l.ep.slot()).notified, rang);
                        assert_eq!(l.bits(d, p), Ok(source));
                        hal::log(format_args!(
                            "NTF fusion g={g} s=5 repetitions=64 rang_unique=1"
                        ));
                    }
                    if l.bits(d, p)? != source {
                        return Err(REVOKED);
                    }
                    d.signal_heads();
                    if s <= 5 || matches!(s, 255..=257) {
                        hal::log(format_args!(
                            "NTF envoi g={g} s={s} pid={} cause={source} attend={} intx=masque",
                            p.number, attente as u8
                        ));
                    }
                }
                d.bail
                    .as_mut()
                    .unwrap()
                    .suivi
                    .as_mut()
                    .unwrap()
                    .interruption = l;
                Ok(())
            }
            // Un bit seul réveille mais ne fait progresser aucune file.
            pub(super) fn doublon(d: &mut Domain, g: u64, arret: bool) {
                let b = d.bail.as_ref().unwrap();
                let p = b.titulaire;
                let s = b.suivi.as_ref().unwrap();
                let l = s.interruption;
                assert!(
                    b.generation == g
                        && !b.mort
                        && b.phase == Phase::Libre
                        && s.banque.arme
                        && l.vide()
                );
                assert_eq!(l.bits(d, p), Ok(0));
                assert_eq!(s.tx, arret);
                let bit = Self::source(b.intel, true);
                d.add_notification(l.ep, bit).unwrap();
                d.signal_heads();
                assert_eq!(l.bits(d, p), Ok(bit));
                hal::log(format_args!(
                    "NTF double g={g} arret={} bits={bit} credit=0",
                    arret as u8
                ));
            }
            pub(super) fn verifier_retrait(d: &Domain, b: &mut Bail) {
                let l = &mut b.suivi.as_mut().unwrap().interruption;
                let disparu = d.node(l.noeud).is_none()
                    && (!d.ends.has(l.ep.slot()) || d.ends.get(l.ep.slot()).id != l.ep);
                // La mort détruit la racine et retire toutes les attentes sous
                // la même exclusion. Ne pas déduire la purge d'un silence.
                l.purge = b.mort
                    && disparu
                    && !d.waits.ids().any(|i| d.waits.get(i).ep == l.ep)
                    && d.lookup(b.titulaire, l.cle, RECEIVE).is_err();
                assert!(l.purge);
                if b.generation < 10 {
                    assert!(l.vide() && l.publiees == 0 && l.recoltes == 0);
                    return;
                }
                hal::log(format_args!(
                    "NTF fin g={} pid={} publiees={} silencieuses={} recoltes={} cause={} purge=1",
                    b.generation,
                    b.titulaire.number,
                    l.publiees,
                    l.silencieuses,
                    l.recoltes,
                    l.cause
                ));
            }
        }

        // Droit propre au superviseur NET4. Le Vec ne change jamais de
        // propriétaire ni de cases avant le rendu. On identifie son allocation
        // vivante sans déréférencer son adresse ni dupliquer la table des PFN.
        // Les traductions restent contrôlées page par page par Banque.
        #[cfg(feature = "ethernet-net4-ram")]
        mod actif {
            use super::*;

            #[derive(Clone, Copy, PartialEq, Eq, Debug)]
            enum Etat {
                Reserve,
                Publie,
                Programme,
                Arme,
                Ferme,
            }

            // Ni clonable ni transmissible par PORTAL. L'accord est distinct
            // du reçu et ne peut quitter le dépôt que pour être consommé.
            struct Accord(Titulaire, Origine, usize);

            pub(in super::super) struct Lot {
                titre: Titulaire,
                origine: Origine,
                registre: usize,
                accord: Cell<Option<Accord>>,
                #[cfg(feature = "ethernet-vitesses-ram")]
                pub(super) vitesse: vitesses::Dialogue,
                etat: Cell<Etat>,
            }

            impl Lot {
                fn identique(&self, o: Origine, v: &Banque) -> bool {
                    self.origine == o
                        && v.origine == o
                        && self.registre == v.pages.as_ptr() as usize
                        && v.pages.len() == nombre(o.3)
                }

                pub(super) fn publier(&self, o: Origine, v: &Banque) -> Option<()> {
                    (self.etat.get() == Etat::Reserve
                        && self.identique(o, v)
                        && !v.arme
                        && v.e.get() == 0
                        && v.propre(o))
                    .then_some(())?;
                    self.etat.set(Etat::Publie);
                    Some(())
                }

                #[cfg(feature = "ethernet-vitesses-ram")]
                pub(super) fn etape_vitesse(&self, arme: bool) -> bool {
                    self.etat.get() == if arme { Etat::Arme } else { Etat::Programme }
                }

                pub(super) fn programme(&self, o: Origine, v: &Banque) -> Option<()> {
                    (self.etat.get() == Etat::Publie
                        && self.identique(o, v)
                        && v.e.get() == 10
                        && !v.arme
                        && v.propre(o))
                    .then_some(())?;
                    v.routes(o)?;
                    self.etat.set(Etat::Programme);
                    Some(())
                }

                pub(super) fn prive(&self, o: Origine, v: &Banque) -> bool {
                    self.etat.get() == Etat::Reserve && self.identique(o, v)
                }
            }

            impl Suivi {
                // Appelé seulement à la création des trois enfants, sous la
                // garde du domaine. Les profils inhibés n'ont aucun accord.
                pub(in super::super) fn reserver_lot(
                    &mut self,
                    titre: Titulaire,
                    tiers: Titulaire,
                    o: Origine,
                ) {
                    let v = &self.banque;
                    assert!(self.depot.is_none() && v.origine == o && v.propre(o));
                    assert_eq!((titre.pid, o.1), (self.roles[PIL].0, self.roles[PIL].1));
                    let registre = v.pages.as_ptr() as usize;
                    let lot = Lot {
                        titre,
                        origine: o,
                        registre,
                        accord: Cell::new((o.0 >= 10).then_some(Accord(titre, o, registre))),
                        #[cfg(feature = "ethernet-vitesses-ram")]
                        vitesse: vitesses::Dialogue::neuf(),
                        etat: Cell::new(Etat::Reserve),
                    };
                    let depot = Depot::nouveau(titre, lot);
                    assert!(depot.courant(tiers).is_none());
                    self.depot = Some(depot);
                    hal::log(format_args!(
                        "LOT reserve g={} pid={} cle={} cadre={:x} registre={registre:x} pages={} intel={}",
                        o.0,
                        titre.pid.number,
                        o.1,
                        o.2,
                        v.pages.len(),
                        o.3
                    ));
                }

                pub(super) fn courant(&self, t: Titulaire, o: Origine) -> Option<&Lot> {
                    let lot = self.depot.as_ref()?.courant(t)?;
                    (lot.titre == t && lot.identique(o, &self.banque)).then_some(lot)
                }

                pub(super) fn terminer_lot(&mut self, pid: Pid, o: Origine, candidat: bool) -> bool {
                    let Some(d) = self.depot.as_mut() else {
                        return false;
                    };
                    let Some((fin, lot)) = d.reprendre() else {
                        return false;
                    };
                    let rendre = candidat
                        && fin == FinPrivee::Sortie
                        && lot.titre.pid == pid
                        && self.roles[PIL].0 == pid
                        && lot.identique(o, &self.banque)
                        && lot.etat.get() == Etat::Ferme
                        && lot.accord.take().is_none();
                    hal::log(format_args!(
                        "LOT fin g={} pid={} registre={:x} etat={:?} motif={fin:?} purge={} rendre={rendre}",
                        o.0,
                        pid.number,
                        lot.registre,
                        lot.etat.get(),
                        self.interruption.purge
                    ));
                    if !rendre {
                        d.conserver(lot);
                    }
                    assert!(d.reprendre().is_none());
                    rendre
                }

                pub(super) fn fermer_lot(&self, t: Titulaire, o: Origine) -> Option<()> {
                    let lot = self.courant(t, o)?;
                    (lot.etat.get() == Etat::Arme).then_some(())?;
                    lot.etat.set(Etat::Ferme);
                    Some(())
                }
            }

            // Aucun emprunt ne traverse RECEIVE. Reprendre le titre du pilote
            // même quand le demandeur est la station ou le pair.
            pub(super) fn titre(d: &Domain, o: Origine) -> Option<Titulaire> {
                let b = d.bail.as_ref()?;
                let s = b.suivi.as_ref()?;
                (!b.mort
                    && b.commande_ram == 1024
                    && (b.titulaire, b.cle, b.noeud) == s.roles[PIL]
                    && o == (b.generation, b.cle, b.cadre.alias(), b.intel))
                    .then_some(())?;
                d.titre_prive(b.titulaire, b.cle)
            }

            pub(super) fn verifier_actif(d: &Domain, o: Origine) -> Option<Titulaire> {
                let t = titre(d, o)?;
                let b = d.bail.as_ref()?;
                let s = b.suivi.as_ref()?;
                let lot = s.courant(t, o)?;
                #[cfg(feature = "ethernet-vitesses-ram")]
                lot.vitesse.actif().then_some(())?;
                (lot.etat.get() == Etat::Arme && s.banque.arme && b.phase == Phase::Libre && b.etape == 2)
                    .then_some(t)
            }

            // Appel unique après copie complète sous le verrou du domaine.
            pub(super) fn armer(d: &mut Domain, o: Origine) -> Option<()> {
                let t = titre(d, o)?;
                let livraison = d.bail.as_ref()?.suivi.as_ref()?.interruption;
                (livraison.bits(d, t.pid).ok()? == 0).then_some(())?;
                let b = d.bail.as_mut()?;
                let s = b.suivi.as_mut()?;
                let lot = s.courant(t, o)?;
                (b.phase == Phase::Incertain
                    && b.etape == if cfg!(feature = "ethernet-vitesses-ram") { 3 } else { 1 }
                    && lot.etat.get() == Etat::Programme
                    && !s.banque.arme
                    && s.banque.propre(o)
                    && s.interruption.vide())
                .then_some(())?;
                s.banque.routes(o)?;
                #[cfg(feature = "ethernet-vitesses-ram")]
                lot.vitesse.pret().then_some(())?;
                let Accord(titre, origine, registre) = lot.accord.take()?;
                (titre == t && origine == o && registre == lot.registre).then_some(())?;
                lot.etat.set(Etat::Arme);
                s.banque.arme = true;
                b.etape = 2;
                b.phase = Phase::Libre;
                Some(())
            }
        }

        pub(super) struct Suivi {
            pub(super) interruption: Livraison,
            #[cfg(feature = "ethernet-net4-ram")]
            pub(super) attente: Option<Point>,
            #[cfg(feature = "ethernet-net4-ram")]
            pub(super) depot: Option<Depot<actif::Lot>>,
            banque: Banque,
            files: Journal<Origine>,
            pub(super) roles: [(Pid, u64, Reference); 3],
            etat: Etape,
            serie: u64,
            rx: u64,
            tx_len: usize,
            rx_len: usize,
            fragment: Option<(u8, usize, usize)>,
            lien: bool,
            coupe: bool,
            bloque: bool,
            reprise: bool,
            tx: bool,
            pret: bool,
            empreinte: u64,
            refus: bool,
            pub(super) copie: alloc::vec::Vec<u8>,
        }
        impl Suivi {
            pub(super) fn neuf(
                roles: [(Pid, u64, Reference); 3],
                origine: Origine,
                interruption: Livraison,
                pages: Pages,
            ) -> Self {
                Self {
                    interruption,
                    #[cfg(feature = "ethernet-net4-ram")]
                    depot: None,
                    banque: Banque::neuve(origine, pages),
                    files: Journal::neuf(origine),
                    roles,
                    #[cfg(feature = "ethernet-net4-ram")]
                    attente: None,
                    etat: Libre,
                    serie: 1,
                    rx: 0,
                    tx_len: 0,
                    rx_len: 0,
                    fragment: None,
                    lien: true,
                    coupe: false,
                    bloque: false,
                    reprise: false,
                    tx: false,
                    pret: false,
                    empreinte: 0xcbf29ce484222325,
                    refus: false,
                    copie: alloc::vec::Vec::new(),
                }
            }
            pub(super) fn compte(&self) -> (u64, u64, u64, bool, bool) {
                (self.serie - 1, self.rx, self.empreinte, self.tx, self.pret)
            }
            #[cfg(feature = "ethernet-net4-ram")]
            fn point(&self) -> Point {
                (
                    self.etat,
                    self.files.comptes(),
                    self.compte(),
                    self.tx_len,
                    self.rx_len,
                    self.fragment,
                    self.lien,
                )
            }
            // Comparer au prochain appel, avant toute nouvelle transition.
            // La copie appartient au diagnostic, hors des données transférables.
            #[cfg(feature = "ethernet-net4-ram")]
            pub(super) fn observer(
                &mut self,
                g: u64,
                role: usize,
                w: &[u8; 128],
                page: &[u8; 4096],
            ) {
                if let Some(avant) = self.attente.take() {
                    assert_eq!(avant, self.point());
                    assert_eq!(self.copie.as_slice(), &page[..]);
                    self.copie.clear();
                }
                let origine = u64::from_le_bytes(w[8..16].try_into().unwrap());
                if role == PAIR && origine != g && matches!(w[0], 23 | 27) {
                    assert!(self.copie.is_empty());
                    self.copie.extend_from_slice(page);
                    self.attente = Some(self.point());
                    let serie = u64::from_le_bytes(w[16..24].try_into().unwrap());
                    hal::log(format_args!(
                        "NET4 ancien g={g} origine={origine} op={} serie={serie} tx={} rx={}",
                        w[0], self.tx as u8, self.pret as u8
                    ));
                }
            }
            pub(super) fn verifier_files(&self, b: &Bail, incident: bool) -> Bilan {
                let k = (b.generation, b.cle, b.cadre.alias(), b.intel);
                let (t, r, _, tx, rx) = self.compte();
                let v = self.files.comptes();
                assert_eq!((tx, rx), (incident, incident));
                assert_eq!(
                    (v.tx.termines, v.tx.soldes, v.rx.termines, v.rx.soldes),
                    (t, t, r, r)
                );
                assert_eq!(
                    (v.tx.depots, v.rx.depots),
                    (
                        t.checked_add(u64::from(tx)).unwrap(),
                        r.checked_add(u64::from(rx)).unwrap()
                    )
                );
                if incident {
                    assert!(self.files.rapprocher(&k, t, r, r).is_none());
                } else {
                    assert_eq!(
                        self.files.rapprocher(&k, t, r, r).and_then(|b| b.pour(&k)),
                        Some(v)
                    );
                }
                v
            }
            pub(super) fn sceller(b: &mut Bail) -> bool {
                let suivi = b.suivi.as_mut().unwrap();
                let v = &suivi.banque;
                let o = (b.generation, b.cle, b.cadre.alias(), b.intel);
                assert!(b.mort && b.commande_ram == 1024 && v.origine == o);
                let (t, r, _, tx, rx) = suivi.compte();
                let libre = suivi.interruption.purge
                    && suivi.interruption.vide()
                    && b.phase == Phase::Ferme
                    && v.vide(o)
                    && suivi.etat == Clos
                    && !tx
                    && !rx
                    && suivi.fragment.is_none()
                    && suivi
                        .files
                        .rapprocher(&o, t, r, r)
                        .and_then(|b| b.pour(&o))
                        .is_some();
                #[cfg(feature = "ethernet-net4-ram")]
                let libre = suivi.terminer_lot(b.titulaire, o, libre);
                #[cfg(feature = "ethernet-net4-ram")]
                let v = &suivi.banque;
                assert_eq!(v.engages[0].is_some(), tx);
                assert_eq!(v.engages[1].is_some(), rx);
                assert!(v.engages[2].is_none());
                assert_eq!(
                    v.passages,
                    [
                        t + u64::from(tx),
                        r + u64::from(rx),
                        if b.intel { 0 } else { r }
                    ]
                );
                hal::log(format_args!(
                    "ANX fin g={} etait_arme={} tx={t} rx={r} dettes={},{} retours={} cause={} masque=1 rendre={libre}",
                    b.generation,
                    v.arme,
                    tx as u8,
                    rx as u8,
                    v.passages[2],
                    v.cause.get()
                ));
                // Les trois espaces sont sortis et les capacités ont été retirées.
                // Ce modèle série n'a aucun autre agent. Ne retirer ses traductions
                // que sur solde certain. Les conserver dans le bail scellé sinon.
                let v = &mut suivi.banque;
                v.arme = false;
                v.garde.set(false);
                if libre {
                    v.cartes = [None; 3];
                    for c in &mut v.pages {
                        c.traduction = None
                    }
                }
                assert!(v.routes(o).is_none());
                let n = v.cartes.iter().flatten().count();
                assert_eq!(
                    n,
                    if libre {
                        0
                    } else if b.intel {
                        2
                    } else {
                        3
                    }
                );
                hal::log(format_args!(
                    "ANX scelle g={} actif=0 cartes={n}",
                    b.generation
                ));
                hal::log(format_args!(
                    "PAG solde g={} cadres={} traductions={} rendre={libre}",
                    o.0,
                    v.pages.len(),
                    v.pages.iter().filter(|c| c.traduction.is_some()).count()
                ));
                libre
            }
            pub(super) fn restituer(&mut self, m: &mut crate::memory::Memory) {
                let v = &mut self.banque;
                assert!(
                    !v.arme
                        && !v.garde.get()
                        && v.cartes == [None; 3]
                        && v.pages.iter().all(|c| c.traduction.is_none() && c.vierge())
                );
                let n = v.pages.len();
                let avant = m.free_pages();
                for mut c in v.pages.drain(..) {
                    c.ecrire().fill(0);
                    m.release_kernel_frame(c.cadre)
                }
                assert_eq!(avant + n as u64, m.free_pages());
                if v.origine.0 >= 10 {
                    hal::log(format_args!("PAG rendu g={} n={n}", v.origine.0));
                }
            }
            pub(super) fn hors_espace(
                &self,
                m: &crate::memory::Memory,
                e: &crate::memory::user::UserSpace,
            ) -> bool {
                !self.banque.arme
                    && !self.banque.garde.get()
                    && e.sans_lot(m, cadres(&self.banque.pages))
            }
            pub(super) fn distinct(&self, p: &Pages, c: &KernelFrame) {
                let v = &self.banque;
                assert!(distinct(&v.pages, c));
                for q in &v.pages {
                    assert!(distinct(p, &q.cadre))
                }
            }
            // Injections du banc sous le même verrou, sans modifier la réservation propriétaire.
            pub(super) fn perturber(&mut self, g: u64) {
                let v = &mut self.banque;
                assert_eq!(v.origine.0, g);
                let j = nombre(v.origine.3) - 1;
                if cfg!(feature = "ethernet-net4-ram") {
                    assert!(self.tx && self.pret && v.arme);
                    let r = self.rx + 1;
                    let (i, _) = v.pret(v.origine, false, r).unwrap();
                    if g == 16 {
                        v.pages[i].traduction = None
                    } else {
                        v.pages[i].traduction.as_mut().unwrap().1 = v.origine.2
                    }
                    assert!(v.consulter(v.origine, 26, r).is_none());
                    assert!(!v.garde.get());
                    hal::log(format_args!("PAG perte g={g} index={i} rx={r} refuse"));
                } else {
                    assert!(self.etat == Clos && v.vide(v.origine));
                    // Une case jamais touchée change entre fermeture et scellement.
                    v.pages[1].ecrire()[200 * largeur(v.origine.3, 1).unwrap()] = 1;
                    assert!(!v.vide(v.origine));
                    hal::log(format_args!(
                        "PAG alteration g={g} rx=200 derniere_page={j}"
                    ));
                }
            }
            #[cfg(feature = "ethernet-net4-ram")]
            pub(super) fn injecter(&mut self, faute: u64, voisin: usize) {
                assert!((1..=14).contains(&faute) && self.banque.faute == 0);
                self.banque.faute = faute;
                let v = &mut self.banque;
                let n = v.pages.len();
                match faute {
                    9 => v.pages[n - 64].traduction = None,
                    10 => v.pages[n - 1].traduction = None,
                    11 => v.pages[n - 1].traduction.as_mut().unwrap().2 = 1,
                    14 => {
                        assert!(
                            voisin != v.origine.2
                                && !v.pages.iter().any(|c| c.cadre.alias() == voisin)
                        );
                        v.pages[n - 1].traduction.as_mut().unwrap().1 = voisin;
                        hal::log(format_args!(
                            "PAG chevauchement g={} cible={voisin:x}",
                            v.origine.0
                        ));
                    }
                    _ => (),
                }
            }
            // Le reçu RAM reste dans le bail, y compris dans echecs[].
            // Le fournisseur natif n'accepte jamais cet objet.
            #[cfg(feature = "ethernet-net4-ram")]
            pub(super) fn solder_prive(b: &mut Bail, motif: FinPrivee) -> bool {
                let s = b.suivi.as_mut().unwrap();
                let d = s.depot.as_mut().unwrap();
                let (fin, lot) = d.reprendre().unwrap();
                let o = (b.generation, b.cle, b.cadre.alias(), b.intel);
                assert_eq!(fin, motif);
                assert!(d.reprendre().is_none());
                let v = &mut s.banque;
                let certain = b.mort && b.etape == 1 && b.commande_ram == 1024
                    && b.en_vol == 0 && b.prets == [None; 2]
                    && lot.prive(o, v) && b.generation < 10
                    && s.interruption.purge && s.interruption.vide()
                    && s.fragment.is_none() && !s.tx && !s.pret
                    && !v.arme && v.e.get() == 0 && v.mots.borrow().iter().all(Option::is_none)
                    && v.charge.get().is_none() && v.tient(o).is_some()
                    && v.propre(o) && v.engages == [None; 3] && v.offres == [None; 2];
                if !certain {
                    d.conserver(lot);
                    assert!(d.reprendre().is_none());
                    return false;
                }
                v.garde.set(false);
                v.cartes = [None; 3];
                for c in &mut v.pages { c.traduction = None; }
                s.depot = None;
                true
            }
            pub(super) fn taille(&self) -> usize {
                self.tx_len
            }
            pub(super) fn fin(&self, incident: bool, court: bool) -> bool {
                let pause = !court && !cfg!(feature = "ethernet-vitesses-ram");
                (self.coupe, self.bloque, self.reprise) == (pause, pause, pause)
                    && self.refus
                    && self.fragment.is_none()
                    && if incident {
                        self.etat == Lu && self.tx && self.pret
                    } else {
                        self.etat == Clos && !self.tx && !self.pret
                    }
            }
            fn noter(&mut self, sens: u8, octets: &[u8]) {
                for x in [sens]
                    .into_iter()
                    .chain((octets.len() as u16).to_le_bytes())
                    .chain(octets.iter().copied())
                {
                    self.empreinte = (self.empreinte ^ u64::from(x)).wrapping_mul(0x100000001b3);
                }
            }
            fn descripteur(&self, intel: bool, op: u8, n: usize) -> [u8; 16] {
                let mut d = [0; 16];
                let i = (self.serie - 1) % 256;
                let j = self.rx % 256;
                match op {
                    21 | 22 | 23 | 24 => {
                        let a = (0x100000u64 + i * 2048).to_le_bytes();
                        let len = (self.tx_len as u16).to_le_bytes();
                        if intel {
                            d[..8].copy_from_slice(&a);
                            d[8..10].copy_from_slice(&len);
                            d[11] = 11;
                            d[12] = u8::from(op >= 23);
                        } else if op >= 23 {
                            d[0] = (i as u8).wrapping_add(1)
                        } else {
                            d[..2].copy_from_slice(&len);
                            d[7] = 128;
                            d[8..].copy_from_slice(&a)
                        }
                    }
                    25 | 26 => d[..8].copy_from_slice(&(0x200000u64 + j * 2048).to_le_bytes()),
                    27 | 28 => {
                        if intel {
                            d[8] = 3;
                            d[12..14].copy_from_slice(&(n as u16).to_le_bytes())
                        } else {
                            d[2..4].copy_from_slice(&((j as u16) * 16 + 1).to_le_bytes());
                            d[12..14].copy_from_slice(&(n as u16 + 4).to_le_bytes());
                            d[15] = 128
                        }
                    }
                    _ => {}
                }
                d
            }
            // Un seul échange en vol. Le pair seul livre les complétions.
            // Le crédit TX et le prêt RX restent dus jusqu'à la confirmation
            // du pilote après décodage. La station confirme ensuite les octets RX.
            fn traiter(
                &mut self,
                origine: Origine,
                role: usize,
                w: &mut [u8; 128],
                page: &mut [u8; 4096],
            ) -> Res<()> {
                if !self.banque.arme || self.banque.routes(origine).is_none() {
                    return Err(REVOKED);
                }
                let op = w[0];
                let n = u16::from_le_bytes([w[24], w[25]]) as usize;
                let i = u16::from_le_bytes([w[26], w[27]]) as usize;
                if w[1..8] != [0; 7]
                    || w[16..24] != self.serie.to_le_bytes()
                    || w[28..32] != [0; 4]
                    || n > 1514
                    || (n != 0 && n < 60)
                    || i > n
                    || (i == n && i != 0)
                    || self.fragment.map_or(i != 0, |f| f != (op, n, i))
                {
                    return Err(REFUSED);
                }
                let lire = matches!(op, 22 | 24 | 26 | 28);
                let donnees = matches!(op, 20 | 21 | 22 | 27 | 28 | 29);
                let fin = if donnees { (i + 80).min(n) } else { i };
                let taille = fin - i;
                if (!donnees && i != 0)
                    || w[48 + taille..].iter().any(|&v| v != 0)
                    || (lire && w[32..].iter().any(|&v| v != 0))
                {
                    return Err(REFUSED);
                }
                let attendu = self.descripteur(origine.3, op, n);
                let fin_tx = self.descripteur(origine.3, 24, self.rx_len);
                let fin_rx = self.descripteur(origine.3, 28, self.rx_len);
                // Toutes les lectures, y compris les fragments, proviennent de la
                // case du bail. La forme attendue reste un contrôle indépendant.
                let d = if lire {
                    let rang = if op <= 24 {
                        self.serie
                    } else {
                        self.rx.checked_add(1).ok_or(REFUSED)?
                    };
                    self.banque
                        .consulter(origine, op, rang)
                        .filter(|x| *x == attendu)
                        .ok_or(REFUSED)?
                } else {
                    attendu
                };
                if !lire && w[32..48] != d {
                    return Err(REFUSED);
                }
                let complet = !donnees || fin == n;
                let buf = &mut w[48..48 + taille];
                // Le pair présente les fins, puis le pilote confirme le décodage.
                // La série IPC est le rang TX. RX ne progresse que si une
                // réponse existe. Aucun crédit sur une lecture fragmentaire.
                let mut noter = |sens, action, n: u64| {
                    let i = (n.checked_sub(1).ok_or(REFUSED)? % 256) as u8;
                    self.files
                        .noter(&origine, sens, action, n, i)
                        .ok_or(REFUSED)
                };
                match (role, op, self.etat) {
                    (ST, 20, Libre) if n > 0 && self.lien && !self.tx && !self.pret => {
                        page[i..fin].copy_from_slice(buf);
                        if complet {
                            self.tx_len = n;
                            self.rx_len = 0;
                            self.etat = Propose
                        }
                    }
                    // Une perte avec les deux dettes ouvertes scelle ce bail.
                    // Aucun retour tardif ne peut servir de preuve de drainage.
                    #[cfg(feature = "ethernet-net4-ram")]
                    (PAIR, 35, Lu) if n == 0 && self.lien && self.tx && self.pret => {
                        self.lien = false;
                        self.copie.extend_from_slice(page);
                    }
                    #[cfg(not(feature = "ethernet-vitesses-ram"))]
                    (PAIR, 30, Propose) if n == 0 && self.lien && !self.coupe => {
                        self.lien = false;
                        self.coupe = true;
                    }
                    #[cfg(not(feature = "ethernet-vitesses-ram"))]
                    (PAIR, 31, Propose) if n == 0 && !self.lien && self.bloque => {
                        self.lien = true;
                        self.reprise = true;
                    }
                    (PIL, 21, Propose) if n == self.tx_len && page[i..fin] == *buf => {
                        if !self.lien {
                            self.bloque = true;
                            return Err(REFUSED);
                        }
                        if complet {
                            let (j, k) = self
                                .banque
                                .tampon(origine, true, self.serie, &d)
                                .ok_or(REVOKED)?;
                            let cible = &mut self.banque.pages[j].ecrire()[k..k + 2048];
                            if cible.iter().any(|x| *x != 0) {
                                return Err(REVOKED);
                            }
                            cible[..n].copy_from_slice(&page[..n]);
                            noter(Tx, Deposer, self.serie)?;
                            self.tx = true;
                            self.etat = Emis
                        }
                    }
                    (PAIR, 22, Emis) if n == self.tx_len => {
                        let (j, k) = self.banque.pret(origine, true, self.serie).ok_or(REVOKED)?;
                        buf.copy_from_slice(&self.banque.pages[j].lire()[k + i..k + fin]);
                        if *buf != page[i..fin] {
                            return Err(REVOKED);
                        }
                        if complet {
                            self.etat = Lu
                        }
                    }
                    (PAIR, 23, Lu) if !self.pret => {
                        noter(Tx, Completer, self.serie)?;
                        self.rx_len = n;
                        self.etat = Consomme
                    }
                    (PIL, 24, Consomme) if n == self.rx_len => self.etat = Retour,
                    (PIL, 32, Retour) if n == 0 && self.tx => {
                        self.banque
                            .solder(true, self.serie, fin_tx, || noter(Tx, Solder, self.serie))?;
                        self.tx = false;
                        self.etat = if self.rx_len == 0 { Livre } else { Pret }
                    }
                    (PIL, 25, Pret | Lu) if n == 0 && !self.pret => {
                        let r = self.rx.checked_add(1).ok_or(REFUSED)?;
                        let (j, k) = self.banque.tampon(origine, false, r, &d).ok_or(REVOKED)?;
                        if self.banque.pages[j].lire()[k..k + 2048]
                            .iter()
                            .any(|x| *x != 0)
                        {
                            return Err(REVOKED);
                        }
                        noter(Rx, Deposer, r)?;
                        self.pret = true;
                    }
                    (PAIR, 26, Pret) if n == 0 && self.pret => self.etat = Rempli,
                    (PAIR, 27, Rempli) if n == self.rx_len && self.pret => {
                        if complet {
                            noter(Rx, Completer, self.rx.checked_add(1).ok_or(REFUSED)?)?;
                        }
                        let (j, k) = self
                            .banque
                            .pret(origine, false, self.rx.checked_add(1).ok_or(REVOKED)?)
                            .ok_or(REVOKED)?;
                        self.banque.pages[j].ecrire()[k + i..k + fin].copy_from_slice(buf);
                        page[2048 + i..2048 + fin].copy_from_slice(buf);
                        if complet {
                            self.etat = Livre
                        }
                    }
                    (PIL, 28, Livre) if n == self.rx_len && self.pret => {
                        let (j, k) = self
                            .banque
                            .pret(origine, false, self.rx.checked_add(1).ok_or(REVOKED)?)
                            .ok_or(REVOKED)?;
                        buf.copy_from_slice(&self.banque.pages[j].lire()[k + i..k + fin]);
                        if *buf != page[2048 + i..2048 + fin] {
                            return Err(REVOKED);
                        }
                        if complet {
                            self.etat = RetourRx
                        }
                    }
                    (PIL, 33, RetourRx) if n == 0 && self.pret => {
                        let rang = self.rx.checked_add(1).ok_or(REFUSED)?;
                        self.banque
                            .solder(false, rang, fin_rx, || noter(Rx, Solder, rang))?;
                        self.pret = false;
                        self.etat = Livre
                    }
                    (ST, 29, Livre)
                        if !self.tx
                            && !self.pret
                            && n == self.rx_len
                            && page[2048 + i..2048 + fin] == *buf =>
                    {
                        if complet {
                            self.noter(0, &page[..self.tx_len]);
                            if n > 0 {
                                self.noter(1, &page[2048..2048 + n]);
                                self.rx = self.rx.checked_add(1).ok_or(REFUSED)?
                            }
                            self.serie = self.serie.checked_add(1).ok_or(REFUSED)?;
                            page.fill(0);
                            self.etat = Libre;
                        }
                    }
                    (PIL, 34, Libre)
                        if n == 0 && !self.tx && !self.pret && self.banque.vide(origine) =>
                    {
                        self.files
                            .rapprocher(&origine, self.serie - 1, self.rx, self.rx)
                            .ok_or(REFUSED)?;
                        self.etat = Clos
                    }
                    _ => return Err(REFUSED),
                }
                if complet && (21..=28).contains(&op) {
                    let rang = if op <= 24 {
                        self.serie
                    } else {
                        self.rx.checked_add(1).ok_or(REFUSED)?
                    };
                    if self.banque.mouvement(origine, op, rang, d).is_err() {
                        self.banque.garde.set(false);
                        return Err(REVOKED);
                    }
                }
                if op == 21 {
                    page[1600..1616].copy_from_slice(&d)
                }
                if op == 25 {
                    page[1616..1632].copy_from_slice(&d)
                }
                if lire {
                    w[32..48].copy_from_slice(&d)
                }
                self.fragment = if complet { None } else { Some((op, n, fin)) };
                Ok(())
            }
        }
        // Même garde Core que les autres opérations PORTAL. Aucun emprunt
        // ne survit à cet appel. Le traitement en vol doit se solder d'abord.
        #[cfg(feature = "ethernet-renegociation-ram")]
        fn changer(s: &Core, p: Pid, key: u64, addr: u64, w: &mut [u8; 128], cfg: u64) -> Res<u64> {
            let b = s.ipc.bail.as_ref().ok_or(REVOKED)?;
            let g = b.generation;
            let port = if b.intel { 1 } else { 2 };
            let pid = p.number;
            let op = w[0];
            if !matches!(g, 10 | 11) || b.titulaire != p || b.cle != key
                || b.phase != Phase::Libre || b.etape != 2 || w[1] != port
                || w[2..8] != [0; 6] || w[25..32] != [0; 7] || w[40..] != [0; 88] {
                return Err(REFUSED);
            }
            let o = (g, key, b.cadre.alias(), b.intel);
            let u = b.suivi.as_ref().ok_or(REVOKED)?;
            let lot = || u.courant(actif::titre(&s.ipc, o)?, o).filter(|l| l.etape_vitesse(true));
            let d = &lot().ok_or(REVOKED)?.vitesse;
            let (tx, rx, _, envoi, pret) = u.compte();
            if envoi || pret {
                if op == 6 && d.actif() && d.generation().checked_add(1) == Some(cfg) {
                    let sens = if envoi { "tx" } else { "rx" };
                    hal::log(format_args!(
                        "REN occupe g={g} pid={pid} port={port} cfg={} sens={sens} refuse",
                        d.generation()
                    ));
                }
                return Err(REFUSED);
            }
            let disponible = || {
                u.lien && !u.coupe && !u.bloque && u.etat == Libre && u.fragment.is_none()
                    && u.attente.is_none() && u.interruption.vide()
                    && u.interruption.bits(&s.ipc, p) == Ok(0) && !u.interruption.attend(&s.ipc, p)
                    && u.files.rapprocher(&o, tx, rx, rx).and_then(|b| b.pour(&o)) == Some(u.files.comptes())
                    && u.banque.vide(o)
            };
            if !disponible() {
                return Err(REFUSED);
            }
            let mut lecture = None;
            match op {
                6 => {
                    let (pair, observe) = d.suspendre(cfg, w).ok_or(REFUSED)?;
                    hal::log(format_args!(
                        "REN suspension g={g} pid={pid} port={port} cfg={cfg} pair={pair} tx={tx} rx={rx} observe={observe}"
                    ));
                }
                7 if !d.initial() && cfg == d.generation() => d.proposer(w).ok_or(REFUSED)?,
                8 => d.accord(cfg, w).ok_or(REFUSED)?,
                9 => lecture = Some(d.applicable(cfg, w).ok_or(REFUSED)?),
                _ => return Err(REFUSED),
            }
            let e = s.processes.get(p).space.as_ref().ok_or(REVOKED)?;
            if !heap::with_pages(|m| Ok(e.copy_to_user(m, addr, w))).unwrap() {
                return Err(BAD_ADDRESS);
            }
            if let Some(relu) = lecture {
                // Seule la confirmation de cette génération rouvre les dépôts.
                // L'accord initial consommé par armer() n'est jamais recréé.
                let d = &lot().ok_or(REVOKED)?.vitesse;
                if !disponible() || d.applicable(cfg, w) != Some(relu) {
                    return Err(REVOKED);
                }
                // Le superviseur tente de réannoncer la cause TX déjà soldée.
                // Pas de génération inventée dans une IRQ. Avant reprise, le
                // droit est suspendu. Après, aucune case ne permet cet avis.
                let verifier_avis = || Livraison::verifier(
                    &s.ipc, o, true, Livraison::source(b.intel, true)
                );
                if !matches!(verifier_avis(), Err(REVOKED)) {
                    return Err(REVOKED);
                }
                let (mbits, duplex) = d.pilote(w).ok_or(REVOKED)?;
                if !matches!(verifier_avis(), Err(REFUSED)) || !disponible() {
                    return Err(REVOKED);
                }
                let [ancien, discordant, double] = d.rejets().map(u8::from);
                hal::log(format_args!(
                    "REN reprise g={g} pid={pid} port={port} cfg={cfg} mbits={mbits} duplex={} relu={relu} ancien={ancien} discordant={discordant} double={double} tardif=1", u8::from(duplex)
                ));
            }
            Ok(128)
        }
        pub(super) fn appel(s: &mut Core, p: Pid, key: u64, addr: u64, size: u64) -> Res<u64> {
            let b = s.ipc.bail.as_ref().ok_or(DENIED)?;
            let suivi = b.suivi.as_ref().ok_or(DENIED)?;
            let role = suivi
                .roles
                .iter()
                .position(|&(id, k, _)| id == p && k == key)
                .ok_or(DENIED)?;
            if b.mort || matches!(b.phase, Phase::Ferme | Phase::Incertain) {
                if cfg!(feature = "ethernet-net4-ram") && role == PIL && b.generation >= 20 {
                    hal::log(format_args!("ANX revoque g={}", b.generation));
                }
                return Err(REVOKED);
            }
            let noeud = s.ipc.lookup(p, key, SEND)?;
            if noeud.id != suivi.roles[role].2 || noeud.rights != SEND {
                return Err(DENIED);
            }
            #[cfg(feature = "ethernet-net4-ram")]
            let titre = s.ipc.titre_prive(p, key).ok_or(DENIED);
            let e = s.processes.get(p).space.as_ref().ok_or(REVOKED)?;
            let b = s.ipc.bail.as_mut().unwrap();
            let mut w = [0; 128];
            if size != 128 || addr % 8 != 0 {
                return Err(BAD_ARGUMENT);
            }
            if !heap::with_pages(|m| {
                Ok(e.writable(m, addr, 128) && e.copy_from_user(m, addr, &mut w))
            })
            .unwrap()
            {
                return Err(BAD_ADDRESS);
            }
            let g = b.generation;
            #[cfg(feature = "ethernet-net4-ram")]
            b.suivi.as_mut().unwrap().observer(g, role, &w, unsafe {
                &*(b.cadre.alias() as *const [u8; 4096])
            });
            #[cfg(feature = "ethernet-net4-ram")]
            if g < 10 && w[0] == 5 {
                // Inhibition de laboratoire au dernier point avant tout dépôt.
                // L'appelant provient du thread courant, jamais du plan reçu.
                let o = (g, key, b.cadre.alias(), b.intel);
                let s = b.suivi.as_ref().unwrap();
                let qualifie = s.courant(titre?, o).is_some_and(|lot| lot.prive(o, &s.banque));
                let origine = u64::from_le_bytes(w[8..16].try_into().unwrap());
                if !qualifie || origine != g {
                    hal::log(format_args!("TIT refus g={g} pid={} origine={origine}", p.number));
                    return Err(REFUSED);
                }
                assert!(role == PIL && b.titulaire == p && b.etape == 1);
                assert!(b.suivi.as_ref().unwrap().banque.propre(o));
                b.phase = Phase::Incertain;
                hal::log(format_args!("TIT portal g={g} pid={} inhibe=1 depots=0", p.number));
                return Err(REFUSED);
            }
            if w[8..16] != g.to_le_bytes() {
                #[cfg(feature = "ethernet-vitesses-ram")]
                if role == PIL && w[0] == 6 && b.etape == 3 && w[8..16] == (g - 1).to_le_bytes() {
                    let o = (g, key, b.cadre.alias(), b.intel);
                    b.suivi.as_ref().unwrap().courant(titre?, o).ok_or(REVOKED)?.vitesse.ancien();
                    return Err(REFUSED);
                }
                if role == PIL && w[0] == 5 {
                    let v = &b.suivi.as_ref().unwrap().banque;
                    let ancienne = u64::from_le_bytes(w[8..16].try_into().unwrap());
                    hal::log(format_args!(
                        "ANX ancien g={g} origine={ancienne} depots={} refuse",
                        v.e.get()
                    ));
                    return Err(REFUSED);
                }
                if role == PIL && w[8..16] == (g - 1).to_le_bytes() {
                    b.suivi.as_mut().unwrap().refus = true
                }
                return Err(REFUSED);
            }
            if b.commande_ram & (1 << 10) == 0 {
                return Err(REFUSED);
            }
            #[cfg(feature = "ethernet-vitesses-ram")]
            if (6..=9).contains(&w[0]) {
                // Appels synchrones sous la même garde Core que les autres
                // fragments NET4. Le SEND et son propriétaire ont été relus.
                let o = (g, key, b.cadre.alias(), b.intel);
                let u = b.suivi.as_ref().unwrap();
                let l = u.courant(titre?, o).ok_or(REVOKED)?;
                #[cfg(feature = "ethernet-renegociation-ram")]
                {
                    let cfg = u64::from_le_bytes(w[32..40].try_into().unwrap());
                    if cfg != 0 {
                        if role != PIL {
                            return Err(REFUSED);
                        }
                        let r = changer(s, p, key, addr, &mut w, cfg);
                        if matches!(r, Err(BAD_ADDRESS) | Err(REVOKED)) {
                            let b = s.ipc.bail.as_mut().unwrap();
                            b.phase = Phase::Incertain;
                            b.suivi.as_ref().unwrap().banque.garde.set(false);
                        }
                        return r;
                    }
                    // Ne jamais accepter la forme initiale au milieu d'une transition.
                    if !l.vitesse.initial() {
                        return Err(REFUSED);
                    }
                }
                let op = w[0];
                let port = if b.intel { 1 } else { 2 };
                if role != PIL || b.titulaire != p || b.cle != key || b.noeud != noeud.id
                    || b.phase != Phase::Libre || !(10..=19).contains(&g)
                    || b.etape != (if op == 9 { 2 } else { 3 })
                    || !l.etape_vitesse(op == 9) || u.banque.arme != (op == 9)
                    || !u.banque.propre(o) || u.banque.routes(o).is_none()
                    || w[1] != port || w[2..8] != [0; 6] || w[25..] != [0; 103] {
                    return Err(REFUSED);
                }
                let pid = p.number;
                let d = &l.vitesse;
                let mut reglage = None;
                match op {
                    6 => {
                        let (capacites, support, pair, observe, duplex) =
                            d.offre(g, &mut w).ok_or(REFUSED)?;
                        hal::log(format_args!(
                            "VIT offre g={g} pid={pid} port={port} capacites={capacites} support={support} pair={pair} observe={observe} duplex={}",
                            u8::from(duplex)
                        ));
                    }
                    7 => d.proposer(&mut w).ok_or(REFUSED)?,
                    8 => {
                        reglage = Some(d.confirmer(&w).ok_or(REFUSED)?);
                        // Une copie échouée ferme la voie avant la consommation.
                        b.phase = Phase::Incertain;
                    }
                    9 => {
                        let (mbits, duplex) = d.pilote(&w).ok_or(REFUSED)?;
                        hal::log(format_args!(
                            "VIT pilote g={g} pid={pid} mbits={mbits} duplex={}", u8::from(duplex)
                        ));
                    }
                    _ => return Err(REFUSED),
                }
                if !heap::with_pages(|m| Ok(e.copy_to_user(m, addr, &w))).unwrap() {
                    b.phase = Phase::Incertain;
                    u.banque.garde.set(false);
                    return Err(BAD_ADDRESS);
                }
                if let Some((mbits, duplex, relu)) = reglage {
                    let [ancien, discordant, sans_commun, relecture] = d.refus().map(u8::from);
                    hal::log(format_args!(
                        "VIT refus g={g} pid={pid} ancien={ancien} discordant={discordant} sans_commun={sans_commun} relecture={relecture} arme={}",
                        u8::from(u.banque.arme)
                    ));
                    hal::log(format_args!(
                        "VIT regle g={g} pid={pid} mbits={mbits} duplex={} relu={relu} copie=128",
                        u8::from(duplex)
                    ));
                    // Relire le titre, le dépôt et la configuration après copie.
                    actif::armer(&mut s.ipc, o).ok_or(REVOKED)?;
                    assert!(actif::armer(&mut s.ipc, o).is_none());
                    hal::log(format_args!("LOT arme g={g} pid={pid} seconde=refusee"));
                    hal::log(format_args!(
                        "VIT actif g={g} pid={pid} port={port} mbits={mbits} duplex={} seconde=refusee",
                        u8::from(duplex)
                    ));
                    hal::log(format_args!("ANX actif g={g} pid={pid} copie=128"));
                }
                return Ok(128);
            }
            if w[0] == 5 {
                if role != PIL {
                    hal::log(format_args!("ANX tiers g={g} pid={} refuse", p.number));
                    return Err(REFUSED);
                }
                if b.etape != 1 || b.titulaire != p || b.cle != key || b.noeud != noeud.id {
                    return Err(REFUSED);
                }
                // Fermer avant toute tentative. Seule la copie complète du résultat
                // sous le même verrou permet d'armer et de poursuivre cet appel.
                b.phase = Phase::Incertain;
                let o = (g, key, b.cadre.alias(), b.intel);
                #[cfg(feature = "ethernet-net4-ram")]
                let lot = b.suivi.as_ref().unwrap().courant(titre?, o).ok_or(REVOKED)?;
                #[cfg(feature = "ethernet-net4-ram")]
                let v = &b.suivi.as_ref().unwrap().banque;
                #[cfg(not(feature = "ethernet-net4-ram"))]
                let v = &mut b.suivi.as_mut().unwrap().banque;
                if w[1..8] != [0; 7] || w[96..] != [0; 32] || v.e.get() != 0 || v.arme {
                    return Err(REFUSED);
                }
                let mut plan = [(0, 0, 0); 10];
                for (m, x) in plan.iter_mut().zip(w[16..96].chunks_exact(8)) {
                    if x[3] != 0 {
                        return Err(REFUSED);
                    }
                    *m = (
                        u16::from_le_bytes([x[0], x[1]]),
                        x[2],
                        u32::from_le_bytes(x[4..8].try_into().unwrap()),
                    );
                }
                let mac = if b.intel { Mac::Tgp } else { Mac::Alx };
                hal::log(format_args!(
                    "ANX plan g={g} pid={} intel={} faute={} dernier={:04x}/{:x} masque=1",
                    p.number, b.intel as u8, v.faute, plan[9].0, plan[9].2
                ));
                // Les observations du modèle restent privées. Le dernier mot
                // invalide arrive déjà sur PORTAL dans le cas 2.
                if v.faute == 1 {
                    v.garde.set(false)
                }
                let masque = b.commande_ram;
                let mut ancienne = o;
                ancienne.0 -= 1;
                assert!(v.plage(ancienne, 3, 0x100000, 2048, 2048, 1).is_none());
                let complet = v.propre(o);
                // Le dernier octet de la RFD est accessible, le suivant
                // est du remplissage réservé et ne doit jamais être offert.
                if complet && !o.3 {
                    assert_eq!(v.plage(o, 1, 0x27f8, 8, 8, 1), Some((1, 2040)));
                    assert!(v.plage(o, 1, 0x2800, 8, 8, 1).is_none());
                    assert!(v.plage(o, 1, 0x27f8, 16, 8, 1).is_none());
                }
                hal::log(format_args!(
                    "PAG controle g={g} complet={complet} ancienne=refusee"
                ));
                #[cfg(feature = "ethernet-net4-ram")]
                let complet = complet && lot.publier(o, v).is_some();
                #[cfg(feature = "ethernet-net4-ram")]
                if complet {
                    hal::log(format_args!("LOT publie g={g} pid={} pages={}", p.number, v.pages.len()));
                }
                let fait = complet
                    && programmer(mac, o, 0x8000, v, plan, || {
                        (masque == 1024 && !v.arme).then_some(())?;
                        v.tient(o)
                    })
                    .is_some();
                if fait && v.faute == 7 {
                    v.cause.set(true)
                }
                let reponse = fait && v.routes(o).is_some() && v.propre(o) && v.faute != 6;
                hal::log(format_args!(
                    "ANX bilan g={g} e={} l={} charge={} programme={fait} reponse_possible={reponse}",
                    v.e.get(),
                    v.l.get(),
                    v.lu.get()
                ));
                // Le cas 6 refuse le retour PORTAL après copie effective.
                #[cfg(feature = "ethernet-net4-ram")]
                let recevable = fait && v.routes(o).is_some() && v.propre(o);
                #[cfg(not(feature = "ethernet-net4-ram"))]
                let recevable = reponse;
                if !recevable {
                    return Err(REFUSED);
                }
                #[cfg(feature = "ethernet-net4-ram")]
                lot.programme(o, v).ok_or(REFUSED)?;
                if !heap::with_pages(|m| Ok(e.copy_to_user(m, addr, &w))).unwrap() {
                    return Err(BAD_ADDRESS);
                }
                #[cfg(feature = "ethernet-net4-ram")]
                {
                    hal::log(format_args!("LOT copie g={g} pid={} programme=1 octets=128", p.number));
                    if v.faute == 6 {
                        // La réponse n'est pas délivrée. Le superviseur retire
                        // réellement le noeud entre la copie et la consommation.
                        let n = s.ipc.lookup(p, key, SEND)?;
                        s.ipc.close(n);
                        assert!(actif::armer(&mut s.ipc, o).is_none());
                        let b = s.ipc.bail.as_ref().unwrap();
                        let u = b.suivi.as_ref().unwrap();
                        assert!(s.ipc.titre_prive(p, key).is_none() && !u.banque.arme
                            && u.depot.as_ref().unwrap().etat == EtatPrive::Attente(FinPrivee::Revocation));
                        hal::log(format_args!("LOT revoke g={g} apres_copie=1 arme=0"));
                        return Err(REFUSED);
                    }
                    #[cfg(feature = "ethernet-vitesses-ram")]
                    {
                        if !(10..=19).contains(&g) {
                            return Err(REFUSED);
                        }
                        b.etape = 3;
                        b.phase = Phase::Libre;
                        return Ok(128);
                    }
                    #[cfg(not(feature = "ethernet-vitesses-ram"))]
                    {
                        actif::armer(&mut s.ipc, o).ok_or(REVOKED)?;
                        assert!(actif::armer(&mut s.ipc, o).is_none());
                        hal::log(format_args!("LOT arme g={g} pid={} seconde=refusee", p.number));
                    }
                }
                #[cfg(not(feature = "ethernet-net4-ram"))]
                {
                    v.routes(o).ok_or(REFUSED)?;
                    v.arme = true;
                    b.etape = 2;
                    b.phase = Phase::Libre;
                }
                #[cfg(not(feature = "ethernet-vitesses-ram"))]
                {
                    hal::log(format_args!("ANX actif g={g} pid={} copie=128", p.number));
                    return Ok(128);
                }
            } else {
                if b.etape != 2 {
                    return Err(REFUSED);
                }
                // Cadre entier privé et exclusif sous verrou du domaine, jamais projeté.
                let origine = (g, b.cle, b.cadre.alias(), b.intel);
                let pid = b.titulaire;
                #[cfg(feature = "ethernet-net4-ram")]
                let droit = actif::verifier_actif(&s.ipc, origine).ok_or(REVOKED)?;
                #[cfg(feature = "ethernet-net4-ram")]
                let suivi = s.ipc.bail.as_ref().unwrap().suivi.as_ref().unwrap();
                #[cfg(not(feature = "ethernet-net4-ram"))]
                let suivi = b.suivi.as_ref().unwrap();
                let l = suivi.interruption;
                let serie = suivi.serie;
                // Barrière privée du deuxième TX. Le pair laisse le pilote
                // se bloquer réellement sur RECEIVE avant de proposer le retour.
                if role == PAIR && w[0] == 23 && serie == 2 && !l.attend(&s.ipc, pid) {
                    return Err(WOULD_BLOCK);
                }
                if role == PIL && matches!(w[0], 24 | 28 | 32 | 33 | 34) {
                    if l.bits(&s.ipc, pid)? != 0 {
                        return Err(WOULD_BLOCK);
                    }
                    if w[0] == 34 && !l.vide() {
                        return Err(REFUSED);
                    }
                    if w[0] == 24 && l.masque {
                        let s0 = s.ipc.bail.as_ref().unwrap().suivi.as_ref().unwrap();
                        let mut attendu = [0u8; 128];
                        attendu[0] = 24;
                        attendu[8..16].copy_from_slice(&g.to_le_bytes());
                        attendu[16..24].copy_from_slice(&serie.to_le_bytes());
                        attendu[24..26].copy_from_slice(&(s0.rx_len as u16).to_le_bytes());
                        if w != attendu {
                            return Err(REFUSED);
                        }
                        if Livraison::publier(&mut s.ipc, origine, true, true).is_err() {
                            s.ipc.bail.as_mut().unwrap().phase = Phase::Incertain;
                            return Err(REVOKED);
                        }
                        return Err(WOULD_BLOCK);
                    }
                }
                let b = s.ipc.bail.as_mut().unwrap();
                let page = unsafe { &mut *(b.cadre.alias() as *mut [u8; 4096]) };
                let suivi = b.suivi.as_mut().unwrap();
                if let Err(erreur) =
                    suivi.traiter((g, b.cle, b.cadre.alias(), b.intel), role, &mut w, page)
                {
                    if erreur == REVOKED {
                        suivi.banque.garde.set(false);
                        b.phase = Phase::Incertain
                    }
                    return Err(erreur);
                }
                if suivi.fragment.is_none() && matches!(w[0], 24 | 28) {
                    // L'événement a été consommé, ou la complétion retrouvée
                    // par scrutation. Le contrôle de la case vient de réussir.
                    let l = &mut suivi.interruption;
                    let tx = w[0] == 24;
                    let cause = Livraison::source(b.intel, tx);
                    if l.registre != (if b.intel { 0 } else { cause })
                        || l.cause != cause
                        || l.masque
                        || (!l.annonce && !(tx && serie == 4))
                    {
                        b.phase = Phase::Incertain;
                        return Err(REVOKED);
                    }
                    let rang = if tx {
                        serie
                    } else {
                        suivi.rx.checked_add(1).ok_or(REVOKED)?
                    };
                    if !b.intel {
                        l.registre &= !cause;
                    }
                    if rang <= 5 || matches!(rang, 255..=257) {
                        hal::log(format_args!(
                            "NTF recolte g={g} s={rang} cause={cause} ipc={} ack={} reste={}",
                            l.annonce as u8,
                            if b.intel { "icr" } else { "w1c" },
                            l.registre
                        ));
                    }
                    l.cause = 0;
                    l.annonce = false;
                    l.recoltes = l.recoltes.checked_add(1).ok_or(REVOKED)?;
                }
                if suivi.tx {
                    page[1632..1640].copy_from_slice(&g.to_le_bytes());
                }
                #[cfg(feature = "ethernet-net4-ram")]
                if w[0] == 35 {
                    b.phase = Phase::Incertain;
                    hal::log(format_args!("NET4 rupture g={g} tx=1 rx=1 scelle=1"));
                }
                #[cfg(feature = "ethernet-net4-ram")]
                if w[0] == 25 && !suivi.tx && suivi.rx == 0 {
                    let bilan = suivi.files.comptes();
                    assert!(suivi.pret && bilan.tx.soldes == serie && bilan.rx.depots == 1
                        && bilan.rx.soldes == 0 && bilan.rx.termines == 0
                        && suivi.banque.pret(origine, false, 1).is_some()
                        && suivi.banque.pret(origine, true, serie).is_none());
                    hal::log(format_args!("LOT distinct g={g} tx_solde={serie} rx_du=1"));
                }
                if suivi.etat == Clos {
                    #[cfg(feature = "ethernet-net4-ram")]
                    suivi.fermer_lot(droit, origine).ok_or(REVOKED)?;
                    b.phase = Phase::Ferme
                }
            }
            let b = s.ipc.bail.as_mut().unwrap();
            if !heap::with_pages(|m| Ok(e.copy_to_user(m, addr, &w))).unwrap() {
                b.phase = Phase::Incertain;
                b.suivi.as_mut().unwrap().banque.garde.set(false);
                return Err(BAD_ADDRESS);
            }
            let suivi = b.suivi.as_ref().unwrap();
            if role == PAIR && matches!(w[0], 23 | 27) && suivi.fragment.is_none() {
                let o = (g, b.cle, b.cadre.alias(), b.intel);
                // PORTAL ne passe pas par la sortie ordinaire de l'appel IPC.
                // Vider les réveils sous la même exclusion que signal_heads.
                let synchro = w[0] == 23 && suivi.serie == 2;
                let ep = suivi.interruption.ep;
                let titulaire = b.titulaire;
                if Livraison::publier(&mut s.ipc, o, w[0] == 23, false).is_err() {
                    let b = s.ipc.bail.as_mut().unwrap();
                    b.phase = Phase::Incertain;
                    b.suivi.as_mut().unwrap().banque.garde.set(false);
                    return Err(REVOKED);
                }
                let attente = if synchro {
                    let i = s
                        .ipc
                        .waits
                        .ids()
                        .find(|&i| {
                            let w = s.ipc.waits.get(i);
                            w.pid == titulaire
                                && w.ep == ep
                                && w.done.is_none()
                                && matches!(w.op, Operation::Receive { .. })
                        })
                        .unwrap();
                    let w = s.ipc.waits.get(i);
                    assert_eq!(
                        s.thread(i).state,
                        crate::sched::State::Blocked(crate::sched::Wait::Ipc(w.cookie))
                    );
                    assert_eq!(s.thread(i).id, w.thread);
                    Some(i)
                } else {
                    None
                };
                s.flush_ipc();
                if let Some(i) = attente {
                    assert_eq!(s.thread(i).state, crate::sched::State::Ready);
                    hal::log(format_args!(
                        "NTF reveil g={g} s=2 pid={} bloque=1 pret=1",
                        titulaire.number
                    ));
                }
            } else if role == PIL && w[0] == 32 && suivi.serie == 5 {
                Livraison::doublon(&mut s.ipc, g, false)
            }
            Ok(128)
        }
    }

    #[cfg(feature = "ethernet-net3-ram")]
    fn verifier_retenu(b: &Bail) {
        let n = b.suivi.as_ref().unwrap().taille();
        let p = unsafe { &*(b.cadre.alias() as *const [u8; 4096]) };
        assert_eq!(b.suivi.as_ref().unwrap().copie.as_slice(), &p[..]);
        assert!(p[..n].ends_with(&[0x5a; 256]));
        assert!(p[1600..1616] != [0; 16] && p[1616..1632] != [0; 16]);
        assert_eq!(p[1632..1640], b.generation.to_le_bytes());
    }
    #[cfg(feature = "ethernet-net2-ram")]
    fn interruption(g: u64) -> bool {
        matches!(g, 12 | 13) || (cfg!(feature = "ethernet-net4-ram") && matches!(g, 16 | 17))
    }

    // Le domaine sérialise la réservation. Un bail actif consomme toujours
    // une place potentielle, même avant sa première émission.
    #[cfg(feature = "ethernet-net4-ram")]
    fn place(d: &Domain) -> Res<usize> {
        d.restes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.is_none())
            .nth(usize::from(d.bail.is_some()))
            .map(|(i, _)| i)
            .ok_or(REFUSED)
    }
    #[cfg(feature = "ethernet-net4-ram")]
    fn cadre_borne(
        d: &Domain,
        m: &mut crate::memory::Memory,
    ) -> crate::memory::Result<KernelFrame> {
        place(d).map_err(|_| crate::memory::Error::Exhausted)?;
        m.take_kernel_frame()
    }
    #[cfg(feature = "ethernet-net4-ram")]
    fn admission(d: &Domain, g: u64) -> Res<usize> {
        if g <= d.derniere_admission || d.bail.is_some() {
            return Err(REFUSED);
        }
        if g >= 20 {
            let i = usize::try_from(g - 20).map_err(|_| REFUSED)?;
            if d.derniere_admission.checked_add(1) != Some(g)
                || d.restes.iter().flatten().count() != 4
                || !matches!(d.echecs.get(i), Some(None))
                || !d.echecs[..i].iter().all(Option::is_some)
            {
                return Err(REFUSED);
            }
            return Ok(i);
        }
        place(d)
    }

    // Trois espaces isolés. Le profil RAM ajoute un portail privé sans accès matériel. L'image de test seule connaît
    // cette boîte de mesure dans chaque page de configuration privée.
    #[cfg(feature = "ethernet-net2-ram")]
    fn reseau(intel: bool, g: u64) {
        let libres = || heap::with_pages(|m| Ok(m.free_pages())).unwrap();
        // Réserver le journal de mesure avant de compter les cadres des acteurs.
        let mut ligne = alloc::string::String::with_capacity(2 * 1514);
        let avant = libres();
        #[cfg(feature = "ethernet-net4-ram")]
        let (initial, pages, cout) = heap::bilan_bail::<Bail, commun::Carte>(commun::MAX);
        #[cfg(feature = "ethernet-net4-ram")]
        let reserve = with(|s| {
            let d = &s.ipc;
            assert_eq!(admission(d, d.derniere_admission), Err(REFUSED));
            let slot = admission(d, g).unwrap();
            if (14..20).contains(&g) && !interruption(g) {
                let ancien = d
                    .restes
                    .iter()
                    .flatten()
                    .find(|r| r.generation == g - 2)
                    .unwrap();
                assert!(ancien.intel == intel && ancien.mort && ancien.phase == Phase::Incertain);
                verifier_retenu(ancien);
                assert_eq!(admission(d, g - 2), Err(REFUSED));
            }
            slot
        });
        let enfants = {
            let _g = Guard::new();
            let image = spawn::thread_witness();
            let enfants =
                core::array::from_fn::<_, 3, _>(|_| create_image(image, &[], None, None).unwrap());
            let [a, b, c] = enfants.each_ref().map(|e| e.0);
            with(|s| {
                assert!(s.ipc.bail.is_none());
                #[cfg(feature = "ethernet-net3-ram")]
                let mut registre = commun::registre();
                let mut canal = |source, dest| {
                    let k = s.ipc.create(source).unwrap();
                    let r = s.ipc.derive(source, k, dest, u64::from(RECEIVE)).unwrap();
                    reduire(&mut s.ipc, source, k, SEND);
                    assert!(s.ipc.lookup(source, k, RECEIVE).is_err());
                    assert!(s.ipc.lookup(dest, r, SEND).is_err());
                    (k, r)
                };
                let (ab, ba_r) = canal(a, b);
                let (ba, ab_r) = canal(b, a);
                let (bc, cb_r) = canal(b, c);
                let (cb, bc_r) = canal(c, b);
                #[cfg(feature = "ethernet-net3-ram")]
                let roles = [a, b, c].map(|p| {
                    let k = s.ipc.create(p).unwrap();
                    reduire(&mut s.ipc, p, k, SEND);
                    (p, k, s.ipc.lookup(p, k, SEND).unwrap().id)
                });
                #[cfg(feature = "ethernet-net3-ram")]
                let notification = commun::Livraison::creer(&mut s.ipc, b);
                let espaces = [a, b, c].map(|p| s.processes.get(p).space.as_ref().unwrap());
                assert!(
                    espaces[0].id() != espaces[1].id()
                        && espaces[1].id() != espaces[2].id()
                        && espaces[0].id() != espaces[2].id()
                );
                heap::with_pages(|m| {
                    #[cfg(all(feature = "ethernet-net3-ram", not(feature = "ethernet-net4-ram")))]
                    let cadre = m.take_kernel_frame()?;
                    #[cfg(feature = "ethernet-net4-ram")]
                    let cadre = cadre_borne(&s.ipc, m)?;
                    #[cfg(feature = "ethernet-net3-ram")]
                    {
                        let o = (g, roles[1].1, cadre.alias(), intel);
                        if matches!(g, 10 | 11) {
                            assert!(matches!(
                                commun::reserver(&mut registre, m, o, 129),
                                Err(crate::memory::Error::Exhausted)
                            ));
                        }
                        if let Err(e) = commun::reserver(&mut registre, m, o, usize::MAX) {
                            m.release_kernel_frame(cadre);
                            return Err(e);
                        }
                        for ancien in s.ipc.retenus.iter().flatten() {
                            assert!(commun::distinct(&registre, ancien))
                        }
                        let verifier = |ancien: &Bail| {
                            assert!(commun::distinct(&registre, &ancien.cadre));
                            for e in espaces {
                                assert!(ancien.suivi.as_ref().unwrap().hors_espace(m, e))
                            }
                            ancien.suivi.as_ref().unwrap().distinct(&registre, &cadre)
                        };
                        for ancien in s.ipc.restes.iter().flatten() {
                            verifier(ancien)
                        }
                        #[cfg(feature = "ethernet-net4-ram")]
                        for ancien in s.ipc.echecs.iter().flatten() {
                            verifier(ancien)
                        }
                        for e in espaces {
                            assert!(e.sans_lot(m, commun::cadres(&registre)));
                        }
                    }
                    for (_i, (e, config)) in espaces
                        .into_iter()
                        .zip([
                            [31, intel as u64, g, ab, ab_r, 0, 0],
                            [32, intel as u64, g, ba, ba_r, bc, bc_r],
                            [33, intel as u64, g, cb, cb_r, 0, 0],
                        ])
                        .enumerate()
                    {
                        #[cfg(feature = "ethernet-net3-ram")]
                        {
                            assert!(e.sans_cadre(m, &cadre));
                            for autre in s.ipc.restes.iter().flatten() {
                                assert_ne!(cadre.alias(), autre.cadre.alias());
                                assert!(e.sans_cadre(m, &autre.cadre));
                                if interruption(autre.generation) {
                                    verifier_retenu(autre)
                                }
                            }
                            #[cfg(feature = "ethernet-net4-ram")]
                            for ancien in s.ipc.echecs.iter().flatten() {
                                assert_ne!(cadre.alias(), ancien.cadre.alias());
                                assert!(e.sans_cadre(m, &ancien.cadre));
                                assert!(ancien.mort && ancien.phase == Phase::Incertain);
                                assert_eq!(
                                    ancien.suivi.as_ref().unwrap().copie.as_slice(),
                                    unsafe { &*(ancien.cadre.alias() as *const [u8; 4096]) }
                                );
                            }
                            e.write_data(m, 7, roles[_i].1);
                            e.write_data(
                                m,
                                8,
                                if cfg!(feature = "ethernet-net4-ram") && (g < 10 || g >= 20) {
                                    2
                                } else {
                                    u64::from(interruption(g))
                                },
                            );
                            e.write_data(m, 9, b.number);
                            if _i == 1 {
                                e.write_data(m, 11, notification.cle());
                            }
                        }
                        for cadre in s.ipc.retenus.iter().flatten() {
                            assert!(e.sans_cadre(m, cadre));
                        }
                        for (i, v) in config.into_iter().enumerate() {
                            e.write_data(m, i, v);
                        }
                    }
                    #[cfg(feature = "ethernet-net3-ram")]
                    {
                        unsafe { (*(cadre.alias() as *mut [u8; 4096])).fill(0) }
                        #[cfg(feature = "ethernet-net4-ram")]
                        {
                            assert_eq!(admission(&s.ipc, g), Ok(reserve));
                            s.ipc.derniere_admission = g;
                        }
                        s.ipc.bail = Some(Bail {
                            titulaire: b,
                            cle: roles[1].1,
                            noeud: roles[1].2,
                            generation: g,
                            intel,
                            cas: 0,
                            etape: 1,
                            horloge: 0,
                            en_vol: 0,
                            offres: 0,
                            livres: 0,
                            prets: [None; 2],
                            commande_ram: 1 << 10,
                            suivi: Some(commun::Suivi::neuf(
                                roles,
                                (g, roles[1].1, cadre.alias(), intel),
                                notification,
                                registre,
                            )),
                            cadre,
                            phase: Phase::Libre,
                            mort: false,
                            tiers: false,
                            rappel: false,
                        });
                        #[cfg(feature = "ethernet-net4-ram")]
                        if reserve + 1 == RESTES {
                            let avant = m.free_pages();
                            assert!(matches!(
                                cadre_borne(&s.ipc, m),
                                Err(crate::memory::Error::Exhausted)
                            ));
                            assert_eq!(avant, m.free_pages());
                        }
                    }
                    Ok(())
                })
                .unwrap();
                #[cfg(feature = "ethernet-net4-ram")]
                {
                    {
                        let t = s.ipc.titre_prive(b, roles[1].1).unwrap();
                        let tiers = s.ipc.titre_prive(a, roles[0].1).unwrap();
                        let actif = s.ipc.bail.as_mut().unwrap();
                        let o = (g, actif.cle, actif.cadre.alias(), intel);
                        let suivi = actif.suivi.as_mut().unwrap();
                        suivi.reserver_lot(t, tiers, o);
                        if g < 10 || matches!(g, 20 | 21) {
                            hal::log(format_args!(
                                "TIT reserve g={g} pid={},{},{} cle={} n={}",
                                a.number, b.number, c.number, o.1, commun::nombre(intel)
                            ));
                        }
                        if g < 10 { return; }
                    }
                    // L'allocateur global ne doit jamais être repris dans with_pages.
                    let actif = s.ipc.bail.as_mut().unwrap();
                    actif
                        .suivi
                        .as_mut()
                        .unwrap()
                        .copie
                        .try_reserve_exact(4096)
                        .expect("copie avant premier prêt");
                    assert_eq!(admission(&s.ipc, g + 1), Err(REFUSED));
                    if g >= 20 {
                        let faute = if g <= 34 {
                            1 + (g - 20) / 2
                        } else {
                            9 + (g - 35) / 2
                        };
                        let actif = s.ipc.bail.as_mut().unwrap();
                        let suivi = actif.suivi.as_mut().unwrap();
                        suivi.injecter(faute, s.ipc.restes[0].as_ref().unwrap().cadre.alias());
                        let page = unsafe { &mut *(actif.cadre.alias() as *mut [u8; 4096]) };
                        page[4095] = g as u8;
                        suivi.copie.extend_from_slice(page);
                        hal::log(format_args!(
                            "ANX refus g={g} faute={faute} pid={},{},{} prive=1",
                            a.number, b.number, c.number
                        ));
                        return;
                    }
                    let plein = reserve + 1 == RESTES;
                    hal::log(format_args!(
                        "NET4 admission g={g} retenus={reserve} plein={} cadre=distinct ancien=refuse",
                        plein as u8
                    ));
                }
                hal::log(format_args!(
                    "NET2 debut g={g} intel={} pid={},{},{} racines=3",
                    intel as u8, a.number, b.number, c.number
                ));
            });
            enfants
        };
        #[cfg(feature = "ethernet-net4-ram")]
        if g < 10 {
            let [station, pilote, pair] = enfants;
            let p = pilote.0;
            until(|| word(station.0, 18, None) == 1
                && word(p, 18, None) == 1 && word(pair.0, 18, None) == 1);
            word(p, 18, Some(0));
            until(|| word(p, 19, None) == 1);
            let motif = match g {
                2 | 3 => FinPrivee::Demande,
                8 | 9 => FinPrivee::Revocation,
                _ => FinPrivee::Sortie,
            };
            let force = matches!(g, 6 | 7);
            with(|s| {
                let cle = s.ipc.bail.as_ref().unwrap().cle;
                assert_eq!(s.ipc.titre_prive(p, cle).is_some(), g >= 4);
                if motif == FinPrivee::Revocation {
                    let n = s.ipc.lookup(p, cle, SEND).unwrap();
                    s.ipc.close(n);
                    assert!(s.ipc.lookup(p, cle, SEND).is_err());
                }
                if force { stop_process(s, p, Outcome::Exit(125), hal::timer::counter()); }
                let b = s.ipc.bail.as_ref().unwrap();
                let d = b.suivi.as_ref().unwrap().depot.as_ref().unwrap();
                assert_eq!(b.mort, force);
                hal::log(format_args!(
                    "TIT borne g={g} pid={} etat={:?} mort={force}", p.number, d.etat
                ));
                assert_eq!(d.etat, if matches!(g, 4 | 5) { EtatPrive::Ouvert }
                    else { EtatPrive::Attente(motif) });
            });
            if !force { word(p, 19, Some(0)); }
            let code = if force { 125 } else { 0 };
            assert_eq!(pilote.join(), Outcome::Exit(code));
            for e in [station, pair] {
                word(e.0, 18, Some(0));
                assert_eq!(e.join(), Outcome::Exit(0));
            }
            with(|s| {
                let mut b = s.ipc.bail.take().unwrap();
                assert!(b.mort && s.ipc.titre_prive(p, b.cle).is_none());
                commun::Livraison::verifier_retrait(&s.ipc, &mut b);
                assert!(commun::Suivi::solder_prive(&mut b, motif));
                assert!(b.suivi.as_ref().unwrap().depot.is_none());
                heap::with_pages(|m| {
                    let avant = m.free_pages();
                    b.suivi.as_mut().unwrap().restituer(m);
                    m.release_kernel_frame(b.cadre);
                    let n = m.free_pages() - avant;
                    assert_eq!(n, commun::nombre(intel) as u64 + 1);
                    hal::log(format_args!(
                        "TIT solde g={g} pid={} sortie={code} motif={motif:?} rendus={n} retenus=0", p.number
                    ));
                    Ok(())
                }).unwrap();
                assert_eq!(admission(&s.ipc, g), Err(REFUSED));
            });
            return;
        }
        #[cfg(feature = "ethernet-net4-ram")]
        if g >= 20 {
            let [station, pilote, pair] = enfants;
            // La station a tenté le même ordre sans être titulaire. Les deux
            // témoins restent vivants pendant les refus et la sortie du pilote.
            until(|| {
                word(station.0, 18, None) == 1
                    && word(pilote.0, 18, None) == 1
                    && word(pair.0, 18, None) == 1
            });
            word(pilote.0, 18, Some(0));
            assert_eq!(pilote.join(), Outcome::Exit(0));
            for e in [station, pair] {
                word(e.0, 18, Some(0));
                assert_eq!(e.join(), Outcome::Exit(0));
            }
            with(|s| {
                let mut b = s.ipc.bail.take().unwrap();
                assert!(b.mort && b.phase == Phase::Incertain && b.etape == 1);
                let suivi = b.suivi.as_ref().unwrap();
                for &(p, k, _) in &suivi.roles {
                    assert!(s.ipc.lookup(p, k, SEND).is_err())
                }
                assert_eq!(suivi.copie.as_slice(), unsafe {
                    &*(b.cadre.alias() as *const [u8; 4096])
                });
                commun::Livraison::verifier_retrait(&s.ipc, &mut b);
                assert!(!commun::Suivi::sceller(&mut b));
                let d = b.suivi.as_mut().unwrap().depot.as_mut().unwrap();
                assert!(d.etat == EtatPrive::Conserve && d.reprendre().is_none());
                if matches!(g, 20 | 21) {
                    hal::log(format_args!("TIT solde g={g} garde=perdue rendus=0 retenus={}",
                        commun::nombre(intel) + 1));
                }
                assert!(s.ipc.echecs[reserve].is_none());
                s.ipc.echecs[reserve] = Some(alloc::boxed::Box::new(b));
                assert_eq!(admission(&s.ipc, g), Err(REFUSED));
                for voisin in s.ipc.restes.iter().flatten() {
                    verifier_retenu(voisin)
                }
                hal::log(format_args!(
                    "ANX conserve g={g} slot={reserve} droits=0 voisin=ok ancien=refuse"
                ));
            });
            let (fin, reste, cout_fin) = heap::bilan_bail::<Bail, commun::Carte>(commun::MAX);
            assert_eq!(cout, cout_fin);
            assert_eq!(initial.free_pages, avant);
            assert_eq!(fin.blocks, initial.blocks + 3);
            assert_eq!(fin.occupied, initial.occupied + cout);
            assert_eq!(
                avant + pages as u64,
                fin.free_pages + reste as u64 + 1 + commun::nombre(intel) as u64
            );
            hal::log(format_args!(
                "ANX reserve g={g} pages={pages},{reste} libres={avant},{} blocs={},{} octets={},{} cout={cout}",
                fin.free_pages, initial.blocks, fin.blocks, initial.occupied, fin.occupied
            ));
            return;
        }
        let [station, pilote, _] = enfants.each_ref().map(|e| e.0);
        let charge = libres();
        let mut debut = None;
        let mut tours = 0;
        let fin = ticks() + u64::from(HZ) * 90;
        loop {
            assert!(ticks() < fin, "délai réseau");
            for pair in enfants.each_ref().map(|e| e.0) {
                let n = word(pair, 16, None);
                if (1..=1514).contains(&n) {
                    ligne.clear();
                    use core::fmt::Write;
                    for j in 0..n.div_ceil(8) as usize {
                        for x in word(pair, 32 + j, None)
                            .to_le_bytes()
                            .iter()
                            .take((n as usize - 8 * j).min(8))
                        {
                            write!(ligne, "{x:02x}").unwrap();
                        }
                    }
                    hal::log(format_args!(
                        "NET2 trame g={g} pid={} sens={} {ligne}",
                        pair.number,
                        word(pair, 17, None)
                    ));
                    word(pair, 16, Some(0));
                } else {
                    assert_eq!(n, 0);
                }
            }
            #[cfg(feature = "ethernet-renegociation-ram")]
            if matches!(g, 10 | 11) {
                let s = word(station, 222, None);
                if s != 0 {
                    assert!((1..=16).contains(&s));
                    let [cfg, mbits, bps, etroit, tx, rx, retour] =
                        core::array::from_fn(|i| word(station, 223 + i, None));
                    // Compte rendu du client station. Ces valeurs ne sont
                    // jamais utilisées pour choisir ou autoriser une vitesse.
                    hal::log(format_args!(
                        "REN client g={g} pid={} port={} s={s} cfg={cfg} mbits={mbits} bps={bps} etroit={etroit} tx={tx} rx={rx} retour={retour}",
                        station.number, if intel { 1 } else { 2 }
                    ));
                    word(station, 222, Some(0));
                }
            }
            match word(station, 15, None) {
                0 => {}
                1 => {
                    assert!(debut.is_none());
                    debut = Some(ticks());
                    word(station, 15, Some(0));
                }
                2 => {
                    let duree = ticks() - debut.take().unwrap();
                    tours += 1;
                    hal::log(format_args!(
                        "NET2 mesure g={g} tour={tours} ticks={duree} hz={HZ} libres={}",
                        libres()
                    ));
                    word(station, 15, Some(0));
                }
                _ => panic!("mesure"),
            }
            if enfants.iter().all(|e| word(e.0, 18, None) == 1) {
                break;
            }
            sleep(1);
        }
        let court =
            cfg!(feature = "ethernet-net3-ram") && !cfg!(feature = "ethernet-net4-ram") && g >= 14;
        assert!(debut.is_none() && tours == if court { 0 } else { 6 });
        let bilan = |p| [19, 20, 21, 22, 23].map(|i| word(p, i, None));
        let tests = [24, 25, 26, 27, 28, 29].map(|i| word(pilote, i, None));
        hal::log(format_args!(
            "NET2 pilote g={g} credits={} rendus_rx={} plein={} retenus_tx={} retenus_rx={} delai={}",
            tests[0], tests[1], tests[2], tests[3], tests[4], tests[5]
        ));
        #[cfg(feature = "ethernet-net3-ram")]
        {
            let receptions = word(pilote, 32, None);
            let delais = word(pilote, 33, None);
            with(|s| {
                let b = s.ipc.bail.as_ref().unwrap();
                let l = b.suivi.as_ref().unwrap().interruption;
                let extra = u64::from(tests[0] >= 5);
                assert!(l.vide() && receptions == l.publiees + extra && delais == l.silencieuses);
                assert_eq!(l.recoltes, tests[0] + tests[1]);
                hal::log(format_args!(
                    "NTF pilote g={g} pid={} recus={receptions} delais={delais} tx={} rx={}",
                    pilote.number, tests[0], tests[1]
                ));
            });
        }
        let attendu = bilan(station);
        for e in &enfants {
            let r = bilan(e.0);
            assert_eq!(r, attendu);
            hal::log(format_args!(
                "NET2 bilan g={g} pid={} tx={} rx={} octets_tx={} octets_rx={} empreinte={:016x}",
                e.0.number, r[0], r[1], r[2], r[3], r[4]
            ));
        }
        #[cfg(feature = "ethernet-net3-ram")]
        {
            let perdu = interruption(g);
            assert_eq!(
                tests,
                [
                    if court {
                        match g {
                            14 | 15 => 0,
                            18 | 19 => 3,
                            _ => 1,
                        }
                    } else {
                        410
                    },
                    if court {
                        u64::from(!matches!(g, 14 | 15 | 18 | 19))
                    } else {
                        404
                    },
                    if perdu { 1 } else { 0 },
                    u64::from(perdu),
                    u64::from(perdu),
                    if perdu && !cfg!(feature = "ethernet-net4-ram") {
                        TIMED_OUT
                    } else {
                        0
                    }
                ]
            );
            with(|s| {
                let b = s.ipc.bail.as_mut().unwrap();
                if perdu {
                    let page = unsafe { &*(b.cadre.alias() as *const [u8; 4096]) };
                    let copie = &mut b.suivi.as_mut().unwrap().copie;
                    if cfg!(feature = "ethernet-net4-ram") && g < 14 {
                        assert!(!copie.is_empty())
                    }
                    if copie.is_empty() {
                        copie.extend_from_slice(page);
                    } else {
                        assert_eq!(copie.as_slice(), &page[..])
                    }
                }
                let suivi = b.suivi.as_ref().unwrap();
                #[cfg(feature = "ethernet-net4-ram")]
                assert!(suivi.attente.is_none());
                assert!(!b.mort && b.commande_ram == 1 << 10 && suivi.fin(perdu, court));
                let v = suivi.verifier_files(b, perdu);
                hal::log(format_args!(
                    "FILES7 avant g={g} tx={},{},{} rx={},{},{}",
                    v.tx.depots,
                    v.tx.termines,
                    v.tx.soldes,
                    v.rx.depots,
                    v.rx.termines,
                    v.rx.soldes
                ));
                let (tx, rx, h, t, r) = suivi.compte();
                assert_eq!((tx, rx, h), (attendu[0], attendu[1], attendu[4]));
                assert_eq!((t, r), (perdu, perdu));
                if perdu {
                    verifier_retenu(b)
                }
                hal::log(format_args!(
                    "NET3 courtier g={g} tx={tx} rx={rx} empreinte={h:016x} ancienne=refusee lien={} en_vol={},{}",
                    if cfg!(feature = "ethernet-vitesses-ram") {
                        "auto"
                    } else if court {
                        "stable"
                    } else {
                        "coupe_refus_reprise"
                    },
                    t as u8,
                    r as u8
                ));
            });
        }
        let [station, pilote, pair] = enfants;
        #[cfg(feature = "ethernet-net3-ram")]
        let pilote_id = pilote.0;
        #[cfg(feature = "ethernet-net4-ram")]
        let pair_id = pair.0;
        let force = cfg!(feature = "ethernet-net4-ram") && interruption(g);
        #[cfg(feature = "ethernet-net4-ram")]
        {
            assert_eq!(word(pilote.0, 10, None), 1);
            assert_eq!(
                word(pair.0, 10, None),
                if g >= 14 && !force { 2 } else { 1 }
            );
            hal::log(format_args!(
                "NET4 pression g={g} boot_inconnu=refuse tx=8 rx=255 retour=0 ipc=delai_repris fifo=8_plein_reprise"
            ));
            if g >= 14 && !force {
                hal::log(format_args!(
                    "NET4 reprise g={g} ancienne={} tx_rx=refuses valides=livres delai=repris",
                    g - 2
                ));
            }
        }
        #[cfg(feature = "ethernet-net4-ram")]
        if force {
            let canal = word(pilote_id, 6, None);
            let attend = |s: &Core| {
                let ep = s.ipc.lookup(pilote_id, canal, RECEIVE).unwrap().endpoint;
                s.ipc.waits.ids().any(|i| {
                    let w = s.ipc.waits.get(i);
                    w.pid == pilote_id
                        && w.ep == ep
                        && w.done.is_none()
                        && matches!(w.op, Operation::Receive { .. })
                })
            };
            until(|| with(|s| attend(s)));
            word(station.0, 12, Some(2 * g));
            until(|| word(station.0, 13, None) == 2 * g);
            // Vérifier encore sous la même exclusion que l'arrêt imposé.
            with(|s| {
                assert!(attend(s));
                let b = s.ipc.bail.as_ref().unwrap();
                assert!(
                    !b.mort
                        && b.phase
                            == if g < 14 {
                                Phase::Incertain
                            } else {
                                Phase::Libre
                            }
                );
                assert!(s.ipc.lookup(b.titulaire, b.cle, SEND).is_ok());
                verifier_retenu(b);
                if g >= 16 {
                    s.ipc
                        .bail
                        .as_mut()
                        .unwrap()
                        .suivi
                        .as_mut()
                        .unwrap()
                        .perturber(g);
                    commun::Livraison::doublon(&mut s.ipc, g, true)
                }
                if g >= 16 {
                    let n = s.ipc.lookup(pilote_id, s.ipc.bail.as_ref().unwrap().cle, SEND).unwrap();
                    s.ipc.close(n);
                    let b = s.ipc.bail.as_ref().unwrap();
                    let u = b.suivi.as_ref().unwrap();
                    assert!(s.ipc.titre_prive(pilote_id, b.cle).is_none()
                        && u.depot.as_ref().unwrap().etat == EtatPrive::Attente(FinPrivee::Revocation));
                    hal::log(format_args!("LOT revoke g={g} encours=1,1 avant_mort=1"));
                }
                stop_process(s, pilote.0, Outcome::Exit(125), hal::timer::counter());
            });
        }
        if !force {
            word(pilote.0, 18, Some(0));
        }
        let code = if force {
            125
        } else if cfg!(feature = "ethernet-net3-ram") && !interruption(g) {
            0
        } else {
            TIMED_OUT
        };
        assert_eq!(pilote.join(), Outcome::Exit(code));
        #[cfg(feature = "ethernet-net4-ram")]
        if force {
            // Le témoin station continue alors que le pair est encore en attente.
            word(station.0, 12, Some(g));
            until(|| word(station.0, 13, None) == g);
            hal::log(format_args!(
                "NET4 arret g={g} pid={} attente=rx impose=125 avant={} apres=incertain station=avant_apres",
                pilote_id.number,
                if g < 14 { "scelle" } else { "ouvert" }
            ));
        }
        #[cfg(feature = "ethernet-net3-ram")]
        with(|s| {
            let b = s.ipc.bail.as_ref().unwrap();
            assert!(b.mort && s.ipc.lookup(b.titulaire, b.cle, SEND).is_err());
            assert_eq!(
                b.phase,
                if interruption(g) {
                    Phase::Incertain
                } else {
                    Phase::Ferme
                }
            );
        });
        for e in [station, pair] {
            word(e.0, 18, Some(0));
            while word(e.0, 18, None) != 2 {
                assert!(ticks() < fin);
                sleep(1);
            }
            #[cfg(feature = "ethernet-net3-ram")]
            assert_eq!(word(e.0, 31, None), REVOKED);
            #[cfg(feature = "ethernet-net4-ram")]
            if force && e.0 == pair_id {
                assert_eq!(word(e.0, 11, None), 1);
                hal::log(format_args!("NET4 tardif g={g} apres_mort=refus_tx_rx"));
            }
            let erreur = word(e.0, 30, None);
            assert_eq!(erreur, DENIED);
            hal::log(format_args!(
                "NET2 apres_sortie g={g} pid={} reception={erreur}",
                e.0.number
            ));
            word(e.0, 18, Some(0));
            assert_eq!(e.join(), Outcome::Exit(0));
        }
        #[cfg(feature = "ethernet-net3-ram")]
        with(|s| {
            let mut b = s.ipc.bail.take().unwrap();
            for &(p, k, _) in &b.suivi.as_ref().unwrap().roles {
                assert!(s.ipc.lookup(p, k, SEND).is_err())
            }
            let v = b
                .suivi
                .as_ref()
                .unwrap()
                .verifier_files(&b, interruption(g));
            hal::log(format_args!(
                "FILES7 g={g} intel={} tx={},{},{} rx={},{},{} retenu={}",
                b.intel as u8,
                v.tx.depots,
                v.tx.termines,
                v.tx.soldes,
                v.rx.depots,
                v.rx.termines,
                v.rx.soldes,
                interruption(g) as u8
            ));
            let altere = court && g >= 20;
            if altere {
                b.suivi.as_mut().unwrap().perturber(g)
            }
            commun::Livraison::verifier_retrait(&s.ipc, &mut b);
            let rendre = commun::Suivi::sceller(&mut b);
            assert_eq!(rendre, !(interruption(g) || altere));
            if !rendre {
                b.phase = Phase::Incertain;
                if !altere {
                    verifier_retenu(&b)
                }
                #[cfg(not(feature = "ethernet-net4-ram"))]
                let reserve = if altere {
                    (g - 18) as usize
                } else {
                    (g - 12) as usize
                };
                let slot = &mut s.ipc.restes[reserve];
                assert!(slot.is_none());
                *slot = Some(alloc::boxed::Box::new(b));
            } else {
                unsafe { (*(b.cadre.alias() as *mut [u8; 4096])).fill(0) }
                heap::with_pages(|m| {
                    b.suivi.as_mut().unwrap().restituer(m);
                    m.release_kernel_frame(b.cadre);
                    Ok(())
                })
                .unwrap();
            }
            #[cfg(feature = "ethernet-net4-ram")]
            {
                let n = s.ipc.restes.iter().flatten().count();
                assert_eq!(n, reserve + usize::from(force));
                for r in s.ipc.restes.iter().flatten() {
                    verifier_retenu(r)
                }
                assert_eq!(place(&s.ipc), Ok(n));
                heap::with_pages(|m| {
                    let avant = m.free_pages();
                    let libre = cadre_borne(&s.ipc, m)?;
                    for r in s.ipc.restes.iter().flatten() {
                        assert_ne!(r.cadre.alias(), libre.alias());
                    }
                    m.release_kernel_frame(libre);
                    assert_eq!(avant, m.free_pages());
                    Ok(())
                })
                .unwrap();
                hal::log(format_args!(
                    "NET4 solde g={g} retenus={n} tx={n} rx={n} place={n} cadre_test=rendu octets=intacts"
                ));
            }
            hal::log(format_args!(
                "NET3 retrait g={g} portails=revoques cadre={}",
                if rendre { "rendu" } else { "retenu" }
            ));
        });
        #[cfg(feature = "ethernet-net4-ram")]
        {
            let (fin, reste, cout_fin) = heap::bilan_bail::<Bail, commun::Carte>(commun::MAX);
            let gardes = usize::from(force);
            hal::log(format_args!(
                "NET4 tas g={g} pages={pages},{reste} blocs={},{} octets={},{} cout={cout} libres={},{}",
                initial.blocks,
                fin.blocks,
                initial.occupied,
                fin.occupied,
                initial.free_pages,
                fin.free_pages
            ));
            assert_eq!(initial.free_pages, avant);
            assert_eq!(cout, cout_fin);
            assert_eq!(fin.blocks, initial.blocks + 3 * gardes);
            assert_eq!(fin.occupied, initial.occupied + cout * gardes);
            assert_eq!(
                avant + pages as u64,
                fin.free_pages + reste as u64 + gardes as u64 * (1 + commun::nombre(intel) as u64)
            );
        }
        hal::log(format_args!(
            "NET2 fin g={g} libres_avant={avant} libres_charge={charge} libres_apres={}",
            libres()
        ));
    }
}
