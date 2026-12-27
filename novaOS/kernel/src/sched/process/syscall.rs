//! Dispatch commun des appels natifs. Les adresses de l’appelant restent des entiers.
use super::*;
use crate::abi::*;
use core::sync::atomic::{AtomicBool, Ordering};

fn caller(s: &Core) -> Pid {
    s.thread(s.current()).owner.expect("appel hors processus")
}

fn debug_write(addr: u64, len: u64) -> Result<u64, u64> {
    if !(1..=DEBUG_MAX as u64).contains(&len) {
        return Err(BAD_ARGUMENT);
    }
    let mut buf = [0u8; DEBUG_MAX];
    let bytes = &mut buf[..len as usize];
    let pid = with(|s| {
        let p = s.processes.get_mut(caller(s));
        if p.debug_messages >= 16 {
            return Err(LIMIT);
        }
        let space = p.space.as_ref().unwrap();
        let valid = heap::with_pages(|m| Ok(space.copy_from_user(m, addr, bytes))).unwrap();
        if !valid {
            return Err(BAD_ADDRESS);
        }
        if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(BAD_ARGUMENT);
        }
        p.debug_messages += 1;
        Ok(p.pid.number)
    })?;
    let msg = core::str::from_utf8(bytes).expect("ASCII filtré");
    if !storage::time_marker(msg) {
        hal::log(format_args!("DEBUG pid={pid} {msg}"));
    }
    Ok(len)
}

/// Aléa cryptographique pour les programmes (TLS, SSH, nonces, clés).
/// Le tirage précède la prise du verrou du noyau ; la copie passe par le HHDM.
fn random_fill(addr: u64, len: u64, zero: u64) -> Result<u64, u64> {
    if zero != 0 || !(1..=RANDOM_MAX as u64).contains(&len) {
        return Err(BAD_ARGUMENT);
    }
    // Sans source fiable, aucun octet : un programme peut ignorer un
    // avertissement, pas une erreur.
    if !crate::alea::fiable() {
        return Err(REFUSED);
    }
    let mut buf = [0u8; RANDOM_MAX];
    let bytes = &mut buf[..len as usize];
    crate::alea::remplir(bytes);
    let copied = with(|s| tmp::copy_out(s, caller(s), addr, bytes));
    buf.fill(0);
    copied.map(|()| len).map_err(|_| BAD_ADDRESS)
}

/// v0.25.2 : bit d'un sélecteur ABI v1 dans le masque de filtrage, s'il en a un.
pub(super) fn bit_filtre(id: u64) -> Option<u128> {
    (id >> 16 == u64::from(VERSION) && id & 0xffff < 128).then(|| 1u128 << (id & 0x7f))
}

/// Dès qu'une restriction est posée, un numéro hors de la table est refusé
/// comme un appel retiré : un futur appel ne peut pas échapper au filtre.
pub(super) fn permis(filtre: Option<u128>, id: u64) -> bool {
    filtre.is_none_or(|m| bit_filtre(id).is_some_and(|b| m & b != 0))
}

/// Appels jamais retirés : sortie et restriction supplémentaire.
pub(super) fn filtre_minimal() -> u128 {
    bit_filtre(PROCESS_EXIT).unwrap() | bit_filtre(SYSCALL_FILTER).unwrap()
}

/// Restriction définitive et cumulative des appels permis (v0.25.2).
fn syscall_filter(bas: u64, haut: u64, zero: u64) -> Result<u64, u64> {
    if zero != 0 {
        return Err(BAD_ARGUMENT);
    }
    let masque = u128::from(haut) << 64 | u128::from(bas) | filtre_minimal();
    with(|s| {
        let p = s.processes.get_mut(caller(s));
        p.filtre = Some(p.filtre.map_or(masque, |f| f & masque));
    });
    Ok(0)
}

fn wait(key: u64, out: u64, len: u64) -> Result<u64, u64> {
    if len != WAIT_SIZE as u64 || out % 8 != 0 {
        return Err(BAD_ARGUMENT);
    }
    let _irq = Guard::new();
    loop {
        // La vérification des droits précède toute consultation de la cible.
        // Sous le même masque, consommer le résultat ou publier l’attente.
        let target = with(|s| {
            threads::status(s)?;
            let pid = caller(s);
            let p = s.processes.get_mut(pid);
            let right = [p.wait_right, p.pipe_reader_wait].into_iter().flatten()
                .find(|r| r.key() == key).ok_or(DENIED)?;
            if core::mem::replace(&mut p.wait_buffer, WaitBuffer::Idle) == WaitBuffer::Invalidated {
                return Err(BAD_ADDRESS);
            }
            let p = s.processes.get(pid);
            let child = s.processes.get(right.target);
            let space = p.space.as_ref().unwrap();
            if child.space.is_some() {
                if !heap::with_pages(|m| Ok(space.writable(m, out, WAIT_SIZE))).unwrap() {
                    return Err(BAD_ADDRESS);
                }
                s.processes.get_mut(pid).wait_buffer = WaitBuffer::Pending(out);
                s.processes.blocked_waits += 1;
                return Ok(Some(right.target));
            }
            let (kind, code): (u64, u64) = match child.outcome.unwrap() {
                Outcome::Exit(n) => (0, n),
                Outcome::Fault(_) => (1, 0),
            };
            let mut bytes = [0; WAIT_SIZE];
            bytes[..4].copy_from_slice(&VERSION.to_le_bytes());
            bytes[4..8].copy_from_slice(&(WAIT_SIZE as u32).to_le_bytes());
            bytes[8..16].copy_from_slice(&right.target.number.to_le_bytes());
            bytes[16..24].copy_from_slice(&kind.to_le_bytes());
            bytes[24..].copy_from_slice(&code.to_le_bytes());
            if !heap::with_pages(|m| Ok(space.copy_to_user(m, out, &bytes))).unwrap() {
                return Err(BAD_ADDRESS);
            }
            if p.terminal & crate::terminal::QUALIFY != 0 {
                hal::log(format_args!(
                    "CLI collecte pid={} cycles={}",
                    right.target.number,
                    hal::timer::counter() - child.exit_counter
                ));
            }
            let parent = s.processes.get_mut(pid);
            if parent.wait_right.is_some_and(|r| r.key() == key) {
                parent.wait_right = None;
            } else {
                parent.pipe_reader_wait = None;
            }
            s.processes.release_observer(right.target);
            Ok(None)
        })?;
        match target {
            None => return Ok(WAIT_SIZE as u64),
            Some(pid) => dispatch(Reason::Block(Wait::Process(pid))),
        }
    }
}

/// Les deux portes appellent cette fonction sur la pile privée, IRQ masquées.
/// Le contexte entier est sauvegardé avant de permettre une préemption.
pub(crate) fn call(id: u64, args: [u64; 3], pc: u64, sp: u64, level: &'static str) -> Reply {
    #[cfg(feature = "ethernet-2b-course")]
    ipc::course::entry(id, args[0]);
    threads::stop_if_dying();
    let (exec, stack, secondary, filtre) = with(|s| {
        #[cfg(all(feature="ethernet-v1-port",any(all(target_arch="x86_64",feature="net-q35-lab"),all(target_arch="aarch64",feature="net-arm-lab"))))]
        net_preparation::port_v1::compter(caller(s).number,id,args,s.stats.wakes);
        let space = s.processes.get(caller(s)).space.as_ref().unwrap();
        let exec = space.executable(pc);
        let member = s.thread(s.current()).user.as_ref().unwrap();
        let stack = (member.layout.bottom..=member.layout.top).contains(&sp);
        let secondary = member.secondary;
        let filtre = s.processes.get(caller(s)).filtre;
        if exec && stack && permis(filtre, id) {
            s.thread_mut(s.current()).in_syscall = true;
        }
        (exec, stack, secondary, filtre)
    });
    // Appel retiré par SYSCALL_FILTER ou hors de sa table : le processus est terminé, sans réponse
    // qui permettrait de sonder le masque.
    if !permis(filtre, id) {
        finish(
            Outcome::Fault(Fault { trap: "ABI", access: "appel", cause: "filtre", address: id, syndrome: 0 }),
            pc,
            level,
        );
    }
    if !exec || !stack || (cfg!(target_arch = "aarch64") && (sp % 16 != 0 || pc % 4 != 0)) {
        finish(
            Outcome::Fault(Fault {
                trap: "ABI",
                access: "retour",
                cause: "contexte",
                address: if !exec { pc } else { sp },
                syndrome: 0,
            }),
            pc,
            level,
        );
    }
    context::enable();
    let [a, b, c] = args;
    let result = match id {
        crate::terminal::SPAWN if a == crate::terminal::EXEC_TICKET && c == 0 =>
            ipc::exec::consume(b),
        // Les baux matériels, le terminal et le droit de suivi d’un enfant ont
        // un titulaire d’exécution unique. Les appels IPC publics gardent la
        // résolution ordinaire du handle et des droits dans la table du PID.
        crate::hardware::block::wire::PAGE_PORTAL | crate::hardware::block::PORTAL
        | crate::terminal::SPAWN | crate::terminal::PROCESS_SAMPLE | crate::terminal::CONSOLE
        | iw::SERVICE_PROCESS | tmp::wire::WORKER | iw::WORKER | iw::OFFER_STOP | iw::STOP | iw::OFFERED | PROCESS_WAIT if secondary => Err(DENIED),
        iw::WATCH => supervision::watch(a, b, c),
        cache::wire::CONTROL => cache::control(a, b, c),
        iw::SERVICE_PROCESS => ipc::service::process(a, b, c),
        tmp::wire::CAP | tmp::wire::CALL | tmp::wire::NEXT | tmp::wire::COMPLETE => tmp::call(id,a,b,c),
        tmp::wire::WORKER | iw::INFO | iw::WORKER | iw::OFFER_STOP | iw::STOP | iw::OFFERED => {
            ipc::instance_call(id, a, b, c)
        }
        THREAD_CREATE..=THREAD_NOTIFY => threads::call(id, args, pc, level),
        #[cfg(feature = "ethernet-2b-lab")]
        IPC_PUT | IPC_TAKE if ipc::mediation_measured() => ipc::timed_transfer(id, a, b, c),
        IPC_PUT | IPC_TAKE => ipc::transfer(id, a, b, c),
        IPC_CREATE..=IPC_BOOTSTRAP => ipc::call(id, args),
        crate::hardware::block::wire::PAGE_PORTAL => device_page(a, b, c),
        crate::hardware::block::PORTAL => portail(a, b, c),
        HEAP_RESIZE if c == 0 => with(|s| {
            let pid = caller(s);
            let space = s.processes.get_mut(pid).space.as_mut().unwrap();
            let value = heap::with_pages(|m| space.resize_heap(m, a, b)).map_err(|e| {
                if e == crate::memory::Error::Exhausted {
                    NO_MEMORY
                } else {
                    BAD_ARGUMENT
                }
            })?;
            #[cfg(feature = "nsh-hid-6e")]
            if s.input_shell == Some(pid) && b != a {
                let (data, stack) = space.page_counts();
                let pages = data + stack;
                s.input_peak_pages = s.input_peak_pages.max(pages);
                s.input_last_pages = pages;
            }
            if b < a {
                threads::invalidate_range(s, pid, b, a);
            }
            Ok(value)
        }),
        HEAP_RESIZE => Err(BAD_ARGUMENT),
        CLOCK_UTC if args == [0; 3] => crate::arch::rtc::seconds().ok_or(REFUSED),
        CLOCK_UTC => Err(BAD_ARGUMENT),
        IPC_FEATURES => ipc::features(a, b, c),
        PROCESS_ID => Ok(with(|s| caller(s).number)),
        THREAD_ID => Ok(with(|s| s.thread(s.current()).id.generation)),
        THREAD_YIELD => {
            yield_now();
            Ok(0)
        }
        PROCESS_EXIT => {
            hal::interrupts::mask();
            finish(Outcome::Exit(a), pc, level);
        }
        crate::terminal::PROCESS_SAMPLE => sample_process(a, b, c),
        crate::terminal::SPAWN => ipc::spawn_program(a, b, c),
        crate::terminal::CONSOLE => console_io(a, b, c),
        PROCESS_WAIT => wait(a, b, c),
        DEBUG_WRITE => debug_write(a, b),
        RANDOM_FILL => random_fill(a, b, c),
        SYSCALL_FILTER => syscall_filter(a, b, c),
        _ if id >> 16 != u64::from(VERSION) => Err(BAD_VERSION),
        _ => Err(UNKNOWN_CALL),
    };
    hal::interrupts::mask();
    threads::stop_if_dying();
    with(|s| {
        #[cfg(all(feature="ethernet-v1-port",any(all(target_arch="x86_64",feature="net-q35-lab"),all(target_arch="aarch64",feature="net-arm-lab"))))]
        if net_preparation::port_v1::profil_3b::detail::ACTIF {
            net_preparation::port_v1::profil_3b::detail::sortir(caller(s).number);
        }
        s.thread_mut(s.current()).in_syscall = false;
    });
    #[cfg(feature = "materiel-lab")]
    super::stop_if_requested();
    match result {
        Ok(value) => Reply { status: OK, value },
        Err(status) => Reply { status, value: 0 },
    }
}

// Port privé du pilote élu. Les seize appels ABI v1 et leurs sélecteurs restent inchangés.
#[inline(never)]
fn device_page(key: u64, desc: u64, addr: u64) -> Result<u64, u64> {
    use crate::hardware::block;
    let pid = with(|s| caller(s));
    if !block::admit(pid.number, key) {
        return Err(DENIED);
    }
    if desc % 8 != 0 {
        return Err(BAD_ARGUMENT);
    }
    let mut w = [0; 128];
    let mut page = [0; 4096];
    let valid = with(|s| {
        let space = s.processes.get(pid).space.as_ref().unwrap();
        heap::with_pages(|m| {
            Ok(space.copy_from_user(m, desc, &mut w)
                && if w[1] == block::wire::WRITE {
                    space.copy_from_user(m, addr, &mut page)
                } else {
                    space.writable(m, addr, page.len())
                })
        })
        .unwrap()
    });
    if !valid {
        return Err(BAD_ADDRESS);
    }
    block::page_command(pid.number, key, &w, &mut page)?;
    copier_reponse_disque(
        pid,
        key,
        addr,
        if w[1] == block::wire::READ {
            &page
        } else {
            &[]
        },
    )?;
    Ok(4096)
}

fn device(key: u64, addr: u64, size: u64) -> Result<u64, u64> {
    use crate::hardware::block;
    let pid = with(|s| caller(s));
    #[cfg(all(target_arch="x86_64",feature="vtd-natif-q35"))]
    if crate::hardware::physical_dma::reconnait_ethernet(pid.number,key) {
        if !crate::hardware::physical_dma::titulaire_ethernet(pid.number,key) {return Err(REVOKED);}
        let grand=crate::hardware::physical_dma::banc_q35::suite_ip() && size==1560;
        if (!grand && size!=128) || addr%8!=0 {return Err(BAD_ARGUMENT);}
        let mut copie=[0u8;1560];
        let wire=&mut copie[..size as usize];
        let valide=with(|s| {
            let espace=s.processes.get(pid).space.as_ref().unwrap();
            heap::with_pages(|m| Ok(espace.writable(m,addr,wire.len()) && espace.copy_from_user(m,addr,wire))).unwrap()
        });
        if !valide {return Err(BAD_ADDRESS);}
        // La liaison Q35 garde ensemble le contrôle, la commande et le solde.
        // Aucun verrou de l'ordonnanceur ne traverse un accès au port.
        let fermeture=wire[0]==4;
        super::ipc::liaison_ethernet::avis::commande(pid, key, wire)?;
        // La fermeture a consommé le droit ; aucune donnée de réponse à copier.
        if fermeture {return Ok(128);}
        if !crate::hardware::physical_dma::titulaire_ethernet(pid.number,key) {return Err(REVOKED);}
        return with(|s| {
            let espace=s.processes.get(pid).space.as_ref().ok_or(REVOKED)?;
            heap::with_pages(|m| Ok(espace.copy_to_user(m,addr,wire))).unwrap().then_some(size).ok_or(BAD_ADDRESS)
        });
    }
    #[cfg(pile_usb)]
    if let Some(i) = crate::hardware::usb::titulaire(pid.number, key) {
        return pilote_usb::appel(pid, i, addr, size);
    }
    #[cfg(pile_usb)]
    if comptes::titulaire(pid.number, key) {
        return comptes::appel(pid, addr, size);
    }
    #[cfg(pile_usb)]
    if taches::titulaire(pid.number, key) {
        return taches::appel(pid, addr, size);
    }
    #[cfg(pile_usb)]
    if comptes::fichiers(pid.number, key) {
        return comptes::appel_fichiers(pid, addr, size);
    }
    if !block::admit(pid.number, key) {
        return Err(DENIED);
    }
    if size != 128 || addr % 8 != 0 {
        return Err(BAD_ARGUMENT);
    }
    let mut wire = [0u8; 128];
    let valid = with(|s| {
        let space = s.processes.get(pid).space.as_ref().unwrap();
        heap::with_pages(|m| {
            Ok(space.writable(m, addr, 128) && space.copy_from_user(m, addr, &mut wire))
        })
        .unwrap()
    });
    if !valid {
        return Err(BAD_ADDRESS);
    }
    block::command(pid.number, key, &mut wire)?;
    copier_reponse_disque(pid, key, addr, &wire)?;
    Ok(128)
}

// Sur le BSP, aucun décès ou retrait ne peut séparer cette admission de la copie.
fn copier_reponse_disque(pid: Pid, key: u64, addr: u64, octets: &[u8]) -> Result<(), u64> {
    with(|s| livrer_disque(s, pid, key, addr, octets))
}

fn livrer_disque(s: &Core, pid: Pid, key: u64, addr: u64, octets: &[u8]) -> Result<(), u64> {
    if !crate::hardware::block::admit(pid.number, key) {
        return Err(REVOKED);
    }
    if octets.is_empty() {
        return Ok(());
    }
    let espace = s.processes.get(pid).space.as_ref().ok_or(REVOKED)?;
    if heap::with_pages(|m| Ok(espace.copy_to_user(m, addr, octets))).unwrap() {
        Ok(())
    } else {
        Err(BAD_ADDRESS)
    }
}

// Un seul terminal série. Les deux écrans possèdent chacun leur position.
static LINE_OPEN: AtomicBool = AtomicBool::new(false);
static SAVED_LINE_OPEN: AtomicBool = AtomicBool::new(false);
static ALTERNATE: AtomicBool = AtomicBool::new(false);

/// Chaque contrôle est construit ici. Aucune chaîne de contrôle ne provient d’un client.
fn present(action: u64, argument: u64) -> Result<u64, u64> {
    use crate::terminal_session as serial;
    use crate::terminal::*;
    if action == READ_TIMED && (1..=500).contains(&argument) {
        let start = crate::sched::ticks();
        loop {
            with(|s| threads::status(s))?;
            if let Some(b) = serial::input() {
                return Ok(b.into());
            }
            if crate::sched::ticks().wrapping_sub(start) >= argument {
                return Err(TIMED_OUT);
            }
            sleep(1)
        }
    }
    let _guard = Guard::new();
    if action == POSITION {
        let row = argument >> 16;
        let col = argument & 0xffff;
        if !(1..=u64::from(MAX_AXIS)).contains(&row) || !(1..=u64::from(MAX_AXIS)).contains(&col) {
            return Err(BAD_ARGUMENT);
        }
        // Trois chiffres au plus par axe. CUP accepte les zéros initiaux.
        let mut seq = *b"\x1b[000;000H";
        decimal(&mut seq[2..5], row);
        decimal(&mut seq[6..9], col);
        serial::output(core::str::from_utf8(&seq).unwrap()).map_err(|_| REFUSED)?;
        return Ok(0);
    }
    if action == ERASE_LINES && argument <= u64::from(MAX_AXIS) {
        for sequence in ["\r", "\x1b[K"].into_iter().chain((0..argument).flat_map(|_| ["\x1b[A", "\x1b[K"])) {
            serial::output(sequence).map_err(|_| REFUSED)?;
        }
        LINE_OPEN.store(false, Ordering::Relaxed);
        return Ok(0);
    }
    if argument != 0 {
        return Err(BAD_ARGUMENT);
    }
    let sequence = match action {
        FRESH_LINE if !LINE_OPEN.load(Ordering::Relaxed) => return Ok(0),
        FRESH_LINE => "\r\n",
        CLEAR_SCREEN => "\x1b[2J\x1b[H",
        ENTER_SCREEN => "\x1b[?1049h",
        LEAVE_SCREEN => "\x1b[?1049l",
        ERASE_EOL => "\x1b[K",
        QUERY_SIZE => "\x1b7\x1b[999;999H\x1b[6n\x1b8",
        _ => return Err(BAD_ARGUMENT),
    };
    serial::output(sequence).map_err(|_| REFUSED)?;
    match action {
        ENTER_SCREEN if !ALTERNATE.swap(true, Ordering::Relaxed) => {
            SAVED_LINE_OPEN.store(LINE_OPEN.swap(false, Ordering::Relaxed), Ordering::Relaxed);
        }
        LEAVE_SCREEN if ALTERNATE.swap(false, Ordering::Relaxed) => {
            LINE_OPEN.store(SAVED_LINE_OPEN.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        FRESH_LINE | CLEAR_SCREEN => LINE_OPEN.store(false, Ordering::Relaxed),
        _ => (),
    }
    Ok(0)
}
/// Les indices sont relatifs au lanceur. Aucun PID numérique ne désigne une cible.
fn sample_process(index: u64, address: u64, len: u64) -> Result<u64, u64> {
    use crate::terminal::{OBSERVE_SESSION, SAMPLE_BYTES};
    with(|s| {
        let owner = s.processes.get(caller(s));
        if owner.terminal & OBSERVE_SESSION == 0 {
            return Err(DENIED);
        }
        let space = owner.space.as_ref().unwrap();
        if len != SAMPLE_BYTES as u64 {
            return Err(BAD_ARGUMENT);
        }
        let target = match index {
            0 => owner,
            1 => match owner.wait_right {
                Some(right) => s.processes.get(right.target),
                None => return Ok(0),
            },
            _ => return Err(BAD_ARGUMENT),
        };
        let pages = target.space.as_ref().map_or(0, |space| {
            let (data, stack) = space.page_counts();
            (data + stack) as u64
        });
        let mut buf = [0; SAMPLE_BYTES];
        for (dst, value) in buf.chunks_exact_mut(8).zip([
            target.pid.number,
            u64::from(target.space.is_some()),
            pages,
        ]) {
            dst.copy_from_slice(&value.to_le_bytes());
        }
        if !heap::with_pages(|m| Ok(space.copy_to_user(m, address, &buf))).unwrap() {
            return Err(BAD_ADDRESS);
        }
        Ok(1)
    })
}
fn decimal(digits: &mut [u8], mut value: u64) {
    for digit in digits.iter_mut().rev() {
        *digit = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

/// Séquence d'un port STYLE. Toute autre combinaison de ses bits est refusée.
fn style(port: u64) -> Result<Option<[u8; 10]>, u64> {
    use crate::terminal::{STYLE, STYLE_BOLD, STYLE_COLOR, STYLE_UNDERLINE};
    if port & !0xff != STYLE {
        return Ok(None);
    }
    let bits = port & 0xff;
    let color = bits & 7;
    if bits == 0 || bits & !(STYLE_BOLD | STYLE_UNDERLINE | STYLE_COLOR | 7) != 0 || bits & STYLE_COLOR == 0 && color != 0 {
        return Err(BAD_ARGUMENT);
    }
    // Longueur fixe : graisse, soulignement (04) ou non (24), puis couleur ou 39, la couleur
    // ordinaire.
    let mut sequence = *b"\x1b[0;24;39m";
    if bits & STYLE_BOLD != 0 {
        sequence[2] = b'1';
    }
    if bits & STYLE_UNDERLINE != 0 {
        sequence[4] = b'0';
    }
    if bits & STYLE_COLOR != 0 {
        sequence[8] = b'0' + color as u8;
    }
    Ok(Some(sequence))
}

fn console_io(port: u64, address: u64, len: u64) -> Result<u64, u64> {
    use crate::terminal::*;
    #[cfg(pile_usb)]
    {
        let pid = with(|s| caller(s));
        if with(|s| s.processes.get(pid).tache) {
            return taches::console(pid, port, address, len);
        }
        if port == u64::from(TASK) {
            return taches::demander(pid, address, len);
        }
    }
    let (style, port) = match style(port)? {
        Some(sequence) => {
            // Un enfant n'a pas ces droits : il ne peut pas imiter l'invite de la session.
            let owner = INPUT | OUTPUT | EDIT;
            if with(|s| s.processes.get(caller(s)).terminal & owner != owner) {
                return Err(DENIED);
            }
            (Some(sequence), u64::from(OUTPUT))
        }
        None => (None, port),
    };
    let right = u8::try_from(port).map_err(|_| BAD_ARGUMENT)?;
    if right == SCREEN {
        // Focus grants presentation only. READ_TIMED would disclose UART input.
        #[cfg(feature = "nsh-hid-6e")]
        if with(|s| s.input_shell == Some(caller(s))) {
            if len != 0 || !matches!(address, FRESH_LINE | CLEAR_SCREEN | ERASE_EOL) {
                return Err(DENIED);
            }
            let _guard = Guard::new();
            with(|s| {
                if let Some((_, display)) = s.input_display.as_mut() {
                    match address {
                        CLEAR_SCREEN => display.clear(),
                        ERASE_EOL => display.erase_tail(),
                        FRESH_LINE if LINE_OPEN.load(Ordering::Relaxed) => display.write("\n"),
                        _ => (),
                    }
                }
            });
            return present(address, len);
        }
        let owner = INPUT | OUTPUT | EDIT;
        if with(|s| s.processes.get(caller(s)).terminal & owner != owner) {
            return Err(DENIED);
        }
        return present(address, len);
    }
    if right == ACCOUNTS {
        // La session interactive seule, jamais un programme qu'elle lance.
        let owner = INPUT | OUTPUT | EDIT;
        let pid = with(|s| caller(s));
        if with(|s| s.processes.get(pid).terminal & owner != owner) {
            return Err(DENIED);
        }
        #[cfg(pile_usb)]
        return comptes::demander(pid, address, len);
        #[cfg(not(pile_usb))]
        return Err(REFUSED);
    }
    let directory = right == DIRECTORY_COLOR;
    let right = if directory { OUTPUT } else { right };
    let sequence = style.as_ref().map(|s| core::str::from_utf8(s).unwrap()).or(directory.then_some("\x1b[34m"));
    if !matches!(right, INPUT | OUTPUT | ERROR | EDIT) {
        return Err(BAD_ARGUMENT);
    }
    let pid = with(|s| caller(s));
    if with(|s| s.processes.get(pid).terminal & right == 0) {
        return Err(DENIED);
    }
    if right == INPUT {
        if address > INPUT_IDLE || len != 0 {
            return Err(BAD_ARGUMENT);
        }
        loop {
            with(|s| threads::status(s))?;
            if let Some(b) = crate::terminal_session::input() {
                #[cfg(pile_usb)]
                taches::frappe();
                return Ok(b.into());
            }
            #[cfg(pile_usb)]
            if address == INPUT_IDLE && with(|s| s.processes.get(pid).terminal & EDIT != 0) {
                taches::interrompre()?;
            }
            sleep(1)
        }
    }
    // EDIT expose seulement les gestes du terminal nécessaires à l'éditeur de ligne.
    if right == EDIT {
        if len != 0 {
            return Err(BAD_ARGUMENT);
        }
        if address == 2 && with(|s| s.processes.get(pid).terminal & QUALIFY != 0) {
            let pages = with(|s| s.processes.get(pid).space.as_ref().unwrap().page_counts());
            let audit = heap::audit(true);
            measure("cli_repos");
            hal::log(format_args!(
                "CLI repos pages={} libres={} buddy={}",
                pages.0 + pages.1,
                audit.free_pages,
                audit.occupied
            ));
            return Ok(0);
        }
        let text = match address {
            0 => "\r",
            1 => "\x08",
            _ => return Err(BAD_ARGUMENT),
        };
        #[cfg(feature = "nsh-hid-6e")]
        with(|s| {
            if s.input_shell == Some(pid) && let Some((_, display)) = s.input_display.as_mut() {
                display.move_column(address == 0);
            }
        });
        crate::terminal_session::output(text).map_err(|_| REFUSED)?;
        return Ok(0);
    }
    let mut buffer = [0; DEBUG_MAX];
    let n = usize::try_from(len).map_err(|_| LIMIT)?;
    let bytes = buffer
        .get_mut(..n)
        .filter(|b| !b.is_empty())
        .ok_or(BAD_ARGUMENT)?;
    if !with(|s| {
        heap::with_pages(|m| {
            Ok(s.processes
                .get(pid)
                .space
                .as_ref()
                .unwrap()
                .copy_from_user(m, address, bytes))
        })
        .unwrap()
    }) {
        return Err(BAD_ADDRESS);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| BAD_ARGUMENT)?;
    // Les programmes peuvent imprimer du texte et changer de ligne. Seul EDIT contrôle le curseur.
    if text.chars().any(|c| c != '\n' && !printable(c)) {
        return Err(BAD_ARGUMENT);
    }
    let _guard = Guard::new();
    #[cfg(feature = "input-6d-lab")]
    if right == OUTPUT || right == ERROR {
        with(|s| {
            #[cfg(feature = "nsh-hid-6e")]
            let document = s.input_shell.is_some_and(|owner|
                s.processes.slots.get(owner.slot).and_then(Option::as_ref)
                    .filter(|p| p.pid == owner).and_then(|p| p.wait_right)
                    .is_some_and(|right| right.target == pid));
            #[cfg(not(feature = "nsh-hid-6e"))]
            let document = false;
            if let Some((owner, display)) = s.input_display.as_mut()
                && (*owner == pid || document) {
                display.write(text);
            }
        });
    }
    if let Some(sequence) = sequence {
        crate::terminal_session::output(sequence).map_err(|_| REFUSED)?;
    }
    for piece in text.split_inclusive('\n') {
        if let Some(line) = piece.strip_suffix('\n') {
            crate::terminal_session::output(line)
                .and_then(|_| crate::terminal_session::output("\r\n"))
                .map_err(|_| REFUSED)?;
        } else {
            crate::terminal_session::output(piece).map_err(|_| REFUSED)?;
        }
    }
    if sequence.is_some() {
        crate::terminal_session::output("\x1b[0m").map_err(|_| REFUSED)?;
    }
    LINE_OPEN.store(!text.ends_with('\n'), Ordering::Relaxed);
    Ok(len)
}

// La variante de laboratoire ajoute uniquement un destinataire privé.
// Hors campagne, conserver la résolution du portail matériel existant.
#[cfg(not(feature = "ethernet-bail-ram"))]
use self::device as portail;

#[cfg(feature = "ethernet-oem-ram")]
use ipc::thread_probe::ethernet::portail_oem as portail;

#[cfg(all(feature = "ethernet-bail-ram", not(feature = "ethernet-oem-ram")))]
fn portail(key: u64, addr: u64, size: u64) -> Result<u64, u64> {
    {
        // La ligne Limine est déjà retirée lors des appels utilisateur.
        // Seule la présence du bail privé sous le verrou du domaine sélectionne le banc.
        let _guard = Guard::new();
        if let Some(r) = with(|s| {
            let pid = caller(s);
            ipc::thread_probe::ethernet::si_actif(s, pid, key, addr, size)
        }) {
            return r;
        }
    }
    device(key, addr, size)
}
