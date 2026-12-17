//! Profil QEMU. Un courtier remet une décision privée du vérificateur au
//! bénéficiaire enregistré. Aucun quota d'autorité n'est ajouté au vérificateur.
use super::traffic::{dword, input, word};
use super::*;

#[path = "session_display_lab.rs"]
mod display;
#[path = "session_pipeline_lab.rs"]
mod pipeline;
#[path = "exec_snapshot_lab.rs"]
mod snapshot;
#[path="session_admin_lab.rs"]
pub(super) mod administration;
pub(super) use administration::attach as attach_administration;
pub(super) use display::attach as attach_display;
pub(super) use display::publish as publish_files;
pub(super) fn drain_files(s:&mut Core, child:Pid) {
    if s.processes.duplex_files.position(child.number).is_none() { return; }
    let stores = s.processes.relays.each_ref().map(|route| route.as_ref().map(|r|r.storage));
    for storage in stores.into_iter().flatten() { display::drain(s,storage,child); }
}
pub(super) use display::observe_child as observe_display;
pub(super) use pipeline::attach as attach_pipeline;

#[path="selection_vfs_lab.rs"]
mod selection;
pub(in crate::sched::process) use selection::dispatch as private_launch;

const MAX_TRANSFERS: usize = 8;
#[derive(Clone, Copy)]
struct Lease {
    sequence: u64,
    id: [u8; 32],
    limit: u64,
    subject: [u8;16],
}
#[derive(Clone, Copy)]
enum Asset {
    Ticket(u64),
    Stream {
        source: Reference,
        leaf: Reference,
        direction: u32,
    },
}
#[derive(Clone, Copy)]
struct Offer {
    seq: u64,
    lease: Lease,
    recipient: Pid,
    instance: Instance,
    asset: Asset,
    deadline: u64,
}
pub(in crate::sched::process) struct Route {
    shell: Pid,
    issuer: Pid,
    relay: Pid,
    storage: Pid,
    authorizations: Reference,
    attestations: Reference,
    admission: Option<snapshot::Admission>,
    reader: Option<pipeline::Reader>,
    pipe_root: Option<Reference>,
    bridge: selection::Bridge,
    captures: [Option<display::Capture>; 2],
    administrative: [Option<administration::Channel>; 2],
    console_route: bool,
    shell_instance: Instance,
    auth_port: u64,
    relay_port: u64,
    authentication: Reference,
    live: Option<Lease>,
    down: bool,
    last: u64,
    offer: Option<Offer>,
    staged: Option<Offer>,
    received: Vec<(Reference, Pid)>,
    receipt: Option<(Offer, Res<u64>)>,
}

pub(super) fn bound_file_child(s:&Core, shell:Pid, child:Pid, id:[u8;32])->bool {
    s.processes.relays.iter().flatten().any(|route|route.shell==shell
        && route.live.is_some_and(|lease|lease.id==id && lease.limit>time_ms())
        && live(s,shell).is_ok_and(|process|process.instance==route.shell_instance)
        && !route.down && display::bound_files(s,route,child))
}

pub(super) fn has_file_child(s: &Core) -> bool {
    s.processes.relays.iter().flatten().any(|route|display::has_file_child(s,route))
}

fn live(s: &Core, pid: Pid) -> Res<&Process> {
    s.processes.slots[pid.slot]
        .as_ref()
        .filter(|p| p.pid == pid && p.space.is_some() && p.outcome.is_none())
        .ok_or(REVOKED)
}
fn full(p: &Process) -> Res<[u8; 32]> {
    p.instance
        .identity(crate::boot_id::current())
        .map(|id| id.encode())
        .ok_or(REFUSED)
}
fn time_ms() -> u64 {
    ticks().saturating_mul(1000) / u64::from(HZ)
}

pub(super) fn register(
    s: &mut Core,
    shell: Pid,
    issuer: Pid,
    relay: Pid,
    storage: Pid,
    auth_port: u64,
    relay_port: u64,
) -> Res<()> {
    // Deux instances désignées au boot, aucune réutilisation d'un slot
    // tant que son ancienne route et ses ressources sont encore présentes.
    let at = s.processes.relays.iter().position(Option::is_none).ok_or(LIMIT)?;
    if s.processes.relays.iter().flatten().any(|r| r.shell == shell || r.relay == relay)
        || shell == issuer
        || issuer == relay
        || relay == shell
    {
        return Err(REFUSED);
    }
    // Trouver la seule conversation de connexion créée par le noyau,
    // pas les mots de DATA que le shell peut modifier. Une ambiguïté refuse.
    let mut roots = s.ipc.ends.ids().filter_map(|i| {
        let ep = s.ipc.ends.get(i);
        let root = s.ipc.node(ep.root)?;
        if ep.owner != shell.number || root.rights != 0 { return None; }
        let has = |peer:Pid| s.ipc.nodes.ids().any(|j| {
            let n=s.ipc.nodes.get(j);
            n.parent==root.id && n.holder as usize==peer.slot && n.rights==SEND|RECEIVE
        });
        (has(shell) && has(issuer)).then_some(root.id)
    });
    let authentication=roots.next().ok_or(DENIED)?;
    if roots.next().is_some() { return Err(DENIED); }
    let shell_instance = live(s, shell)?.instance;
    live(s, issuer)?;
    live(s, relay)?;
    let mut received = Vec::new();
    received
        .try_reserve_exact(MAX_TRANSFERS)
        .map_err(|_| NO_MEMORY)?;
    // Retrouver les deux routes privées câblées avant le démarrage du courtier.
    // Aucun handle ni PID lu dans une page modifiable par un invité ne fait foi.
    let lane = |direction| {
        let mut roots = s.ipc.ends.ids().filter_map(|i| {
            let end = s.ipc.ends.get(i);
            let root = s.ipc.node(end.root)?;
            (end.owner == issuer.number
                && root.rights == direction
                && s.ipc.nodes.ids().any(|j| {
                    let n = s.ipc.nodes.get(j);
                    n.parent == root.id
                        && n.holder as usize == storage.slot
                        && n.rights == (if direction == SEND { RECEIVE } else { SEND })
                }))
            .then_some(end.id)
        });
        let only = roots.next().ok_or(DENIED)?;
        if roots.next().is_some() {
            return Err(REFUSED);
        }
        Ok(only)
    };
    let authorizations = lane(SEND)?;
    let attestations = lane(RECEIVE)?;
    s.processes.relays[at] = Some(Route {
        shell,
        issuer,
        relay,
        storage,
        authorizations,
        attestations,
        admission: None,
        reader: None,
        pipe_root: None,
        bridge: selection::Bridge::default(),
        captures: [None; 2],
        administrative: [None; 2],
        console_route: live(s,shell)?.terminal & (crate::terminal::OUTPUT | crate::terminal::ERROR) == (crate::terminal::OUTPUT | crate::terminal::ERROR),
        shell_instance,
        auth_port,
        relay_port,
        authentication,
        live: None,
        down: false,
        last: 0,
        offer: None,
        staged: None,
        received,
        receipt: None,
    });
    let count = |p: Pid| {
        s.ipc
            .ends
            .ids()
            .filter(|&i| s.ipc.ends.get(i).owner == p.number)
            .count()
    };
    hal::log(format_args!(
        "NXRELAY branche shell={} verificateur={} courtier={} racines_auth={} racines_courtier={}",
        shell.number,
        issuer.number,
        relay.number,
        count(issuer),
        count(relay)
    ));
    Ok(())
}

fn discard(s: &mut Core, o: Option<Offer>) {
    if let Some(Offer {
        asset: Asset::Stream { leaf, .. },
        ..
    }) = o
        && let Some(n) = s.ipc.node(leaf)
        && n.reserved
        && n.holder == ABSENT
    {
        s.ipc.nodes.remove(leaf.slot());
        s.ipc.prune(n.parent);
    }
}
fn withdraw(s: &mut Core, r: &mut Route) {
    selection::remove(s,r);
    if live(s, r.storage).is_ok() && r.console_route {
        service::config(s, r.storage, 72, &[0]);
    }
    pipeline::abandon(s, r);
    if let Some(node) = r.pipe_root.take().and_then(|root| s.ipc.node(root)) {
        s.ipc.revoke(node);
        s.ipc.close(node);
    }
    administration::revoke(s,r);
    display::revoke(s, r);
    r.admission = None;
    discard(s, r.offer.take());
    discard(s, r.staged.take());
    r.receipt = None;
    let lease = r.live.take();
    for (node, _) in r.received.drain(..) {
        // La remise de flux ne crée qu'une feuille, sans GRANT ni MANAGE.
        if let Some(n) = s.ipc.node(node) {
            s.ipc.close(n);
        }
    }
    if let Some(l) = lease {
        exec::end_session(s, r.shell, l.id);
    }
    s.flush_ipc();
}

pub(in crate::sched::process) fn retired(s: &mut Core, pid: Pid) {
    drain_files(s,pid);
    for at in 0..2 { if let Some(mut r) = s.processes.relays[at].take() {
        if [r.shell, r.issuer, r.storage].contains(&pid) {
            withdraw(s, &mut r);
        } else if pid == r.relay {
            let pending = r.offer.is_some() || r.staged.is_some();
            let delivered = r.received.len();
            withdraw(s, &mut r);
            let outstanding = live(s, r.shell).map_or(0, |p| p.exec.len());
            hal::log(format_args!(
                "NXRELAY apres retrait tickets_shell={outstanding}"
            ));
            r.down = true;
            hal::log(format_args!(
                "NXRELAY panne en_attente={pending} feuilles_retirees={delivered}"
            ));
            s.processes.relays[at] = Some(r);
        } else {
            administration::retired(s,&mut r,pid);
            display::retire_input(s, &mut r, pid);
            if r.offer.is_some_and(|o| o.recipient == pid) {
                discard(s, r.offer.take());
            }
            if r.staged.is_some_and(|o| o.recipient == pid) {
                discard(s, r.staged.take());
            }
            r.received.retain(|(_, p)| *p != pid);
            s.processes.relays[at] = Some(r);
        }
    }
    }
}

pub(super) fn expire(s: &mut Core) {
    let now = time_ms();
    for at in 0..2 {
    let Some(mut r) = s.processes.relays[at].take() else { continue; };
    if r.live.is_some_and(|l| now >= l.limit) {
        withdraw(s, &mut r);
    }
    administration::reap(s,&mut r);
    pipeline::tick(s, &mut r);
    exec::reap_undelivered(s, r.shell);
    if r.offer.is_some_and(|o| now >= o.deadline) {
        discard(s, r.offer.take());
    }
    if r.staged.is_some_and(|o| now >= o.deadline) {
        discard(s, r.staged.take());
    }
    s.processes.relays[at] = Some(r);
    }
}

fn validate_recipient(s: &Core, r: &Route, id: [u8; 32], dest: &[u8]) -> Res<(Pid, Instance)> {
    let p = s
        .processes
        .slots
        .iter()
        .flatten()
        .find(|p| {
            p.space.is_some()
                && p.outcome.is_none()
                && full(p).is_ok_and(|identity| identity == dest)
        })
        .ok_or(DENIED)?;
    if p.pid != r.shell && !exec::session_child(s, r.shell, p.pid, id) {
        return Err(DENIED);
    }
    Ok((p.pid, p.instance))
}

// Le parent exerce sa propre autorité sur son contrôleur. La feuille est
// réservée ici avant l'offre. Le courtier ne peut ni la créer ni en choisir le masque.
fn stage(s: &mut Core, r: &mut Route, root: Node, q: &[u8]) -> Res<u64> {
    let id: [u8; 32] = q[8..40].try_into().unwrap();
    let lease = r.live.filter(|l| l.id == id).ok_or(REVOKED)?;
    if q[40..72] != full(live(s, r.shell)?)? || q[88..96] != root.key.to_le_bytes() {
        return Err(DENIED);
    }
    let (recipient, instance) = validate_recipient(s, r, id, &q[96..128])?;
    let direction = match word(q, 80) {
        2 => SEND,
        3 => RECEIVE,
        _ => return Err(BAD_ARGUMENT),
    };
    let deadline = word(q, 72);
    if deadline <= time_ms() || deadline > lease.limit {
        return Err(TIMED_OUT);
    }
    if r.staged.is_some() || r.offer.is_some() {
        return Err(WOULD_BLOCK);
    }
    if r.received
        .iter()
        .filter(|(n, _)| s.ipc.node(*n).is_some())
        .count()
        >= MAX_TRANSFERS
    {
        return Err(LIMIT);
    }
    s.ipc.relay_direction(r.shell, root, direction)?;
    let leaf = s.ipc.reserve_child(root, direction)?;
    let asset = Asset::Stream {
        source: root.id,
        leaf,
        direction,
    };
    r.staged = Some(Offer {
        seq: 0,
        lease,
        recipient,
        instance,
        asset,
        deadline,
    });
    Ok(128)
}

fn decision(s: &mut Core, r: &mut Route, seq: u64) -> Res<u64> {
    if let Some((prior, result)) = r.receipt
        && prior.seq == seq
    {
        let lease = r.live.ok_or(REVOKED)?;
        if lease.id != prior.lease.id
            || time_ms() >= prior.deadline
            || live(s, prior.recipient)?.instance != prior.instance
        {
            return Err(REVOKED);
        }
        let key = result?;
        match prior.asset {
            Asset::Ticket(_) => exec::delivery(s, prior.recipient, key, r.issuer, lease.id)?,
            Asset::Stream {
                leaf, direction, ..
            } => {
                if s.ipc.lookup(prior.recipient, key, direction)?.id != leaf {
                    return Err(REVOKED);
                }
            }
        }
        return Ok(key);
    }
    let o = r.offer.filter(|o| o.seq == seq).ok_or(DENIED)?;
    r.offer = None;
    let result = (|| {
        let lease = r.live.ok_or(REVOKED)?;
        if lease.id != o.lease.id || live(s, o.recipient)?.instance != o.instance {
            return Err(REVOKED);
        }
        if time_ms() >= lease.limit || time_ms() >= o.deadline {
            return Err(TIMED_OUT);
        }
        match o.asset {
            Asset::Ticket(key) => {
                exec::delivery(s, o.recipient, key, r.issuer, lease.id)?;
                Ok(key)
            }
            Asset::Stream {
                source,
                leaf,
                direction,
            } => {
                let root = s.ipc.node(source).ok_or(REVOKED)?;
                let n = s
                    .ipc
                    .node(leaf)
                    .filter(|n| {
                        n.parent == source
                            && n.reserved
                            && n.holder == ABSENT
                            && n.rights == direction
                    })
                    .ok_or(REVOKED)?;
                s.ipc.relay_direction(r.shell, root, direction)?;
                r.received.retain(|(node, _)| s.ipc.node(*node).is_some());
                if r.received.len() == MAX_TRANSFERS {
                    return Err(LIMIT);
                }
                let local = s.ipc.free_local(o.recipient)?;
                let key = s.ipc.key()?;
                s.ipc.provision(o.recipient)?;
                s.ipc.install(o.recipient, local, n.id, key);
                s.ipc.relay_attached(root, o.recipient, direction);
                r.received.push((leaf, o.recipient));
                Ok(key)
            }
        }
    })();
    if result.is_err() {
        discard(s, Some(o));
    }
    r.receipt = Some((o, result));
    result
}

fn authorized(s: &mut Core, r: &mut Route, seq: u64, q: &[u8]) -> Res<u64> {
    let shell = live(s, r.shell)?;
    if shell.instance != r.shell_instance || q[40..72] != full(shell)? {
        return Err(DENIED);
    }
    let id: [u8; 32] = q[8..40].try_into().unwrap();
    let deadline = word(q, 72);
    if id == [0; 32] || seq <= r.last {
        return Err(REFUSED);
    }
    match &q[..8] {
        b"NXRBIND1" => {
            if q[80..96] == [0; 16]
                || q[96..] != [0; 32]
                || r.live.is_some()
                || deadline <= time_ms()
                || deadline > time_ms().saturating_add(60_000)
            {
                return Err(DENIED);
            }
            if r.console_route {
                service::config(s, r.storage, 73, &[word(q, 80), word(q, 88)]);
                service::config(s, r.storage, 72, &[seq]);
            }
            r.live = Some(Lease {
                sequence: seq,
                id,
                limit: deadline,
                subject:q[80..96].try_into().unwrap(),
            });
            let instance=s.processes.get(r.shell).instance.identity(crate::boot_id::current()).ok_or(REVOKED)?.encode();
            let mut record=[0u8;80];record[..8].copy_from_slice(b"NXR2SES1");
            record[8..16].copy_from_slice(&r.shell.number.to_le_bytes());
            record[16..48].copy_from_slice(&instance);record[48..].copy_from_slice(&id);
            nova_r2_session_observe(record.as_ptr(),record.len());
        }
        b"NXMGEXE1" | b"NXMGEXE2" => {
            let lease=r.live.filter(|l|l.id==id).ok_or(REVOKED)?;
            if q[72..88]!=lease.subject || q[88..104]==[0;16] || word(q,104)>=1<<63
                || q[112..128]==[0;16] {return Err(DENIED);}
            // Aucune décision d'origine sur une image encore en construction.
            if r.admission.is_some() || r.reader.is_some() {return Err(WOULD_BLOCK);}
            if &q[..8]==b"NXMGEXE2" {
                // Le registre authentifié a contrôlé les portes EXEC avant
                // cette demande. Cette étape constate séparément la route et
                // l'absence locale de délégation fichier enfant ou préparée.
                if display::has_file_child(s,r) {return Err(WOULD_BLOCK);}
            } else {
                exec::membership_independent(s,r.issuer,lease.subject,[7;16])?;
            }
        }
        b"NXRSTOP1" => {
            if q[72..] != [0; 56] || r.live.is_some_and(|l| l.id != id) {
                return Err(DENIED);
            }
            withdraw(s, r);
        }
        b"NXROFFR1" => {
            let lease = r.live.filter(|l| l.id == id).ok_or(REVOKED)?;
            if r.offer.is_some() {
                return Err(WOULD_BLOCK);
            }
            if deadline <= time_ms() || deadline > lease.limit {
                return Err(TIMED_OUT);
            }
            let kind = word(q, 80);
            let key = word(q, 88);
            let dest: [u8; 32] = q[96..128].try_into().unwrap();
            let (recipient, instance) = validate_recipient(s, r, id, &dest)?;
            let asset = match kind {
                1 => {
                    exec::delivery(s, recipient, key, r.issuer, id)?;
                    Asset::Ticket(key)
                }
                2 | 3 => {
                    let direction = if kind == 2 { SEND } else { RECEIVE };
                    let pending = r.staged.ok_or(DENIED)?;
                    let Asset::Stream {
                        source,
                        direction: mask,
                        ..
                    } = pending.asset
                    else {
                        return Err(DENIED);
                    };
                    let root = s.ipc.lookup(r.shell, key, MANAGE)?;
                    if pending.recipient != recipient
                        || pending.instance != instance
                        || pending.lease.id != id
                        || pending.deadline < deadline
                        || root.id != source
                        || direction != mask
                    {
                        return Err(DENIED);
                    }
                    r.staged = None;
                    pending.asset
                }
                _ => return Err(BAD_ARGUMENT),
            };
            r.offer = Some(Offer {
                seq,
                lease,
                recipient,
                instance,
                asset,
                deadline,
            });
            r.receipt = None;
        }
        _ => return Err(BAD_ARGUMENT),
    }
    r.last = seq;
    Ok(128)
}

// Seul le canal privé configuré au boot accepte les ordres. Le courtier ne
// choisit aucune identité et ne présente qu'un numéro d'offre sur son port.
pub(super) fn intercept_route(s: &mut Core, at: usize, p: Pid, sys: u64, args: [u64; 3]) -> Option<Res<u64>> {
    let proc = s.processes.get(p);
    if proc.service_owner.is_some()
        && proc.service_id == service::RELAY_ID
        && matches!(
            sys,
            IPC_CREATE | IPC_DUP | IPC_GIVE | IPC_REVOKE | IPC_CANCEL
        )
    {
        return Some(Err(DENIED));
    }
    let route = s.processes.relays[at].as_ref()?;
    if sys==IPC_NOTIFY && selection::handles_notify(s,route,p,args) {
        let mut r=s.processes.relays[at].take().unwrap();
        let result=selection::notify(s,&mut r,p,args);
        s.processes.relays[at]=Some(r);
        return Some(result);
    }
    if p == route.storage && sys == IPC_NOTIFY && args[2] == 0x4e585246454e43 {
        let endpoint = route.attestations;
        return Some((|| {
            if args[1] != 0 || s.ipc.lookup(p, args[0], SEND)?.endpoint != endpoint {
                return Err(DENIED);
            }
            let mut r = s.processes.relays[at].take().ok_or(REVOKED)?;
            exec::registry_fence(s, r.shell);
            r.admission = None;
            pipeline::abandon(s, &mut r);
            s.processes.relays[at] = Some(r);
            Ok(0)
        })());
    }
    if p == route.storage && sys == IPC_NOTIFY && args[2] == 0x4e585246534944 {
        return Some((|| {
            let n = s.ipc.lookup(p, args[0], SEND)?;
            let lease = route.live.ok_or(REVOKED)?;
            if n.endpoint != route.attestations
                || args[1] != lease.sequence
                || time_ms() >= lease.limit
            {
                return Err(REVOKED);
            }
            Ok(lease.sequence)
        })());
    }
    if let Some(result)=administration::intercept(s,route,p,sys,args) {return Some(result);}
    if let Some(result) = display::intercept(s, route, p, sys, args) {
        return Some(result);
    }
    if sys == IPC_SEND
        && (p == route.issuer || p == route.storage)
        && let Ok(node) = s.ipc.lookup(p, args[0], SEND)
        && ((p == route.issuer && node.endpoint == route.authorizations)
            || (p == route.storage && node.endpoint == route.attestations))
    {
        let frame = match input::<160>(proc.space.as_ref()?, args[1], args[2], 160, false) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        if &frame[32..35] == b"NXL" {
            if dword(&frame, 24) != 128 || frame[35] != b'D' {
                return Some(Err(BAD_ARGUMENT));
            }
            let mut r = s.processes.relays[at].take().unwrap();
            let status = snapshot::operation(s, &mut r, p, &frame[32..]);
            s.processes.relays[at] = Some(r);
            return Some(status);
        }
    }
    if route.down && p == route.issuer && args[0] == route.auth_port {
        // La mort du courtier a déjà retiré toutes les délégations du canal.
        return Some(Err(REVOKED));
    }
    if p == route.shell
        && sys == IPC_SEND
        && let Ok(root) = s.ipc.lookup(p, args[0], MANAGE)
        && s.ipc.ends.get(root.endpoint.slot()).pipe.is_some()
    {
        let frame = match input::<160>(proc.space.as_ref()?, args[1], args[2], 160, false) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        if &frame[32..40] != b"NXRSTAG1" {
            return None;
        }
        if dword(&frame, 24) != 128 {
            return Some(Err(BAD_ARGUMENT));
        }
        let mut r = s.processes.relays[at].take().unwrap();
        let status = stage(s, &mut r, root, &frame[32..]);
        s.processes.relays[at] = Some(r);
        return Some(status);
    }
    if p == route.issuer && args[0] == route.auth_port && sys == IPC_NOTIFY && args[2] == 1 {
        if let Err(e) = s.ipc.lookup(p, args[0], SEND) {
            return Some(Err(e));
        }
        if route.receipt.is_none_or(|(o, _)| o.seq != args[1]) {
            return Some(Err(WOULD_BLOCK));
        }
        let mut r = s.processes.relays[at].take().unwrap();
        let res = decision(s, &mut r, args[1]).and_then(|key| {
            // Le courtier peut disparaître après sa décision. Seul le vérificateur
            // constate la remise avant d'annoncer un ticket consommable au shell.
            if let Some((offer, _)) = r.receipt
                && matches!(offer.asset, Asset::Ticket(_))
            {
                exec::release_to(s, offer.recipient, key)?;
            }
            Ok(key)
        });
        s.processes.relays[at] = Some(r);
        return Some(res);
    }
    if p == route.issuer && args[0] == route.auth_port && sys != IPC_SEND {
        return Some(Err(DENIED));
    }
    if p == route.issuer && sys == IPC_SEND && args[0] == route.auth_port {
        let frame = match input::<160>(
            s.processes.get(p).space.as_ref()?,
            args[1],
            args[2],
            160,
            false,
        ) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        if &frame[32..40] == b"NXRELAY1" && dword(&frame, 24) == 8 {
            let seq = word(&frame, 16);
            if route.offer.is_none_or(|o| o.seq != seq)
                && route.receipt.is_none_or(|(o, _)| o.seq != seq)
            {
                return Some(Err(DENIED));
            }
            return None;
        }
        if dword(&frame, 24) != 128
            || !matches!(&frame[32..40], b"NXRBIND1" | b"NXRSTOP1" | b"NXROFFR1" | b"NXMGEXE1" | b"NXMGEXE2")
        {
            return Some(Err(DENIED));
        }
        if let Err(e) = s.ipc.lookup(p, args[0], SEND) {
            return Some(Err(e));
        }
        let mut r = s.processes.relays[at].take().unwrap();
        let status = authorized(s, &mut r, word(&frame, 16), &frame[32..]);
        s.processes.relays[at] = Some(r);
        return Some(status);
    }
    if p == route.relay && sys == IPC_SEND && args[0] == route.relay_port {
        let ack = match input::<160>(proc.space.as_ref()?, args[1], args[2], 160, false) {
            Ok(a) => a,
            Err(e) => return Some(Err(e)),
        };
        let Some((offer, result)) = route.receipt else {
            return Some(Err(DENIED));
        };
        let (status, value) = match result {
            Ok(key) => (OK, key),
            Err(e) => (e, 0),
        };
        if word(&ack, 16) != offer.seq
            || dword(&ack, 24) != 16
            || word(&ack, 32) != status
            || word(&ack, 40) != value
            || ack[48..].iter().any(|b| *b != 0)
        {
            return Some(Err(DENIED));
        }
        return None;
    }
    if p == route.relay && sys == IPC_NOTIFY && args[0] == route.relay_port {
        if args[2] != 0 {
            return Some(Err(BAD_ARGUMENT));
        }
        if let Err(e) = s.ipc.lookup(p, args[0], SEND) {
            return Some(Err(e));
        }
        let mut r = s.processes.relays[at].take().unwrap();
        let status = decision(s, &mut r, args[1]);
        s.processes.relays[at] = Some(r);
        return Some(status);
    }
    None
}

pub(super) fn owns_session(s: &Core, shell: Pid, id: [u8; 32]) -> bool {
    s.processes.relays.iter().flatten().any(|r| {
        r.shell == shell && r.live.is_some_and(|l| l.id == id && time_ms() < l.limit)
    })
}
pub(in crate::sched::process) fn timer(s: &mut Core) {
    for at in 0..2 {
        if let Some(mut r) = s.processes.relays[at].take() {
            selection::tick(s, &mut r);
            s.processes.relays[at] = Some(r);
        }
    }
    expire(s);
}

// Routage R2 privé, inclus uniquement dans l'export de qualification.
// Les indices restent internes ; aucun appelant ne fournit une route à employer.
fn route_for(s: &Core, owner: Pid) -> Res<usize> {
    let mut found = s.processes.relays.iter().enumerate()
        .filter_map(|(i, r)| r.as_ref().filter(|r| r.shell == owner).map(|_| i));
    let i = found.next().ok_or(REVOKED)?;
    if found.next().is_some() { return Err(DENIED); }
    Ok(i)
}

pub(super) fn intercept(s: &mut Core, p: Pid, sys: u64, mut args: [u64; 3]) -> Option<Res<u64>> {
    const LIST: u64 = 0x4e5841444c495354;
    const FENCE: u64 = 0x4e585246454e43;
    const FSID: u64 = 0x4e585246534944;
    const VALIDATE: u64 = 0x4e585656414c;
    let proc = s.processes.get(p);
    if proc.service_owner.is_some() && matches!(proc.service_id, 21 | 26)
        && matches!(sys, IPC_CREATE | IPC_DUP | IPC_GIVE | IPC_REVOKE | IPC_CANCEL) {
        return Some(Err(DENIED));
    }
    if sys == IPC_NOTIFY && args[2] & !1 == 0x4e584644524e0000 {
        return Some((|| {
            let endpoint = s.ipc.lookup(p,args[0],SEND)?.endpoint;
            if !s.processes.relays.iter().flatten().any(|r|r.storage==p && r.attestations==endpoint) {
                return Err(DENIED);
            }
            let lane = (args[2] & 1) as usize;
            if !s.processes.duplex_files.release(p.number,args[1],lane) { return Err(REVOKED); }
            service::config(s,p,96+16*lane,&[0;16]);
            hal::log(format_args!("NXDUPLEX phase=libre child={} lane={lane}",args[1]));
            Ok(0)
        })());
    }
    if sys == IPC_NOTIFY && args[2] == FENCE {
        // Un changement de tête invalide tous les tickets préparés. Il ne
        // ferme pas les sessions indépendantes encore autorisées.
        let endpoint = match s.ipc.lookup(p, args[0], SEND) {
            Ok(n) => n.endpoint, Err(e) => return Some(Err(e)),
        };
        if args[1] != 0 || !s.processes.relays.iter().flatten()
            .any(|r| p == r.storage && endpoint == r.attestations) {
            return Some(Err(DENIED));
        }
        for i in 0..2 {
            if let Some(mut r) = s.processes.relays[i].take() {
                exec::registry_fence(s, r.shell);
                r.admission = None;
                pipeline::abandon(s, &mut r);
                s.processes.relays[i] = Some(r);
            }
        }
        return Some(Ok(0));
    }
    if sys == IPC_NOTIFY && args[2] == LIST {
        let i = (args[1] / 2) as usize;
        if i >= 2 { return Some(Err(DENIED)); }
        let r = match s.processes.relays[i].as_ref() {
            Some(r) => r, None => return Some(Err(REVOKED)),
        };
        if p != r.issuer { return Some(Err(DENIED)); }
        args[1] %= 2;
        return intercept_route(s, i, p, sys, args);
    }
    let mut selected = None;
    let mut protected = false;
    // Une enveloppe de chargement passe sur le port partagé du stockage.
    // La session ou le nonce attesté, jamais le nom de l'ELF, désigne sa route.
    let mut loading = None;
    if sys == IPC_SEND && s.processes.relays.iter().flatten().any(|r| {
        s.ipc.lookup(p, args[0], SEND).is_ok_and(|n|
            (p == r.issuer && n.endpoint == r.authorizations)
            || (p == r.storage && n.endpoint == r.attestations))
    }) {
        let f = match input::<160>(proc.space.as_ref()?, args[1], args[2], 160, false) {
            Ok(f) => f, Err(e) => return Some(Err(e)),
        };
        if &f[32..35] == b"NXL" {
            protected = true;
            if dword(&f, 24) != 128 || f[35] != b'D' { return Some(Err(BAD_ARGUMENT)); }
            loading = Some(f);
        }
    }
    for (i, r) in s.processes.relays.iter().enumerate() {
        let Some(r) = r.as_ref() else { continue; };
        let belongs = if let Some(f) = loading.as_ref() {
            let q = &f[32..];
            match &q[..8] {
                b"NXLDOPEN" => r.live.is_some_and(|l| q[24..56] == l.id),
                b"NXLDTAKE" => r.live.is_some_and(|l| q[8..40] == l.id),
                _ => r.admission.as_ref().is_some_and(|a| a.matches_request(&q[8..24])),
            }
        } else if p == r.storage && sys == IPC_NOTIFY && args[2] == FSID {
            protected = true;
            r.live.is_some_and(|l| l.sequence == args[1])
        } else if p == r.storage && sys == IPC_NOTIFY && args[1] == VALIDATE {
            protected = true;
            r.bridge.matches_sequence(args[2])
        } else {
            p == r.shell || p == r.relay
                || (p == r.issuer && args[0] == r.auth_port)
                || r.captures.iter().flatten().any(|c| c.belongs(p))
                || r.administrative.iter().flatten().any(|c| c.belongs(p, r.issuer, args[0]))
        };
        if belongs {
            if selected.replace(i).is_some() { return Some(Err(DENIED)); }
        }
    }
    match selected {
        Some(i) => intercept_route(s, i, p, sys, args),
        None if protected => Some(Err(DENIED)),
        None => None,
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn nova_r2_session_observe(frame:*const u8,len:usize) {
    core::hint::black_box((frame,len));
}
