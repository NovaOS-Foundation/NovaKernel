//! Canaux de restitution du profil de lancement. Seul nsh possède la console.
//! Un envoi acquitté a déjà été lu par le shell, même si l'enfant sort aussitôt.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Capture {
    child: Pid,
    input: Option<Reference>,
    writer: u64,
    files: [Option<Reference>; 2],
    roots: [Option<Reference>; 2],
    reads: [u64; 2],
}

pub(in crate::sched::process::ipc) fn attach(
    s: &mut Core,
    shell: Pid,
    child: Pid,
    binding: exec::Binding,
    scope: [u64; 3],
    stdout: bool,
    stdin: bool,
    operation: [u8;16],
) -> Res<()> {
    let mask = crate::terminal::OUTPUT | crate::terminal::ERROR;
    let at = route_for(s, shell)?;
    let selected = s.processes.relays[at].as_ref().ok_or(REVOKED)?;
    if !owns_session(s, shell, binding.session)
        || (selected.console_route && live(s, shell)?.terminal & mask != mask)
        || selected.down || live(s, shell)?.instance != selected.shell_instance
        || (!selected.console_route && stdin)
        || (scope != [0; 3] && (scope[0] == 0 || scope[1] == 0 || operation == [0; 16]
            || selected.live.is_none_or(|lease| lease.subject != binding.holder))) {
        return Err(DENIED);
    }
    let r = s.processes.relays[at].as_ref().ok_or(REVOKED)?;
    let available = r
        .captures
        .iter()
        .position(|entry| {
            entry.is_none_or(|c| {
                let p = s.processes.get(shell);
                s.processes.duplex_files.position(c.child.number).is_none() && ![p.wait_right, p.pipe_reader_wait]
                    .into_iter()
                    .flatten()
                    .any(|w| w.target == c.child)
            })
        })
        .ok_or(LIMIT)?;
    let storage = r.storage;
    let physical = if scope != [0; 3] {
        live(s, storage)?;
        Some(s.processes.duplex_files.reserve(storage.number, child.number).ok_or(LIMIT)?)
    } else { None };
    let output = if stdout {
        service::channel(s, child, Some(shell), SEND)?
    } else {
        (0, 0)
    };
    if physical.is_some() { pool_sample(s,child,"sortie"); }
    let error = service::channel(s, child, Some(shell), SEND)?;
    if physical.is_some() { pool_sample(s,child,"erreur"); }
    let roots = [
        if stdout {
            Some(s.ipc.lookup(child, output.0, SEND)?.id)
        } else {
            None
        },
        Some(s.ipc.lookup(child, error.0, SEND)?.id),
    ];
    service::config(s, child, 2, &[output.0, error.0]);
    let mut files = [None; 2];
    if let Some(physical) = physical {
        let tx = service::channel(s, child, Some(storage), SEND)?;
        pool_sample(s,child,"fichier_tx");
        let rx = service::channel(s, child, Some(storage), RECEIVE)?;
        pool_sample(s,child,"fichier_rx");
        files = [
            Some(s.ipc.lookup(child, tx.0, SEND)?.id),
            Some(s.ipc.lookup(child, rx.0, RECEIVE)?.id),
        ];
        service::config(s, child, 4, &[tx.0, rx.0]);
        let mut data = [0; 13];
        data[..5].copy_from_slice(&[tx.1, rx.1, scope[0], scope[1], scope[2]]);
        let mut ids = [0u8; 64];
        ids[..16].copy_from_slice(&binding.holder);
        ids[16..32].copy_from_slice(&binding.installation);
        ids[32..].copy_from_slice(&binding.digest);
        for (dst, word) in data[5..].iter_mut().zip(ids.chunks_exact(8)) {
            *dst = u64::from_le_bytes(word.try_into().unwrap());
        }
        service::config(s, storage, 97 + physical * 16, &data);
        let operation: [u64;2] = core::array::from_fn(|i|u64::from_le_bytes(operation[i*8..i*8+8].try_into().unwrap()));
        service::config(s, storage, 110 + physical * 16, &operation);
        // Le marqueur sera publié après l’enregistrement de l’enfant.
    }
    let (input, writer) = if stdin {
        // Le shell a déjà son contrôleur inter-étages pour le producteur.
        let owner = if stdout { shell } else { child };
        let key = s.ipc.pipe_open(owner, false)?;
        let root = s.ipc.pipe_check(owner, key, None)?;
        let ends = (|| {
            let read = s.ipc.attach_stream(root, child, true, "stdin")?;
            let write = s.ipc.attach_stream(root, shell, false, "stdin-nsh")?;
            service::config(s, child, 1, &[read]);
            // Seules les feuilles directionnelles sont exposées aux processus.
            s.ipc.nodes.get_mut(root.id.slot()).rights = 0;
            Ok(write)
        })();
        match ends {
            Ok(send) => (Some(root.id), send),
            Err(e) => {
                s.ipc.revoke(root);
                s.ipc.close(root);
                return Err(e);
            }
        }
    } else {
        (None, 0)
    };
    s.processes.relays[at].as_mut().unwrap().captures[available] = Some(Capture {
        child,
        input,
        writer,
        files,
        roots,
        reads: [output.1, error.1],
    });
    Ok(())
}

pub(super) fn attach_catalog_reader(s:&mut Core,shell:Pid,child:Pid,session:[u8;32])->Res<()>{
    if !owns_session(s,shell,session){return Err(REVOKED);}
    let at=route_for(s,shell)?;
    let r=s.processes.relays[at].as_ref().ok_or(REVOKED)?;
    let available=r.captures.iter().position(|entry|entry.is_none_or(|c|{
        let parent=s.processes.get(shell);
        s.processes.duplex_files.position(c.child.number).is_none() && ![parent.wait_right,parent.pipe_reader_wait].into_iter().flatten().any(|w|w.target==c.child)
    })).ok_or(LIMIT)?;
    let out=service::channel(s,child,Some(shell),SEND)?;
    let err=service::channel(s,child,Some(shell),SEND)?;
    let roots=[Some(s.ipc.lookup(child,out.0,SEND)?.id),Some(s.ipc.lookup(child,err.0,SEND)?.id)];
    service::config(s,child,480,&[0x4e585652415731,out.0,err.0]);
    let r=s.processes.relays[at].as_mut().unwrap();
    r.captures[available]=Some(Capture{child,input:None,writer:0,files:[None;2],roots,reads:[out.1,err.1]});
    Ok(())
}

fn pool_sample(s: &Core, child: Pid, phase: &str) {
    let max_roots = s.processes.slots.iter().flatten()
        .map(|p| s.ipc.root_count(p.pid.number)).max().unwrap_or(0);
    let (ends, nodes, handles, waits) = s.ipc.budget_usage(child);
    let free = heap::with_pages(|m| Ok(m.free_pages()));
    hal::log(format_args!("NXDUPLEX phase={phase} child={} roots={} max_roots={max_roots} endpoints={ends} nodes={nodes} handles={handles} waits={waits} cadres_ipc={} cadres_libres={free:?}", child.number,s.ipc.root_count(child.number),s.ipc.pages()));
}
pub(in crate::sched::process::ipc) fn publish(s:&mut Core, owner:Pid, child:Pid) {
    if s.processes.duplex_files.position(child.number).is_none() { return; }
    // Route et stockage sont épinglés sous Core de la réservation à la création.
    let at = route_for(s,owner).expect("route de la création");
    let storage = s.processes.relays[at].as_ref().unwrap().storage;
    let lane = s.processes.duplex_files.activate(storage.number,child.number).expect("réservation de la création");
    service::config(s, storage, 96 + 16 * lane, &[child.number]);
    pool_sample(s,child,"actif");
}
pub(in crate::sched::process::ipc) fn drain(s:&mut Core, storage:Pid, child:Pid) {
    if let Some(lane) = s.processes.duplex_files.drain(storage.number,child.number)
        && live(s,storage).is_ok() {
        service::config(s,storage,96+16*lane,&[child.number | (1u64<<63)]);
    }
}
pub(super) fn bound_files(s:&Core, route:&Route, child:Pid)->bool {
    route.captures.iter().flatten().any(|capture| capture.child==child
        && capture.files.iter().all(|root|
            root.is_some_and(|root|s.ipc.node(root).is_some_and(|node|
                s.ipc.ends.get(node.endpoint.slot()).owner==child.number))
        ))
}

pub(super) fn has_file_child(s: &Core, r: &Route) -> bool {
    r.captures.iter().flatten().any(|c|c.files.iter().flatten().any(|n|s.ipc.node(*n).is_some())
        && live(s,c.child).is_ok())
}

pub(super) fn retire_input(s: &mut Core, route: &mut Route, child: Pid) {
    if let Some(c) = route
        .captures
        .iter_mut()
        .flatten()
        .find(|c| c.child == child)
        && let Some(n) = c.input.take().and_then(|root| s.ipc.node(root))
    {
        c.writer = 0;
        s.ipc.close(n);
    }
}

pub(super) fn revoke(s: &mut Core, r: &mut Route) {
    for c in r.captures.iter_mut().filter_map(Option::take) {
        drain(s, r.storage, c.child);
        super::super::administration_output_probe::forget(s, c.child);
        for root in c
            .roots
            .into_iter()
            .chain(c.files)
            .chain([c.input])
            .flatten()
        {
            if let Some(n) = s.ipc.node(root) {
                s.ipc.revoke(n);
                s.ipc.close(n);
            }
        }
    }
}

pub(super) fn intercept(s: &Core, r: &Route, p: Pid, sys: u64, args: [u64; 3]) -> Option<Res<u64>> {
    const GET: u64 = 0x4e58_4f55_5400;
    if p == r.shell && sys == IPC_NOTIFY && (GET..=GET + 2).contains(&args[2]) {
        return Some((|| {
            let n = s.ipc.lookup(p, args[0], SEND)?;
            let end = s.ipc.ends.get(n.endpoint.slot());
            if end.owner != p.number
                || end.root != r.authentication
                || n.parent != r.authentication
                || n.rights != SEND|RECEIVE
                || s.ipc.node(r.authentication).is_none_or(|root| root.rights!=0)
                || !s.ipc.nodes.ids().any(|i| {
                    let v = s.ipc.nodes.get(i);
                    v.parent == r.authentication && v.holder as usize == r.issuer.slot && v.rights == SEND|RECEIVE
                })
                || r.live.is_none_or(|l| l.limit <= time_ms())
            {
                return Err(DENIED);
            }
            let c = r
                .captures
                .iter()
                .flatten()
                .find(|c| c.child.number == args[1])
                .ok_or(DENIED)?;
            let shell = s.processes.get(p);
            if ![shell.wait_right, shell.pipe_reader_wait]
                .into_iter()
                .flatten()
                .any(|w| w.target == c.child)
            {
                return Err(DENIED);
            }
            if args[2] == GET + 2 {
                Ok(c.writer)
            } else {
                Ok(c.reads[(args[2] - GET) as usize])
            }
        })());
    }
    let c = r.captures.iter().flatten().find(|c| c.child == p)?;
    let n = s.ipc.lookup(p, args[0], SEND).ok()?;
    if !c.roots.contains(&Some(n.id)) {
        return None;
    }
    match sys {
        IPC_SEND => {
            let frame = match input::<160>(
                live(s, p).ok()?.space.as_ref()?,
                args[1],
                args[2],
                160,
                false,
            ) {
                Ok(frame) => frame,
                Err(code) => return Some(Err(code)),
            };
            if word(&frame, 16) != 0 || !(1..=128).contains(&dword(&frame, 24)) {
                return Some(Err(BAD_ARGUMENT));
            }
            if dword(&frame, 28) == 0 {
                Some(Err(WOULD_BLOCK))
            } else {
                None
            }
        }
        IPC_CLOSE => None,
        _ => Some(Err(DENIED)),
    }
}

impl Capture { pub(super) fn belongs(&self, p:Pid)->bool {self.child==p} }


pub(in crate::sched::process::ipc) fn observe_child(s: &mut Core, owner: Pid, child: Pid) {
    let capture = route_for(s,owner).ok().and_then(|at|s.processes.relays[at].as_ref()).and_then(|r| {
        let lease=r.live?;
        if r.shell!=owner {return None;}
        r.captures.iter().flatten().find(|c|c.child==child).map(|c| (lease.id,c.roots,c.reads))
    });
    let result = capture.ok_or(DENIED).and_then(|(sid,roots,reads)| {
        super::super::administration_output_probe::attach(s,owner,child,sid,roots,reads)
    });
    if result.is_err() {super::super::administration_output_probe::invalid();}
}
