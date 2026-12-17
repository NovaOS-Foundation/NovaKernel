//! Droits locaux à usage unique. Seul le raccord privé d'admission peut en émettre.
use super::*;
#[cfg(feature="novaauth-sessions-lab")]
include!("exec_membership_lab.rs");
#[cfg(feature="novaauth-sessions-lab")]
#[path="exec_authority_lab.rs"]
mod authority;
#[cfg(feature="novaauth-sessions-lab")]
pub(super) use authority::intercept as authority_intercept;
#[cfg(feature="novaauth-sessions-lab")]
pub(super) use authority::resources as resource_trace;
#[cfg(feature="novaauth-sessions-lab")]
pub(in crate::sched::process) use authority::retired_resources;
#[cfg(feature="novaauth-sessions-lab")]
include!("exec_delivery_lab.rs");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub session: [u8; 32],
    pub domain: [u8; 16],
    pub holder: [u8; 16],
    pub installation: [u8; 16],
    pub epoch: u64,
    /// Numéro stable attribué par le registre pour INFO v1 dans la plage des installations.
    pub app: u64,
    pub object: user::ObjectRevision,
    pub digest: [u8; 32],
}

/// Décision d'admission interne. La sonde n'ouvre aucune porte de provisionnement
/// aux applications. Un raccord NovaAuth devra fournir sa propre décision authentifiée.
pub(super) struct Permit {
    issuer: Pid,
    owner: Pid,
    instance: Instance,
    binding: Binding,
    #[cfg(feature="novaauth-sessions-lab")]
    authority_head: Option<[u8;32]>,
}

impl Permit {
    pub(super) fn fixture(
        _boot: &super::tmp_probe::TicketBoot,
        s: &Core,
        issuer: Pid,
        owner: Pid,
        binding: Binding,
    ) -> Res<Self> {
        if issuer == owner {
            return Err(DENIED);
        }
        current(s, issuer)?;
        Ok(Self {
            issuer,
            owner,
            instance: current(s, owner)?.instance,
            binding,
            #[cfg(feature="novaauth-sessions-lab")]
            authority_head: None,
        })
    }
}

enum State {
    Ready(user::SealedImage, Vec<u8>),
    Claimed,
    Published(Pid),
    Failed(u64),
}

pub(in crate::sched::process) struct Ticket {
    key: u64,
    issuer: Pid,
    owner: Instance,
    binding: Binding,
    deadline: u64,
    #[cfg(feature="novaauth-sessions-lab")]
    relayed: Option<bool>,
    #[cfg(feature="novaauth-sessions-lab")]
    flow: (u8,u64),
    #[cfg(feature="novaauth-sessions-lab")]
    scope:[u64;3],
    revoked: bool,
    state: State,
    #[cfg(feature="novaauth-sessions-lab")]
    remote: Option<authority::Remote>,
    #[cfg(feature="novaauth-sessions-lab")]
    authentication_epoch:u64,
    #[cfg(feature="novaauth-sessions-lab")]
    administrative:Option<(super::session_relay::administration::Permit,[u8;32])>,
}

#[cfg(not(feature="novaauth-sessions-lab"))]
pub(super) fn claiming(p: &Process) -> bool {
    p.exec
        .first()
        .is_some_and(|t| matches!(t.state, State::Claimed))
}

#[cfg(feature="novaauth-sessions-lab")]
pub(super) fn claiming(p: &Process) -> bool {
    p.exec
        .first()
        .is_some_and(|t| matches!(t.state, State::Claimed) || authority::pending(t))
}

fn current(s: &Core, pid: Pid) -> Res<&Process> {
    s.processes.slots[pid.slot]
        .as_ref()
        .filter(|p| p.pid == pid && p.outcome.is_none())
        .ok_or(REVOKED)
}

fn validate(s: &Core, owner: Pid, t: &Ticket) -> Res<()> {
    let p = current(s, owner)?;
    s.ipc.lookup(owner, t.key, RECEIVE)?;
    current(s, t.issuer)?;
    if p.instance != t.owner || t.revoked {
        return Err(REVOKED);
    }
    if ticks() >= t.deadline {
        return Err(TIMED_OUT);
    }
    Ok(())
}

pub(super) fn issue(
    s: &mut Core,
    permit: Permit,
    image: user::SealedImage,
    config: Vec<u8>,
    deadline: u64,
) -> Res<u64> {
    #[cfg(feature="novaauth-sessions-lab")]
    authority::resources(s,permit.owner,"avant_ticket");
    let Permit {
        issuer,
        owner,
        instance,
        binding,
        #[cfg(feature="novaauth-sessions-lab")]
        authority_head,
    } = permit;
    current(s, issuer)?;
    let p = current(s, owner)?;
    if p.instance != instance
        || p.instance.identity(crate::boot_id::current()).is_none()
        || !p.principal
        || binding.session == [0; 32]
        || binding.installation == [0; 16]
        || binding.holder == [0; 16]
        || binding.domain == [0; 16]
        || binding.epoch == 0
        || binding.app >> 63 != 1
        || image.object() != binding.object
        || image.digest() != binding.digest
    {
        return Err(DENIED);
    }
    #[cfg(feature="novaauth-sessions-lab")]
    let header=if config.starts_with(b"NXADMIN1"){80}else if config.starts_with(b"NXEXEC01"){64}else{crate::terminal::HEADER};
    #[cfg(feature="novaauth-sessions-lab")]
    if config.len() > crate::terminal::ARG_MAX + header {
        return Err(LIMIT);
    }
    #[cfg(not(feature="novaauth-sessions-lab"))]
    if config.len() > crate::terminal::ARG_MAX + crate::terminal::HEADER {
        return Err(LIMIT);
    }
    if deadline <= ticks() {
        return Err(TIMED_OUT);
    }
    if !p.exec.is_empty() {
        return Err(LIMIT);
    }
    s.processes
        .get_mut(owner)
        .exec
        .try_reserve_exact(1)
        .map_err(|_| NO_MEMORY)?;
    let key = s.ipc.create(owner)?;
    let root = s.ipc.lookup(owner, key, ALL)?;
    #[cfg(feature="novaauth-sessions-lab")]
    let remote=match authority_head {
        Some(head)=>match authority::attach(s,owner,key,head) {
            Ok(value)=>Some(value),Err(e)=>{s.ipc.close(root);return Err(e);}
        },None=>None,
    };
    // SEND est interprété uniquement par le protocole de reçu. Aucun GRANT/MANAGE.
    s.ipc.nodes.get_mut(root.id.slot()).rights = SEND | RECEIVE;
    let slot = s.processes.get_mut(owner);
    slot.exec.push(Ticket {
        key,
        issuer,
        owner: slot.instance,
        binding,
        deadline,
        #[cfg(feature="novaauth-sessions-lab")]
        relayed: None,
        #[cfg(feature="novaauth-sessions-lab")]
        flow: (0,0),
        #[cfg(feature="novaauth-sessions-lab")]
        scope:[0;3],
        revoked: false,
        state: State::Ready(image, config),
        #[cfg(feature="novaauth-sessions-lab")]
        remote,
        #[cfg(feature="novaauth-sessions-lab")]
        administrative:None,
        #[cfg(feature="novaauth-sessions-lab")]
        authentication_epoch:0,
    });
    Ok(key)
}

pub(super) fn is_port(s: &Core, owner: Pid, key: u64) -> bool {
    s.processes
        .get(owner)
        .exec
        .first()
        .is_some_and(|t| t.key == key)
}

fn ticket(s: &Core, owner: Pid, key: u64) -> Res<&Ticket> {
    current(s, owner)?
        .exec
        .first()
        .filter(|t| t.key == key)
        .ok_or(DENIED)
}

fn invalidate(t: &mut Ticket, reason: u64) {
    #[cfg(feature="novaauth-sessions-lab")]
    authority::cancel(t);
    t.revoked = true;
    if matches!(t.state, State::Ready(..)) {
        t.state = State::Failed(reason);
    }
}

pub(super) fn revoke(s: &mut Core, issuer: Pid, owner: Pid, binding: Binding) -> Res<()> {
    current(s, owner)?;
    let t = s.processes.get_mut(owner).exec.first_mut().ok_or(DENIED)?;
    if t.issuer != issuer || t.binding != binding {
        return Err(DENIED);
    }
    invalidate(t, REVOKED);
    Ok(())
}

pub(in crate::sched::process) fn retired(s: &mut Core, dead: Pid) {
    s.processes.get_mut(dead).exec = Vec::new();
    for p in s.processes.slots.iter_mut().flatten() {
        if let Some(t) = p.exec.first_mut()
            && t.issuer == dead
        {
            invalidate(t, REVOKED);
        }
    }
}

pub(super) fn outcome(s: &Core, owner: Pid, key: u64) -> Res<(Pid, Option<u64>)> {
    let t = ticket(s, owner, key)?;
    match t.state {
        #[cfg(feature="novaauth-sessions-lab")]
        State::Published(child) => Ok((
            child,
            [current(s,owner)?.wait_right,current(s,owner)?.pipe_reader_wait].into_iter().flatten().find(|w|w.target==child)
                .map(WaitRight::key),
        )),
        #[cfg(not(feature="novaauth-sessions-lab"))]
        State::Published(child) => Ok((
            child,
            current(s, owner)?
                .wait_right
                .filter(|w| w.target == child)
                .map(WaitRight::key),
        )),
        State::Failed(code) => Err(code),
        _ => Err(WOULD_BLOCK),
    }
}

pub(super) fn acknowledge(s: &mut Core, owner: Pid, key: u64) -> Res<()> {
    #[cfg(feature="novaauth-sessions-lab")]
    if authority::pending(ticket(s,owner,key)?) {return Err(WOULD_BLOCK);}
    if !matches!(
        ticket(s, owner, key)?.state,
        State::Published(_) | State::Failed(_)
    ) {
        return Err(WOULD_BLOCK);
    }
    let root = s.ipc.lookup(owner, key, 0)?;
    s.processes.get_mut(owner).exec.clear();
    s.ipc.close(root);
    Ok(())
}

pub(in crate::sched::process) fn consume(key: u64) -> Res<u64> {
    let owner = with(|s| s.thread(s.current()).owner.unwrap());
    #[cfg(feature="novaauth-sessions-lab")]
    authority::wait(owner,key)?;
    let (image, config, app) = with(|s| {
        #[cfg(feature="novaauth-sessions-lab")]
        super::session_relay::expire(s);
        let t = ticket(s, owner, key)?;
        #[cfg(feature="novaauth-sessions-lab")]
        if t.relayed==Some(false) {return Err(DENIED);}
        #[cfg(feature="novaauth-sessions-lab")]
        if t.relayed==Some(true) && !super::session_relay::owns_session(s,owner,t.binding.session) {return Err(REVOKED);}
        if !matches!(t.state, State::Ready(..)) {
            return Err(match t.state {
                State::Failed(e) => e,
                _ => REFUSED,
            });
        }
        if let Err(e) = validate(s, owner, t) {
            invalidate(&mut s.processes.get_mut(owner).exec[0], e);
            return Err(e);
        }
        let p = s.processes.get_mut(owner);
        #[cfg(feature="novaauth-sessions-lab")]
        let reader=p.exec[0].flow.0==2;
        #[cfg(feature="novaauth-sessions-lab")]
        if p.pipe_reader_wait.is_some() || (p.pending_reader.is_some()!=reader) || (p.wait_right.is_some() && !reader) {
            return Err(LIMIT);
        }
        #[cfg(not(feature="novaauth-sessions-lab"))]
        if p.wait_right.is_some() || p.pending_reader.is_some() || p.pipe_reader_wait.is_some() {
            return Err(LIMIT);
        }
        let t = &mut p.exec[0];
        #[cfg(feature="novaauth-sessions-lab")]
        authority::start(t)?;
        let State::Ready(image, config) = core::mem::replace(&mut t.state, State::Claimed) else {
            unreachable!()
        };
        Ok((image, config, t.binding.app))
    })?;
    let result = (|| {
        let space =
            heap::with_pages(|m| UserSpace::installed(m, &image, &config)).map_err(|e| {
                if e == crate::memory::Error::Exhausted {
                    NO_MEMORY
                } else {
                    REFUSED
                }
            })?;
        drop(image);
        drop(config);
        let _guard = Guard::new();
        let child = publish_image(space, None, app, None).map_err(launch_error)?;
        let admitted = tmp::prepare(child.0).and_then(|()| {
            with(|s| {
                #[cfg(feature="novaauth-sessions-lab")]
                super::session_relay::expire(s);
                validate(s, owner, ticket(s, owner, key)?)?;
                #[cfg(feature="novaauth-sessions-lab")]
                let (role,control)=ticket(s,owner,key)?.flow;
                #[cfg(feature="novaauth-sessions-lab")]
                if role!=0 {
                    let t=ticket(s,owner,key)?;
                    super::session_relay::attach_display(s,owner,child.0,t.binding,t.scope,role&3!=3,role&4!=0,authority::child_scope(t)?)?;
                    if role&3>=2 {super::session_relay::attach_pipeline(s,owner,child.0,role&3,control)?;}
                }
                let p = s.processes.get_mut(owner);
                #[cfg(feature="novaauth-sessions-lab")]
                if role!=2 && p.wait_right.is_some() {
                    return Err(LIMIT);
                }
                #[cfg(not(feature="novaauth-sessions-lab"))]
                if p.wait_right.is_some() {
                    return Err(LIMIT);
                }
                #[cfg(feature="novaauth-sessions-lab")]
                if let Some((permit,head))=ticket(s,owner,key)?.administrative {
                    let binding=ticket(s,owner,key)?.binding;
                    super::session_relay::attach_administration(s,owner,child.0,binding,permit,head)?;
                }
                #[cfg(feature="novaauth-sessions-lab")]
                authority::created(s,owner,child.0)?;
                #[cfg(feature="novaauth-sessions-lab")]
                let p = s.processes.get_mut(owner);
                let wait = WaitRight { target: child.0 };
                #[cfg(feature="novaauth-sessions-lab")]
                if role==2 {p.pipe_reader_wait=Some(wait);} else {p.wait_right=Some(wait);}
                #[cfg(not(feature="novaauth-sessions-lab"))]
                {
                    p.wait_right = Some(wait);
                }
                p.exec[0].state = State::Published(child.0);
                #[cfg(feature="novaauth-sessions-lab")]
                {
                    let id=p.exec[0].binding.session;
                    if super::session_relay::owns_session(s,owner,id) {
                        s.processes.get_mut(child.0).session_origin=Some((owner,id));
                        super::session_relay::observe_display(s,owner,child.0);
                    }
                }
                #[cfg(feature="novaauth-sessions-lab")]
                super::session_relay::publish_files(s,owner,child.0);
                Ok(wait.key())
            })
        });
        if admitted.is_ok() {
            core::mem::forget(child);
        } else {
            retire_unpublished(child);
        }
        admitted
    })();
    if let Err(e) = result {
        with(|s| {
            if ticket(s, owner, key).is_ok() {
                #[cfg(feature="novaauth-sessions-lab")]
                authority::failed(&mut s.processes.get_mut(owner).exec[0]);
                s.processes.get_mut(owner).exec[0].state = State::Failed(e);
            }
        });
    }
    result
}
