//! Admission conjointe. NovaAuth autorise le titulaire et la session, le service
//! P9 atteste la vue. Le courtier et le shell ne peuvent alimenter ces deux voies.
use super::*;

pub(super) struct Admission {
    request: [u8; 16],
    holder: [u8; 16],
    head: [u8; 32],
    session: [u8; 32],
    argv: Vec<u8>,
    argv_len: usize,
    scope: [u64; 3],
    role: u8,
    locale: u8,
    control: u64,
    binding: Option<exec::Binding>,
    staging: Option<user::ImageStaging>,
    sealed: Option<user::SealedImage>,
    administrative:Option<administration::Permit>,
    authentication_epoch:Option<u64>,
}
fn geometry(_: crate::memory::Error) -> u64 {
    REFUSED
}

pub(super) fn operation(s: &mut Core, r: &mut Route, p: Pid, q: &[u8]) -> Res<u64> {
    let lease = r.live.ok_or(REVOKED)?;
    if r.down || lease.limit <= time_ms() {
        return Err(REVOKED);
    }
    if &q[..8] == b"NXLDTAKE" && p == r.issuer {
        return pipeline::take(s, r, q);
    }
    let request: [u8; 16] = q[8..24].try_into().unwrap();
    if request == [0; 16] {
        return Err(BAD_ARGUMENT);
    }
    if &q[..8] == b"NXLDOPEN" && p == r.issuer {
        if q[24..56] != lease.id
            || q[56..72] == [0; 16]
            || q[72..104] == [0; 32]
            || !matches!(q[112], 0 | 1 | 2 | 3 | 5 | 7)
            || !matches!(q[113], 0 | 2)
            || q[114..120] != [0; 6]
            || (q[112] & 3 >= 2) != (word(q, 120) != 0)
        {
            return Err(DENIED);
        }
        if r.admission.is_some() {
            return Err(WOULD_BLOCK);
        }
        let len = usize::try_from(word(q, 104)).map_err(|_| LIMIT)?;
        if !(1..=crate::terminal::ARG_MAX).contains(&len) {
            return Err(LIMIT);
        }
        let mut argv = Vec::new();
        argv.try_reserve_exact(len).map_err(|_| NO_MEMORY)?;
        r.admission = Some(Admission {
            request,
            holder: q[56..72].try_into().unwrap(),
            head: q[72..104].try_into().unwrap(),
            session: lease.id,
            argv,
            argv_len: len,
            scope: [0; 3],
            role: q[112],
            locale: q[113],
            control: word(q, 120),
            binding: None,
            staging: None,
            sealed: None,
            administrative:None,
            authentication_epoch:None,
        });
        return Ok(128);
    }
    let a = r
        .admission
        .as_mut()
        .filter(|a| a.request == request && a.session == lease.id)
        .ok_or(DENIED)?;
    match &q[..8] {
        b"NXLDABRT" if p == r.issuer || p == r.storage => {
            r.admission = None;
        }
        b"NXLDARGV" if p == r.issuer => {
            let offset = word(q, 24) as usize;
            let n = word(q, 32) as usize;
            if n == 0
                || n > 88
                || offset != a.argv.len()
                || offset.checked_add(n).is_none_or(|end| end > a.argv_len)
                || q[40 + n..].iter().any(|v| *v != 0)
            {
                return Err(BAD_ARGUMENT);
            }
            a.argv.extend_from_slice(&q[40..40 + n]);
        }
        b"NXLDMETA" if p == r.storage => {
            let app = word(q, 104);
            let object = word(q, 112);
            let revision = word(q, 120);
            if a.binding.is_some()
                || q[24..40] != a.holder
                || q[40..72] != a.head
                || q[72..88] == [0; 16]
                || q[88..104] == [0; 16]
                || app >> 63 != 1
                || object == 0
                || revision == 0
            {
                return Err(DENIED);
            }
            a.binding = Some(exec::Binding {
                session: a.session,
                domain: [7; 16],
                holder: a.holder,
                installation: q[88..104].try_into().unwrap(),
                app,
                epoch: 0,
                object: user::ObjectRevision {
                    volume: q[72..88].try_into().unwrap(),
                    object,
                    revision,
                    length: 0,
                },
                digest: [0; 32],
            });
        }
        b"NXLDSIZE" if p == r.storage => {
            hal::log(format_args!("R2LOAD owner={} step=NXLDSIZE ticks={}",r.shell.number,ticks()));
            let b = a.binding.as_mut().ok_or(DENIED)?;
            if b.epoch != 0 || word(q, 64) == 0 || q[96..].iter().any(|v| *v != 0) {
                return Err(BAD_ARGUMENT);
            }
            a.scope = [word(q, 72), word(q, 80), word(q, 88)];
            if a.scope != [0;3] && (a.role!=1 || a.scope[0]==0 || a.scope[1]==0 ||
                a.scope[0]==a.scope[1] || a.scope[0]!=a.scope[2]) {
                return Err(DENIED);
            }
            b.epoch = word(q, 64);
            b.object.length = usize::try_from(word(q, 24)).map_err(|_| LIMIT)?;
            b.digest = q[32..64].try_into().unwrap();
            a.staging = Some(user::ImageStaging::new(b.object, b.digest).map_err(geometry)?);
        }
        b"NXLDDATA" if p == r.storage => {
            let offset = word(q, 24) as usize;
            let address = word(q, 32);
            let n = word(q, 40) as usize;
            if n == 0 || n > 4096 || q[48..].iter().any(|v| *v != 0) {
                return Err(BAD_ARGUMENT);
            }
            let b = a.binding.ok_or(DENIED)?;
            let mut fragment = Vec::new();
            fragment.try_reserve_exact(n).map_err(|_| NO_MEMORY)?;
            fragment.resize(n, 0);
            let space = live(s, p)?.space.as_ref().ok_or(REVOKED)?;
            if !heap::with_pages(|m| Ok(space.copy_from_user(m, address, &mut fragment))).unwrap() {
                return Err(BAD_ADDRESS);
            }
            let staging = a.staging.take().ok_or(DENIED)?;
            a.staging = Some(
                staging
                    .append(b.object, offset, &fragment)
                    .map_err(geometry)?,
            );
        }
        b"NXLDSEAL" if p == r.storage => {
            hal::log(format_args!("R2LOAD owner={} step=NXLDSEAL ticks={}",r.shell.number,ticks()));
            a.sealed = Some(a.staging.take().ok_or(DENIED)?.seal().map_err(geometry)?);
            hal::log(format_args!("R2LOAD owner={} step=SEALED ticks={}",r.shell.number,ticks()));
        }
        b"NXLDUSR1" if p == r.issuer => {
            let binding=a.binding.ok_or(DENIED)?;
            let epoch=word(q,104);
            if a.authentication_epoch.is_some() || a.sealed.is_none() || epoch==0 || epoch>=1<<63 ||
                q[24..56]!=a.head || q[56..88]!=lease.id || q[88..104]!=binding.holder || q[112..]!=[0;16] {
                return Err(DENIED);
            }
            a.authentication_epoch=Some(epoch);
        }
        b"NXLDADM1" if p == r.issuer => {
            let b=a.binding.ok_or(DENIED)?;
            let scope=word(q,104);let epoch=word(q,112);
            if a.administrative.is_some() || a.sealed.is_none() || a.scope!=[0;3] ||
                q[24..56]!=a.head || q[56..88]!=lease.id || q[88..104]!=b.installation ||
                q[120..]!=[0;8] || scope==0 || scope&!15!=0 || epoch==0 || a.authentication_epoch!=Some(epoch) {return Err(DENIED);}
            a.administrative=Some(administration::Permit {scope,epoch});
        }
        b"NXLDISUE" if p == r.issuer => {
            if a.head != q[24..56] || q[56..88] != lease.id || a.argv.len() != a.argv_len {
                return Err(REVOKED);
            }
            let mut a = r.admission.take().unwrap();
            let binding = a.binding.ok_or(DENIED)?;
            let authentication_epoch=a.authentication_epoch.ok_or(DENIED)?;
            let sealed = a.sealed.take().ok_or(DENIED)?;
            let mut config = Vec::new();
            config
                .try_reserve_exact(if a.administrative.is_some() {80+a.argv_len}else{64+a.argv_len})
                .map_err(|_| NO_MEMORY)?;
            config.resize(if a.administrative.is_some(){80}else{64},0);
            config[..8].copy_from_slice(if a.administrative.is_some(){b"NXADMIN1"}else{b"NXEXEC01"});
            config[56..64].copy_from_slice(&(a.locale as u64).to_le_bytes());
            config[48..56].copy_from_slice(&(a.argv_len as u64).to_le_bytes());
            config.extend_from_slice(&a.argv);
            let ttl = word(q, 88);
            if ttl == 0 || ttl > 5000 || q[96..].iter().any(|b| *b != 0) {
                return Err(BAD_ARGUMENT);
            }
            let until = time_ms().saturating_add(ttl).min(lease.limit);
            let deadline = until.saturating_mul(u64::from(HZ)) / 1000;
            if a.role == 2 {
                return pipeline::prepare(
                    s,
                    r,
                    a.control,
                    a.head,
                    binding,
                    sealed,
                    config,
                    lease.limit,
                    a.administrative,
                    authentication_epoch,
                );
            }
            if a.role & 3 == 3 {
                pipeline::writer(s, r, a.control, a.head, binding)?;
            }
            return exec::issue_authenticated(
                s, r.issuer, r.shell, binding, sealed, config, deadline, a.role, a.control, a.scope, a.head, a.administrative, authentication_epoch,
            );
        }
        _ => return Err(DENIED),
    }
    Ok(128)
}

impl Admission {pub(super) fn matches_request(&self,id:&[u8])->bool {id==self.request}}
