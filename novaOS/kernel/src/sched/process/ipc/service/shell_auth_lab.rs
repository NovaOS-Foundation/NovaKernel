//! Liaison de deux routes privées pour l'identité complète du shell démarré par le noyau.
use super::*;

fn live_identity(s: &Core, pid: Pid) -> Res<[u64; 4]> {
    let p = s.processes.slots[pid.slot]
        .as_ref()
        .filter(|p| p.pid == pid && p.space.is_some() && p.outcome.is_none())
        .ok_or(CLOSED)?;
    let bytes = p
        .instance
        .identity(crate::boot_id::current())
        .ok_or(REFUSED)?
        .encode();
    Ok(core::array::from_fn(|i| {
        u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap())
    }))
}

pub(super) fn connect(s: &mut Core, m: Session, signer: Pid, second: bool) -> Res<()> {
    let verifier = s
        .processes
        .slots
        .iter()
        .flatten()
        .find(|p| {
            p.service_owner == Some(m.manager)
                && p.service_id == auth_lab::AUTH
                && p.outcome.is_none()
                && p.space.is_some()
        })
        .ok_or(CLOSED)?
        .pid;
    let client = if second { second_shell(s,m)? } else { m.client };
    let shell = live_identity(s, client)?;
    let offset = if second { 21 } else { 0 };
    // Les quatre racines n'accordent ni GRANT ni MANAGE aux participants.
    // Aucun processus ne reçoit les deux extrémités d'une même direction.
    let (sign_in, challenge_tx) = channel(s, signer, Some(verifier), RECEIVE)?;
    let (sign_out, signature_rx) = channel(s, signer, Some(verifier), SEND)?;
    // Une conversation privée, sans GRANT/MANAGE : deux feuilles et
    // une seule racine au shell. Réserve sa quatrième racine à l'admission.
    let (ask, requests) = auth_lab::conversation(s, client, client, verifier)?;
    let (reply, replies) = (ask, requests);
    config(s, signer, 7, &[sign_in, sign_out]);
    config(s, signer, 9, &shell);
    config(s, verifier, 11+offset, &shell);
    if !second {
        use sha2::{Digest,Sha256};
        let image=Sha256::digest(include_bytes!(concat!(env!("OUT_DIR"),"/shell.elf")));
        let words:[u64;4]=core::array::from_fn(|i|u64::from_le_bytes(image[8*i..8*i+8].try_into().unwrap()));
        config(s, verifier, 44, &words);
        config(s, m.fs, 472, &shell);
    }
    config(s, verifier, 16+offset, &[replies, challenge_tx, signature_rx]);
    config(s, verifier, 15+offset, &[requests]);
    config(s, client, 17, &[reply]);
    config(s, client, 16, &[ask]);
    hal::log(format_args!(
        "NXLOGIN route shell={} verificateur={} signataire={}",
        client.number, verifier.number, signer.number
    ));
    Ok(())
}

pub(super) const RELAY: u64 = 21;

/// Les deux racines de transport sont comptées au courtier, avec des pairs
/// fixes. Aucun pair ne peut les dupliquer, en changer les droits ou la cible.
pub(super) fn connect_relay(s: &mut Core, m: Session, relay: Pid, second: bool) -> Res<()> {
    let client=if second {second_shell(s,m)?} else {m.client};
    let offset=if second {21} else {0};
    let issuer = s
        .processes
        .slots
        .iter()
        .flatten()
        .find(|p| {
            p.service_owner == Some(m.manager)
                && p.service_id == auth_lab::AUTH
                && p.outcome.is_none()
                && p.space.is_some()
        })
        .ok_or(CLOSED)?
        .pid;
    let (rx, send) = channel(s, relay, Some(issuer), RECEIVE)?;
    let (tx, receive) = channel(s, relay, Some(issuer), SEND)?;
    super::super::session_relay::register(s, client, issuer, relay, m.fs, send, tx)?;
    config(s, relay, 5, &[rx, tx]);
    config(s, issuer, 20+offset, &[receive]);
    config(s, issuer, 19+offset, &[send]);
    Ok(())
}

fn second_shell(s:&Core,m:Session)->Res<Pid> {
    let mut peers=s.processes.slots.iter().flatten().filter(|p|
        p.service_owner==Some(m.manager) && p.service_id==24 && p.outcome.is_none() && p.space.is_some());
    let p=peers.next().ok_or(CLOSED)?.pid;
    if peers.next().is_some() {return Err(DENIED);}
    Ok(p)
}
