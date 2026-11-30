//! Témoins du profil UDP privé. L'autorité du test retire uniquement les deux
//! racines applicatives installées à la création de l'instance B.
use super::*;

pub(super) const PROFILE:&str=if cfg!(feature="tcp-lab") {"TCP"}else{"UDP"};
pub(super) const IMAGES: [&[u8]; 2] = [
    include_bytes!(concat!(env!("OUT_DIR"), "/udp_app_a.bin")),
    include_bytes!(concat!(env!("OUT_DIR"), "/udp_app_b.bin")),
];

/// Le banc lance l'échange sortant de B après la réception initiale par A.
/// Le signal ne contient ni octet réseau, ni capacité.
pub(super) fn relay_received_family(apps: &[Child; 2], previous: &mut u64) {
    if *previous == 6 {
        return;
    }
    with(|s| {
        let family = s
            .processes
            .get(apps[0].0)
            .space
            .as_ref()
            .and_then(|space| heap::with_pages(|m| Ok(space.read_data(m, 15))).ok());
        if let Some(family @ (4 | 6)) = family
            && family > *previous
            && ecrire(s, apps[1].0, &[(15, family)]).is_ok()
        {
            *previous = family;
        }
    });
}

pub(super) fn withdraw_when_ready(apps: &[Child; 2], keys: [u64; 2]) -> bool {
    with(|s| {
        let owner = apps[1].0;
        let ready = s
            .processes
            .get(owner)
            .space
            .as_ref()
            .and_then(|space| heap::with_pages(|m| Ok(space.read_data(m, 13))).ok());
        if ready != Some(1) || !ipc::liaison_ethernet::retirer_controle(s, owner, keys) {
            return false;
        }
        for app in apps {
            if ecrire(s, app.0, &[(14, 1)]).is_err() {
                return false;
            }
        }
        hal::log(format_args!(
            "{PROFILE} retrait externe pid={} deux racines fermees",
            owner.number
        ));
        true
    })
}
pub(super) fn collect(apps: [Child; 2]) -> bool {
    let result = apps.map(|app| {
        if app.try_result().is_none() {
            with(|s| stop_process(s, app.0, Outcome::Exit(125), hal::timer::counter()));
        }
        app.join()
    });
    hal::log(format_args!("{PROFILE} applications={result:?}"));
    result.iter().all(|v| *v == Outcome::Exit(0))
}
