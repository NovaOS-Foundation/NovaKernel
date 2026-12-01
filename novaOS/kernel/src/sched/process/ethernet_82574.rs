// SPDX-License-Identifier: MIT
//! Publication sous la garde du lanceur Q35 monoprocesseur. Le portail matériel
//! reste lié au PID du pilote, indépendamment des deux canaux Ethernet v1.
use super::*;

pub(super) fn connecter(pilote: &Child) -> Result<(Child, Child), &'static str> {
    let boot = crate::boot_id::current().ok_or("epoque absente")?;
    let service = create_image(
        include_bytes!(concat!(env!("OUT_DIR"), "/82574-service.elf")),
        &[],
        None,
        None,
    )
    .map_err(|_| "image service Ethernet")?;
    let client = match create_image(
        include_bytes!(concat!(env!("OUT_DIR"), "/82574-client.elf")),
        &[],
        None,
        None,
    ) {
        Ok(c) => c,
        Err(_) => {
            ipc::retire_unpublished(service);
            return Err("image client IP");
        }
    };
    let (d, s, c) = (pilote.0, service.0, client.0);
    let installer = with(|k| {
        let (front, app) = ipc::liaison_ethernet::installer(k, s, c, true, true)?;
        let (back, adapt) = ipc::liaison_ethernet::installer(k, s, d, true, false)?;
        let incarnation = k
            .processes
            .get(c)
            .instance
            .identity(Some(boot))
            .ok_or(crate::abi::DENIED)?
            .instance;
        let epoch = k.processes.get(s).instance.serial;
        let bas = u64::from_le_bytes(boot[..8].try_into().unwrap());
        let haut = u64::from_le_bytes(boot[8..].try_into().unwrap());
        let ecrire = |p: Pid, mots: &[(usize, u64)]| {
            let espace = k
                .processes
                .get(p)
                .space
                .as_ref()
                .ok_or(crate::abi::REVOKED)?;
            heap::with_pages(|m| {
                for &(i, v) in mots {
                    espace.write_data(m, i, v);
                }
                Ok(())
            })
            .map_err(|_| crate::abi::NO_MEMORY)
        };
        ecrire(
            c,
            &[
                (1, app[0]),
                (2, app[1]),
                (6, epoch),
                (7, bas),
                (8, haut),
                (19, d.number),
            ],
        )?;
        ecrire(
            s,
            &[
                (1, front[0]),
                (2, front[1]),
                (3, back[0]),
                (4, back[1]),
                (5, c.number),
                (6, epoch),
                (7, bas),
                (8, haut),
                (9, front[0]),
                (17, 7),
                (18, incarnation),
            ],
        )?;
        ecrire(d, &[(4, 2), (14, adapt[0]), (15, adapt[1])])
    });
    if installer.is_err() {
        ipc::retire_unpublished(client);
        ipc::retire_unpublished(service);
        return Err("liaisons IPC Ethernet");
    }
    hal::log(format_args!(
        "VTDM Ethernet v1 pilote={} service={} client={}",
        d.number, s.number, c.number
    ));
    Ok((service, client))
}
