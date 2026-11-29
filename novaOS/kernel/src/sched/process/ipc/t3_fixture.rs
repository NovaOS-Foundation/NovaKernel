// SPDX-License-Identifier: MIT
//! Lab coordination only. The third actor receives file authority exclusively from the shell.
use super::*;
pub(super) fn signals(s: &mut Core, shell: Pid, reader: Pid, alias: Pid) -> Res<()> {
    for (owner, slot, shell_rights) in [
        (reader, 18, SEND),
        (reader, 19, RECEIVE),
        (alias, 16, SEND | GRANT),
        (alias, 17, RECEIVE),
    ] {
        let root = s.ipc.create(owner)?;
        let signal = s.ipc.derive(owner, root, shell, shell_rights.into())?;
        let node = s.ipc.lookup(owner, root, ALL)?;
        s.ipc.nodes.get_mut(node.id.slot()).rights = if shell_rights == RECEIVE {
            SEND
        } else {
            RECEIVE
        };
        for (pid, cap) in [(owner, root), (shell, signal)] {
            let space = s.processes.get(pid).space.as_ref().unwrap();
            heap::with_pages(|m| {
                space.write_data(m, slot, cap);
                Ok(())
            })
            .unwrap();
        }
    }
    let space = s.processes.get(alias).space.as_ref().unwrap();
    heap::with_pages(|m| {
        space.write_data(m, 1, 0x7433616c);
        Ok(())
    })
    .unwrap();
    Ok(())
}
