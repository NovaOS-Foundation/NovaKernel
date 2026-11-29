//! ISO de laboratoire. La pile P9 et le pilote bloc sont les acteurs ordinaires.
use super::*;
use crate::hardware::block;
pub(super) struct Services([Child; 3], u64, Option<[Child; 2]>);

impl Services {
    pub(super) fn publish(fr: bool, key: u64, frames: &[u64; 24]) -> Res<([Child; 3], Self)> {
        let (group, reader) = storage::focused_group(key, frames)?;
        let [relay, fs, disk, shell] = group;
        let keyboard = create_image(DRIVER, &[], None, None).map_err(launch_error);
        let pair = keyboard.and_then(|driver| {
            let probe = create_image(SESSION, &[], None, None).map_err(launch_error);
            match probe {
                Ok(probe) => Ok((driver, probe)),
                Err(e) => {
                    retire_unpublished(driver);
                    Err(e)
                }
            }
        });
        let setup = pair.and_then(|(driver, probe)| {
            let r = with(|s| {
                let pages = [relay.0, fs.0, disk.0]
                    .map(|p| s.processes.get(p).space.as_ref().unwrap().page_counts());
                hal::log(format_args!(
                    "NOVA6F pages relais/fs/disque={pages:?} cadres_prives={}",
                    frames.iter().filter(|pa| **pa != 0).count()
                ));
                let focus = s.ipc.create(shell.0)?;
                let sender = s.ipc.derive(shell.0, focus, driver.0, SEND.into())?;
                restrict(s, shell.0, focus, RECEIVE)?;
                s.ipc.locals.get_mut(driver.0.slot).bootstrap = sender;
                let space = s.processes.get(shell.0).space.as_ref().unwrap();
                heap::with_pages(|m| {
                    space.write_data(m, 1, 0x6f00 | u64::from(fr));
                    space.write_data(m, 3, focus);
                    Ok(())
                })
                .unwrap();
                Ok(())
            });
            match r {
                Ok(()) => Ok((driver, probe)),
                Err(e) => {
                    retire_unpublished(driver);
                    retire_unpublished(probe);
                    Err(e)
                }
            }
        });
        match setup {
            Ok((driver, probe)) => {
                Ok(([shell, driver, probe], Self([relay, fs, disk], key, reader)))
            }
            Err(e) => {
                block::died(disk.0.number);
                if let Some(children) = reader {
                    for child in children {
                        retire_unpublished(child);
                    }
                }
                for child in [relay, fs, disk, shell] {
                    retire_unpublished(child)
                }
                Err(e)
            }
        }
    }
    pub(super) fn stop_requests(&self) {
        let [relay, fs, disk] = self.0.each_ref().map(|c| c.0);
        block::died(disk.number);
        close_block_channels(&[relay, fs, disk]);
    }

    pub(super) fn close(self, orderly: bool) -> Res<()> {
        let [relay, fs, disk] = self.0;
        let ids = [relay.0, fs.0, disk.0];
        // CLOSE(0) acknowledges the client before the services finish their own
        // CLOSE handshakes. Keep the disk lease until those actors have exited.
        if orderly {
            let start = ticks();
            while [&fs, &disk, &relay]
                .iter()
                .any(|p| p.try_result().is_none())
            {
                if !block::focus_permits(self.1)
                    || ticks().saturating_sub(start) >= 5 * u64::from(HZ)
                {
                    break;
                }
                sleep(1);
            }
        }
        block::died(disk.0.number);
        close_block_channels(&ids);
        let results = [fs.join(), disk.join(), relay.join()];
        let reader_result = self.2.map(|children| children.map(Child::join));
        let result = block::close_focus();
        hal::log(format_args!(
            "NOVA6F fin acteurs={results:?} retrait={result:?}"
        ));
        result.map_err(|_| REVOKED)?;
        if orderly
            && (results != [Outcome::Exit(0); 3]
                || reader_result.is_some_and(|r| r != [Outcome::Exit(0); 2]))
        {
            return Err(REFUSED);
        }
        Ok(())
    }
    pub(super) fn undo(self) {
        if let Some(children) = self.2 {
            for child in children {
                retire_unpublished(child);
            }
        }
        let [relay, fs, disk] = self.0;
        block::died(disk.0.number);
        for child in [relay, fs, disk] {
            retire_unpublished(child)
        }
    }
}
