use super::*;
pub(super) const KIND: u64 = 1;
pub(super) struct Isolation {
    #[cfg(feature="nsh-novafs-6f1")]
    shared: bool,
    tables: [Window; 6],
    unit: Window,
    root: u64,
    rid: usize,
    wait: Window,
    queue: Window,
}
impl Isolation {
    pub(super) fn open(root: u64, unit: u64, rid: u16, bar: u64, shared:bool) -> Result<Self> {
        #[cfg(not(feature="nsh-novafs-6f1"))]
        require(!shared)?;
        require(rid <= 255)?;
        let config = |off| crate::hardware::input_pci_read(rid, off);
        require(
            config(8) >> 8 == 0x0c0330
                && config(4) & 7 == 6
                && (u64::from(config(16) & !15) | u64::from(config(20)) << 32) == bar,
        )?;
        #[cfg(feature = "nsh-novafs-6f1")]
        if shared {
            crate::hardware::block::shared::claim(root,unit,rid,bar).map_err(|_|REFUSED)?;
        }
        let first = Window::new(root, 8, false)?;
        let mut tables = [first; 6];
        for (i, t) in tables.iter_mut().enumerate().skip(1) {
            *t = Window::new(root + i as u64 * PAGE, 8 + i, false)?;
        }
        Ok(Self {
            #[cfg(feature="nsh-novafs-6f1")]
            shared,
            tables,
            unit: Window::new(unit, 15, false)?,
            root,
            rid: rid as usize,
            wait: Window::new(root + 7 * PAGE, 6, false)?,
            queue: Window::new(root + 6 * PAGE, 7, false)?,
        })
    }
    pub(super) fn verify(&self, removed: bool) -> Result<()> {
        #[cfg(feature = "nsh-novafs-6f1")]
        if self.shared {return crate::hardware::block::shared::verify_hid(removed).map_err(|_|REVOKED);}
        require(
            self.unit.r(0x1c) == 0xc4000000
                && self.unit.q(0x20) == self.root
                && self.unit.q(0x90) == self.root + 6 * PAGE
                && self.unit.r(0x34) == 0,
        )?;
        let rights = [1, 1, 1, 2, 3, 1, 1, 1, 2, 2];
        for (level, table) in self.tables.iter().enumerate() {
            for i in 0..512 {
                let expected = match level {
                    0 if i == 0 => self.root + PAGE | 1,
                    1 if !removed && i == 2 * self.rid => self.root + 2 * PAGE | 1,
                    1 if !removed && i == 2 * self.rid + 1 => 0x602,
                    2..=4 if i == 0 => self.root + (level as u64 + 1) * PAGE | 3,
                    5 if !removed && (1..=10).contains(&i) => {
                        self.root + 0x10000 + i as u64 * PAGE | rights[i - 1]
                    }
                    _ => 0,
                };
                require(table.q(8 * i) == expected)?;
            }
        }
        Ok(())
    }
    pub(super) fn verify_scope(&self, _removed: bool) -> Result<()> {
        Ok(())
    } // verify() walks the entire root.
    pub(super) fn receipt(&self) -> Result<()> {
        #[cfg(feature = "nsh-novafs-6f1")]
        if self.shared {return crate::hardware::block::shared::verify_hid(true).map_err(|_|REVOKED);}
        let cookie = word(42);
        require(
            cookie != 0
                && cookie <= u32::MAX as u64
                && self.queue.q(0) == ((self.rid as u64) << 32 | 6 << 16 | 0x31)
                && self.queue.q(8) == 0
                && self.queue.q(16) == (6 << 16 | 0xe2)
                && self.queue.q(24) == 0
                && self.queue.q(32) == (cookie << 32 | 0x25)
                && self.queue.q(40) == self.root + 7 * PAGE,
        )?;
        require(
            self.unit.q(0x80) == 48
                && self.unit.q(0x88) == 48
                && word(42) != 0
                && u64::from(self.wait.r(0)) == word(42),
        )
    }
}
