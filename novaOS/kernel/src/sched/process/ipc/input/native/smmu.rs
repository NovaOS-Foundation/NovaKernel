//! Stage-2-only, coherent SMMUv3 profile with one privately owned PCI root.
use super::*;
use alloc::vec::Vec;
pub(super) const KIND: u64 = 2;
pub(super) struct Isolation {
    root: u64,
    rid: usize,
    bits: usize,
    unit: Window,
    tables: [Window; 3],
    stream: Vec<Window>,
    command: Window,
    ps: u32,
}
impl Isolation {
    pub(super) fn open(root: u64, unit: u64, rid: u16, bar: u64, shared:bool) -> Result<Self> {
        require(!shared)?;
        let ecam = word(36);
        require(ecam != 0 && ecam % PAGE == 0)?;
        let cfg = Window::new(
            ecam.checked_add(u64::from(rid) * PAGE).ok_or(LIMIT)?,
            19,
            false,
        )?;
        require(
            cfg.r(8) >> 8 == 0x0c0330
                && cfg.r(4) & 7 == 6
                && (u64::from(cfg.r(16) & !15) | u64::from(cfg.r(20)) << 32) == bar,
        )?;
        let unit = Window::new(unit, 15, false)?;
        let bits = unit.r(0x88) as usize;
        require((1..=14).contains(&bits) && usize::from(rid) < 1usize << bits)?;
        let ps = (unit.r(0x14) & 7).min(5);
        require(ps >= 2 && root + 0x200000 <= 1u64 << [32, 36, 40, 42, 44, 48][ps as usize])?;
        let count = (64usize << bits).div_ceil(PAGE as usize);
        let mut stream = Vec::new();
        stream.try_reserve_exact(count).map_err(|_| LIMIT)?;
        for i in 0..count {
            stream.push(Window::new(
                root + 0x100000 + i as u64 * PAGE,
                32 + i,
                false,
            )?);
        }
        Ok(Self {
            root,
            rid: rid as usize,
            bits,
            unit,
            stream,
            ps,
            tables: [
                Window::new(root, 8, false)?,
                Window::new(root + PAGE, 9, false)?,
                Window::new(root + 2 * PAGE, 10, false)?,
            ],
            command: Window::new(root + 6 * PAGE, 6, false)?,
        })
    }
    fn ste(&self, sid: usize, index: usize, removed: bool) -> u64 {
        if removed || sid != self.rid {
            return 0;
        }
        match index {
            0 => 13,
            2 => 6 | u64::from(25 | 1 << 6 | self.ps << 16 | 1 << 19 | 1 << 26) << 32,
            3 => self.root,
            _ => 0,
        }
    }
    fn check_stream(&self, sid: usize, removed: bool) -> Result<()> {
        let off = sid * 64;
        for j in 0..8 {
            require(self.stream[off / 4096].q(off % 4096 + 8 * j) == self.ste(sid, j, removed))?;
        }
        Ok(())
    }
    pub(super) fn verify_scope(&self, removed: bool) -> Result<()> {
        for sid in 0..1usize << self.bits {
            self.check_stream(sid, removed)?;
        }
        Ok(())
    }
    pub(super) fn verify(&self, removed: bool) -> Result<()> {
        let u = self.unit;
        let seq = if removed { 6 } else { 3 };
        require(
            u.r(0x20) == 9
                && u.r(0x24) == 9
                && u.r(0x44) & (1 << 20) != 0
                && u.q(0x80) == self.root + 0x100000
                && u.r(0x88) == self.bits as u32
                && u.q(0x90) == (self.root + 6 * PAGE | 4)
                && u.r(0x98) == seq
                && u.r(0x9c) == seq
                && u.r(0x60) == 0
                && u.r(0x64) == 0,
        )?;
        self.check_stream(self.rid, removed)?;
        let rights = [1u64, 1, 1, 2, 3, 1, 1, 1, 2, 2];
        for (level, table) in self.tables.iter().enumerate() {
            for i in 0..512 {
                let value = match level {
                    0 | 1 if i == 0 => self.root + (1 + level as u64) * PAGE | 3,
                    2 if !removed && (1..=10).contains(&i) => {
                        self.root + 0x10000 + i as u64 * PAGE
                            | 3
                            | 15 << 2
                            | rights[i - 1] << 6
                            | 3 << 8
                            | 1 << 10
                    }
                    _ => 0,
                };
                require(table.q(8 * i) == value)?;
            }
        }
        Ok(())
    }
    pub(super) fn receipt(&self) -> Result<()> {
        require(word(42) == 6)?;
        for n in 0..6 {
            let (a, b) = match n % 3 {
                0 => ((self.rid as u64) << 32 | 3, 1),
                1 => (6u64 << 32 | 0x28, 0),
                _ => (0x46, 0),
            };
            require(self.command.q(16 * n) == a && self.command.q(16 * n + 8) == b)?;
        }
        Ok(())
    }
}
