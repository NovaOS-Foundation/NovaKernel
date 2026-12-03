// SPDX-License-Identifier: MIT
//! Parcours commun au noyau et aux essais de cartes discontinues.
use super::{Error, PHYS_MASK, Result, paging};

pub(super) fn indices(va: u64) -> [usize; 4] {
    [39, 30, 21, 12].map(|shift| ((va >> shift) & 511) as usize)
}

pub(super) fn traduire(
    root: u64,
    va: u64,
    mut lire: impl FnMut(u64, usize) -> Result<u64>,
    mut accepte: impl FnMut(u64, bool) -> bool,
) -> Result<(u64, u64)> {
    let mut table = root;
    for (level, slot) in indices(va).into_iter().enumerate() {
        let entry = lire(table, slot)?;
        if entry & 1 == 0 {
            return Err(Error::Missing);
        }
        let leaf = paging::is_leaf(entry, level);
        if !accepte(entry, leaf) {
            return Err(Error::Verification);
        }
        if leaf {
            let mask = (1 << (39 - level * 9)) - 1;
            return Ok((
                (entry & PHYS_MASK & !mask) | (va & mask),
                paging::cache(entry, level),
            ));
        }
        table = entry & PHYS_MASK;
    }
    Err(Error::BootTable)
}
