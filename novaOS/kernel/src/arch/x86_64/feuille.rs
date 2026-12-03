// SPDX-License-Identifier: MIT
pub fn is_leaf(entry: u64, level: usize) -> bool {
    level == 3 || (level != 0 && entry & 128 != 0)
}
pub fn cache(entry: u64, level: usize) -> u64 {
    let pat = if level == 3 {
        entry & 128
    } else {
        (entry >> 5) & 128
    };
    entry & 0x18 | pat
}
