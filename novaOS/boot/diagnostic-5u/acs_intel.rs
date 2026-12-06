// SPDX-License-Identifier: MIT
// Intel PCH, registres ACS séparés. Ne jamais inférer le contrôle de CAP.
pub fn acs_separe(id: u32) -> bool {
    id as u16 == 0x8086
        && matches!(id>>16,
        0xa110..=0xa11f | 0xa167..=0xa16a | 0xa290..=0xa29f |
        0xa2e7..=0xa2ee | 0x9d10..=0x9d1b)
}
pub fn joindre_acs(cap: u32, ctl: u32) -> Option<u32> {
    (cap & !0x1f == 0 && ctl & !cap == 0).then_some(cap | ctl << 16)
}
