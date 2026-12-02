// SPDX-License-Identifier: MIT
use font8x8::legacy::{BASIC_LEGACY, LATIN_LEGACY};

pub(super) fn glyph(ch: char) -> [u8; 8] {
    match ch {
        ' '..='~' => BASIC_LEGACY[ch as usize],
        '\u{a0}'..='ÿ' => LATIN_LEGACY[ch as usize - 0xa0],
        '€' => [0x3c, 0x06, 0x1f, 0x06, 0x1f, 0x06, 0x3c, 0],
        'Ÿ' => [0x36, 0, 0x33, 0x33, 0x1e, 0x0c, 0x0c, 0],
        _ => BASIC_LEGACY[b'?' as usize],
    }
}
