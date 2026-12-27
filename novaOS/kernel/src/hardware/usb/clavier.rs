// SPDX-License-Identifier: MIT
//! Frappes d'un clavier Boot (HID Usage Tables, page 07h) vers un caractère,
//! avec la même disposition et les mêmes accents que le clavier interne.
use crate::arch::keyboard::Composeur;
use pc_keyboard::{DecodedKey, HandleControl, KeyCode, KeyboardLayout, Modifiers, layouts::Azerty};

pub(crate) struct Decodeur {
    pub(crate) composeur: Composeur,
    majuscules: bool,
    chiffres: bool,
}

impl Decodeur {
    pub(crate) const fn neuf() -> Self {
        Self { composeur: Composeur::neuf(), majuscules: false, chiffres: true }
    }

    pub(crate) fn decoder(&mut self, (usage, m): (u8, u8)) -> Option<char> {
        let touche = touche(usage)?;
        match touche {
            KeyCode::CapsLock => self.majuscules ^= true,
            KeyCode::NumpadLock => self.chiffres ^= true,
            _ => {}
        }
        let b = |n: u8| m >> n & 1 != 0;
        // Windows+L et Ctrl+Alt+L, avec Alt à gauche : AltGr sert à écrire.
        if touche == KeyCode::L && (b(3) || b(7) || (b(0) || b(4)) && b(2)) {
            return Some(crate::terminal_pc::VERROU);
        }
        let modificateurs = Modifiers {
            lctrl: b(0),
            lshift: b(1),
            lalt: b(2),
            rctrl: b(4),
            rshift: b(5),
            ralt: b(6),
            numlock: self.chiffres,
            capslock: self.majuscules,
            rctrl2: false,
        };
        match Azerty.map_keycode(touche, &modificateurs, HandleControl::MapLettersToUnicode) {
            DecodedKey::Unicode(c) => self.composeur.composer(c, touche == KeyCode::Oem4),
            DecodedKey::RawKey(k) => crate::terminal_pc::speciale(k),
        }
    }
}

fn touche(usage: u8) -> Option<KeyCode> {
    use KeyCode::*;
    const LETTRES: [KeyCode; 26] = [A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z];
    const SUITE: [KeyCode; 0x3a - 0x1e] = [
        Key1, Key2, Key3, Key4, Key5, Key6, Key7, Key8, Key9, Key0, Return, Escape, Backspace, Tab, Spacebar, OemMinus, OemPlus, Oem4,
        Oem6, Oem7, Oem7, Oem1, Oem3, Oem8, OemComma, OemPeriod, Oem2, CapsLock,
    ];
    const PAVE: [KeyCode; 0x65 - 0x53] = [
        NumpadLock, NumpadDivide, NumpadMultiply, NumpadSubtract, NumpadAdd, NumpadEnter, Numpad1, Numpad2, Numpad3, Numpad4, Numpad5,
        Numpad6, Numpad7, Numpad8, Numpad9, Numpad0, NumpadPeriod, Oem5,
    ];
    let dans = |t: &[KeyCode], debut: u8| t.get(usage.checked_sub(debut)? as usize).copied();
    match usage {
        4..0x1e => dans(&LETTRES, 4),
        0x1e..0x3a => dans(&SUITE, 0x1e),
        0x4a => Some(Home),
        0x4c => Some(Delete),
        0x4d => Some(End),
        0x4f => Some(ArrowRight),
        0x50 => Some(ArrowLeft),
        0x51 => Some(ArrowDown),
        0x52 => Some(ArrowUp),
        0x53..0x65 => dans(&PAVE, 0x53),
        _ => None,
    }
}
