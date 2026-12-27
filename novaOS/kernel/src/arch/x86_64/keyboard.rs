use super::{interrupts, ports::Port};
use pc_keyboard::{DecodedKey, HandleControl, KeyCode, PS2Keyboard, ScancodeSet2, layouts::Azerty};

static INPUT: crate::sched::Event = crate::sched::Event::new();
/// Un lecteur attend les frappes : le tic du premier processeur peut le réveiller.
#[cfg(horloge_apic)]
static LECTEUR: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Appelé à chaque tic du premier processeur. Sur un PC récent, le PIC ne livre
/// plus rien et l'interruption du clavier n'arrive jamais : le tic la remplace.
/// Lit seulement l'état du contrôleur, l'octet reste au lecteur.
#[cfg(horloge_apic)]
pub(super) fn relever() {
    if LECTEUR.load(core::sync::atomic::Ordering::Relaxed) && Port::Controller.read() & OUTPUT_FULL != 0 {
        INPUT.notify_one();
    }
}

const OUTPUT_FULL: u8 = 1;
const INPUT_FULL: u8 = 2;
const AUX_DATA: u8 = 1 << 5;
const TIMEOUT: &str = "Erreur : délai dépassé sur le contrôleur PS/2.";

fn wait_for(mask: u8, expected: u8) -> Result<(), &'static str> {
    for _ in 0..100_000 {
        if Port::Controller.read() & mask == expected {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(TIMEOUT)
}

fn send(port: Port, value: u8) -> Result<(), &'static str> {
    wait_for(INPUT_FULL, 0)?;
    port.write(value);
    Ok(())
}

fn response() -> Result<u8, &'static str> {
    wait_for(OUTPUT_FULL, OUTPUT_FULL)?;
    Ok(Port::KeyboardData.read())
}

fn keyboard_command(byte: u8) -> Result<(), &'static str> {
    for _ in 0..3 {
        send(Port::KeyboardData, byte)?;
        // Une frappe déjà engagée par le firmware peut précéder le premier ACK.
        for _ in 0..32 {
            match response()? {
                0xfa => return Ok(()),
                0xfe => break, // RESEND
                0xfc | 0xfd => return Err("Erreur matérielle du clavier PS/2."),
                _ => continue,
            }
        }
    }
    Err("Erreur : commande refusée par le clavier PS/2.")
}

/// Accents en deux frappes, communs à tous les claviers.
pub(crate) struct Composeur {
    accent: Option<char>,
    following: Option<char>,
}

impl Composeur {
    pub(crate) const fn neuf() -> Self {
        Self { accent: None, following: None }
    }
    /// Caractère retenu par la frappe précédente.
    pub(crate) fn suivant(&mut self) -> Option<char> {
        self.following.take()
    }
    pub(crate) fn composer(&mut self, ch: char, accent_key: bool) -> Option<char> {
        if accent_key && matches!(ch, '^' | '¨') {
            return self.accent.replace(ch);
        }
        let Some(accent) = self.accent.take() else {
            return Some(ch);
        };
        match ch {
            ' ' => Some(accent),
            '\u{8}' => None,
            _ => {
                let vowels = if accent == '^' {
                    "âêîôûÂÊÎÔÛ"
                } else {
                    "äëïöüÄËÏÖÜÿŸ"
                };
                if let Some((_, composed)) = "aeiouAEIOUyY"
                    .chars()
                    .zip(vowels.chars())
                    .find(|&(letter, _)| letter == ch)
                {
                    Some(composed)
                } else {
                    self.following = Some(ch);
                    Some(accent)
                }
            }
        }
    }
}

pub struct Keyboard {
    decoder: PS2Keyboard<Azerty, ScancodeSet2>,
    composeur: Composeur,
    #[cfg(pile_usb)]
    raccourci: Raccourci,
}

/// Touches tenues de Windows+L et de Ctrl+Alt+L.
#[cfg(pile_usb)]
#[derive(Default)]
struct Raccourci {
    windows: [bool; 2],
    ctrl: [bool; 2],
    alt: bool,
    l: bool,
}
#[cfg(pile_usb)]
impl Raccourci {
    /// Vrai au premier appui du raccourci, faux quand la touche tenue se répète, rien pour
    /// toute autre frappe.
    fn suivre(&mut self, event: &pc_keyboard::KeyEvent) -> Option<bool> {
        let bas = event.state != pc_keyboard::KeyState::Up;
        match event.code {
            KeyCode::LWin => self.windows[0] = bas,
            KeyCode::RWin => self.windows[1] = bas,
            KeyCode::LControl => self.ctrl[0] = bas,
            KeyCode::RControl => self.ctrl[1] = bas,
            // Alt à gauche seulement : AltGr sert à écrire.
            KeyCode::LAlt => self.alt = bas,
            KeyCode::L => {
                let neuf = !core::mem::replace(&mut self.l, bas);
                let tenu = self.windows.contains(&true) || self.alt && self.ctrl.contains(&true);
                return (bas && tenu).then_some(neuf);
            }
            _ => {}
        }
        None
    }
}

impl Keyboard {
    pub(crate) fn enable_port() -> Result<(), &'static str> {
        let _irq = crate::sched::Guard::new();
        send(Port::Controller, 0xad)?; // Suspendre les deux ports avant la purge.
        send(Port::Controller, 0xa7)?;
        for _ in 0..256 {
            if Port::Controller.read() & OUTPUT_FULL == 0 {
                break;
            }
            Port::KeyboardData.read();
        }
        wait_for(OUTPUT_FULL, 0)?;
        send(Port::Controller, 0x20)?;
        let config = response()? & !0x43; // Traduction et IRQ des deux ports désactivées.
        send(Port::Controller, 0x60)?;
        send(Port::KeyboardData, config)?;
        send(Port::Controller, 0xae)?; // Activer l’horloge du premier port.
        keyboard_command(0xf5)?;
        keyboard_command(0xf0)?;
        keyboard_command(2)?; // Jeu de scancodes natif 2.
        keyboard_command(0xf4)?; // Activer l’émission.
        send(Port::Controller, 0x60)?;
        send(Port::KeyboardData, (config & !0x10) | 1)?;
        interrupts::allow_keyboard();
        Ok(())
    }

    pub fn init() -> Result<Self, &'static str> {
        Self::enable_port()?;
        #[cfg(horloge_apic)]
        LECTEUR.store(true, core::sync::atomic::Ordering::Relaxed);
        Ok(Self {
            decoder: PS2Keyboard::new(
                ScancodeSet2::new(),
                Azerty,
                HandleControl::MapLettersToUnicode,
            ),
            composeur: Composeur::neuf(),
            #[cfg(pile_usb)]
            raccourci: Raccourci::default(),
        })
    }

    #[cfg(feature = "input-6d-lab")]
    pub(crate) fn poll_port() -> Result<Option<u8>, &'static str> {
        let _irq = crate::sched::Guard::new();
        let status = Port::Controller.read();
        if status & OUTPUT_FULL == 0 { return Ok(None) }
        let byte = Port::KeyboardData.read();
        if status & 0xc0 != 0 { return Err("i8042 parity/timeout") }
        Ok((status & AUX_DATA == 0).then_some(byte))
    }

    fn decode(&mut self, byte: u8) -> Option<char> {
        let event = self.decoder.add_byte(byte).ok()??;
        #[cfg(pile_usb)]
        if let Some(neuf) = self.raccourci.suivre(&event) {
            return neuf.then_some(crate::terminal_pc::VERROU);
        }
        let accent_key = event.code == KeyCode::Oem4;
        match self.decoder.process_keyevent(event)? {
            DecodedKey::Unicode(ch) => self.composeur.composer(ch, accent_key),
            #[cfg(pile_usb)]
            DecodedKey::RawKey(k) => crate::terminal_pc::speciale(k),
            #[cfg(not(pile_usb))]
            DecodedKey::RawKey(_) => None,
        }
    }

    /// Une frappe déjà arrivée, sans attendre.
    #[cfg(pile_usb)]
    pub(crate) fn try_char(&mut self) -> Option<char> {
        if let Some(ch) = self.composeur.suivant() {
            return Some(ch);
        }
        loop {
            let irq = crate::sched::Guard::new();
            let status = Port::Controller.read();
            if status & OUTPUT_FULL == 0 || status == 0xff {
                return None;
            }
            let byte = Port::KeyboardData.read();
            drop(irq);
            if status & (AUX_DATA | 0xc0) == 0 && let Some(ch) = self.decode(byte) {
                return Some(ch);
            }
        }
    }

    #[cfg_attr(pile_usb, allow(dead_code))]
    pub fn next_char(&mut self) -> char {
        if let Some(ch) = self.composeur.suivant() {
            return ch;
        }
        loop {
            let irq = crate::sched::Guard::new();
            let status = Port::Controller.read();
            if status & OUTPUT_FULL == 0 {
                INPUT.wait(&irq);
                continue;
            }
            let byte = Port::KeyboardData.read();
            drop(irq);
            if status & (AUX_DATA | 0xc0) != 0 {
                continue;
            }
            if let Some(ch) = self.decode(byte) {
                return ch;
            }
        }
    }
}

pub(super) extern "C" fn irq() {
    Port::PicCommand.write(0x20);
    INPUT.notify_one();
}
