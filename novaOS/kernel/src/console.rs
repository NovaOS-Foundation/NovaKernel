use crate::hardware::framebuffer::{Screen,Police as Trame};

const PROMPT: &str = "nova> ";


#[cfg(feature = "live-admission-a8")]
mod rapport;
#[cfg(feature = "live-admission-a8")]
pub(crate) use rapport::Rapport;

pub struct Console {
    screen: Screen,
    police: Trame,
    first_y: usize,
    y: usize,
    columns: usize,
    paper: u32,
    ink: u32,
    #[cfg(pile_usb)]
    affiche: crate::hardware::usb::Message,
}

impl Console {
    pub fn new(screen: Screen, banner_bottom: usize) -> Result<Self, &'static str> {
        let police=screen.police();
        let first_y = banner_bottom + police.colonne();
        // Première ligne réservée à l'USB : la saisie n'y écrit jamais.
        #[cfg(pile_usb)]
        let first_y = first_y + police.ligne();
        let columns = screen.width.saturating_sub(2 * police.colonne()) / police.colonne();
        if columns < PROMPT.len() + 2 || screen.height.saturating_sub(first_y) < police.ligne() {
            return Err("Erreur : écran trop petit pour la saisie.");
        }
        let paper = screen.rgb(5, 12, 22);
        let ink = screen.rgb(255, 255, 255);
        Ok(Self {
            screen,
            police,
            first_y,
            y: first_y,
            columns,
            paper,
            ink,
            #[cfg(pile_usb)]
            affiche: crate::hardware::usb::Message::Rien,
        })
    }

    #[cfg(pile_usb)]
    pub(crate) fn ecran(self) -> Screen {
        self.screen
    }

    /// Met à jour la ligne de l'USB, juste au-dessus de la saisie.
    #[cfg(pile_usb)]
    pub fn avis(&mut self) {
        use crate::hardware::usb;
        let m = usb::message();
        if m == self.affiche {
            return;
        }
        self.affiche = m;
        let y = self.first_y - self.police.ligne();
        self.screen.fill(0, y, self.screen.width, self.police.ligne(), self.paper);
        let encre = self.screen.rgb(255, 210, 90);
        for (col, ch) in usb::phrase(m).chars().take(self.columns).enumerate() {
            self.police.tracer(&mut self.screen, (col + 1) * self.police.colonne(), y, ch, encre);
        }
    }

    fn draw(&mut self, col: usize, ch: char) {
        let x = (col + 1) * self.police.colonne();
        self.police.tracer(&mut self.screen,x,self.y,ch,self.ink);
    }

    pub fn line(&mut self, text: &[char], cursor: bool) {
        self.screen
            .fill(0, self.y, self.screen.width, self.police.ligne(), self.paper);
        let visible = self.columns - PROMPT.len() - 1;
        let tail = &text[text.len().saturating_sub(visible)..];
        for (col, ch) in PROMPT.chars().chain(tail.iter().copied()).enumerate() {
            self.draw(col, ch);
        }
        if cursor {
            let x = (PROMPT.len() + tail.len() + 1) * self.police.colonne();
            self.screen.fill(x, self.y + self.police.ligne() - 2, self.police.colonne() - 1, 2, self.ink);
        }
    }

    pub fn newline(&mut self) {
        if self.screen.height - self.y >= 2 * self.police.ligne() {
            self.y += self.police.ligne();
        } else {
            self.screen.scroll_up(self.first_y, self.y + self.police.ligne(), self.police.ligne());
        }
    }
}

/// Output for the sole focused client of the laboratory input route.
#[cfg(feature = "input-6d-lab")]
pub(crate) struct InputEcho {
    console: Console,
    column: usize,
    #[cfg(feature = "nsh-hid-6e")]
    caret: bool,
}
#[cfg(feature = "input-6d-lab")]
impl InputEcho {
    pub(crate) fn new(screen: Screen) -> Option<Self> {
        let mut console = Console::new(screen, 0).ok()?;
        console
            .screen
            .fill(0, console.y, console.screen.width, console.police.ligne(), console.paper);
        Some(Self { console, column: 0, #[cfg(feature = "nsh-hid-6e")] caret: false })
    }

    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn enable_caret(&mut self) { self.caret = true; self.draw_caret(true); }
    #[cfg(feature = "nsh-hid-6e")]
    fn draw_caret(&mut self, on: bool) {
        if self.caret {
            self.console.screen.fill((self.column + 1) * self.console.police.colonne(), self.console.y + self.console.police.ligne() - 2, self.console.police.colonne() - 1, 2,
                if on { self.console.ink } else { self.console.paper });
        }
    }
    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn columns(&self) -> usize { self.console.columns }
    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn clear(&mut self) {
        self.console.y = self.console.first_y;
        self.column = 0;
        self.console.screen.fill(0, self.console.y, self.console.screen.width,
            self.console.screen.height - self.console.y, self.console.paper);
    }
    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn erase_tail(&mut self) {
        let x = ((self.column + 1) * self.console.police.colonne()).min(self.console.screen.width);
        self.console.screen.fill(x, self.console.y, self.console.screen.width - x, self.console.police.ligne(), self.console.paper);
    }
    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn move_column(&mut self, home: bool) {
        self.draw_caret(false);
        self.column = if home { 0 } else { self.column.saturating_sub(1) };
        self.draw_caret(true);
    }
    pub(crate) fn write(&mut self, text: &str) {
        #[cfg(feature = "nsh-hid-6e")]
        self.draw_caret(false);
        for ch in text.chars() {
            if ch == '⌫' {
                self.column = self.column.saturating_sub(1);
            } else if ch == '\n' || self.column == self.console.columns {
                self.console.newline();
                self.column = 0;
                self.console.screen.fill(
                    0,
                    self.console.y,
                    self.console.screen.width,
                    self.console.police.ligne(),
                    self.console.paper,
                );
                if ch == '\n' {
                    continue;
                }
            }
            let x = (self.column + 1) * self.console.police.colonne();
            self.console
                .screen
                .fill(x, self.console.y, self.console.police.colonne(), self.console.police.ligne(), self.console.paper);
            if ch != '⌫' {
                self.console.draw(self.column, ch);
                self.column += 1;
            }
        }
        #[cfg(feature = "nsh-hid-6e")]
        self.draw_caret(true);
    }
}
