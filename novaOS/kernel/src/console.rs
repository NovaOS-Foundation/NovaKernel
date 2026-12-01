use crate::hardware::framebuffer::Screen;
use font8x8::legacy::{BASIC_LEGACY, LATIN_LEGACY};

const PROMPT: &str = "nova> ";
const CELL: usize = 16;
const ROW: usize = 20;

/// Rapport passif sans clavier. Un seul propriétaire du framebuffer. Toutes
/// les lignes sont retenues pour pouvoir recomposer l'écran en petits glyphes.
#[cfg(feature = "live-admission-a8")]
pub(crate) struct Rapport {
    screen: Screen,
    lines: alloc::vec::Vec<alloc::string::String>,
    scale: usize,
    row: usize,
    paper: u32,
    ink: u32,
}

#[cfg(feature = "live-admission-a8")]
impl Rapport {
    pub(crate) fn new(mut screen: Screen) -> Option<Self> {
        if screen.width < 24 || screen.height < 18 { return None; }
        let paper = screen.rgb(16, 24, 39);
        let ink = screen.rgb(232, 241, 251);
        screen.fill(0, 0, screen.width, screen.height, paper);
        let scale = if screen.width >= 48 && screen.height >= 36 { 2 } else { 1 };
        Some(Self { screen, lines: alloc::vec::Vec::new(), scale, row: 0, paper, ink })
    }

    fn dimensions(&self) -> (usize, usize) {
        (self.screen.width / (8 * self.scale) - 2,
         (self.screen.height - 8 * self.scale) / (10 * self.scale))
    }

    fn draw_line(&mut self, index: usize) {
        let (cols, rows) = self.dimensions();
        let s = self.scale;
        for slice in self.lines[index].as_bytes().chunks(cols) {
            if self.row == rows {
                self.screen.scroll_up(8*s, 8*s + rows*10*s, 10*s);
                self.row -= 1;
            }
            let y = 8*s + self.row*10*s;
            self.screen.fill(0, y, self.screen.width, 10*s, self.paper);
            for (col, &ch) in slice.iter().enumerate() {
                for (j, bits) in glyph(char::from(ch)).into_iter().enumerate() {
                    for i in 0..8 {
                        if bits & (1 << i) != 0 {
                            self.screen.fill((8*(col+1)+i)*s, y+j*s, s, s, self.ink);
                        }
                    }
                }
            }
            self.row += 1;
        }
    }

    pub(crate) fn fits(&self, last: &str) -> bool {
        let cols = self.screen.width / 8 - 2;
        let rows = (self.screen.height - 8) / 10;
        self.lines.iter().map(|s| s.len().div_ceil(cols)).chain(
            core::iter::once(last.len().div_ceil(cols))).try_fold(
                0usize, usize::checked_add).is_some_and(|total| total <= rows)
    }

    pub(crate) fn line(&mut self, text: &str) {
        self.lines.push(text.into());
        let (cols, rows) = self.dimensions();
        if self.scale == 2 && text.len().div_ceil(cols) > rows - self.row {
            self.scale = 1;
            self.row = 0;
            self.screen.fill(0, 0, self.screen.width, self.screen.height, self.paper);
            for i in 0..self.lines.len() { self.draw_line(i); }
        } else {
            self.draw_line(self.lines.len()-1);
        }
    }
}

fn glyph(ch: char) -> [u8; 8] {
    match ch {
        ' '..='~' => BASIC_LEGACY[ch as usize],
        '\u{a0}'..='ÿ' => LATIN_LEGACY[ch as usize - 0xa0],
        '€' => [0x3c, 0x06, 0x1f, 0x06, 0x1f, 0x06, 0x3c, 0],
        'Ÿ' => [0x36, 0, 0x33, 0x33, 0x1e, 0x0c, 0x0c, 0],
        _ => BASIC_LEGACY[b'?' as usize],
    }
}

pub struct Console {
    screen: Screen,
    first_y: usize,
    y: usize,
    columns: usize,
    paper: u32,
    ink: u32,
}

impl Console {
    pub fn new(screen: Screen, banner_bottom: usize) -> Result<Self, &'static str> {
        let first_y = banner_bottom + CELL;
        let columns = screen.width.saturating_sub(2 * CELL) / CELL;
        if columns < PROMPT.len() + 2 || screen.height.saturating_sub(first_y) < ROW {
            return Err("Erreur : écran trop petit pour la saisie.");
        }
        let paper = screen.rgb(16, 24, 39);
        let ink = screen.rgb(232, 241, 251);
        Ok(Self {
            screen,
            first_y,
            y: first_y,
            columns,
            paper,
            ink,
        })
    }

    fn draw(&mut self, col: usize, ch: char) {
        let x = (col + 1) * CELL;
        for (row, bits) in glyph(ch).into_iter().enumerate() {
            for bit in 0..8 {
                if bits & (1 << bit) != 0 {
                    self.screen
                        .fill(x + 2 * bit, self.y + 2 * row, 2, 2, self.ink);
                }
            }
        }
    }

    pub fn line(&mut self, text: &[char], cursor: bool) {
        self.screen
            .fill(0, self.y, self.screen.width, ROW, self.paper);
        let visible = self.columns - PROMPT.len() - 1;
        let tail = &text[text.len().saturating_sub(visible)..];
        for (col, ch) in PROMPT.chars().chain(tail.iter().copied()).enumerate() {
            self.draw(col, ch);
        }
        if cursor {
            let x = (PROMPT.len() + tail.len() + 1) * CELL;
            self.screen.fill(x, self.y + CELL, CELL - 2, 2, self.ink);
        }
    }

    pub fn newline(&mut self) {
        if self.screen.height - self.y >= 2 * ROW {
            self.y += ROW;
        } else {
            self.screen.scroll_up(self.first_y, self.y + ROW, ROW);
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
            .fill(0, console.y, console.screen.width, ROW, console.paper);
        Some(Self { console, column: 0, #[cfg(feature = "nsh-hid-6e")] caret: false })
    }

    #[cfg(feature = "nsh-hid-6e")]
    pub(crate) fn enable_caret(&mut self) { self.caret = true; self.draw_caret(true); }
    #[cfg(feature = "nsh-hid-6e")]
    fn draw_caret(&mut self, on: bool) {
        if self.caret {
            self.console.screen.fill((self.column + 1) * CELL, self.console.y + CELL, CELL - 2, 2,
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
        let x = ((self.column + 1) * CELL).min(self.console.screen.width);
        self.console.screen.fill(x, self.console.y, self.console.screen.width - x, ROW, self.console.paper);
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
                    ROW,
                    self.console.paper,
                );
                if ch == '\n' {
                    continue;
                }
            }
            let x = (self.column + 1) * CELL;
            self.console
                .screen
                .fill(x, self.console.y, CELL, ROW, self.console.paper);
            if ch != '⌫' {
                self.console.draw(self.column, ch);
                self.column += 1;
            }
        }
        #[cfg(feature = "nsh-hid-6e")]
        self.draw_caret(true);
    }
}
