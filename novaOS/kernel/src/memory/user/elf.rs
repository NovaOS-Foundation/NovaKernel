//! Exécutables ELF64 statiques fournis par le lanceur. Les en-têtes restent immuables.
//! v0.25.2 : les exécutables statiques relogeables (ET_DYN « static-pie »)
//! sont chargés à une base tirée au hasard ; seules les relocations
//! RELATIVE (table RELA) sont admises, et jamais dans un segment exécutable
//! ou en lecture seule.
use super::{Access, DATA, Error, KernelFrame, Memory, PAGE, Result};

pub(super) const HEAP: u64 = 1 << 46;
pub(crate) const STACK_TOP: u64 = HEAP - 2 * PAGE;
/// Les images du catalogue restent empruntées. Une image installée conserve
/// seulement sa table de programmes validée dans un cadre privé du noyau.
pub(super) enum Layout {
    Embedded(Elf<'static>),
    Installed { frame: KernelFrame, size: usize, entry: u64, stack: u64, base: u64 },
}

impl Layout {
    pub fn installed(m: &mut Memory, elf: Elf<'_>) -> Result<Self> {
        if elf.headers.len() > PAGE as usize {
            return Err(Error::Geometry);
        }
        let frame = m.take_kernel_frame()?;
        // Sûreté : le cadre neuf est exclusivement au noyau ; la taille a été
        // contrôlée et les octets sont immuables pendant toute la copie.
        unsafe {
            core::ptr::copy_nonoverlapping(elf.headers.as_ptr(), frame.alias() as *mut u8, elf.headers.len());
        }
        Ok(Self::Installed { frame, size: elf.headers.len(), entry: elf.entry, stack: elf.stack, base: elf.base })
    }

    pub fn view(&self) -> Elf<'_> {
        match self {
            Self::Embedded(elf) => *elf,
            Self::Installed { frame, size, entry, stack, base } => Elf {
                // Sûreté : l'emprunt est limité à la durée de vie du propriétaire.
                // Aucun mapping utilisateur ni dépôt DMA ne référence ce cadre.
                headers: unsafe { core::slice::from_raw_parts(frame.alias() as *const u8, *size) },
                entry: *entry,
                stack: *stack,
                base: *base,
            },
        }
    }

    pub fn release(self, m: &mut Memory) {
        if let Self::Installed { frame, .. } = self {
            m.release_kernel_frame(frame);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Elf<'a> {
    headers: &'a [u8],
    pub entry: u64,
    pub stack: u64,
    /// Base de chargement : 0 pour ET_EXEC, tirée au hasard pour ET_DYN.
    pub base: u64,
}
/// Relocation RELATIVE à appliquer après chargement : *(base+offset) = base+addend.
#[derive(Clone, Copy)]
pub(super) struct Relocation {
    pub at: u64,
    pub value: u64,
}
const RELATIVE: u32 = if cfg!(target_arch = "aarch64") { 1027 } else { 8 };
#[derive(Clone, Copy)]
pub(super) struct Segment {
    pub start: u64,
    pub end: u64,
    pub offset: usize,
    pub filesz: usize,
    pub access: Access,
}
fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

impl<'a> Elf<'a> {
    /// Type d'image : true pour un exécutable relogeable (ET_DYN).
    pub fn relogeable(bytes: &[u8]) -> bool {
        bytes.len() >= 18 && u16_at(bytes, 16) == 3
    }
    /// Alignement le plus fort exigé par les segments chargés (au moins une page).
    pub fn alignement(bytes: &[u8]) -> u64 {
        if bytes.len() < 64 {
            return PAGE;
        }
        let start = u64_at(bytes, 32) as usize;
        let count = usize::from(u16_at(bytes, 56));
        bytes
            .get(start..start.saturating_add(count * 56))
            .into_iter()
            .flat_map(|h| h.chunks_exact(56))
            .filter(|h| u32_at(h, 0) == 1)
            .map(|h| u64_at(h, 48))
            .filter(|a| a.is_power_of_two())
            .fold(PAGE, u64::max)
    }
    pub fn parse(bytes: &'a [u8], base: u64) -> Result<Self> {
        let machine = if cfg!(target_arch = "aarch64") {
            183
        } else {
            62
        };
        if bytes.len() < 64
            || &bytes[..7] != b"\x7fELF\x02\x01\x01"
            || u16_at(bytes, 16) != if base == 0 { 2 } else { 3 }
            || base % PAGE != 0
            || u16_at(bytes, 18) != machine
            || u32_at(bytes, 20) != 1
            || u16_at(bytes, 52) != 64
            || u16_at(bytes, 54) != 56
        {
            return Err(Error::Geometry);
        }
        let start = u64_at(bytes, 32) as usize;
        let end = start
            .checked_add(usize::from(u16_at(bytes, 56)) * 56)
            .ok_or(Error::Geometry)?;
        let headers = bytes.get(start..end).ok_or(Error::Geometry)?;
        let entry = u64_at(bytes, 24).checked_add(base).ok_or(Error::Geometry)?;
        let mut stack_size = None;
        let mut executable = false;
        for (i, h) in headers.chunks_exact(56).enumerate() {
            let flags = u32_at(h, 4);
            match u32_at(h, 0) {
                // DYNAMIC n'est admis que pour un ET_DYN (table RELA, voir relocations).
                2 if base != 0 => continue,
                2 | 3 | 7 => return Err(Error::Geometry), // DYNAMIC, INTERP, TLS
                0x6474e551 => {
                    if flags != 6 || stack_size.is_some() {
                        return Err(Error::Geometry);
                    }
                    stack_size = Some(
                        u64_at(h, 40)
                            .max(PAGE)
                            .checked_next_multiple_of(PAGE)
                            .ok_or(Error::Geometry)?,
                    );
                    continue;
                }
                1 => {}
                _ => continue,
            }
            let off = u64_at(h, 8);
            let va = u64_at(h, 16).checked_add(base).ok_or(Error::Geometry)?;
            let file = u64_at(h, 32);
            let mem = u64_at(h, 40);
            let align = u64_at(h, 48);
            let end = va.checked_add(mem).ok_or(Error::Geometry)?;
            if !matches!(flags, 4 | 5 | 6)
                || file > mem
                || va < PAGE
                || end > HEAP
                || off.checked_add(file).is_none_or(|n| n > bytes.len() as u64)
                || (align > 1 && (!align.is_power_of_two() || off % align != va % align))
                || va % PAGE != off % PAGE
            {
                return Err(Error::Geometry);
            }
            if mem == 0 {
                continue;
            }
            let pages = (va & !(PAGE - 1))..end.next_multiple_of(PAGE);
            if pages.start < DATA + PAGE && DATA < pages.end {
                return Err(Error::Reserved);
            }
            for earlier in headers[..i * 56]
                .chunks_exact(56)
                .filter(|p| u32_at(p, 0) == 1 && u64_at(p, 40) != 0)
            {
                let first = u64_at(earlier, 16) + base;
                if pages.start < (first + u64_at(earlier, 40)).next_multiple_of(PAGE)
                    && first & !(PAGE - 1) < pages.end
                {
                    return Err(Error::Occupied);
                }
            }
            executable |= flags == 5 && (va..va + file).contains(&entry);
        }
        let stack = STACK_TOP
            .checked_sub(stack_size.unwrap_or(PAGE))
            .filter(|&s| s >= PAGE * 2)
            .ok_or(Error::Geometry)?;
        let elf = Self {
            headers,
            entry,
            stack,
            base,
        };
        if !executable
            || (cfg!(target_arch = "aarch64") && entry % 4 != 0)
            || (stack - PAGE < DATA + PAGE && DATA < STACK_TOP + PAGE)
            || elf
                .segments()
                .any(|s| s.start < STACK_TOP + PAGE && stack - PAGE < s.end)
        {
            return Err(Error::Geometry);
        }
        Ok(elf)
    }
    pub fn segments(self) -> impl Iterator<Item = Segment> {
        self.headers
            .chunks_exact(56)
            .filter(|p| u32_at(p, 0) == 1 && u64_at(p, 40) != 0)
            .map(move |p| {
                let start = u64_at(p, 16) + self.base;
                Segment {
                    start,
                    end: start + u64_at(p, 40),
                    offset: u64_at(p, 8) as usize,
                    filesz: u64_at(p, 32) as usize,
                    access: match u32_at(p, 4) {
                        5 => Access::ReadExecute,
                        6 => Access::ReadWrite,
                        _ => Access::ReadOnly,
                    },
                }
            })
    }
}
impl Elf<'_> {
    /// Relocations d'un ET_DYN, lues dans l'image complète (le lanceur ne
    /// conserve que la table des programmes). Refuse tout ce qui n'est pas une
    /// relocation RELATIVE d'une table RELA, ou qui viserait une page non
    /// inscriptible : aucun texte relogé, aucune dépendance dynamique.
    pub fn relocations<'b>(self, image: &'b [u8]) -> Result<impl Iterator<Item = Relocation> + 'b> {
        let base = self.base;
        let mut table = (0u64, 0u64, 24u64);
        if base != 0 {
            let dynamic = self
                .headers
                .chunks_exact(56)
                .find(|h| u32_at(h, 0) == 2)
                .ok_or(Error::Geometry)?;
            let (off, len) = (u64_at(dynamic, 8) as usize, u64_at(dynamic, 32) as usize);
            let entries = image.get(off..off.checked_add(len).ok_or(Error::Geometry)?).ok_or(Error::Geometry)?;
            for d in entries.chunks_exact(16) {
                let (tag, value) = (u64_at(d, 0), u64_at(d, 8));
                match tag {
                    0 => break,
                    7 => table.0 = value,                                  // DT_RELA
                    8 => table.1 = value,                                  // DT_RELASZ
                    9 => table.2 = value,                                  // DT_RELAENT
                    // NEEDED et TEXTREL refusés ; PLTRELSZ, REL, RELSZ, JMPREL,
                    // RELRSZ et RELR seulement vides.
                    1 | 22 => return Err(Error::Geometry),
                    2 | 17 | 18 | 23 | 35 | 36 if value != 0 => return Err(Error::Geometry),
                    _ => {}
                }
            }
            if table.2 != 24 || table.1 % 24 != 0 {
                return Err(Error::Geometry);
            }
        }
        // Adresse de liaison de la table RELA → position dans le fichier.
        let (start, size) = (table.0, table.1 as usize);
        let file = if size == 0 {
            &image[..0]
        } else {
            let seg = self
                .segments()
                .find(|s| (s.start - base..s.start - base + s.filesz as u64).contains(&start))
                .ok_or(Error::Geometry)?;
            let at = seg.offset + (start - (seg.start - base)) as usize;
            image.get(at..at.checked_add(size).ok_or(Error::Geometry)?).ok_or(Error::Geometry)?
        };
        let writable = |va: u64| {
            self.segments()
                .any(|s| s.access == Access::ReadWrite && s.start <= va && va.saturating_add(8) <= s.end)
        };
        for r in file.chunks_exact(24) {
            let at = u64_at(r, 0).checked_add(base).ok_or(Error::Geometry)?;
            if u64_at(r, 8) as u32 != RELATIVE || u64_at(r, 8) >> 32 != 0 || !writable(at) {
                return Err(Error::Geometry);
            }
        }
        Ok(file.chunks_exact(24).map(move |r| Relocation {
            at: u64_at(r, 0) + base,
            value: base.wrapping_add(u64_at(r, 16)),
        }))
    }
}
impl Segment {
    pub fn pages(self) -> impl Iterator<Item = u64> {
        ((self.start & !(PAGE - 1))..self.end).step_by(PAGE as usize)
    }
}
