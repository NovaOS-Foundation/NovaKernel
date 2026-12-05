// SPDX-License-Identifier: MIT
//! Mesures BSP uniquement. Les compteurs se recouvrent. Aucune durée
//! n'intervient dans l'admission ni dans le rapport binaire reproductible.
use core::cell::Cell;

pub(crate) fn tic() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        let (a, d): (u32, u32);
        // Même BSP, TSC exigé par le profil x86. Encadrer aussi les lectures UC.
        unsafe {
            core::arch::asm!("lfence", "rdtsc", "lfence", out("eax") a, out("edx") d,
                options(nostack, preserves_flags));
        }
        u64::from(d) << 32 | u64::from(a)
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

pub(crate) fn us(delta: u64, hz: u64) -> alloc::string::String {
    if delta == u64::MAX || hz == 0 {
        return alloc::string::String::from("?");
    }
    alloc::format!("{}", u128::from(delta) * 1_000_000 / u128::from(hz))
}

#[derive(Default)]
pub(crate) struct Phase {
    cycles: Cell<u64>,
    appels: Cell<u64>,
}
impl Phase {
    pub fn debut(&self) -> Chrono<'_> {
        Chrono(self, tic())
    }
}
pub(crate) struct Chrono<'a>(&'a Phase, u64);
impl Drop for Chrono<'_> {
    fn drop(&mut self) {
        let dt = tic().checked_sub(self.1).unwrap_or(u64::MAX);
        self.0.cycles.set(self.0.cycles.get().saturating_add(dt));
        self.0.appels.set(self.0.appels.get().saturating_add(1));
    }
}
#[derive(Default)]
pub(crate) struct Mesures {
    pub pci: Phase,
    pub attribution: Phase,
    pub exclusions: Phase,
    pub alias: Phase,
    pub pose: Phase,
    pub retrait: Phase,
    pub vtd: Phase,
}
impl Mesures {
    pub fn lignes(&self, hz: u64, mut ligne: impl FnMut(&str)) {
        for lot in [
            [
                ("PCI", &self.pci),
                ("MMIO", &self.attribution),
                ("excl", &self.exclusions),
                ("VTd", &self.vtd),
            ]
            .as_slice(),
            &[
                ("alias", &self.alias),
                ("pose", &self.pose),
                ("retrait", &self.retrait),
            ],
        ] {
            let mut s = alloc::string::String::from("Temps inclusifs us/appels");
            for (nom, v) in lot {
                s.push_str(&alloc::format!(
                    " | {nom} {}/{}",
                    us(v.cycles.get(), hz),
                    v.appels.get()
                ));
            }
            ligne(&s)
        }
    }
}
