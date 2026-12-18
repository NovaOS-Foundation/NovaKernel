// SPDX-License-Identifier: MIT
//! Collecte, charge utile NVL0, texte et pages d'écran.
use core::fmt::Write;
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

use crate::acpi::{self, Dmar, Table, MAX_DRHD};
use crate::cpu;
use crate::ecran::{Couleur, Ecran, BLANC, GRIS, JAUNE, NOIR, ROUGE, VERT};
use crate::pci::{self, Ecam, Inventaire};
use crate::tampon::{base45, hex, Octets, Texte};
use crate::vtd::{self, Cliche};
use crate::VERSION;

/// Fonctions dont l'espace de configuration (256 octets) est copié.
pub const CFG: [(u8, u8, u8); 6] = [(0, 0, 0), (0, 0x1f, 0), (0, 0x1f, 5), (0, 0x1f, 6), (0, 0x16, 0), (0, 0x1d, 0)];
const NOMS_CFG: [&str; 6] = ["hôte", "LPC/eSPI", "SPI", "GbE I219", "HECI", "port 1d.0"];

/// Octets de charge par QR (avant Base45).
const MORCEAU: usize = 450;
const QR_MAX: Version = Version::new(25);
const QR_TAMPON: usize = QR_MAX.buffer_len();
const PHASES: [char; 3] = ['E', 'S', 'X'];

pub struct Etat {
    pub t_entree: u64,
    pub t_sortie: u64,
    pub t_x: u64,
    pub tsc_hz: u64,
    pub gop: [u32; 4],
    pub fw_vendeur: [u8; 48],
    pub fw_rev: u32,
    pub uefi_rev: u32,
    pub sb: [u8; 4],
    pub smbios: Octets<512>,
    pub smbios_ok: u8,
    pub acpi_ok: bool,
    pub rsdp: u64,
    pub xsdt: u64,
    pub oem: [u8; 6],
    pub dmar_ok: bool,
    pub dmar: Table<4096>,
    pub mcfg_ok: bool,
    pub mcfg: Table<512>,
    pub d: Dmar,
    pub ecam_ok: bool,
    pub ecam: Ecam,
    pub vtd: [[Cliche; MAX_DRHD]; 3],
    pub cfg: [[u8; 256]; 6],
    pub cfg_ok: [bool; 6],
    pub inv: Inventaire,
    pub cpuid: [[u32; 4]; 3],
    pub msr: [u64; 4],
    pub msr_lus: u8,
    pub ebs: u8,
    pub charge1: Octets<16384>,
    pub sha1: [u8; 32],
    pub charge2: Octets<4096>,
    pub sha2: [u8; 32],
    pub texte: Texte<32768>,
    pub pages: [(u32, u32); 64],
    pub n_txt: usize,
    pub texte2: Texte<4096>,
    pub carte: [u64; 16384],
}

// ───────────────────────────── collecte ─────────────────────────────

fn chaine_smbios(t: u64, fin: u64, idx: u8) -> (u64, usize) {
    // Retourne (adresse, longueur) de la chaîne idx (1-based) après la zone formatée.
    if idx == 0 {
        return (0, 0);
    }
    let mut p = t;
    let mut n = 1;
    while p < fin {
        let mut l = 0usize;
        while p + (l as u64) < fin && lire8(p + l as u64) != 0 && l < 64 {
            l += 1;
        }
        if l == 0 {
            return (0, 0);
        }
        if n == idx {
            return (p, l);
        }
        // Avancer jusqu'au NUL.
        let mut q = p;
        while q < fin && lire8(q) != 0 {
            q += 1;
        }
        p = q + 1;
        n += 1;
    }
    (0, 0)
}

fn lire8(a: u64) -> u8 {
    // SAFETY: tables SMBIOS du firmware, bornées par leur point d'entrée.
    unsafe { core::ptr::read_volatile(a as usize as *const u8) }
}

/// SMBIOS types 0 et 1 : six chaînes séparées par '|'.
pub fn smbios(e: &mut Etat, ep2: u64, ep3: u64) {
    let (debut, long) = if ep3 != 0 && (0..5).map(|i| lire8(ep3 + i)).eq(b"_SM3_".iter().copied()) {
        let mut l = [0u8; 4];
        let mut a = [0u8; 8];
        for i in 0..4 {
            l[i] = lire8(ep3 + 0x0c + i as u64);
        }
        for i in 0..8 {
            a[i] = lire8(ep3 + 0x10 + i as u64);
        }
        e.smbios_ok = 3;
        (u64::from_le_bytes(a), u32::from_le_bytes(l) as u64)
    } else if ep2 != 0 && (0..4).map(|i| lire8(ep2 + i)).eq(b"_SM_".iter().copied()) {
        let l = lire8(ep2 + 0x16) as u64 | (lire8(ep2 + 0x17) as u64) << 8;
        let mut a = [0u8; 4];
        for i in 0..4 {
            a[i] = lire8(ep2 + 0x18 + i as u64);
        }
        e.smbios_ok = 2;
        (u32::from_le_bytes(a) as u64, l)
    } else {
        return;
    };
    if debut == 0 || long == 0 || long > 1 << 20 {
        e.smbios_ok = 0;
        return;
    }
    let fin = debut + long;
    let mut p = debut;
    let mut champs: [(u64, usize); 6] = [(0, 0); 6];
    let mut garde = 0;
    while p + 4 <= fin && garde < 512 {
        garde += 1;
        let ty = lire8(p);
        let l = lire8(p + 1) as u64;
        if l < 4 || ty == 127 {
            break;
        }
        let chaines = p + l;
        let idx = |o: u64| if o < l { lire8(p + o) } else { 0 };
        if ty == 0 {
            champs[0] = chaine_smbios(chaines, fin, idx(4));
            champs[1] = chaine_smbios(chaines, fin, idx(5));
            champs[2] = chaine_smbios(chaines, fin, idx(8));
        } else if ty == 1 {
            champs[3] = chaine_smbios(chaines, fin, idx(4));
            champs[4] = chaine_smbios(chaines, fin, idx(5));
            champs[5] = chaine_smbios(chaines, fin, idx(6));
        }
        // Structure suivante : après le double NUL.
        let mut q = chaines;
        while q + 1 < fin && !(lire8(q) == 0 && lire8(q + 1) == 0) {
            q += 1;
        }
        p = q + 2;
    }
    for (i, (a, l)) in champs.iter().enumerate() {
        if i > 0 {
            e.smbios.u8(b'|');
        }
        for k in 0..*l {
            let c = lire8(a + k as u64);
            e.smbios.u8(if (0x20..0x7f).contains(&c) && c != b'|' { c } else { b'?' });
        }
    }
}

pub fn releve_vtd(e: &mut Etat, phase: usize) {
    for i in 0..e.d.n_drhd {
        e.vtd[phase][i] = vtd::lire(e.d.drhd[i].base);
    }
}

pub fn releve_entree(e: &mut Etat, rsdp: u64) {
    if let Some(r) = acpi::racine(rsdp) {
        e.acpi_ok = true;
        e.rsdp = r.rsdp;
        e.xsdt = r.xsdt;
        e.oem = r.oem;
        e.dmar_ok = acpi::chercher(&r, b"DMAR", &mut e.dmar);
        e.mcfg_ok = acpi::chercher(&r, b"MCFG", &mut e.mcfg);
    }
    if e.dmar_ok && e.dmar.somme_ok {
        e.d = acpi::dmar(e.dmar.octets());
    }
    releve_vtd(e, 0);
    e.cpuid = [cpu::cpuid(0, 0), cpu::cpuid(1, 0), if cpu::max_feuille() >= 7 { cpu::cpuid(7, 0) } else { [0; 4] }];
    let m = cpu::msr();
    for (i, v) in [m.feature_control, m.mtrrcap, m.smrr_base, m.smrr_mask].iter().enumerate() {
        if let Some(x) = v {
            e.msr[i] = *x;
            e.msr_lus |= 1 << i;
        }
    }
    if e.mcfg_ok && e.mcfg.somme_ok {
        if let Some((base, debut, fin)) = acpi::ecam(e.mcfg.octets()) {
            if base & 0xfffff == 0 && debut == 0 {
                e.ecam = Ecam { base, debut, fin };
                e.ecam_ok = true;
            }
        }
    }
    if e.ecam_ok {
        for (i, &(b, d, f)) in CFG.iter().enumerate() {
            if e.ecam.present(b, d, f) {
                let (ec, cfg) = (e.ecam, &mut e.cfg[i]);
                ec.copier(b, d, f, cfg);
                e.cfg_ok[i] = true;
            }
        }
        e.inv = pci::inventaire(&e.ecam);
    }
}

// ───────────────────────────── charge utile ─────────────────────────────

fn tlv<const N: usize>(o: &mut Octets<N>, ty: u8, f: impl FnOnce(&mut Octets<N>)) {
    o.u8(ty);
    let pos = o.n;
    o.u16(0);
    let debut = o.n;
    f(o);
    let l = (o.n - debut).min(0xffff) as u16;
    if pos + 2 <= o.d.len() {
        o.d[pos..pos + 2].copy_from_slice(&l.to_le_bytes());
    }
}

fn cliche<const N: usize>(o: &mut Octets<N>, phase: u8, idx: u8, c: &Cliche) {
    tlv(o, 10, |o| {
        o.u8(phase);
        o.u8(idx);
        o.u8(c.lu as u8);
        o.u64(c.base);
        o.u32(c.ver);
        o.u64(c.cap);
        o.u64(c.ecap);
        o.u32(c.gsts);
        o.u64(c.rtaddr);
        o.u32(c.fsts);
        o.u32(c.fectl);
        o.u32(c.pmen);
        o.u32(c.plmbase);
        o.u32(c.plmlimit);
        o.u64(c.phmbase);
        o.u64(c.phmlimit);
        o.u64(c.iqh);
        o.u64(c.iqt);
        o.u64(c.iqa);
        o.u64(c.irta);
        o.u8(c.n_frcd);
        for i in 0..c.n_frcd as usize {
            o.u64(c.frcd[i][0]);
            o.u64(c.frcd[i][1]);
        }
    });
}

fn entete<const N: usize>(o: &mut Octets<N>, genre: u8) {
    o.mettre(b"NVL0");
    o.u8(1);
    o.u8(genre);
    tlv(o, 1, |o| {
        o.mettre(VERSION.as_bytes());
    });
}

pub fn construire_entree(e: &mut Etat) {
    let o = &mut e.charge1;
    o.vider();
    entete(o, 1);
    tlv(o, 2, |o| {
        o.u32(e.fw_rev);
        o.u32(e.uefi_rev);
        let n = e.fw_vendeur.iter().position(|&c| c == 0).unwrap_or(e.fw_vendeur.len());
        o.mettre(&e.fw_vendeur[..n]);
    });
    tlv(o, 3, |o| {
        o.u8(e.smbios_ok);
        o.mettre(e.smbios.tout());
    });
    tlv(o, 4, |o| {
        o.mettre(&e.sb);
    });
    tlv(o, 5, |o| {
        for l in e.cpuid {
            for r in l {
                o.u32(r);
            }
        }
    });
    tlv(o, 6, |o| {
        o.u8(e.msr_lus);
        for m in e.msr {
            o.u64(m);
        }
    });
    tlv(o, 7, |o| {
        o.u64(e.rsdp);
        o.u64(e.xsdt);
        o.mettre(&e.oem);
    });
    if e.dmar_ok {
        tlv(o, 8, |o| {
            o.u64(e.dmar.adr);
            o.u32(e.dmar.annoncee);
            o.mettre(e.dmar.octets());
        });
    }
    if e.mcfg_ok {
        tlv(o, 9, |o| {
            o.u64(e.mcfg.adr);
            o.u32(e.mcfg.annoncee);
            o.mettre(e.mcfg.octets());
        });
    }
    for i in 0..e.d.n_drhd {
        cliche(o, b'E', i as u8, &e.vtd[0][i]);
    }
    for (i, &(b, d, f)) in CFG.iter().enumerate() {
        if e.cfg_ok[i] {
            tlv(o, 11, |o| {
                o.mettre(&[b, d, f]);
                o.mettre(&e.cfg[i]);
            });
        }
    }
    tlv(o, 12, |o| {
        o.u8(e.inv.tronque as u8);
        for x in &e.inv.f[..e.inv.n] {
            o.mettre(&[x.b, x.d, x.f, x.entete, x.sec, x.sub]);
            o.u32(x.id);
            o.u32(x.classe);
        }
    });
    tlv(o, 13, |o| {
        for v in e.gop {
            o.u32(v);
        }
    });
    tlv(o, 14, |o| {
        o.u64(e.t_entree);
        o.u64(e.tsc_hz);
    });
    let sha = crate::sha256::sha256(o.tout());
    e.sha1 = sha;
    texte_entree(e);
}

pub fn construire_sortie(e: &mut Etat) {
    let o = &mut e.charge2;
    o.vider();
    entete(o, 2);
    tlv(o, 16, |o| {
        o.mettre(&e.sha1);
    });
    tlv(o, 15, |o| {
        o.u8(e.ebs);
        o.u64(e.t_entree);
        o.u64(e.t_sortie);
        o.u64(e.t_x);
        o.u64(e.tsc_hz);
    });
    for ph in 1..3 {
        if ph == 2 && e.ebs != 1 {
            continue;
        }
        for i in 0..e.d.n_drhd {
            cliche(o, PHASES[ph] as u8, i as u8, &e.vtd[ph][i]);
        }
    }
    let sha = crate::sha256::sha256(o.tout());
    e.sha2 = sha;
    texte_sortie(e);
}

// ───────────────────────────── texte ─────────────────────────────

fn drapeaux_gsts(g: u32) -> Octets<64> {
    let mut s = Octets::<64>::neuf();
    for (b, n) in [(31, "TES"), (30, "RTPS"), (29, "FLS"), (27, "WBFS"), (26, "QIES"), (25, "IRES"), (24, "IRTPS"), (23, "CFIS")] {
        if g >> b & 1 != 0 {
            let _ = write!(s, "{} ", n);
        }
    }
    if s.n == 0 {
        let _ = write!(s, "aucun");
    }
    s
}

fn cfg16(c: &[u8; 256], o: usize) -> u16 {
    u16::from_le_bytes([c[o], c[o + 1]])
}
fn cfg32(c: &[u8; 256], o: usize) -> u32 {
    u32::from_le_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]])
}

fn texte_entree(e: &mut Etat) {
    let t = &mut e.texte;
    t.vider();
    let h = &e.sha1;
    let _ = writeln!(t, "{}", VERSION);
    let _ = writeln!(t, "Relevé passif, lecture seule. Aucun pilote, aucun accès BAR, aucune écriture.");
    let _ = writeln!(
        t,
        "Rapport E : {} octets, SHA-256 {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}...",
        e.charge1.n, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
    );
    let _ = writeln!(t);
    let n = e.fw_vendeur.iter().position(|&c| c == 0).unwrap_or(0);
    let _ = writeln!(
        t,
        "Firmware : {} rév. {:08x} · UEFI {}.{}",
        core::str::from_utf8(&e.fw_vendeur[..n]).unwrap_or("?"),
        e.fw_rev,
        e.uefi_rev >> 16,
        (e.uefi_rev & 0xffff) / 10
    );
    let mut sm = e.smbios.texte().split('|');
    let _ = writeln!(t, "BIOS     : {} · {} · {}", sm.next().unwrap_or(""), sm.next().unwrap_or(""), sm.next().unwrap_or(""));
    let _ = writeln!(t, "Machine  : {} · {} · {}", sm.next().unwrap_or(""), sm.next().unwrap_or(""), sm.next().unwrap_or(""));
    let sb = |v: u8| if v == 0xff { "absent" } else if v == 1 { "1" } else { "0" };
    let _ = writeln!(
        t,
        "SecureBoot {} · SetupMode {} · AuditMode {} · DeployedMode {}",
        sb(e.sb[0]), sb(e.sb[1]), sb(e.sb[2]), sb(e.sb[3])
    );
    let c1 = e.cpuid[1][0];
    let fam = ((c1 >> 8) & 0xf) + if (c1 >> 8) & 0xf == 0xf { (c1 >> 20) & 0xff } else { 0 };
    let modele = ((c1 >> 4) & 0xf) | ((c1 >> 12) & 0xf0);
    let _ = writeln!(t, "CPU      : CPUID.1 {:08x} famille {:x} modèle {:x} stepping {:x}", c1, fam, modele, c1 & 0xf);
    let m = |i: usize| e.msr_lus >> i & 1 != 0;
    let _ = write!(t, "MSR      :");
    for (i, n) in ["FEATURE_CONTROL", "MTRRCAP", "SMRR_BASE", "SMRR_MASK"].iter().enumerate() {
        if i == 2 {
            let _ = write!(t, "\n          ");
        }
        if m(i) {
            let _ = write!(t, " {} {:x}", n, e.msr[i]);
        } else {
            let _ = write!(t, " {} -", n);
        }
    }
    let _ = writeln!(t);
    let _ = writeln!(t, "GOP      : {}x{} pas {} format {}", e.gop[0], e.gop[1], e.gop[2], e.gop[3]);
    let _ = writeln!(t);

    // DMAR
    if !e.acpi_ok {
        let _ = writeln!(t, "ACPI 2.0 : RSDP/XSDT introuvable");
    } else if !e.dmar_ok {
        let _ = writeln!(t, "DMAR     : ABSENTE (VT-d désactivé dans le firmware ?)");
    } else {
        let d = &e.d;
        let _ = writeln!(
            t,
            "DMAR     : {:x} long {} somme {} · largeur {} · drapeaux {:x}\n           {}{}{}",
            e.dmar.adr,
            e.dmar.annoncee,
            if e.dmar.somme_ok { "OK" } else { "FAUSSE" },
            d.haw,
            d.drapeaux,
            if d.drapeaux & 1 != 0 { " INTR_REMAP" } else { "" },
            if d.drapeaux & 2 != 0 { " X2APIC_OPT_OUT" } else { "" },
            if d.drapeaux & 4 != 0 { " DMA_CTRL_PLATFORM_OPT_IN" } else { "" },
        );
        let _ = writeln!(
            t,
            "           DRHD {} RMRR {} ATSR {} RHSA {} ANDD {} SATC {} autres {} · {}",
            d.types[0], d.types[1], d.types[2], d.types[3], d.types[4], d.types[5], d.types[6],
            if d.coherente { "structure cohérente" } else { "STRUCTURE INCOHÉRENTE" }
        );
    }
    let _ = writeln!(t);
    let _ = writeln!(t, "Unités VT-d, phase E (entrée de l'application, services de démarrage actifs)");
    for i in 0..e.d.n_drhd {
        unite(t, i, &e.d.drhd[i], &e.vtd[0][i]);
    }
    t.u8(0x0c);

    // Portées et RMRR
    let _ = writeln!(t, "Structures DMAR et portées (type : 1 point final, 2 pont, 3 IOAPIC, 4 HPET)");
    let dm = e.dmar.octets();
    if e.dmar_ok && e.dmar.somme_ok {
        acpi::structures(dm, |ty, o, l| {
            match ty {
                0 => {
                    let _ = writeln!(t, "DRHD {:x} drapeaux {:x} seg {}", acpi::u64le(dm, o + 8), dm[o + 4], acpi::u16le(dm, o + 6));
                    portees_txt(t, dm, o + 16, o + l);
                }
                1 => {
                    let _ = writeln!(
                        t,
                        "RMRR seg {} [{:x}, {:x}]",
                        acpi::u16le(dm, o + 6),
                        acpi::u64le(dm, o + 8),
                        acpi::u64le(dm, o + 16)
                    );
                    portees_txt(t, dm, o + 24, o + l);
                }
                2 => {
                    let _ = writeln!(t, "ATSR drapeaux {:x} seg {}", dm[o + 4], acpi::u16le(dm, o + 6));
                    portees_txt(t, dm, o + 8, o + l);
                }
                3 if l >= 20 => {
                    let _ = writeln!(t, "RHSA base {:x} domaine {:x}", acpi::u64le(dm, o + 8), u32::from_le_bytes([dm[o + 16], dm[o + 17], dm[o + 18], dm[o + 19]]));
                }
                _ => {
                    let _ = writeln!(t, "Structure type {} long {}", ty, l);
                }
            }
        });
    }
    t.u8(0x0c);

    // PCH et fonctions copiées
    let _ = writeln!(t, "Espace de configuration (ECAM, lecture seule)");
    if !e.ecam_ok {
        let _ = writeln!(t, "MCFG absente ou non admise : aucune lecture PCI.");
    } else {
        let _ = writeln!(t, "ECAM {:x} bus {}..{}", e.ecam.base, e.ecam.debut, e.ecam.fin);
    }
    for (i, &(b, d, f)) in CFG.iter().enumerate() {
        if !e.cfg_ok[i] {
            let _ = writeln!(t, "{:02x}:{:02x}.{} {:<10} absente ou masquée", b, d, f, NOMS_CFG[i]);
            continue;
        }
        let c = &e.cfg[i];
        let _ = writeln!(
            t,
            "{:02x}:{:02x}.{} {:<10} {:04x}:{:04x} rév {:02x} cl {:06x} CMD {:04x} STS {:04x} SS {:04x}:{:04x}",
            b, d, f, NOMS_CFG[i], cfg16(c, 0), cfg16(c, 2), c[8], cfg32(c, 8) >> 8, cfg16(c, 4), cfg16(c, 6),
            cfg16(c, 0x2c), cfg16(c, 0x2e)
        );
        match i {
            0 => {
                let _ = writeln!(
                    t,
                    "    MCHBAR {:x} PCIEXBAR {:x} TOUUD {:x}\n    BDSM {:08x} BGSM {:08x} TSEGMB {:08x} TOLUD {:08x}",
                    (cfg32(c, 0x4c) as u64) << 32 | cfg32(c, 0x48) as u64,
                    (cfg32(c, 0x64) as u64) << 32 | cfg32(c, 0x60) as u64,
                    (cfg32(c, 0xac) as u64) << 32 | cfg32(c, 0xa8) as u64,
                    cfg32(c, 0xb0), cfg32(c, 0xb4), cfg32(c, 0xb8), cfg32(c, 0xbc)
                );
            }
            1 => {
                let _ = writeln!(
                    t,
                    "    GEN_DEC {:08x} {:08x} {:08x} {:08x} LGMR {:08x} BC {:02x}",
                    cfg32(c, 0x84), cfg32(c, 0x88), cfg32(c, 0x8c), cfg32(c, 0x90), cfg32(c, 0x98), c[0xdc]
                );
            }
            2 => {
                let bc = c[0xdc];
                let _ = writeln!(
                    t,
                    "    BIOS_CNTL {:02x} : BIOSWE {} BLE {} SMM_BWP {}",
                    bc, bc & 1, bc >> 1 & 1, bc >> 5 & 1
                );
            }
            3 => {
                let _ = write!(t, "    BAR0 cfg {:08x} (non lu)", cfg32(c, 0x10));
                if let Some(p) = pci::capacite(c, 1) {
                    let pmcsr = cfg16(c, p + 4);
                    let _ = write!(t, " · PMCSR {:04x} D{} PME {}", pmcsr, pmcsr & 3, pmcsr >> 15);
                }
                if let Some(p) = pci::capacite(c, 5) {
                    let _ = write!(t, " · MSI {:04x}", cfg16(c, p + 2));
                }
                let _ = writeln!(t, " · INTx dés. {}", cfg16(c, 4) >> 10 & 1);
            }
            4 => {
                let _ = writeln!(
                    t,
                    "    HFSTS1 {:08x} 2 {:08x} 3 {:08x} 4 {:08x} 5 {:08x} 6 {:08x}",
                    cfg32(c, 0x40), cfg32(c, 0x48), cfg32(c, 0x60), cfg32(c, 0x64), cfg32(c, 0x68), cfg32(c, 0x6c)
                );
                let h1 = cfg32(c, 0x40);
                let _ = writeln!(
                    t,
                    "    HFSTS1 état {} mode {} FWInitComplete {} erreur {}",
                    h1 & 0xf, h1 >> 16 & 0xf, h1 >> 9 & 1, h1 >> 12 & 0xf
                );
            }
            _ => {
                let _ = writeln!(t, "    bus {:02x}..{:02x}", c[0x19], c[0x1a]);
            }
        }
    }
    t.u8(0x0c);

    // Inventaire
    let _ = writeln!(
        t,
        "Inventaire PCI : {} fonctions{} (bdf id classe/rév [bus sec-sub])",
        e.inv.n,
        if e.inv.tronque { ", TRONQUÉ" } else { "" }
    );
    for (k, x) in e.inv.f[..e.inv.n].iter().enumerate() {
        let _ = write!(t, "{:02x}:{:02x}.{} {:04x}:{:04x} {:08x}", x.b, x.d, x.f, x.id & 0xffff, x.id >> 16, x.classe);
        if x.entete & 0x7f == 1 {
            let _ = write!(t, " [{:02x}-{:02x}]", x.sec, x.sub);
        } else {
            let _ = write!(t, "        ");
        }
        if k % 2 == 1 {
            let _ = writeln!(t);
        } else {
            let _ = write!(t, "   ");
        }
    }
    let _ = writeln!(t);
    if t.deborde {
        let _ = writeln!(t, "!! texte tronqué");
    }
}

fn unite<const N: usize>(t: &mut Texte<N>, i: usize, d: &acpi::Drhd, c: &Cliche) {
    let _ = writeln!(
        t,
        "U{} {:x} drapeaux {:x}{} portées {} seg {}",
        i, d.base, d.drapeaux, if d.drapeaux & 1 != 0 { " (INCLUDE_PCI_ALL)" } else { "" }, d.portees, d.segment
    );
    if !c.lu {
        let _ = writeln!(t, "   base refusée : aucune lecture");
        return;
    }
    let _ = writeln!(
        t,
        "   VER {:x} CAP {:016x} ECAP {:016x} PLMR {} PHMR {}",
        c.ver, c.cap, c.ecap, c.cap >> 5 & 1, c.cap >> 6 & 1
    );
    let _ = writeln!(t, "   GSTS {:08x} [{}]", c.gsts, drapeaux_gsts(c.gsts).texte());
    let _ = writeln!(
        t,
        "   PMEN {:08x} EPM {} PRS {} · PLM {:08x}-{:08x} · PHM {:x}-{:x}",
        c.pmen, c.pmen >> 31, c.pmen & 1, c.plmbase, c.plmlimit, c.phmbase, c.phmlimit
    );
    let _ = writeln!(
        t,
        "   RTADDR {:x} IRTA {:x} FSTS {:x} FECTL {:x}\n   IQA {:x} IQH {:x} IQT {:x}",
        c.rtaddr, c.irta, c.fsts, c.fectl, c.iqa, c.iqh, c.iqt
    );
    for k in 0..c.n_frcd as usize {
        if c.frcd[k][1] >> 63 != 0 {
            let _ = writeln!(t, "   FRCD{} {:016x}{:016x} (faute enregistrée)", k, c.frcd[k][1], c.frcd[k][0]);
        }
    }
}

fn portees_txt<const N: usize>(t: &mut Texte<N>, dm: &[u8], debut: usize, fin: usize) {
    acpi::portees(dm, debut, fin, |ty, enu, bus, chemin| {
        let _ = write!(t, "    type {} énum {} bus {:02x} chemin", ty, enu, bus);
        for p in chemin.chunks_exact(2) {
            let _ = write!(t, " {:02x}.{}", p[0], p[1]);
        }
        let _ = writeln!(t);
    });
}

fn texte_sortie(e: &mut Etat) {
    let t = &mut e.texte2;
    t.vider();
    let h = &e.sha2;
    let _ = writeln!(t, "{} · phases S et X", VERSION);
    let etat = match e.ebs {
        1 => "ExitBootServices réussi",
        2 => "GetMemoryMap refusé : sortie non tentée",
        _ => "ExitBootServices REFUSÉ trois fois",
    };
    let ms = |a: u64, b: u64| if e.tsc_hz == 0 { 0 } else { b.saturating_sub(a) * 1000 / e.tsc_hz };
    let _ = writeln!(t, "{} · S à {} ms de l'entrée · X {} ms après S", etat, ms(e.t_entree, e.t_sortie), ms(e.t_sortie, e.t_x));
    let _ = writeln!(
        t,
        "Rapport S/X : {} octets, SHA-256 {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}...",
        e.charge2.n, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
    );
    let _ = writeln!(t);
    for i in 0..e.d.n_drhd {
        let _ = writeln!(t, "U{} {:x}", i, e.d.drhd[i].base);
        for ph in 0..3 {
            if ph == 2 && e.ebs != 1 {
                continue;
            }
            let c = &e.vtd[ph][i];
            let _ = writeln!(
                t,
                "  {} GSTS {:08x} PMEN {:08x} PLM {:08x}-{:08x} PHM {:x}-{:x}\n    RTADDR {:x} IRTA {:x} FSTS {:x}",
                PHASES[ph], c.gsts, c.pmen, c.plmbase, c.plmlimit, c.phmbase, c.phmlimit, c.rtaddr, c.irta, c.fsts
            );
        }
    }
}

// ───────────────────────────── écran ─────────────────────────────

pub fn console(co: *mut r_efi::protocols::simple_text_output::Protocol, s: &str) {
    if co.is_null() {
        return;
    }
    let mut b = [0u16; 128];
    let mut n = 0;
    for c in s.chars().take(126) {
        b[n] = if (c as u32) < 0x7f { c as u16 } else { b'?' as u16 };
        n += 1;
    }
    // SAFETY: ConOut valide sous les services de démarrage.
    unsafe { ((*co).output_string)(co, b.as_mut_ptr()) };
}

/// Découpe le texte en pages selon le nombre de lignes disponibles.
fn paginer(e: &mut Etat, lignes: usize) {
    let s = e.texte.tout();
    let mut n = 0;
    let mut debut = 0usize;
    let mut compte = 0usize;
    let mut i = 0usize;
    while i < s.len() && n < e.pages.len() {
        let c = s[i];
        if c == 0x0c {
            e.pages[n] = (debut as u32, i as u32);
            n += 1;
            debut = i + 1;
            compte = 0;
        } else if c == b'\n' {
            compte += 1;
            if compte >= lignes {
                e.pages[n] = (debut as u32, (i + 1) as u32);
                n += 1;
                debut = i + 1;
                compte = 0;
            }
        }
        i += 1;
    }
    if debut < s.len() && n < e.pages.len() {
        e.pages[n] = (debut as u32, s.len() as u32);
        n += 1;
    }
    e.n_txt = n;
}

fn nb_trames(charge: &[u8]) -> usize {
    charge.len().div_ceil(MORCEAU).max(1)
}

/// Texte du QR i (0-based) : en-tête fixe de 25 caractères puis Base45.
fn trame(charge: &[u8], sha: &[u8; 32], genre: u8, i: usize, out: &mut Octets<1024>) {
    let n = nb_trames(charge);
    out.vider();
    let _ = write!(out, "NVL0{}{:02}{:02}", genre, i + 1, n);
    hex(&sha[..8], out);
    let a = i * MORCEAU;
    // Blanchiment : les longues suites de zéros produisent des motifs
    // réguliers que certains lecteurs refusent. XOR avec un xorshift32
    // public, graine = genre et indice ; relire.py l'annule.
    let mut m = [0u8; MORCEAU];
    let src = &charge[a..(a + MORCEAU).min(charge.len())];
    let mut x: u32 = 0x4e56_4c30 ^ ((genre as u32) << 8 | (i as u32 + 1));
    for (d, s) in m.iter_mut().zip(src) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *d = s ^ x as u8;
    }
    base45(&m[..src.len()], out);
}

fn encoder<'a>(texte: &str, tmp: &mut [u8], out: &'a mut [u8]) -> Option<QrCode<'a>> {
    QrCode::encode_text(texte, tmp, out, QrCodeEcc::Medium, Version::MIN, QR_MAX, None, true).ok()
}

/// Taille (modules) du plus grand QR de la charge.
fn taille_qr(charge: &[u8], sha: &[u8; 32], genre: u8) -> u32 {
    let mut s = Octets::<1024>::neuf();
    trame(charge, sha, genre, 0, &mut s);
    let mut tmp = [0u8; QR_TAMPON];
    let mut out = [0u8; QR_TAMPON];
    encoder(s.texte(), &mut tmp, &mut out).map_or(0, |q| q.size() as u32)
}

/// (QR par page, taille du module en pixels). Un seul QR par page : avec
/// deux symboles côte à côte, Vision n'en livrait qu'un sur le banc.
fn disposition(ec: &Ecran, n: u32) -> (usize, u32) {
    let e8 = 8 * ec.ech;
    let haut = ec.h.saturating_sub(5 * e8);
    let cote = n + 8;
    (1, (ec.l / cote).min(haut / cote).max(1))
}

pub fn pages_entree(e: &mut Etat, ec: &Ecran) -> usize {
    let (_, lig) = ec.cases();
    paginer(e, (lig as usize).saturating_sub(4).max(8));
    let n = taille_qr(e.charge1.tout(), &e.sha1, 1);
    let (par, _) = disposition(ec, n);
    e.n_txt + nb_trames(e.charge1.tout()).div_ceil(par) + 1
}

fn cadre(ec: &Ecran, titre: &str, page: usize, total: usize, pied: &str) {
    ec.effacer();
    let (nc, lig) = ec.cases();
    let mut s = Octets::<256>::neuf();
    let _ = write!(s, "NovaOS L0 · I219 Dynabook · {} · page {}/{}", titre, page + 1, total);
    ec.ecrire(0, 0, s.texte(), JAUNE);
    let _ = nc;
    ec.ecrire(0, lig - 1, pied, GRIS);
}

const PIED_E: &str = "Entrée/Espace/-> : suivante · <- : précédente · Échap : éteindre sans phase X";

pub fn afficher_entree(e: &Etat, ec: &Ecran, page: usize, total: usize) {
    if page < e.n_txt {
        cadre(ec, "relevé E", page, total, PIED_E);
        let (a, b) = e.pages[page];
        let s = core::str::from_utf8(&e.texte.tout()[a as usize..b as usize]).unwrap_or("?");
        for (k, l) in s.lines().enumerate() {
            let c: Couleur = if l.contains("INCOHÉRENT") || l.contains("FAUSSE") || l.contains("ABSENTE") || l.contains("faute") {
                ROUGE
            } else if l.starts_with('U') || l.starts_with("DMAR") {
                VERT
            } else {
                BLANC
            };
            ec.ecrire(0, 2 + k as u32, l, c);
        }
    } else if page < total - 1 {
        cadre(ec, "QR du relevé E", page, total, PIED_E);
        qr_page(ec, e.charge1.tout(), &e.sha1, 1, page - e.n_txt);
    } else {
        cadre(ec, "fin du relevé E", page, total, "Entrée : phase X puis extinction auto · Échap : éteindre · <- : revenir");
        let l = [
            "Toutes les pages E sont affichées. Photographier chaque page, QR compris.",
            "",
            "Entrée lance la phase X :",
            "  1. relevé S des unités VT-d juste avant ExitBootServices ;",
            "  2. ExitBootServices (sortie normale du firmware, comme un OS) ;",
            "  3. relevé X juste après, puis pages défilant seules toutes les 20 s ;",
            "  4. extinction automatique au bout de 4 minutes.",
            "",
            "Aucune écriture : ni disque, ni variable, ni registre de périphérique.",
            "Échap éteint immédiatement, sans phase X.",
        ];
        for (k, s) in l.iter().enumerate() {
            ec.ecrire(0, 2 + k as u32, s, BLANC);
        }
    }
}

fn qr_page(ec: &Ecran, charge: &[u8], sha: &[u8; 32], genre: u8, p: usize) {
    let n = taille_qr(charge, sha, genre);
    let (par, m) = disposition(ec, n);
    let e8 = 8 * ec.ech;
    let total = nb_trames(charge);
    for k in 0..par {
        let i = p * par + k;
        if i >= total {
            break;
        }
        let mut s = Octets::<1024>::neuf();
        trame(charge, sha, genre, i, &mut s);
        let mut tmp = [0u8; QR_TAMPON];
        let mut out = [0u8; QR_TAMPON];
        let Some(q) = encoder(s.texte(), &mut tmp, &mut out) else {
            ec.ecrire(0, 3, "QR impossible", ROUGE);
            continue;
        };
        let cote = (q.size() as u32 + 8) * m;
        let x = if par == 2 { k as u32 * (ec.l / 2) + (ec.l / 2).saturating_sub(cote) / 2 } else { ec.l.saturating_sub(cote) / 2 };
        let y = 2 * e8;
        ec.qr(&q, x, y, m);
        let mut c = Octets::<64>::neuf();
        let _ = write!(c, "NVL0-{} {}/{}", genre, i + 1, total);
        ec.ecrire(x / e8, (y + cote) / e8 + 1, c.texte(), BLANC);
    }
}

pub fn ecran_attente(ec: &Ecran) {
    ec.effacer();
    ec.ecrire(0, 0, "NovaOS L0 · phase S puis ExitBootServices...", JAUNE);
}

/// Après la sortie : 1 page de texte puis les QR, 20 s chacune, 4 minutes.
pub fn boucle_sortie(e: &Etat, ec: &Ecran) {
    let n = taille_qr(e.charge2.tout(), &e.sha2, 2);
    let (par, _) = disposition(ec, n);
    let pages = 1 + nb_trames(e.charge2.tout()).div_ceil(par);
    let hz = if e.tsc_hz == 0 { 1_000_000_000 } else { e.tsc_hz };
    let debut = cpu::tsc();
    let duree = 240u64;
    let mut affichee = usize::MAX;
    let mut derniere = u64::MAX;
    loop {
        let s = (cpu::tsc() - debut) / hz;
        if s >= duree {
            return;
        }
        let page = ((s / 20) as usize) % pages;
        if page != affichee {
            cadre(ec, "phases S/X", page, pages, "");
            if page == 0 {
                for (k, l) in e.texte2.texte().lines().enumerate() {
                    ec.ecrire(0, 2 + k as u32, l, if l.starts_with('U') { VERT } else { BLANC });
                }
            } else {
                qr_page(ec, e.charge2.tout(), &e.sha2, 2, page - 1);
            }
            affichee = page;
            derniere = u64::MAX;
        }
        if s != derniere {
            let (nc, lig) = ec.cases();
            let e8 = 8 * ec.ech;
            ec.rect(0, (lig - 1) * e8, nc * e8, e8, NOIR);
            let mut p = Octets::<128>::neuf();
            let _ = write!(p, "Page suivante dans {} s · extinction automatique dans {} s", 20 - s % 20, duree - s);
            ec.ecrire(0, lig - 1, p.texte(), GRIS);
            derniere = s;
        }
        core::hint::spin_loop();
    }
}
