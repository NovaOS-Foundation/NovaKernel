//! Seuls des champs numériques du diagnostic et les identités publiques de cette époque sortent.
use super::Refus;
use core::fmt::{self, Write};
use sha2::{Digest, Sha256};
struct Fichier<const N: usize> {
    data: [u8; N],
    n: usize,
}
impl<const N: usize> Fichier<N> {
    fn neuf() -> Self {
        Self {
            data: [b' '; N],
            n: 0,
        }
    }
    fn fin(mut self) -> [u8; N] {
        self.data[N - 1] = b'\n';
        self.data
    }
}
impl<const N: usize> Write for Fichier<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > N - 1 - self.n {
            return Err(fmt::Error);
        }
        self.data[self.n..self.n + s.len()].copy_from_slice(s.as_bytes());
        self.n += s.len();
        Ok(())
    }
}
struct Hex<'a>(&'a [u8]);
impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for v in self.0 {
            write!(f, "{v:02x}")?;
        }
        Ok(())
    }
}
pub(super) fn texte(
    boot: &[u8; 16],
    image: &[u8; 32],
    fin: Option<u64>,
) -> Result<[u8; 512], Refus> {
    let mut f = Fichier::neuf();
    writeln!(
        f,
        "NovaOS journal/6c.2 {} {}/2",
        Hex(boot),
        if fin.is_none() { 1 } else { 2 }
    )
    .map_err(|_| Refus::Geometrie)?;
    match fin {
        Some(v) => writeln!(f, "arret | jalons {v:#x} | refus R{:02}", v >> 16),
        None => writeln!(f, "avant ordonnanceur | incomplet"),
    }
    .map_err(|_| Refus::Geometrie)?;
    writeln!(
        f,
        "Image {}\nNoyau {} x86_64",
        Hex(image),
        env!("CARGO_PKG_VERSION")
    )
    .map_err(|_| Refus::Geometrie)?;
    let digest = Sha256::digest(&f.data[..f.n]);
    write!(f, "sha256 {}", Hex(&digest)).map_err(|_| Refus::Geometrie)?;
    Ok(f.fin())
}
pub(super) fn json(
    boot: &[u8; 16],
    image: &[u8; 32],
    fin: u64,
    pci: [u64; 5],
) -> Result<[u8; 2048], Refus> {
    let mut f = Fichier::neuf();
    write!(f,"{{\"schema\":\"novaos.live/6c.2\",\"demarrage\":\"{}\",\"image_sha256\":\"{}\",\"version_sources\":\"{}\",\"architecture\":\"x86_64\",\"complet\":true,\"jalons\":{},\"refus\":{},\"evenements\":[",Hex(boot),Hex(image),env!("CARGO_PKG_VERSION"),fin,fin>>16).map_err(|_|Refus::Geometrie)?;
    let mut premier = true;
    let mut ecriture = Ok(());
    let complet = crate::live_logs::visiter(|[ty, a, b, c, d]| {
        if ecriture.is_ok() {
            ecriture = write!(
                f,
                "{}[{ty},{a},{b},{c},{d}]",
                if premier { "" } else { "," }
            );
            premier = false;
        }
    });
    ecriture.map_err(|_| Refus::Geometrie)?;
    let cal = crate::arch::releve_journal();
    let mode = ["indetermine", "xAPIC", "x2APIC"]
        .get(cal[0] as usize)
        .unwrap_or(&"inconnu");
    let source = ["aucune", "TSC.15", "PIT0", "RTC"]
        .get(cal[2] as usize)
        .unwrap_or(&"inconnue");
    let n = crate::smp::count();
    write!(f, "],\"sature\":{},\"cpu\":{},\"apic_id\":[", !complet, n)
        .map_err(|_| Refus::Geometrie)?;
    for i in 0..n {
        write!(
            f,
            "{}{}",
            if i == 0 { "" } else { "," },
            crate::smp::hardware(i)
        )
        .map_err(|_| Refus::Geometrie)?;
    }
    let mut dernier = 0;
    let mut libres = 0;
    crate::live_logs::visiter(|[ty, a, _, _, _]| {
        if ty == 2 {
            dernier = a;
        }
        if ty == 3 {
            libres = a;
        }
    });
    write!(f,"],\"derniere_etape_smp\":{dernier},\"pages_libres_init\":{libres},\"date_utc\":null,\"ordonnanceur\":{},\"verdict\":\"{}\",",fin&4!=0,if fin>>16==0 && fin&31==31{"OK"}else{"REFUS"}).map_err(|_|Refus::Geometrie)?;
    write!(f,"\"apic\":{{\"mode\":\"{mode}\",\"source\":\"{source}\",\"capacites\":{},\"diviseur\":16,\"reference_hz\":{},\"tsc_hz\":{},\"lapic_hz\":{},\"mesure_us\":{},\"irq_locales\":{},\"code\":{}}},",cal[1],cal[5],cal[11],cal[12],cal[13],cal[15],cal[4]).map_err(|_|Refus::Geometrie)?;
    write!(f,"\"pci_observe_par_le_banc\":{{\"usb\":{},\"reseau\":{},\"graphique\":{},\"stockage\":{},\"autres\":{}}}}}",pci[0],pci[1],pci[2],pci[3],pci[4]).map_err(|_|Refus::Geometrie)?;
    Ok(f.fin())
}
pub(super) fn sceau(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 512], Refus> {
    let mut f = Fichier::neuf();
    writeln!(f, "{}  rapport.json\n{}  JOURNAL.TXT", Hex(a), Hex(b))
        .map_err(|_| Refus::Geometrie)?;
    Ok(f.fin())
}
