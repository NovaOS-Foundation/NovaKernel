//! Entrées de l'IOAPIC, relevées puis masquées avant la pose de VT-d.
//!
//! NovaOS n'en utilise aucune : il n'y a rien à reprogrammer. Un échec ici ne
//! retire rien à la protection, qui refuse de toute façon l'ancien format. Il
//! est donc dit, sans arrêter la machine.
use super::*;
use novaos_vtd_multi::ioapic::{self, Fenetre, Madt};

/// Pages de la fenêtre E/S après celles des unités VT-d.
const PLACE: usize = SLOT + UNITES_MAX;

struct Puce(Region);
impl Fenetre for Puce {
    fn choisir(&mut self, registre: u32) {
        barrier();
        self.0.w32(0, registre);
    }
    fn index(&mut self) -> u32 {
        self.0.r32(0)
    }
    fn donnee(&mut self) -> u32 {
        self.0.r32(0x10)
    }
    fn poser(&mut self, v: u32) {
        barrier();
        self.0.w32(0x10, v);
    }
}

#[cfg(pose_ecran)]
struct Vue {
    puce: ioapic::Puce,
    regs: Option<Region>,
    issue: Result<ioapic::Releve, ioapic::Refus>,
}
#[cfg(pose_ecran)]
static VUES: Reserve<Option<Result<(Madt, Vec<Vue>), ioapic::Refus>>> = Reserve::new(None);

fn madt() -> Result<Madt, ioapic::Refus> {
    let rsdp = boot::rsdp_physical().ok_or(ioapic::Refus::Table)?;
    let mut lue = None;
    acpi::discover_with(rsdp, memory::firmware::copy_acpi, |signature, octets| {
        if &signature == b"APIC" {
            // Deux tables se contrediraient : aucune n'est crue.
            lue = Some(if lue.is_some() { Err(ioapic::Refus::Table) } else { ioapic::lire_madt(octets) });
        }
        Ok(())
    })
    .map_err(|_| ioapic::Refus::Table)?;
    lue.unwrap_or(Err(ioapic::Refus::Table))
}

/// Interruptions masquées, cartes déjà coupées, aucune unité encore modifiée.
pub(super) fn fermer(ram: &[Plage], table: &Table) {
    etape(false, format_args!("Lecture des IOAPIC"));
    let m = match madt() {
        Ok(m) => m,
        Err(e) => {
            log(format_args!("GARDE DMA IOAPIC non masques : {}", e.texte()));
            #[cfg(pose_ecran)]
            VUES.avec(|v| *v = Some(Err(e)));
            return;
        }
    };
    #[cfg(pose_ecran)]
    let mut vues = Vec::new();
    for (i, &puce) in m.puces.iter().enumerate() {
        let page = u64::from(puce.adresse) & !0xfff;
        let vue = Plage { debut: page, fin: page + 4096 };
        etape(false, format_args!("IOAPIC {i} {:x} masquage", puce.adresse));
        // Une adresse fausse écrirait dans la mémoire ou dans une unité VT-d.
        let regs = if !puce.admise || ram.iter().any(|p| p.recouvre(vue)) || table.unites.iter().any(|u| u.0 == page) {
            Err(ioapic::Refus::Adresse)
        } else {
            Region::map(page, PLACE + i, 4096)
                .and_then(|r| r.sub(puce.adresse as usize & 0xfff, 0x14))
                .map_err(|_| ioapic::Refus::Projection)
        };
        let issue = regs.and_then(|r| ioapic::masquer(&mut Puce(r)));
        match &issue {
            Ok(r) => log(format_args!(
                "GARDE DMA IOAPIC {i} base={:x} entrees={} ouvertes_avant={} ouvertes_apres={}",
                puce.adresse, r.entrees.len(), r.ouvertes_avant(), r.ouvertes_apres()
            )),
            Err(e) => log(format_args!("GARDE DMA IOAPIC {i} base={:x} non masque : {}", puce.adresse, e.texte())),
        }
        #[cfg(pose_ecran)]
        vues.push(Vue { puce, regs: regs.ok(), issue });
    }
    if m.surplus != 0 {
        log(format_args!("GARDE DMA IOAPIC en trop : {} non masques", m.surplus));
    }
    #[cfg(pose_ecran)]
    VUES.avec(|v| *v = Some(Ok((m, vues))));
}

/// Relevé pour l'écran et la clé, avec une relecture au moment de l'affichage.
#[cfg(pose_ecran)]
pub(crate) fn lignes() -> Vec<alloc::string::String> {
    use alloc::{format, string::String};
    const DETAILS: usize = 12;
    let _v = VERROU.lock();
    VUES.avec(|v| {
        let mut l = Vec::new();
        let (m, vues) = match v {
            None => { l.push("IOAPIC : non lus, protection absente".into()); return l }
            Some(Err(e)) => { l.push(format!("IOAPIC : NON MASQUES, {}", e.texte())); return l }
            Some(Ok(x)) => x,
        };
        if vues.is_empty() {
            l.push("IOAPIC : aucun declare".into());
        }
        for (i, vue) in vues.iter().enumerate() {
            let (id, base) = (vue.puce.id, vue.puce.adresse);
            let r = match &vue.issue {
                Ok(r) => r,
                Err(e) => { l.push(format!("IOAPIC {i} id {id} {base:x} : NON MASQUE, {}", e.texte())); continue }
            };
            let maintenant = vue.regs.and_then(|r| ioapic::ouvertes(&mut Puce(r)));
            l.push(format!(
                "IOAPIC {i} id {id} {base:x} version {:02x} | {} broches | ouvertes avant {} | apres {} | maintenant {}",
                r.version, r.entrees.len(), r.ouvertes_avant(), r.ouvertes_apres(),
                maintenant.map_or("illisible".into(), |n| format!("{n}"))
            ));
            let ouvertes = || r.entrees.iter().enumerate().filter(|(_, e)| e.ouverte_avant());
            for (n, e) in ouvertes().take(DETAILS) {
                let ligne = m.ligne_isa(vue.puce.gsi.saturating_add(n as u32)).map_or(String::new(), |l| format!(" | ligne ISA {l}"));
                l.push(format!(
                    "  broche {n} : vecteur {:02x} {} {}{}{ligne} | {:08x}:{:08x} | {}",
                    e.vecteur(), e.mode(), if e.niveau() { "niveau" } else { "front" },
                    if e.remappee() { " format remappe" } else { "" }, e.avant.1, e.avant.0,
                    if e.ouverte_apres() { "RESTEE OUVERTE" } else { "masquee" }
                ));
            }
            let reste = ouvertes().count().saturating_sub(DETAILS);
            if reste != 0 {
                l.push(format!("  et {reste} autres broches ouvertes"));
            }
        }
        if m.surplus != 0 {
            l.push(format!("IOAPIC en trop : {} NON MASQUES", m.surplus));
        }
        l
    })
}
