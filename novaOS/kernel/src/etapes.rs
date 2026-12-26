//! Essai du noyau ordinaire sur un PC sans port série (`etapes-ecran`).
//! Chaque opération du démarrage est écrite à l'écran avant d'être lancée : si la
//! machine se fige, la ligne au plus grand numéro la nomme. Un bilan court donne
//! ensuite le résultat. Rien d'autre ne change dans le noyau.
use crate::{arch, boot, hal, hardware::framebuffer::Screen, sched, smp};
use core::{
    cell::UnsafeCell,
    fmt::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

const COLONNES: usize = 96;
const TITRE: &[u8] = b"NovaOS - essai du noyau ordinaire, protection DMA permanente";

struct Page {
    ecran: Screen,
    /// Lignes disponibles : toutes, puis celles au-dessus de la bannière.
    lignes: usize,
    numero: usize,
    /// Derniers faits de l'USB, sous le bilan.
    #[cfg(pile_usb)]
    usb: ([Texte<COLONNES>; FAITS_USB], usize),
}
#[cfg(pile_usb)]
const FAITS_USB: usize = 14;
struct Affichage(UnsafeCell<Option<Page>>);
// Sûreté : chaque accès à la page est exclusif, y compris en cas de panique.
unsafe impl Sync for Affichage {}
static PAGE: Affichage = Affichage(UnsafeCell::new(None));
static OCCUPE: AtomicBool = AtomicBool::new(false);
/// Dessin interrompu par une panique : ne plus l'attendre, l'arrêt en serait retardé.
static PERDU: AtomicBool = AtomicBool::new(false);
/// Bilan affiché : plus aucune étape ne doit le recouvrir.
static CLOS: AtomicBool = AtomicBool::new(false);
pub(crate) static DEMONSTRATION: AtomicBool = AtomicBool::new(false);
pub(crate) static STOCKAGE: AtomicBool = AtomicBool::new(false);

fn page(f: impl FnOnce(&mut Option<Page>)) {
    let _irq = hal::interrupts::Guard::new();
    // Un autre processeur peut dessiner : l'attendre un peu, jamais sans fin, car
    // une panique peut avoir interrompu ce dessin.
    let tours = if PERDU.load(Ordering::Relaxed) { 1 } else { 50_000_000 };
    for _ in 0..tours {
        if OCCUPE.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            // Sûreté : le verrou est détenu et aucun appelant ne conserve la référence.
            f(unsafe { &mut *PAGE.0.get() });
            OCCUPE.store(false, Ordering::Release);
            return;
        }
        core::hint::spin_loop();
    }
    PERDU.store(true, Ordering::Relaxed);
}

/// Texte borné, en ASCII : la police du démarrage n'est pas garantie au-delà.
#[derive(Clone, Copy)]
struct Texte<const N: usize>([u8; N], usize);
impl<const N: usize> Texte<N> {
    fn composer(args: fmt::Arguments<'_>) -> Self {
        let mut t = Self([0; N], 0);
        let _ = t.write_fmt(args);
        t
    }
    fn octets(&self) -> &[u8] {
        &self.0[..self.1]
    }
}
impl<const N: usize> Write for Texte<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars().take(N - self.1) {
            self.0[self.1] = match c {
                'é' | 'è' | 'ê' => b'e',
                'à' => b'a',
                ' '..='~' => c as u8,
                _ => b' ',
            };
            self.1 += 1;
        }
        Ok(())
    }
}

impl Page {
    fn ligne(&mut self, n: usize, texte: &[u8]) {
        let police = self.ecran.police();
        let (pas, fond, encre) = (police.ligne(), self.ecran.rgb(5, 12, 22), self.ecran.rgb(255, 255, 255));
        if n >= self.lignes || (n + 1) * pas > self.ecran.height {
            return;
        }
        self.ecran.fill(0, n * pas, self.ecran.width, pas, fond);
        let place = (self.ecran.width / police.colonne()).saturating_sub(2);
        for (i, &c) in texte.iter().take(place).enumerate() {
            police.tracer(&mut self.ecran, (i + 1) * police.colonne(), n * pas, char::from(c), encre);
        }
    }
    fn vider(&mut self) {
        (0..self.lignes).for_each(|n| self.ligne(n, b""));
        self.ligne(0, TITRE);
    }
    #[cfg(pile_usb)]
    fn faits_usb(&mut self) {
        // Les plus récents seulement, sur un petit écran.
        let n = self.lignes.saturating_sub(8).min(FAITS_USB);
        let haut = self.lignes - n;
        for k in 0..n {
            let t = self.usb.0[(self.usb.1 + FAITS_USB - n + k) % FAITS_USB];
            self.ligne(haut + k, t.octets());
        }
    }
    /// Colonnes utiles d'une ligne.
    fn largeur(&self) -> usize {
        (self.ecran.width / self.ecran.police().colonne()).saturating_sub(2).clamp(1, COLONNES)
    }
}

/// Première instruction visible du noyau.
pub(crate) fn debut() {
    if let Some(ecran) = boot::surface_live(true) {
        page(|p| {
            let lignes = ecran.height / ecran.police().ligne();
            let mut nouvelle = Page {
                ecran,
                lignes,
                numero: 0,
                #[cfg(pile_usb)]
                usb: ([Texte([0; COLONNES], 0); FAITS_USB], 0),
            };
            nouvelle.vider();
            *p = Some(nouvelle);
        });
    }
    pose(false, format_args!("Liste des processeurs"));
}

/// La console vient de prendre l'écran et de poser sa bannière au centre : les
/// étapes gardent la moitié haute, sans toucher ni la bannière ni la saisie.
pub(crate) fn sous_la_banniere(bas: usize) {
    page(|p| {
        if let Some(p) = p {
            p.lignes = (bas / p.ecran.police().ligne()).saturating_sub(2);
            p.vider();
        }
    });
}

/// Une ligne réécrite sur place, ou une ligne numérotée qui tourne.
pub(crate) fn pose(sur_place: bool, args: fmt::Arguments<'_>) {
    if CLOS.load(Ordering::Relaxed) {
        return;
    }
    page(|p| {
        let Some(p) = p else { return };
        if sur_place {
            return p.ligne(1, Texte::<COLONNES>::composer(format_args!("-- {args}")).octets());
        }
        let n = p.numero;
        p.numero += 1;
        let tournantes = p.lignes.saturating_sub(2).max(1);
        // Une lecture terminée ne doit pas passer pour l'étape en cours.
        p.ligne(1, b"");
        p.ligne(2 + n % tournantes, Texte::<COLONNES>::composer(format_args!("{:02} {args}", n + 1)).octets());
        // La ligne vide qui suit sépare la plus récente de la plus ancienne.
        if tournantes > 1 {
            p.ligne(2 + (n + 1) % tournantes, b"");
        }
    });
    if !sur_place {
        pause_pose(150_000_000);
    }
}

/// Un fait de l'USB : gardé, et visible dès que le bilan est affiché.
#[cfg(pile_usb)]
pub(crate) fn fait_usb(args: fmt::Arguments<'_>) {
    page(|p| if let Some(p) = p {
        p.usb.0[p.usb.1] = Texte::composer(args);
        p.usb.1 = (p.usb.1 + 1) % FAITS_USB;
        if CLOS.load(Ordering::Relaxed) {
            p.faits_usb();
        }
    });
}

/// Cycles, environ 50 ms pour 150 millions : laisse le temps d'afficher la ligne.
pub(crate) fn pause_pose(cycles: u64) {
    let debut = hal::timer::counter();
    while hal::timer::counter().wrapping_sub(debut) < cycles {
        crate::hardware::garde_dma::permanente::refus::veiller_pause();
        core::hint::spin_loop();
    }
}

/// Arrêt du noyau : sa cause suit la dernière étape, et le bilan est négatif.
pub(crate) fn cause_pose(args: fmt::Arguments<'_>) {
    let texte = Texte::<285>::composer(args);
    if texte.octets().is_empty() {
        return;
    }
    // Un arrêt après le bilan doit rester visible, sans l'ancien verdict.
    if CLOS.swap(false, Ordering::Relaxed) {
        page(|p| if let Some(p) = p {
            if p.lignes == 0 {
                p.lignes = p.ecran.height / p.ecran.police().ligne();
            }
            p.vider()
        });
    }
    for morceau in texte.octets().chunks(57) {
        pose(false, format_args!("{}", core::str::from_utf8(morceau).unwrap_or("?")));
    }
    pose(false, format_args!("ESSAI NON REUSSI : arret du noyau"));
    CLOS.store(true, Ordering::Relaxed);
}

/// Écrit un texte en revenant à la ligne ; rend la ligne suivante.
fn paragraphe(p: &mut Page, mut n: usize, texte: &[u8]) -> usize {
    for morceau in texte.chunks(p.largeur()) {
        p.ligne(n, morceau);
        n += 1;
    }
    n
}

/// Bilan dès que la saisie est ouverte. Le verdict de réussite attend une ligne
/// tapée : l'initialisation du clavier ne prouve pas que les frappes arrivent.
pub(crate) fn attendre_saisie() {
    // Le service de stockage répond depuis un autre fil.
    let limite = sched::ticks() + 10 * u64::from(sched::HZ);
    while !STOCKAGE.load(Ordering::Acquire) && sched::ticks() < limite {
        sched::sleep(1);
    }
    afficher("pret", None);
}

/// Une ligne non vide vient d'être tapée puis validée. Tant que la réussite n'est
/// pas acquise, chaque ligne recalcule le bilan : un service peut répondre tard.
pub(crate) fn ligne_saisie() -> bool {
    static FAIT: AtomicBool = AtomicBool::new(false);
    if !FAIT.load(Ordering::Relaxed) {
        FAIT.store(afficher("texte recu", Some(true)), Ordering::Relaxed);
    }
    FAIT.load(Ordering::Relaxed)
}

/// La session prend tout l'écran : plus aucun dessin d'ici, sauf un arrêt du noyau.
pub(crate) fn ceder() {
    page(|p| if let Some(p) = p { p.lignes = 0 });
}
/// Faits du démarrage en une ligne, pour l'en-tête de la session.
pub(crate) fn resume() -> alloc::string::String {
    let (active, _) = crate::hardware::garde_dma::permanente::constat();
    let (apic, source, hz) = arch::resume_horloge();
    alloc::format!("Protection DMA {} | processeurs {}/{} | horloge {apic} {source} {} MHz",
        if active { "active" } else { "ABSENTE" }, smp::ONLINE.load(Ordering::Acquire).count_ones(), smp::count(), hz / 1_000_000)
}
/// Résultat de l'essai. `saisie` : une commande a-t-elle reçu sa réponse ?
pub(crate) fn verdict(saisie: Option<bool>) -> &'static str {
    let (active, _) = crate::hardware::garde_dma::permanente::constat();
    let complet = smp::ONLINE.load(Ordering::Acquire).count_ones() as usize == smp::count()
        && DEMONSTRATION.load(Ordering::Acquire) && STOCKAGE.load(Ordering::Acquire);
    match (active, complet, saisie) {
        (true, true, Some(true)) => "ESSAI REUSSI : noyau ordinaire et session nsh, protection DMA active",
        (true, _, None) => "ESSAI EN ATTENTE : tape une commande, par exemple ls, puis Entree",
        (true, ..) => "ESSAI PARTIEL : protection DMA active, demarrage incomplet",
        _ => "ESSAI NON REUSSI : protection DMA absente ou perdue",
    }
}

/// La console ou le clavier manque : le noyau ordinaire s'arrête là.
pub(crate) fn sans_saisie(cause: &str) {
    afficher(cause, Some(false));
}

/// Rend vrai si la réussite est acquise.
fn afficher(console: &str, saisie: Option<bool>) -> bool {
    let (active, protection) = crate::hardware::garde_dma::permanente::constat();
    let en_ligne = smp::ONLINE.load(Ordering::Acquire).count_ones() as usize;
    let (demo, stockage) = (DEMONSTRATION.load(Ordering::Acquire), STOCKAGE.load(Ordering::Acquire));
    let (apic, source, hz) = arch::resume_horloge();
    let etat = |b: bool| if b { "oui" } else if saisie == Some(false) { "non lance" } else { "NON" };
    let complet = en_ligne == smp::count() && demo && stockage;
    let verdict = verdict(saisie);
    page(|p| {
        let Some(p) = p else { return };
        p.vider();
        let n = paragraphe(p, 1, Texte::<240>::composer(format_args!("{protection}")).octets());
        let n = paragraphe(p, n, Texte::<240>::composer(format_args!(
            "Processeurs {en_ligne}/{} | horloge {apic} {source} {} MHz", smp::count(), hz / 1_000_000)).octets());
        let n = paragraphe(p, n, Texte::<240>::composer(format_args!(
            "Processus de demonstration : {} | service de stockage : {}", etat(demo), etat(stockage))).octets());
        let n = paragraphe(p, n, Texte::<240>::composer(format_args!("Console et clavier : {console}")).octets());
        paragraphe(p, n + 1, verdict.as_bytes());
        #[cfg(pile_usb)]
        p.faits_usb();
    });
    CLOS.store(true, Ordering::Relaxed);
    hal::log(format_args!("ETAPES {}", verdict));
    active && complet && saisie == Some(true)
}
