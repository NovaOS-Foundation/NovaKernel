pub(crate) mod acpi;
#[cfg(garde_dma)]
pub(crate) mod garde_dma;
#[cfg(all(target_arch = "x86_64", feature = "admission-i219"))]
pub(crate) mod i219;
#[cfg(all(target_arch = "x86_64", feature = "net-q35-lab"))]
pub(crate) mod net_q35;
#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
pub(crate) mod vtd_lab;
#[cfg(all(target_arch = "x86_64", feature = "vtd-lab"))]
pub(crate) mod edu_dma;
#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
pub(crate) mod nvme;
#[cfg(feature = "materiel-lab")]
pub(crate) mod lab_irq;
pub(crate) mod discovery;
#[allow(dead_code)]
mod driver_resources;
#[allow(dead_code)]
pub(crate) mod physical_dma;
mod pci_inventory;
#[cfg(all(target_arch = "x86_64", any(feature = "nvme-lab", feature = "live-admission-a8")))]
pub(crate) use pci_inventory::attribution_pci;
pub(crate) mod block;
#[cfg(dma_ferme)]
pub(crate) mod dma_ferme;
#[cfg(feature = "pile-usb")]
pub(crate) mod usb;
pub mod framebuffer;
#[cfg(target_arch = "x86_64")]
mod pci_ports;

/// Relecture indépendante après EFI, sur le seul voisin du banc fermé.
#[cfg(all(target_arch = "x86_64", feature = "voisin-pcie"))]
pub(crate) fn voisin_parque() -> bool {
    let nv = cfg!(feature = "voisin-nvme");
    let lire = |o| pci_ports::port(48, o, 4, None);
    if lire(0) != (if nv { 0x00101b36 } else { 0x29228086 })
        || lire(4) & 0x18ffff != 0x100402
    {
        return false;
    }
    let mut p = (lire(52) & 255) as usize;
    let mut vus = 0u64;
    let mut trouve = false;
    while p != 0 {
        if p < 64 || p % 4 != 0 || vus & (1u64 << (p / 4)) != 0 {
            return false;
        }
        vus |= 1u64 << (p / 4);
        let c = lire(p);
        let id = c & 255;
        if (id == 5 && c & 0x10000 != 0) || (id == 17 && c & 0x80000000 != 0) {
            return false;
        }
        if id == (if nv { 17 } else { 5 }) {
            if trouve {
                return false;
            }
            trouve = true;
        }
        p = ((c >> 8) & 255) as usize;
    }
    trouve
}
#[cfg(all(target_arch = "x86_64", feature = "input-6d-xhci"))]
pub(crate) fn input_pci_read(rid: u16, offset: usize) -> u32 {
    pci_ports::port(rid, offset, 4, None)
}
#[cfg(all(target_arch = "x86_64", feature = "novalogs-usb-ecriture"))]
pub(crate) fn journal_pci(rid: u16, offset: usize, octets: usize, valeur: Option<u32>) -> u32 {
    pci_ports::port(rid, offset, octets, valeur)
}
#[cfg(target_arch = "aarch64")]
mod virt_dtb;

#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
pub(crate) mod nvme_domain;

// Banc à usage unique, BSP Q35 seulement. Le lot EFI est clos avant la
// première écriture. Aucun chemin Live, aucun recyclage de domaine ou de page.
#[cfg(all(target_arch = "x86_64", feature = "suite-pcie"))]
pub(crate) mod relais {
    use crate::{hal::log, memory};
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst, fence};
    const NV: bool = cfg!(feature = "voisin-nvme");
    const IO: usize = memory::IO_BASE as usize + 0x900000;
    const AP: usize = IO + 0x8000;
    const MSG: u32 = 0xfee00078;
    static PRET: AtomicBool = AtomicBool::new(false);
    static IRQ: AtomicU32 = AtomicU32::new(0);
    static ARMEE: AtomicBool = AtomicBool::new(false);
    static ANOMALIE: AtomicBool = AtomicBool::new(false);

    // Accès privés à des offsets bornés des fenêtres ci-dessus et des cinq
    // pages NVS. Aucune adresse lue dans un descripteur n'est déréférencée.
    fn r(p: usize) -> u32 {
        unsafe { (p as *const u32).read_volatile() }
    }
    fn w(p: usize, x: u32) {
        unsafe { (p as *mut u32).write_volatile(x) }
    }
    fn get(o: usize) -> u32 {
        r(IO + o)
    }
    fn set(o: usize, x: u32) {
        w(IO + o, x)
    }
    fn pci(o: usize) -> u32 {
        super::pci_ports::port(48, o, 4, None)
    }
    fn mot(o: usize, x: u32) {
        assert!(o % 2 == 0 && x <= 65535);
        super::pci_ports::port(48, o, 2, Some(x));
        assert_eq!(super::pci_ports::port(48, o, 2, None), x);
    }
    fn vide() -> bool {
        (r(AP + 0x170) | r(AP + 0x270)) & 8 == 0
    }
    pub(crate) extern "C" fn interruption() {
        assert!(PRET.load(SeqCst));
        if r(AP + 0x170) & 8 == 0 || !ARMEE.swap(false, SeqCst) {
            ANOMALIE.store(true, SeqCst)
        }
        IRQ.fetch_add(1, SeqCst);
        w(AP + 0xb0, 0);
    }
    fn attente(mut condition: impl FnMut() -> bool) -> bool {
        // Borne de laboratoire en cycles TSC, jamais une preuve de repos.
        let depart = unsafe { core::arch::x86_64::_rdtsc() };
        loop {
            if condition() {
                return true;
            }
            if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(depart) > 250_000_000 {
                return false;
            }
            core::hint::spin_loop();
        }
    }
    fn borne(c: u8) -> u8 {
        use core::arch::asm;
        // UART privée de synchronisation. Le pair ne choisit qu'un scénario
        // de refus. Aucun acquittement de protection ne vient de cette entrée.
        unsafe {
            asm!("out dx,al",in("dx")0x5e0u16,in("al")c);
            let mut x: u8;
            let t = core::arch::x86_64::_rdtsc();
            loop {
                asm!("in al,dx",in("dx")0x5e5u16,out("al")x);
                if x & 1 != 0 {
                    break;
                }
                assert!(core::arch::x86_64::_rdtsc().wrapping_sub(t) < 15_000_000_000);
            }
            asm!("in al,dx",in("dx")0x5e0u16,out("al")x);
            x
        }
    }
    fn route() -> usize {
        assert!(super::voisin_parque());
        assert_eq!(pci(8) >> 8, if NV { 0x010802 } else { 0x010601 });
        let bar = if NV {
            assert_eq!(pci(16) & 15, 4);
            let p = ((pci(20) as u64) << 32) | u64::from(pci(16) & !15);
            assert!(p % 16384 == 0 && (0xc000000000..0xd000000000).contains(&p));
            p
        } else {
            let p = u64::from(pci(36));
            assert!(p % 4096 == 0 && (0x80000000..0xfec00000).contains(&p));
            p
        };
        for i in 0..if NV { 4 } else { 1 } {
            memory::map_io(bar + 4096 * i, IO as u64 + 4096 * i).unwrap()
        }
        let (a, d): (u32, u32);
        unsafe { core::arch::asm!("rdmsr",in("ecx")27u32,out("eax")a,out("edx")d) }
        assert_eq!((a, d), (0xfee00900, 0));
        memory::map_io(0xfee00000, AP as u64).unwrap();
        assert!(r(AP + 0x20) == 0 && r(AP + 0x80) < 0xe0 && vide());
        let mut c = (pci(52) & 255) as usize;
        let mut vus = 0u64;
        loop {
            assert!(c >= 64 && c % 4 == 0 && vus & (1 << (c / 4)) == 0);
            vus |= 1 << (c / 4);
            let cap = pci(c);
            if cap & 255 == if NV { 17 } else { 5 } {
                break;
            }
            c = (cap >> 8 & 255) as usize;
        }
        if NV {
            assert!(c <= 244 && pci(c) >> 16 & 2047 == 1);
            assert!(get(0) & 65535 >= 7 && get(4) & 15 == 0 && get(20) | get(28) == 0);
            let t = pci(c + 4) as usize;
            assert!(t % 8 == 0 && (8192..=16384 - 32).contains(&t));
            assert_eq!(
                (get(t), get(t + 4), get(t + 8), get(t + 12), get(t + 28) & 1),
                (MSG, 0, 0, 0, 1)
            );
            let p = pci(c + 8) as usize;
            assert!(p % 8 == 0 && (8192..=16384 - 8).contains(&p) && get(p) & 3 == 0);
        } else {
            assert!(c <= 240 && pci(c) & 0x800000 != 0 && pci(c) & 0x700000 == 0);
            assert_eq!((pci(c + 4), pci(c + 8), pci(c + 12) & 65535), (MSG, 0, 0));
            assert!(get(4) == 0x80000000 && get(8) == 0 && get(12) == 63 && get(0x128) & 15 == 3);
            for i in 0..6 {
                let p = 256 + i * 128;
                assert_eq!(
                    get(p + 24) & 0xc011 | get(p + 20) | get(p + 52) | get(p + 56),
                    0
                );
            }
        }
        PRET.store(true, SeqCst);
        w(AP + 0xf0, r(AP + 0xf0) | 0x1ff);
        assert_eq!(r(AP + 0xf0) & 0x1ff, 0x1ff);
        c
    }

    #[cfg(feature = "voisin-oem-q35")]
    pub(crate) mod hybride {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/efi_cooperation/hybride.rs"));
    }

    #[derive(Debug, PartialEq)]
    enum Fin {
        Lu,
        Erreur,
        Delai,
        IrqAbsente,
        Interrompu,
        Contenu,
        Incertain,
    }
    struct Bail {
        p: usize,
        c: usize,
        n: u32,
        #[cfg(feature = "voisin-oem-q35")]
        lecture: Option<hybride::Lecture>,
    }
    impl Bail {
        fn essayer(
            &mut self,
            serie: &mut super::driver_resources::SerieRetenue,
            admin: bool,
            i: usize,
            lba: u32,
            stop: bool,
        ) -> Fin {
            match serie.tenter(|| match self.lancer(admin, i, lba, stop) {
                Fin::Lu => Ok(()),
                autre => Err(autre),
            }) {
                Some(Ok(())) => Fin::Lu,
                Some(Err(f)) => f,
                None => Fin::Incertain,
            }
        }
        fn masque(&self) {
            if NV {
                mot(self.c + 2, pci(self.c) >> 16 | 0x4000)
            } else {
                set(0x114, 0);
                assert_eq!(get(0x114), 0)
            }
        }
        fn lancer(&mut self, admin: bool, i: usize, lba: u32, stop: bool) -> Fin {
            let q = usize::from(!admin);
            let cid = 0x200 + i as u32 + 1;
            let suivant = i as u32 + 1;
            let sq = self.p + 8192 * q;
            let cq = sq + 4096 + 16 * i;
            let data = 0x5000 + 512 * suivant;
            assert!(i < if !admin && cfg!(feature = "voisin-oem-q35") { 3 } else { 2 });
            assert!(!admin || NV);
            if NV {
                let (op, ns, prp, a, b) = match (admin, i) {
                    (true, 0) => (5, 0, 0x4000, 0x70001, 3),
                    (true, 1) => (1, 0, 0x3000, 0x70001, 0x10001),
                    _ => (2, 1, data, lba, 0),
                };
                for (off, x) in [(0, op | (cid << 16)), (4, ns), (24, prp), (40, a), (44, b)] {
                    w(sq + 64 * i + off, x)
                }
                assert_eq!(r(cq + 12), 0);
            } else {
                assert_eq!(
                    get(0x134) | get(0x138) | get(0x130) | get(0x110) | get(8),
                    0
                );
                let t = self.p + 8192;
                w(self.p, 0x10005);
                w(self.p + 4, 0);
                w(self.p + 8, 0x3000);
                w(self.p + 4096 + 64, 0);
                w(t, 0x258027);
                w(t + 4, 0x40000000 | lba);
                w(t + 12, 1);
                w(t + 128, data);
                w(t + 140, 511);
            }
            assert!(vide() && !ANOMALIE.load(SeqCst) && IRQ.load(SeqCst) == self.n);
            assert_eq!(pci(4) & 0xffff, 0x406);
            fence(SeqCst);
            log(format_args!(
                "SUITE EMET admin={} i={} lba={}",
                admin as u8, i, lba
            ));
            #[cfg(feature = "voisin-oem-q35")]
            let soumission = (!admin).then(|| hybride::soumission(self.p, sq, i));
            assert!(!ARMEE.swap(true, SeqCst));
            if NV {
                set(0x1000 + 8 * q, suivant)
            } else {
                set(0x138, 1)
            }
            let signale = attente(|| IRQ.load(SeqCst) != self.n);
            // Abandon injecté du service avant consommation. Aucun processus
            // pilote distinct dans ce profil privilégié. Exiger la notification.
            if stop && signale {
                return Fin::Interrompu;
            }
            let etat = if NV { r(cq + 12) } else { get(0x110) };
            let fini = if NV {
                etat & 65536 != 0
            } else {
                etat & 0x40000001 != 0
            };
            fence(SeqCst);
            log(format_args!(
                "SUITE ETAT {:x} IRQ {}",
                etat,
                IRQ.load(SeqCst)
            ));
            if !signale {
                // Échantillons distincts, sans accepter le contenu ni toucher au
                // solde. Une transaction peut encore progresser entre deux lectures.
                let pending = if NV { get(28) } else { get(0x138) };
                let debut = r(self.p + 16384 + 512 * (i + 1));
                log(format_args!(
                    "SUITE ECHEANCE registre={pending:x} debut={debut:x}"
                ));
                return if fini { Fin::IrqAbsente } else { Fin::Delai };
            }
            self.n += 1;
            if IRQ.load(SeqCst) != self.n || ANOMALIE.load(SeqCst) || !vide() || !fini {
                return Fin::Incertain;
            }
            if NV {
                if etat & 65535 != cid || r(cq + 8) != (suivant | ((q as u32) << 16)) {
                    return Fin::Incertain;
                }
                if etat >> 17 != 0 {
                    return Fin::Erreur;
                }
                set(0x1004 + 8 * q, suivant);
            } else {
                if get(8) != 1 {
                    return Fin::Incertain;
                }
                if etat & 0x40000000 != 0 && get(0x120) & 1 != 0 {
                    return Fin::Erreur;
                }
                if etat & 0xfd800000 != 0
                    || get(0x138) | get(0x134) | get(0x130) != 0
                    || get(0x120) & 0x89 != 0
                    || r(self.p + 4) != 512
                    || r(self.p + 4160) & 255 != 0x34
                {
                    return Fin::Incertain;
                }
                set(0x110, etat);
                set(8, 1);
            }
            if !admin {
                for j in 0..512 {
                    let b = unsafe {
                        ((self.p + 16384 + 512 * (i + 1) + j) as *const u8).read_volatile()
                    };
                    if b != (lba as usize * 19 + j * 7) as u8 {
                        return Fin::Contenu;
                    }
                }
            }
            #[cfg(feature = "voisin-oem-q35")]
            if let Some(commande) = soumission {
                self.lecture = Some(commande.completion(self.p, i, cq, etat));
                log(format_args!("HYB completion i={i} lba={lba} iova={data:x} cid_ou_slot={} etat={etat:x} irq={} octets_verifies=512", if NV {cid} else {0}, self.n));
            }
            Fin::Lu
        }

        fn ouvrir(&mut self, serie: &mut super::driver_resources::SerieRetenue) -> Fin {
            // La pause EFI est obligatoire. Confirmer les dernières réponses et
            // l'arrêt des moteurs avant de reconstruire les files du même domaine.
            if NV {
                for i in 0..2 {
                    assert_eq!(r(self.p + 4096 + i * 16 + 8), 1 + i as u32);
                    assert_eq!(r(self.p + 4096 + i * 16 + 12), 65537 + i as u32);
                }
                for i in 0..5 {
                    assert_eq!(r(self.p + 12288 + i * 16 + 8), 65537 + i as u32);
                    assert_eq!(r(self.p + 12288 + i * 16 + 12), 65537 + i as u32);
                }
            } else {
                assert_eq!(get(0x120) & 0x89, 0);
                assert_eq!(get(0x130), 0);
                assert_eq!(r(self.p + 4), 512);
                assert_eq!(r(self.p + 4160) & 255, 0x34);
            }
            for i in (0..if NV { 16384 } else { 12288 }).step_by(4) {
                w(self.p + i, 0)
            }
            let fin_donnees = if cfg!(feature = "voisin-oem-q35") { 2048 } else { 1536 };
            for i in (512..fin_donnees).step_by(4) {
                w(self.p + 16384 + i, 0xa5a5a5a5)
            }
            fence(SeqCst);
            let c = self.c + 2;
            if NV {
                mot(c, (pci(self.c) >> 16 | 0x8000) & !0x4000);
                set(0x24, 0x70007);
                set(0x28, 0x1000);
                set(0x2c, 0);
                set(0x30, 0x2000);
                set(0x34, 0);
                mot(4, 0x406);
                set(20, 0x460001);
                if !attente(|| get(28) & 3 == 1) {
                    return Fin::Incertain;
                }
                for i in 0..2 {
                    let f = self.essayer(serie, true, i, 0, false);
                    if f != Fin::Lu {
                        return f;
                    }
                }
            } else {
                mot(c, pci(self.c) >> 16 | 1);
                set(0x100, 0x1000);
                set(0x104, 0);
                set(0x108, 0x2000);
                set(0x10c, 0);
                mot(4, 0x406);
                set(0x118, 0x16);
                if !attente(|| get(0x118) & 0x4000 != 0) {
                    return Fin::Incertain;
                }
                set(0x114, 0x40000001);
                set(4, 0x80000002);
                set(0x118, 0x17);
                if !attente(|| get(0x118) & 0xc011 == 0xc011) {
                    return Fin::Incertain;
                }
            }
            Fin::Lu
        }
        fn fermer(&self) -> bool {
            if NV {
                set(20, 0);
                attente(|| get(28) & 3 == 0)
            } else {
                if get(0x138) | get(0x134) | get(0x110) | get(8) != 0 {
                    return false;
                }
                set(4, 0x80000000);
                set(0x118, get(0x118) & !1);
                if !attente(|| get(0x118) & 0x8001 == 0) {
                    return false;
                }
                set(0x118, get(0x118) & !16);
                attente(|| get(0x118) & 0xc011 == 0)
            }
        }
    }
    pub(crate) fn executer(verifier: fn() -> bool) {
        let cas = borne(b'K');
        assert!(matches!(cas, b'n' | b'e' | b'm' | b'd' | b's' | b'c'));
        assert!(verifier());
        let c = route();
        let mut b = Bail {
            p: memory::firmware::files_voisin().unwrap(),
            c,
            n: 0,
            #[cfg(feature = "voisin-oem-q35")]
            lecture: None,
        };
        // Profil terminal mono-BSP, porte IDT 227 dédiée. Ne jamais rendre
        // les pages, même après un second arrêt confirmé des moteurs.
        unsafe { core::arch::asm!("sti") }
        let mut serie = super::driver_resources::SerieRetenue::default();
        let mut fin = b.ouvrir(&mut serie);
        if fin == Fin::Lu {
            fin = b.essayer(&mut serie, false, 0, 13, false)
        }
        log(format_args!(
            "SUITE PREMIERE {:?} IRQ {}",
            fin,
            IRQ.load(SeqCst)
        ));
        if fin == Fin::Lu {
            assert_eq!(borne(b'L'), b'l');
            if !verifier() {
                fin = Fin::Incertain
            } else {
                if cas == b'm' {
                    b.masque()
                }
                fin = b.essayer(
                    &mut serie,
                    false,
                    1,
                    if cas == b'e' { 16384 } else { 14 },
                    cas == b's',
                );
            }
        }
        b.masque();
        if fin == Fin::Lu && !b.fermer() {
            fin = Fin::Incertain
        }
        // Couper les nouvelles soumissions ne prouve aucun drainage résiduel.
        // Les erreurs restent terminales, même si une réponse arrive ensuite.
        mot(4, 0x402);
        mot(c + 2, pci(c) >> 16 & if NV { !0x8000 } else { !1 });
        if !super::voisin_parque()
            || !verifier()
            || ANOMALIE.load(SeqCst)
            || (fin == Fin::Lu && (!vide() || ARMEE.load(SeqCst) || IRQ.load(SeqCst) != b.n))
        {
            fin = Fin::Incertain
        }
        // Consommer la série interdit tout rappel du transport. Une perte de garde externe à la commande est terminale
        // elle aussi, même si toutes les réponses étaient déjà acquises.
        let (essais, valides, parque) = serie.terminer(fin == Fin::Lu);
        if fin == Fin::Lu && !parque {
            fin = Fin::Incertain
        }
        log(format_args!(
            "SUITE SERIE tentatives={essais} validees={valides} parque={}",
            parque as u8
        ));
        log(format_args!(
            "SUITE FIN {:?} IRQ {} {} DID3 RETENU LIBERE=0",
            fin,
            IRQ.load(SeqCst),
            if fin == Fin::Lu {
                "PARQUE"
            } else {
                "QUARANTAINE"
            }
        ));
        assert_eq!(borne(b'M'), b'm');
        // La pause QMP peut laisser progresser le backend. Vérifier de
        // nouveau les barrières sans relancer, acquitter ou recycler la file.
        assert!(super::voisin_parque() && verifier());
        assert!(!ANOMALIE.load(SeqCst));
        if fin == Fin::Lu {
            assert!(vide() && !ARMEE.load(SeqCst) && IRQ.load(SeqCst) == b.n);
        }
        let status = if NV { get(28) } else { get(0x110) };
        let queue = if NV {
            r(b.p + 12288 + 16 + 12)
        } else {
            get(0x138)
        };
        log(format_args!(
            "SUITE GEL pci={:x} etat={status:x} file={queue:x} debut={:x} irq={} libere=0",
            pci(4) & 65535,
            r(b.p + 16384 + 1024),
            IRQ.load(SeqCst)
        ));
    }
}
