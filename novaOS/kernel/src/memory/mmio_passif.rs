// SPDX-License-Identifier: MIT
//! Réservations temporaires privées du BSP pendant l'inventaire passif.
use super::*;
use crate::{
    admission_a8::rapport::{
        Fonction,
        apertures::{self, Ressources},
    },
    hardware::{acpi::Ecam, physical_dma::lecture},
};
use core::ops::Range;
use novaos_vtd_multi::CouvertureDeclaree;

type Releve<T> = core::result::Result<T, &'static str>;

pub(crate) struct Observation<'a> {
    pub carte: &'a [u8],
    pub pas: usize,
    pub unites: &'a CouvertureDeclaree,
    pub ecam: &'a [Ecam],
    pub ressources: Option<Ressources<'a>>,
    pub exclusions: &'a [Range<u64>],
}

// Les champs sont privés ; seul le rapprochement PCIEXBAR/MCFG les construit.
pub(crate) struct Pont {
    config: u64,
    mch: Option<u64>,
    ident: u32,
    regs: (u64, u64),
    bus_max: u8,
}

impl Observation<'_> {
    fn ecam_reserve(&self, configuration: bool) -> Option<(u64, u64)> {
        let r = self.ressources?;
        if !configuration || !r.ecam_reserve {
            return None;
        }
        apertures::ecam_decode(r.pont?.0)
    }
    fn verifier_page(&self, p: u64, configuration: bool, bar_normalise: Option<(u64,u64)>, gcd_usb: Option<(u64,u64)>) -> Releve<()> {
        let fin = p.checked_add(PAGE).ok_or("fin de page")?;
        if self.exclusions.iter().any(|e| p < e.end && e.start < fin) {
            return Err("registre HPET/APIC");
        }
        if self.unites.reservations.iter().any(|(_, r)| {
            r.debut
                .checked_add(r.octets)
                .is_none_or(|f| p < f && r.debut < fin)
        }) {
            return Err("recouvrement RMRR");
        }
        if !configuration && self.ressources.and_then(|r|r.pont)
            .and_then(|(v,_)|apertures::ecam_decode(v))
            .is_some_and(|(b,n)|p<b+n && b<fin) {
            return Err("recouvrement du decodeur PCIEXBAR");
        }
        if !configuration
            && self.ecam.iter().any(|e| {
                let debut = e.base.checked_add(u64::from(e.first_bus) << 20);
                let limite = e.base.checked_add((u64::from(e.last_bus) + 1) << 20);
                !matches!((debut,limite),(Some(b),Some(l)) if b<l && (p>=l || fin<=b))
            })
        {
            return Err("recouvrement MCFG");
        }
        if self
            .ressources
            .is_some_and(|r| apertures::plages(r.pci).any(|(b, n)| b < fin && b + n > p &&
                !bar_normalise.is_some_and(|(base,taille)| b <= base && base + taille <= b + n)))
        {
            return Err("conflit BAR/fenetre PCI");
        }
        let ecam = self.ecam_reserve(configuration);
        if self.ressources.is_some_and(|r| {
            apertures::plages(r.interdits)
                .any(|(b, n)| b < fin && b + n > p && ecam != Some((b, n)) && gcd_usb != Some((b,n)))
        }) {
            return Err("ressource PI occupee ou incompatible");
        }
        Ok(())
    }

    fn lire<T>(
        &self,
        p: u64,
        exiger_limine: bool,
        lecture: impl FnOnce(usize) -> Releve<T>,
    ) -> Releve<T> {
        crate::heap::with_pages(|m| {
            let mut couvert = false;
            for r in m.frames.regions() {
                let Some(fin) = r.base.checked_add(r.length) else {
                    return Ok(Err("geometrie Limine"));
                };
                if r.length != 0 && r.base < p + PAGE && p < fin {
                    if couvert
                        || r.entry_type != EntryType::RESERVED
                        || r.base > p
                        || fin < p + PAGE
                    {
                        return Ok(Err("reservation Limine contradictoire"));
                    }
                    couvert = true;
                }
            }
            if exiger_limine && !couvert {
                return Ok(Err("absent de la carte Limine"));
            }
            let Ok(uc) = paging::device_cache() else {
                return Ok(Err("UC CPU indisponible"));
            };
            if p > PHYS_MASK
                || p % PAGE != 0
                || crate::smp::ONLINE.load(core::sync::atomic::Ordering::Acquire) != 1
                || m.space.verifier_sans_alias(&m.frames, p).is_err()
            {
                return Ok(Err("alias CPU present ou indetermine"));
            }
            let leaf = paging::leaf(p, Access::ReadOnly, uc);
            m.space.insert(&mut m.frames, SCRATCH, leaf)?;
            paging::publish();
            paging::invalidate(SCRATCH);
            let valeur = match m.space.descriptor(&m.frames, SCRATCH) {
                Ok(reel) if paging::matches(reel, leaf) => lecture(SCRATCH as usize),
                _ => Err("permissions du mapping temporaire"),
            };
            if m.space.remove(&mut m.frames, SCRATCH)? != p
                || !matches!(m.space.descriptor(&m.frames, SCRATCH), Err(Error::Missing))
            {
                return Err(Error::Verification);
            }
            Ok(valeur)
        })
        .map_err(|_| "mapping temporaire BSP")?
    }

    fn page_chipset<T>(
        &self,
        p: u64,
        configuration: bool,
        lecture: impl FnOnce(usize) -> Releve<T>,
    ) -> Releve<T> {
        // Une page de configuration ou du MCH ne peut aussi appartenir à DMAR.
        if self.ressources.is_none() || self.unites.unites.contains(&p) {
            return Err("propriete chipset ambigue");
        }
        self.verifier_page(p, configuration, None, None)?;
        lecture::description_region(self.carte, self.pas, p, self.ecam_reserve(configuration))?;
        self.lire(p, false, lecture)
    }

    pub(crate) fn pont(&self, fs: &[Fonction]) -> Releve<Pont> {
        let f = fs
            .iter()
            .find(|f| (f.segment, f.bus, f.devfn) == (0, 0, 0) && f.classe_pci() == 0x060000)
            .ok_or("pont hote absent")?;
        let regs = self
            .ressources.ok_or("ressources PCI incompletes : ECAM interdit")?
            .pont
            .ok_or("PCIEXBAR indisponible")?;
        if !matches!(f.ident, 0x29c08086 | 0x19108086 | 0x9a148086) {
            return Err("decodeur hote inconnu");
        }
        let (config, n) = apertures::ecam_decode(regs.0).ok_or("geometrie PCIEXBAR")?;
        let bus_max=apertures::bus_annonces(config,n,self.ecam.iter()
            .map(|e|(e.base,e.segment,e.first_bus,e.last_bus)))?;
        // Limiter la prise en charge aux deux registres VT BAR 64 bits communs.
        let mch = (f.ident != 0x29c08086)
            .then(|| apertures::mch_decode(regs.1))
            .flatten();
        let pont = Pont {
            config,
            mch,
            ident: f.ident,
            regs,
            bus_max,
        };
        self.verifier_pont(&pont)?;
        Ok(pont)
    }

    fn verifier_pont(&self, h: &Pont) -> Releve<()> {
        self.page_chipset(h.config, true, |va| {
            let d = |off| unsafe { ((va + off) as *const u32).read_volatile() };
            let paire = |off: usize| u64::from(d(off)) | (u64::from(d(off + 4)) << 32);
            if d(0usize) != h.ident
                || d(8) >> 8 != 0x060000
                || paire(0x60) != h.regs.0
                || h.ident != 0x29c08086 && paire(0x48) != h.regs.1
            {
                return Err("decodeur PCI perime");
            }
            Ok(())
        })
    }

    pub(crate) fn config<T>(
        &self,
        h: &Pont,
        f: &Fonction,
        lire: impl FnOnce(&dyn Fn(usize) -> Option<u32>) -> Releve<T>,
    ) -> Releve<T> {
        if f.segment != 0 || f.bus > h.bus_max {
            return Err("hors segment ou bus ECAM");
        }
        let off = (u64::from(f.bus) << 20) | (u64::from(f.devfn) << 12);
        let page = h.config.checked_add(off).ok_or("debordement ECAM")?;
        self.page_chipset(page, true, |va| {
            let d = |o: usize| {
                (o <= 4092 && o % 4 == 0)
                    .then(|| unsafe { ((va + o) as *const u32).read_volatile() })
            };
            if d(0) != Some(f.ident) || d(8) != Some(f.classe) {
                return Err("identite ECAM differente");
            }
            let res = lire(&d)?;
            if d(0) != Some(f.ident) || d(8) != Some(f.classe) {
                return Err("identite ECAM perimee");
            }
            Ok(res)
        })
    }

    #[cfg(feature = "novalogs-usb-natif")]
    pub(crate) fn xhci(&self, pont: &Pont, f: &Fonction, o: &crate::admission_a8::usb::Origine)
        -> Releve<crate::admission_a8::registres_usb::Etat> {
        use crate::admission_a8::registres_usb;
        let avant = o.etat_xhci.ok_or("BAR non normalise avant EBS")?;
        let bar = o.bar.ok_or("etendue BAR0 absente")?;
        if f.bus != 0 { return Err("fenetres de pont a revalider"); }
        let config = || self.config(pont, f, |d| registres_usb::bar_vif(d, bar));
        let p = config()?;
        let r = self.ressources.ok_or("inventaire PCI incomplet")?;
        if apertures::plages(r.pci).filter(|x| *x == (p,bar.2)).count() != 1 {
            return Err("BAR0 vif sans etendue PCI unique");
        }
        if !o.pairs.iter().any(|a| a[0]==u32::from(f.devfn) && a[1]==f.ident && a[2]==f.classe) {
            return Err("recensement des decodeurs voisins incomplet");
        }
        let producteur = o.producteur.filter(|&(b,n)| r.pi_complet && matches!(o.gcd,29 | 31) &&
            b<=p && p+bar.2<=b+n);
        let voisins = || -> Releve<()> {
            for devfn in 0..=u8::MAX {
                let attendu = o.pairs.binary_search_by_key(&u32::from(devfn), |a| a[0]).ok().map(|i| &o.pairs[i]);
                let page = pont.config.checked_add(u64::from(devfn)<<12).ok_or("geometrie ECAM")?;
                self.page_chipset(page, true, |va| registres_usb::verifier_pair(devfn, attendu, (p,bar.2),
                    |off| if off<=4092 && off%4==0 { unsafe { ((va+off) as *const u32).read_volatile() } }
                          else { u32::MAX }))?;
            }
            Ok(())
        };
        voisins()?;
        let gcd = producteur.or_else(|| (r.pi_complet && matches!(o.gcd,111 | 127)).then_some((p,bar.2)));
        if o.gcd != 0 && gcd.is_none() {
            return Err("titulaire GCD du BAR sans preuve");
        }
        if pont.ident != 0x29c08086 && pont.regs.1 & 1 != 0 && pont.mch.is_none() {
            return Err("geometrie MCHBAR active invalide");
        }
        let autoriser = |page| -> Releve<()> {
            if page < p || page > p + bar.2 - PAGE || self.unites.unites.contains(&page) ||
                pont.mch.is_some_and(|b| (b..b+65536).contains(&page)) {
                return Err("page hors BAR ou recouvrement chipset");
            }
            self.verifier_page(page,false,Some((p,bar.2)),gcd)?;
            lecture::description_efi(self.carte,self.pas,page)?;
            Ok(())
        };
        autoriser(p)?;
        let mut obs = self.lire(p,false,|va| registres_usb::observer(
            |off| (off <= 4092 && off % 4 == 0).then(|| unsafe { ((va+off) as *const u32).read_volatile() }), avant))?;
        if let Some(rt) = obs.runtime {
            obs.ir0 = (|| {
                // IR0 commence à RTSOFF+0x20, occupe 32 octets et ne traverse pas de page.
                let base = p.checked_add(rt as u64 + 0x20).ok_or("debordement RTSOFF")?;
                let page = base & !(PAGE-1);
                autoriser(page)?;
                let offset = (base-page) as usize;
                self.lire(page,false,|va| registres_usb::interrupteur(|o| {
                    (o<=28 && o%4==0 && offset+o<=4092).then(|| unsafe {
                        ((va+offset+o) as *const u32).read_volatile()
                    })
                })).map(Some)
            })();
        }
        config()?;
        voisins()?;
        self.verifier_pont(pont)?;
        Ok(obs)
    }

    pub(crate) fn decodeurs_vtd(&self, pont: &Pont) -> Releve<[Option<u64>; 2]> {
        self.verifier_pont(pont)?;
        // Q35 exposes PCIEXBAR but no VT BAR through MCHBAR.
        if pont.ident == 0x29c08086 || pont.regs.1 & 1 == 0 { return Ok([None; 2]); }
        let mch = pont.mch.ok_or("geometrie MCHBAR active invalide")?;
        let page = mch.checked_add(0x5000).ok_or("geometrie MCHBAR")?;
        let lire = || {
            self.page_chipset(page, false, |va| {
                // GFXVTBAR et VTVC0BAR. Un bit EN à zéro interdit d'utiliser la base.
                let r = |o: usize| {
                    unsafe { ((va + o) as *const u64).read_volatile() }
                };
                Ok([r(0x400), r(0x410)])
            })
        };
        let a = lire()?;
        let pages = apertures::decodeurs_stables(a, lire()?)?;
        self.verifier_pont(pont)?;
        Ok(pages)
    }

    pub(crate) fn drhd(
        &self,
        p: u64,
        decodeurs: [Option<u64>; 2],
    ) -> Releve<(&'static str, lecture::Capacites)> {
        let decode = decodeurs.contains(&Some(p));
        // Une plage MMIO UC large peut corroborer un décodeur matériel précis.
        // Toute exclusion EFI (type, alias, cache, runtime) reste opposable.
        let efi = if decode {
            lecture::description_efi(self.carte, self.pas, p)?;
            false
        } else {
            lecture::aperture_efi(self.carte, self.pas, p, &self.unites.unites)?
        };
        let r = self
            .ressources
            .ok_or("inventaire des ressources PCI incomplet")?;
        if r.pont
            .and_then(|(_, v)| apertures::mch_decode(v))
            .is_some_and(|b| (b..b + 65536).contains(&p))
        {
            return Err("recouvrement du MCHBAR");
        }
        self.verifier_page(p, false, None, None)?;
        if self.unites.unites.iter().filter(|x| **x == p).count() != 1 {
            return Err("unite absente ou dupliquee");
        }
        let source = if efi {
            "carte EFI"
        } else {
            #[cfg(not(feature = "mmio-temoin-q35"))]
            let temoin = None;
            #[cfg(feature = "mmio-temoin-q35")]
            let temoin = {
                let d: &[u8; 16] = include_bytes!(env!("NOVA_Q35_MMIO_RESOURCE"));
                Some((
                    u64::from_le_bytes(d[..8].try_into().unwrap()),
                    u64::from_le_bytes(d[8..].try_into().unwrap()),
                ))
            };
            if decode {
                "MCHBAR Intel"
            } else {
                apertures::attribuer(p, &self.unites.unites, r, temoin)?
            }
        };
        self.lire(p, efi, |va| {
            unsafe { lecture::lire(va) }.map(|v| (source, v))
        })
    }
}
