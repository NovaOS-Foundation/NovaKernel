pub(crate) mod acpi;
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
pub(crate) mod block;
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
#[cfg(target_arch = "aarch64")]
mod virt_dtb;

#[cfg(all(target_arch = "x86_64", feature = "nvme-lab"))]
pub(crate) mod nvme_domain;
