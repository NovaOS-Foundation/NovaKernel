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
