//! Réservations privées, sérialisées par le verrou du planificateur.
//! Les numéros de processus sont monotones dans le boot. Les capacités et
//! identités complètes restent vérifiées dans la route et le ticket d'origine.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase { Free, Reserved, Active, Draining }

pub(super) struct FilePool {
    storage: u64,
    children: [u64; 2],
    phase: [Phase; 2],
}

impl FilePool {
    pub(super) const fn new() -> Self {
        Self { storage: 0, children: [0; 2], phase: [Phase::Free; 2] }
    }

    pub(super) fn position(&self, child: u64) -> Option<usize> {
        if child == 0 { return None; }
        self.children.iter().position(|&owner| owner == child)
    }

    pub(super) fn reserve(&mut self, storage: u64, child: u64) -> Option<usize> {
        if storage == 0 || child == 0 || self.position(child).is_some()
            || (self.storage != 0 && self.storage != storage) { return None; }
        let lane = self.phase.iter().position(|p| *p == Phase::Free)?;
        self.storage = storage;
        self.children[lane] = child;
        self.phase[lane] = Phase::Reserved;
        Some(lane)
    }

    pub(super) fn activate(&mut self, storage: u64, child: u64) -> Option<usize> {
        let lane = self.position(child)?;
        if self.storage != storage || self.phase[lane] != Phase::Reserved { return None; }
        self.phase[lane] = Phase::Active;
        Some(lane)
    }

    pub(super) fn drain(&mut self, storage: u64, child: u64) -> Option<usize> {
        let lane = self.position(child)?;
        if self.storage != storage || self.phase[lane] == Phase::Free { return None; }
        self.phase[lane] = Phase::Draining;
        Some(lane)
    }

    pub(super) fn release(&mut self, storage: u64, child: u64, lane: usize) -> bool {
        if self.storage != storage || self.position(child) != Some(lane)
            || self.phase[lane] != Phase::Draining { return false; }
        self.phase[lane] = Phase::Free;
        self.children[lane] = 0;
        if self.children == [0; 2] { self.storage = 0; }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saturation_and_late_receipts() {
        let mut p = FilePool::new();
        assert_eq!(p.reserve(42, 10), Some(0));
        assert_eq!(p.reserve(42, 11), Some(1));
        assert_eq!(p.reserve(42, 12), None);
        assert_eq!(p.activate(42, 10), Some(0));
        assert!(!p.release(42, 10, 0));
        assert_eq!(p.drain(42, 10), Some(0));
        assert!(!p.release(41, 10, 0));
        assert!(!p.release(42, 10, 1));
        assert!(!p.release(42, 11, 0));
        assert_eq!(p.reserve(42, 12), None);
        assert!(p.release(42, 10, 0));
        assert_eq!(p.reserve(42, 12), Some(0));
        assert!(!p.release(42, 10, 0));
        assert_eq!(p.position(11), Some(1));
        assert_eq!(p.position(12), Some(0));
    }
    #[test]
    fn unpublished_reservations_need_the_original_storage() {
        let mut p = FilePool::new();
        assert_eq!(p.reserve(42, 15), Some(0));
        assert_eq!(p.activate(43, 15), None);
        assert_eq!(p.reserve(43, 16), None);
        assert_eq!(p.drain(42, 15), Some(0));
        assert_eq!(p.activate(42, 15), None);
        assert!(p.release(42, 15, 0));
        assert_eq!(p.reserve(43, 16), Some(0));
    }
}
