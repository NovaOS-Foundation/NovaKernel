pub(super) fn rate(delta: u64, hz: u64, reference: u64) -> Result<u64, usize> {
    let v = u128::from(delta) * u128::from(hz);
    let n = v
        .checked_div(u128::from(reference))
        .and_then(|x| u64::try_from(x).ok())
        .unwrap_or(0);
    (n != 0).then_some(n).ok_or(4)
}
pub(super) fn consistent(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= a.max(b) / 16
}

/// CPUID.15H : fréquence du cristal * numérateur / dénominateur.
pub(super) fn crystal_hz(den: u32, num: u32, crystal: u32) -> Option<u64> {
    rate(num.into(), crystal.into(), den.into()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ratio_architectural() {
        assert_eq!(crystal_hz(2, 200, 24_000_000), Some(2_400_000_000));
        for fields in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            assert_eq!(crystal_hz(fields.0, fields.1, fields.2), None);
        }
    }
    #[test]
    fn debordement_et_division() {
        assert_eq!(rate(u64::MAX, u64::MAX, u64::MAX), Ok(u64::MAX));
        assert!(rate(u64::MAX, 2, 1).is_err());
        assert!(rate(1, 1, 2).is_err());
        assert!(rate(1, 1, 0).is_err());
    }
    #[test]
    fn coherence_symetrique() {
        assert!(consistent(1_000_000, 1_010_000));
        assert!(!consistent(1_000_000, 500_000));
        assert!(!consistent(500_000, 1_000_000));
    }
}
