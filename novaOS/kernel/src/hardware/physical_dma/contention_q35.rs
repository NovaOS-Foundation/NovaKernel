// SPDX-License-Identifier: MIT
//! Deux demandeurs fermés, deux TCB et deux CPU de destination. Les barrières
//! entourent les appels de l'autorité sans retenir son verrou.
use super::{Error, Group, Result, natif};
use crate::sched::{self, sync::Mutex};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::*};
static GROUPES: Mutex<Option<[(Group, u64); 2]>> = Mutex::new(None);
static ARRIVES: AtomicU8 = AtomicU8::new(0);
static ADMIS: AtomicU8 = AtomicU8::new(0);
static RETIRES: AtomicU8 = AtomicU8::new(0);
static DEPART: AtomicBool = AtomicBool::new(false);
static PAGE: AtomicBool = AtomicBool::new(false);
static RENDUE: AtomicBool = AtomicBool::new(false);
static RETRAIT: AtomicBool = AtomicBool::new(false);
static INCIDENT: AtomicBool = AtomicBool::new(false);

fn attendre(test: impl Fn() -> bool) -> Result<()> {
    let debut = sched::ticks();
    while !test() {
        if INCIDENT.load(Acquire) || sched::ticks().wrapping_sub(debut) > 5 * u64::from(sched::HZ) {
            return Err(Error::Quarantined);
        }
        sched::yield_now();
    }
    Ok(())
}

fn client(k: usize) -> Result<()> {
    let ((g, owner), (autre, voisin)) = {
        let t = GROUPES.lock();
        let gs = t.as_ref().ok_or(Error::Denied)?;
        (gs[k], gs[1 - k])
    };
    ARRIVES.fetch_or(1 << k, Release);
    attendre(|| DEPART.load(Acquire))?;
    let token = natif::ouvrir(g, owner)?;
    if natif::ouvrir(g, owner) != Err(Error::Busy)
        || natif::ouvrir(autre, owner).is_ok()
        || natif::ouvrir(g, voisin).is_ok()
    {
        return Err(Error::Denied);
    }
    natif::preparer(token, &[1, 2], 0x1000)?;
    ADMIS.fetch_or(1 << k, Release);
    if k == 0 {
        attendre(|| PAGE.load(Acquire))?;
        natif::retirer_page_fermee(token, 0x2000)?;
        if natif::retirer_page_fermee(token, 0x2000).is_ok() {
            return Err(Error::Denied);
        }
        RENDUE.store(true, Release);
    }
    attendre(|| RETRAIT.load(Acquire))?;
    natif::retirer_ferme(token)?;
    if natif::retirer_ferme(token).is_ok() {
        return Err(Error::Denied);
    }
    RETIRES.fetch_or(1 << k, Release);
    Ok(())
}
fn executer(k: usize) {
    if client(k).is_err() {
        INCIDENT.store(true, Release);
    }
}

pub(super) fn verifier(groupes: [(Group, u64); 2]) -> Result<()> {
    if crate::smp::count() < 2 || GROUPES.lock().is_some() {
        return Err(Error::Denied);
    }
    *GROUPES.lock() = Some(groupes);
    sched::spawn_on(|| executer(0), 1).map_err(|_| Error::Exhausted)?;
    sched::spawn_on(|| executer(1), 1 << (crate::smp::count() - 1))
        .map_err(|_| Error::Exhausted)?;
    let resultat = (|| {
        attendre(|| ARRIVES.load(Acquire) == 3)?;
        DEPART.store(true, Release);
        attendre(|| ADMIS.load(Acquire) == 3)?;
        super::banc_q35::etape_multi(10);
        PAGE.store(true, Release);
        attendre(|| RENDUE.load(Acquire))?;
        super::banc_q35::etape_multi(12);
        RETRAIT.store(true, Release);
        attendre(|| RETIRES.load(Acquire) == 3)?;
        super::banc_q35::etape_multi(11);
        Ok(())
    })();
    if resultat.is_err() {
        INCIDENT.store(true, Release);
    }
    resultat
}
