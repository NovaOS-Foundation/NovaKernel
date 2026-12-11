//! Constitution de deux canaux point à point avant publication des acteurs.
use super::*;
pub(in crate::sched::process) fn installer(
    s: &mut Core,
    a: Pid,
    b: Pid,
    boite: bool,
    client_invite: bool,
) -> Res<([u64; 2], [u64; 2])> {
    let req = s.ipc.create(a)?;
    let rep = s.ipc.create(a)?;
    let data = s.ipc.derive(a, req, b, u64::from(RECEIVE | SEND))?;
    let back = s.ipc.derive(
        a,
        rep,
        b,
        u64::from(if client_invite { RECEIVE } else { SEND }),
    )?;
    if boite {
        match s.ipc.bind_lane(a, req, b, data) {
            Ok(()) | Err(LIMIT | NO_MEMORY) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(([req, rep], [data, back]))
}
#[cfg(any(gestionnaire_dynamique,feature="udp-lab",feature="vtd-nsh-q35",feature="vtd-natif-q35"))]
pub(in crate::sched::process) fn controle(s: &mut Core, client: Pid, manager: Pid) -> Res<([u64;2],[u64;2])> {
    let req = s.ipc.create(client)?;
    let rep = s.ipc.create(client)?;
    let rx = s.ipc.derive(client, req, manager, u64::from(RECEIVE))?;
    let tx = s.ipc.derive(client, rep, manager, u64::from(SEND))?;
    // Les feuilles directionnelles sont en place. Les deux racines perdent GRANT et MANAGE.
    // L'autorité de clôture du superviseur retrouve l'objet par l'incarnation bénéficiaire.
    for (key,rights) in [(req,SEND),(rep,RECEIVE)]{
        let node=s.ipc.lookup(client,key,ALL)?;
        s.ipc.nodes.get_mut(node.id.slot()).rights=rights;
    }
    Ok(([req,rep],[rx,tx]))
}
/// Liens IPC ordinaires préalloués par le banc avant la négociation Ethernet.
#[cfg(feature="ethernet-v1-port")]
pub(in crate::sched::process) fn remplir(s: &mut Core, ids: [Pid; 3],#[cfg(gestionnaire_dynamique)] par_acteur:usize) -> Res<()> {
    #[cfg(not(gestionnaire_dynamique))]
    let par_acteur=4;
    if !(3..=4).contains(&par_acteur){return Err(REFUSED)}
    for owner in &ids[..2] {
        for _ in 0..par_acteur {
            let root = s.ipc.create(*owner)?;
            let peer = s
                .ipc
                .derive(*owner, root, ids[2], u64::from(SEND | RECEIVE))?;
            s.ipc.bind_lane(*owner, root, ids[2], peer)?;
        }
    }
    let roots = ids.map(|id| s.ipc.racines_pilotes(id));
    let boites=2*par_acteur;
    if roots != [par_acteur,par_acteur,0] || s.ipc.pages_bulk_count()!=boites {
        return Err(REFUSED);
    }
    hal::log(format_args!(
        "ETH3 préallocation boites={boites} octets={} racines={roots:?} ipc_pages={}",boites*4096,
        s.ipc.pages()
    ));
    Ok(())
}
/// Les clés proviennent du lanceur, avant admission des acteurs.
pub(in crate::sched::process) fn retirer(s: &mut Core, owner: Pid, keys: [u64; 2]) {
    for key in keys {
        if let Ok(n) = s.ipc.lookup(owner, key, 0)
            && n.id == s.ipc.ends.get(n.endpoint.slot()).root
        {
            s.ipc.close(n);
        }
    }
    s.ipc.signal_heads();
    s.flush_ipc();
}

#[cfg(feature="udp-lab")]
pub(in crate::sched::process) fn retirer_controle(s:&mut Core,owner:Pid,keys:[u64;2])->bool {
    retirer(s,owner,keys);
    keys.into_iter().all(|key|s.ipc.lookup(owner,key,0).is_err())
}

// Livraison privée au seul titulaire Q35. Aucun emprunt du port, accès MMIO
// ou pointeur de page dans le travail différé de l'ordonnanceur.
#[cfg(all(target_arch = "x86_64", feature = "vtd-natif-q35"))]
pub(in crate::sched::process) mod avis {
    use super::*;
    use crate::hardware::physical_dma::{self as dma, Source82574};
    const PROGRES: u64 = 1;

    #[derive(Clone, Copy)]
    pub(in crate::sched::process) struct Avis {
        pilote: Pid,
        portail: u64,
        cle: u64,
        racine: Reference,
        ep: Reference,
        source: Source82574,
        base: Option<u64>,
        annonce: Option<u64>,
        soldes: u64,
        ancien: Option<u64>,
    }

    impl Avis {
        fn etat(self, d: &Domain) -> Res<u64> {
            let n = d.lookup(self.pilote, self.cle, RECEIVE)?;
            if n.rights != RECEIVE
                || n.id != self.racine
                || n.endpoint != self.ep
                || !d.ends.has(self.ep.slot())
            {
                return Err(REVOKED);
            }
            let e = d.ends.get(self.ep.slot());
            if e.id != self.ep
                || e.root != self.racine
                || e.owner != self.pilote.number
                || e.len != 0
            {
                return Err(REVOKED);
            }
            Ok(e.bits)
        }
        fn attente(self, d: &Domain) -> Option<usize> {
            d.waits.ids().find(|&i| {
                let w = d.waits.get(i);
                w.pid == self.pilote
                    && w.ep == self.ep
                    && w.done.is_none()
                    && matches!(w.op, Operation::Receive { .. })
            })
        }
        fn inscrit(self, p: Pid, cle: u64, g: u64) -> bool {
            p == self.pilote
                && cle == self.portail
                && g == self.source.generation
                && dma::titulaire_ethernet(p.number, cle)
        }
    }

    pub(in crate::sched::process) fn installer(
        s: &mut Core,
        p: Pid,
        portail: u64,
        source: Source82574,
    ) -> Res<()> {
        let d = &mut s.ipc;
        if d.avis.is_some()
            || !dma::titulaire_ethernet(p.number, portail)
            || d.ancien_82574.is_some_and(|g| g >= source.generation)
        {
            return Err(REVOKED);
        }
        let cle = d.lab_receiver(p)?;
        let n = d.lookup(p, cle, RECEIVE)?;
        let a = Avis {
            pilote: p,
            portail,
            cle,
            racine: n.id,
            ep: n.endpoint,
            source,
            base: None,
            annonce: None,
            soldes: 0,
            ancien: d.ancien_82574,
        };
        if a.etat(d)? != 0 || d.lookup(p, cle, SEND).is_ok() {
            return Err(DENIED);
        }
        let e = s.processes.get(p).space.as_ref().ok_or(REVOKED)?;
        heap::with_pages(|m| {
            e.write_data(m, 11, cle);
            Ok(())
        })
        .map_err(|_| NO_MEMORY)?;
        d.avis = Some(a);
        hal::log(format_args!(
            "N825 lie pid={} g={} sid={} index={} vecteur={} msix={} reception=seule",
            p.number,
            source.generation,
            source.sid,
            source.index,
            dma::VECTEUR_ETHERNET,
            source.msix as u8
        ));
        Ok(())
    }

    // Le parent relève un compteur établi uniquement par le vecteur Ethernet.
    // Sur ce BSP unique, cette section ne peut observer l'ISR avant son EOI.
    // Un passage sans progression ne produit jamais de bit.
    fn relever(s: &mut Core, g: u64) -> Res<()> {
        let d = &mut s.ipc;
        let mut a = d.avis.ok_or(REVOKED)?;
        if !a.inscrit(a.pilote, a.portail, g) {
            return Err(REVOKED);
        }
        let Some(base) = a.base else { return Ok(()) };
        if a.annonce.is_some() {
            return Ok(());
        }
        let compteur = dma::compteur_ethernet(a.pilote.number, a.portail).ok_or(REVOKED)?;
        if compteur < base || a.etat(d)? != 0 {
            return Err(REVOKED);
        }
        if compteur == base {
            return Ok(());
        }
        let attente = a.attente(d);
        // Le témoin MSI-X diffère le traitement jusqu'à un RECEIVE bloqué.
        // On ne change ni le masque ni la cadence d'émission de la carte.
        if a.source.msix && attente.is_none() {
            return Ok(());
        }
        if let Some(i) = attente {
            let w = d.waits.get(i);
            let fil = s.slots.get(i).and_then(Option::as_ref).ok_or(REVOKED)?;
            if fil.id != w.thread
                || fil.state != crate::sched::State::Blocked(crate::sched::Wait::Ipc(w.cookie))
            {
                return Err(REVOKED);
            }
        }
        d.add_notification(a.ep, PROGRES)?;
        a.annonce = Some(compteur);
        d.avis = Some(a);
        d.signal_heads();
        s.flush_ipc();
        if let Some(i) = attente {
            if s.thread(i).state != crate::sched::State::Ready {
                return Err(REVOKED);
            }
        }
        hal::log(format_args!(
            "N825 avis pid={} g={g} n={} base={base} irq={compteur} reveil={}",
            a.pilote.number,
            a.soldes + 1,
            attente.is_some() as u8
        ));
        Ok(())
    }

    pub(in crate::sched::process) fn rejoindre(enfant: Child) -> Outcome {
        loop {
            if let Some(r) = enfant.try_result() {
                return r;
            }
            with(|s| {
                if let Some(a) = s
                    .ipc
                    .avis
                    .filter(|a| a.base.is_some() && a.annonce.is_none())
                {
                    if dma::titulaire_ethernet(a.pilote.number, a.portail)
                        && relever(s, a.source.generation).is_err()
                    {
                        dma::deces_ethernet(a.pilote.number);
                        hal::log(format_args!("N825 route incertaine"));
                    }
                }
            });
            sleep(1);
        }
    }

    pub(in crate::sched::process) fn commande(p: Pid, cle: u64, wire: &mut [u8]) -> Res<()> {
        let op = *wire.first().ok_or(BAD_ARGUMENT)?;
        with(|s| avant(&mut s.ipc, p, cle, op))?;
        dma::commande_ethernet(p.number, cle, wire).map_err(|e| match e {
            dma::Error::Denied => DENIED,
            _ => REFUSED,
        })?;
        match op {
            2 => {
                let route = dma::source_ethernet(p.number, cle).ok_or(REVOKED)?;
                with(|s| armer(s, p, cle, route))
            }
            // Seule la réussite du contrôle de descripteur solde l'opération.
            3 => with(|s| solde(&mut s.ipc, p, cle)),
            _ => Ok(()),
        }
    }

    fn armer(
        s: &mut Core,
        p: Pid,
        cle: u64,
        src: Source82574,
    ) -> Res<()> {
        let a = s.ipc.avis.ok_or(REVOKED)?;
        if !a.inscrit(p, cle, src.generation)
            || !src.meme_route(a.source)
            || a.base.is_some()
            || a.annonce.is_some()
            || a.etat(&s.ipc)? != 0
            || a.soldes == u64::MAX
        {
            return Err(REVOKED);
        }
        s.ipc.avis.as_mut().unwrap().base = Some(src.avant);
        if a.soldes == 0 {
            if let Some(ancien) = a.ancien {
                if relever(s, ancien) != Err(REVOKED) || a.etat(&s.ipc)? != 0 {
                    return Err(REVOKED);
                }
                hal::log(format_args!(
                    "N825 ancien g={} rejet={ancien} bits=0",
                    src.generation
                ));
            }
        }
        relever(s, src.generation)
    }

    fn avant(d: &mut Domain, p: Pid, cle: u64, op: u8) -> Res<()> {
        let a = d.avis.ok_or(REVOKED)?;
        let g = a.source.generation;
        if !a.inscrit(p, cle, g) {
            return Err(REVOKED);
        }
        let bits = a.etat(d)?;
        match op {
            2 if a.base.is_some() || bits != 0 => Err(DENIED),
            3 if a.annonce.is_none() || bits != 0 => {
                hal::log(format_args!(
                    "N825 refus pid={} g={g} soldes={} engage={} bits={bits}",
                    p.number,
                    a.soldes,
                    a.base.is_some() as u8
                ));
                Err(DENIED)
            }
            4 => {
                if a.base.is_some()
                    || a.annonce.is_some()
                    || bits != 0
                    || a.soldes == 0
                    || d.waits.ids().any(|i| d.waits.get(i).ep == a.ep)
                {
                    return Err(DENIED);
                }
                d.close(d.lookup(p, a.cle, RECEIVE)?);
                d.collect();
                purge(d, a, false, 0)
            }
            _ => Ok(()),
        }
    }

    fn solde(d: &mut Domain, p: Pid, cle: u64) -> Res<()> {
        let a = d.avis.ok_or(REVOKED)?;
        let g = a.source.generation;
        if !a.inscrit(p, cle, g) || a.etat(d)? != 0 || a.annonce.is_none() || a.base.is_none() {
            return Err(REVOKED);
        }
        let v = d.avis.as_mut().unwrap();
        v.base = None;
        v.annonce = None;
        v.soldes = v.soldes.checked_add(1).ok_or(LIMIT)?;
        hal::log(format_args!(
            "N825 solde pid={} g={g} n={} bits=0",
            p.number, v.soldes
        ));
        Ok(())
    }

    fn purge(d: &mut Domain, a: Avis, mort: bool, bits: u64) -> Res<()> {
        if d.node(a.racine).is_some()
            || (d.ends.has(a.ep.slot()) && d.ends.get(a.ep.slot()).id == a.ep)
            || d.waits.ids().any(|i| d.waits.get(i).ep == a.ep)
            || d.lookup(a.pilote, a.cle, RECEIVE).is_ok()
        {
            return Err(REVOKED);
        }
        d.avis = None;
        d.ancien_82574 = Some(a.source.generation);
        hal::log(format_args!(
            "N825 purge pid={} g={} soldes={} mort={} engage={} bits_avant={bits} attente=0 ancien=refuse",
            a.pilote.number,
            a.source.generation,
            a.soldes,
            mort as u8,
            a.base.is_some() as u8
        ));
        Ok(())
    }
    pub(in crate::sched::process::ipc) fn sortant(d: &Domain, p: Pid) -> Option<(Avis, u64)> {
        d.avis
            .filter(|a| a.pilote == p)
            .map(|a| (a, a.etat(d).unwrap_or(u64::MAX)))
    }
    pub(in crate::sched::process::ipc) fn mort(d: &mut Domain, a: Avis, bits: u64) {
        // Sans purge, la place reste occupée et interdit une autre attribution.
        if purge(d, a, true, bits).is_err() {
            hal::log(format_args!("N825 purge incertaine"));
        }
    }
}
