// SPDX-License-Identifier: MIT
//! Une seule observation pendant un gel exclusif. Aucun constructeur depuis
//! la carte PI, une adresse de handle, un rapport ou une donnée Ring 3.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Epoque {
    pub boot: [u8; 32],
    pub generation: u64,
    pub cle_efi: usize,
    pub producteur: [u8; 32],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Enfant {
    pub racine: (u64, u64),
    pub bar: (u64, u64),
    pub adresse: (u16, u8, u8),
    pub ident: u32,
    pub classe: u32,
}
pub(crate) struct Etat<'a> {
    pub epoque: Epoque,
    pub carte: &'a [u8],
    pub pas: usize,
    pub enfant: Enfant,
    pub concurrents: &'a [(u64, u64)],
}
pub(crate) struct Gel<'a> {
    titre: Option<Etat<'a>>,
    courant: &'a dyn Fn() -> Releve<Epoque>,
    natif: Option<&'a dyn Fn(Protection, Enfant) -> Releve<Epoque>>,
}
// Le courtier natif peut établir lui-même la fin des droits concurrents.
// Chaque source de preuve doit porter le même domaine, la même carte finale
// et la même époque non réutilisable. Aucune entrée de ce type en espace utilisateur.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    SortieServices,
    FinProducteurBoot,
    AgentsPersistantsExclus,
    MemoireContinue,
    RouteEtCacheExclusifs,
}
impl<'a> Gel<'a> {
    // Désignation seulement. Le passage par ouvrir reste obligatoire pour
    // comparer le BAR reconstruit, la carte finale et les cinq protections.
    pub(super) fn enfant_natif(&self) -> Releve<Enfant> {
        self.natif.ok_or("remise native absente")?;
        Ok(self
            .titre
            .as_ref()
            .ok_or("delegation deja consommee")?
            .enfant)
    }

    /// # Safety
    /// Réservé à l'autorité noyau après ExitBootServices réussi. Elle détient
    /// le verrou de l'arbre natif et l'exclusion matérielle en continu, connaît
    /// la destination du titre PI et distingue Boot Services de Runtime/SMM/ME.
    /// Toute perte même transitoire invalide définitivement la génération.
    /// Un handle, TES, BME ou une nouvelle photographie ne satisfont pas ce contrat.
    pub(crate) unsafe fn reprendre(
        titre: Etat<'a>,
        courant: &'a dyn Fn() -> Releve<Epoque>,
        preuve: &'a dyn Fn(Protection, Enfant) -> Releve<Epoque>,
    ) -> Self {
        Self {
            titre: Some(titre),
            courant,
            natif: Some(preuve),
        }
    }
}
impl<'a> Gel<'a> {
    /// # Safety
    /// L'autorité de plateforme identifie indépendamment le producteur du pont,
    /// authentifie sa délégation exclusive au BSP pour les seuls mots MAC, lie
    /// l'époque au dernier ExitBootServices réussi et consomme le titre une fois.
    /// Elle gèle carte, détenteurs, cache et route pendant TOUT l'emprunt, IRQ
    /// comprises. Une interruption invalide définitivement la génération.
    /// Aucun fournisseur physique tant que ce contrat ne peut être établi.
    pub(crate) unsafe fn recevoir(
        titre: Etat<'a>,
        courant: &'a dyn Fn() -> Releve<Epoque>,
    ) -> Self {
        Self {
            titre: Some(titre),
            courant,
            natif: None,
        }
    }
}
pub(in super::super) struct Lecture<'a> {
    pub(in super::super) enfant: Enfant,
    pub(in super::super) index: usize,
    epoque: Epoque,
    titre: Etat<'a>,
    courant: &'a dyn Fn() -> Releve<Epoque>,
    natif: Option<&'a dyn Fn(Protection, Enfant) -> Releve<Epoque>>,
}
impl Lecture<'_> {
    pub(in super::super) fn verifier(&self, o: &Observation<'_>) -> Releve<()> {
        let t = &self.titre;
        if self.epoque != (self.courant)()?
            || t.epoque != self.epoque
            || t.enfant != self.enfant
            || t.carte != o.carte
            || t.pas != o.pas
        {
            return Err("delegation ou carte EFI changee");
        }
        if let Some(verifier) = self.natif {
            for condition in [
                Protection::SortieServices,
                Protection::FinProducteurBoot,
                Protection::AgentsPersistantsExclus,
                Protection::MemoireContinue,
                Protection::RouteEtCacheExclusifs,
            ] {
                if verifier(condition, self.enfant)? != self.epoque {
                    return Err("preuve native perimee");
                }
            }
            if (self.courant)()? != self.epoque {
                return Err("gel natif interrompu");
            }
        }
        t.sans_concurrent()
    }

    pub(super) fn epoque(&self) -> Epoque {
        self.epoque
    }
}

impl<'a> Etat<'a> {
    fn sans_concurrent(&self) -> Releve<()> {
        let (b, n) = self.enfant.bar;
        let fin = b.checked_add(n).ok_or("fin enfant")?;
        for &(p, l) in self.concurrents {
            let z = p.checked_add(l).ok_or("fin titre concurrent")?;
            if l == 0 || (p < fin && b < z) {
                return Err("titre concurrent");
            }
        }
        Ok(())
    }

    /// Transférer une désignation du gestionnaire. Les pièces PI, même
    /// complètes, ne construisent jamais le gel. L'autorité qui le détenait
    /// doit le remettre pour cet enfant précis, avec ses propres preuves.
    pub(super) fn transferer(
        self,
        o: &Observation<'_>,
        donner: impl FnOnce(Self) -> Releve<Gel<'a>>,
    ) -> Releve<Gel<'a>> {
        let e = self.epoque;
        let enfant = self.enfant;
        let concurrents = self.concurrents;
        verifier_origine(e)?;
        if self.carte != o.carte || self.pas != o.pas {
            return Err("carte finale du gestionnaire discordante");
        }
        let r = o.ressources.ok_or("PI absent")?;
        if !r.pi_complet || r.faits_pi.is_none() {
            return Err("PI incomplet");
        }
        r.verifier_faits()?;
        parent_pi(o, enfant)?;
        self.sans_concurrent()?;
        let (b, n) = enfant.bar;
        let fin = b.checked_add(n).ok_or("fin enfant")?;
        for page in (b..fin).step_by(PAGE as usize) {
            lecture::description_efi(o.carte, o.pas, page)?;
        }
        let gel = donner(self)?;
        let t = gel.titre.as_ref().ok_or("delegation deja consommee")?;
        if gel.enfant_natif()? != enfant
            || t.epoque != e
            || t.carte != o.carte
            || t.pas != o.pas
            || t.concurrents != concurrents
        {
            return Err("transfert du gestionnaire discordant");
        }
        Ok(gel)
    }
}

fn verifier_origine(epoque: Epoque) -> Releve<()> {
    if epoque.boot == [0; 32] || epoque.producteur == [0; 32] || epoque.generation == 0 {
        return Err("proprietaire ou incarnation inconnus");
    }
    Ok(())
}

fn parent_pi(o: &Observation<'_>, enfant: Enfant) -> Releve<usize> {
    let r = o.ressources.ok_or("PI absent")?;
    let (b, n) = enfant.bar;
    let (p, l) = enfant.racine;
    let z = b.checked_add(n).ok_or("fin enfant")?;
    if (p | l | b | n) % PAGE != 0 || n == 0 || p > b || p.checked_add(l).is_none_or(|fin| fin < z)
    {
        return Err("couverture du BAR");
    }
    let mut index = None;
    for (i, (x, y)) in apertures::plages(r.interdits).enumerate() {
        if x >= z || x.checked_add(y).ok_or("fin PI")? <= b {
            continue;
        }
        let f = r.fait(i).ok_or("titre PI absent")?;
        if index.replace(i).is_some()
            || (x, y) != enfant.racine
            || (f.base, f.taille) != (x, y)
            || f.genre != 3
            || f.titulaire != 4097
            || f.attributs != 1
            || f.capacites & 1 == 0
        {
            return Err("parent PI ambigu, inconnu ou non UC");
        }
    }
    if apertures::plages(r.plateforme).any(|(x, y)| x < z && x.saturating_add(y) > b) {
        return Err("enfant aussi annonce libre");
    }
    index.ok_or("parent PI absent")
}

pub(in super::super) fn ouvrir<'a>(
    o: &Observation<'_>,
    enfant: Enfant,
    g: &'a mut Gel<'_>,
) -> Releve<Lecture<'a>> {
    o.ressources.ok_or("PI absent")?;
    // Consommation irréversible même en cas de rejet ou de retrait douteux.
    let delegation = g.titre.take().ok_or("delegation deja consommee")?;
    let epoque = (g.courant)()?;
    verifier_origine(epoque)?;
    let index = parent_pi(o, enfant)?;
    let titre = Lecture {
        enfant,
        index,
        epoque,
        titre: delegation,
        courant: g.courant,
        natif: g.natif,
    };
    titre.verifier(o)?;
    Ok(titre)
}
