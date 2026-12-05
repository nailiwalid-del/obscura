//! Garde du ledger : **tourniquet**, **disjoncteurs** et **canaris par primitive**
//! (ADR-005, prototype non encore branché au consensus).
//!
//! # Ce que ce module garantit, et à quel titre
//!
//! Une monnaie confidentielle ne voit pas un bug de soundness exploité : des pièces
//! créées ex nihilo restent invisibles DANS un pool. Ce module borne les dégâts par
//! des règles qui ne dépendent d'AUCUNE hypothèse cryptographique — seulement
//! d'additions et de comparaisons sur des valeurs **publiques** :
//!
//! 1. **Tourniquet.** Chaque pool tient un solde public (entrées publiques − sorties
//!    publiques). Une sortie qui dépasserait ce solde est la signature d'une
//!    contrefaçon : elle est refusée et le pool est **gelé** automatiquement. Quoi
//!    qu'il arrive à la cryptographie, on ne retire jamais d'un pool plus que ce qui
//!    y est entré : la masse monétaire visible ne peut pas être gonflée.
//! 2. **Disjoncteur.** Les sorties d'un pool sont plafonnées par époque (fraction du
//!    solde en début d'époque, avec un plancher absolu). Même une rupture totale ne
//!    vide pas un pool en une fois : la perte par époque est bornée, ce qui laisse
//!    aux canaris et au gel le temps d'agir.
//! 3. **Canaris.** Une récompense publique est verrouillée sous chaque famille de
//!    primitives SEULE. Une preuve de rupture valide (préimage ou collision Rescue,
//!    ou preuve externe vérifiée) signale QUELLE famille est tombée : le protocole
//!    gèle exactement les pools qui en dépendent et interdit d'en ouvrir de nouveaux.
//!
//! Un pool gelé n'accepte plus qu'une opération : la **migration** vers un pool sain,
//! qui reste soumise au tourniquet (jamais plus que le solde public) mais pas au
//! disjoncteur (la migration d'urgence ne doit pas être ralentie). Depuis un pool
//! ACTIF, la migration reste soumise au disjoncteur, faute de quoi elle le
//! contournerait.
//!
//! # Hors périmètre de ce prototype
//!
//! - Le branchement dans `apply_proved_tx` / la validation de bloc, et l'inscription
//!   de l'état de garde dans l'état engagé (racine), relèvent d'un plan séparé.
//! - Les vérifieurs de rupture pour ML-DSA / ML-KEM / HQC / soundness STARK sont
//!   fournis via le trait [`VerificateurRupture`] ; seul le canari Rescue est
//!   vérifié nativement ici.

use std::collections::{BTreeMap, BTreeSet};

use proved_hash::digest::Digest;
use proved_hash::domain::Domain;
use proved_hash::felt::Felt;
use proved_hash::rescue;
use thiserror::Error;

/// Famille d'hypothèses cryptographiques dont un pool peut dépendre.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Famille {
    /// Courbes elliptiques (X25519, Ed25519) — tombent devant Shor.
    Courbes,
    /// Réseaux euclidiens modulaires (ML-KEM, ML-DSA).
    Reseaux,
    /// Codes correcteurs (HQC).
    Codes,
    /// Hachage algébrique du circuit (Rescue-Prime).
    HachageCircuit,
    /// Hachage de consensus (BLAKE3, SHA3).
    HachageConsensus,
    /// Soundness du système de preuve STARK.
    SoundnessStark,
}

/// Identifiant de pool.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct PoolId(pub u32);

/// Points de base : 10 000 = 100 %.
pub const BP_TOTAL: u128 = 10_000;

/// Paramètres d'un pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametresPool {
    /// Familles dont dépendent la confidentialité ET la liaison du pool.
    pub familles: BTreeSet<Famille>,
    /// Plafond de sortie par époque, en points de base du solde de début d'époque.
    pub plafond_bp: u32,
    /// Plancher absolu de sortie par époque (évite qu'un petit pool soit bloqué).
    pub plancher: u64,
}

/// État d'un pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtatPool {
    Actif,
    /// Gelé : seule la migration vers un pool sain est permise.
    Gele(CauseGel),
}

/// Pourquoi un pool a été gelé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CauseGel {
    /// Une sortie a dépassé le solde public : contrefaçon détectée.
    TourniquetDepasse { demande: u64, solde: u128 },
    /// Un canari de cette famille a été dépensé.
    FamilleCompromise(Famille),
}

#[derive(Clone, Debug)]
struct Pool {
    params: ParametresPool,
    solde: u128,
    epoque: u64,
    solde_debut_epoque: u128,
    sorti_epoque: u128,
    etat: EtatPool,
}

impl Pool {
    fn passer_a(&mut self, epoque: u64) {
        if epoque > self.epoque {
            self.epoque = epoque;
            self.solde_debut_epoque = self.solde;
            self.sorti_epoque = 0;
        }
    }

    fn plafond_epoque(&self) -> u128 {
        let proportionnel = self.solde_debut_epoque * self.params.plafond_bp as u128 / BP_TOTAL;
        proportionnel.max(self.params.plancher as u128)
    }
}

/// Défi d'un canari.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Defi {
    /// Trouver `x` tel que `H_Canari(x) = cible`, où `cible` est dérivée d'une graine
    /// publique sous un AUTRE domaine : personne, concepteur compris, n'en connaît
    /// de préimage.
    PreimageRescue { cible: Digest },
    /// Trouver deux charges distinctes de même hachage `H_Canari`.
    CollisionRescue,
    /// Défi vérifié par un vérifieur externe (ML-DSA, ML-KEM, HQC, soundness…).
    Externe { identifiant: &'static str },
}

/// Preuve de rupture présentée pour réclamer un canari.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreuveRupture {
    Preimage(Vec<Felt>),
    Collision(Vec<Felt>, Vec<Felt>),
    Externe(Vec<u8>),
}

/// Vérification des défis externes (une implémentation par famille non native).
pub trait VerificateurRupture {
    fn verifier(&self, identifiant: &str, preuve: &[u8]) -> bool;
}

/// Aucun vérifieur externe : toute preuve externe est refusée.
pub struct AucunVerificateur;
impl VerificateurRupture for AucunVerificateur {
    fn verifier(&self, _: &str, _: &[u8]) -> bool {
        false
    }
}

/// Canari : une famille, un défi.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canari {
    pub famille: Famille,
    pub defi: Defi,
}

impl Canari {
    /// Canari de préimage Rescue dérivé d'une graine publique (« rien dans les manches »).
    pub fn preimage_rescue(graine: &[Felt]) -> Self {
        Canari {
            famille: Famille::HachageCircuit,
            defi: Defi::PreimageRescue {
                cible: rescue::hash(Domain::CanariCible, graine),
            },
        }
    }

    fn verifier(&self, preuve: &PreuveRupture, ext: &dyn VerificateurRupture) -> bool {
        match (&self.defi, preuve) {
            (Defi::PreimageRescue { cible }, PreuveRupture::Preimage(x)) => {
                rescue::hash(Domain::Canari, x) == *cible
            }
            (Defi::CollisionRescue, PreuveRupture::Collision(a, b)) => {
                a != b && rescue::hash(Domain::Canari, a) == rescue::hash(Domain::Canari, b)
            }
            (Defi::Externe { identifiant }, PreuveRupture::Externe(p)) => {
                ext.verifier(identifiant, p)
            }
            _ => false,
        }
    }
}

/// Refus d'une opération de garde.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum RefusGarde {
    #[error("pool inconnu : {0:?}")]
    PoolInconnu(PoolId),
    #[error("pool déjà existant : {0:?}")]
    PoolExistant(PoolId),
    #[error("pool gelé ({0:?}) : seule la migration est permise")]
    PoolGele(CauseGel),
    #[error("tourniquet : sortie {demande} > solde public {solde} — pool gelé")]
    TourniquetDepasse { demande: u64, solde: u128 },
    #[error("disjoncteur : {demande} demandé, {restant} restant pour l'époque")]
    DisjoncteurOuvert { demande: u64, restant: u128 },
    #[error("famille compromise, ouverture refusée : {0:?}")]
    FamilleCompromise(Famille),
    #[error("migration vers un pool non sain : {0:?}")]
    CibleNonSaine(PoolId),
    #[error("époque antérieure à l'époque courante du pool")]
    EpoqueRegressive,
    #[error("canari inconnu : {0}")]
    CanariInconnu(usize),
    #[error("preuve de rupture invalide")]
    PreuveInvalide,
    #[error("débordement arithmétique")]
    Debordement,
}

/// Événement journalisé (audit public).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evenement {
    PoolOuvert(PoolId),
    Gel {
        pool: PoolId,
        cause: CauseGel,
    },
    FamilleTombee {
        famille: Famille,
        canari: usize,
    },
    Migration {
        depuis: PoolId,
        vers: PoolId,
        montant: u64,
    },
}

/// État de garde complet.
#[derive(Default)]
pub struct Garde {
    pools: BTreeMap<PoolId, Pool>,
    canaris: Vec<Canari>,
    compromises: BTreeSet<Famille>,
    journal: Vec<Evenement>,
}

impl Garde {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn journal(&self) -> &[Evenement] {
        &self.journal
    }

    pub fn familles_compromises(&self) -> &BTreeSet<Famille> {
        &self.compromises
    }

    pub fn solde(&self, id: PoolId) -> Option<u128> {
        self.pools.get(&id).map(|p| p.solde)
    }

    pub fn etat(&self, id: PoolId) -> Option<&EtatPool> {
        self.pools.get(&id).map(|p| &p.etat)
    }

    /// Ouvre un pool. Refusé s'il dépend d'une famille déjà compromise.
    pub fn ouvrir_pool(
        &mut self,
        id: PoolId,
        params: ParametresPool,
        epoque: u64,
    ) -> Result<(), RefusGarde> {
        if self.pools.contains_key(&id) {
            return Err(RefusGarde::PoolExistant(id));
        }
        if let Some(f) = params
            .familles
            .iter()
            .find(|f| self.compromises.contains(f))
        {
            return Err(RefusGarde::FamilleCompromise(*f));
        }
        self.pools.insert(
            id,
            Pool {
                params,
                solde: 0,
                epoque,
                solde_debut_epoque: 0,
                sorti_epoque: 0,
                etat: EtatPool::Actif,
            },
        );
        self.journal.push(Evenement::PoolOuvert(id));
        Ok(())
    }

    /// Ajoute un canari et renvoie son index.
    pub fn poser_canari(&mut self, canari: Canari) -> usize {
        self.canaris.push(canari);
        self.canaris.len() - 1
    }

    fn pool_mut(&mut self, id: PoolId) -> Result<&mut Pool, RefusGarde> {
        self.pools.get_mut(&id).ok_or(RefusGarde::PoolInconnu(id))
    }

    /// Entrée publique dans un pool (blindage) : la valeur est publique à l'entrée.
    pub fn entree(&mut self, id: PoolId, montant: u64) -> Result<(), RefusGarde> {
        let p = self.pool_mut(id)?;
        if let EtatPool::Gele(c) = &p.etat {
            return Err(RefusGarde::PoolGele(c.clone()));
        }
        p.solde = p
            .solde
            .checked_add(montant as u128)
            .ok_or(RefusGarde::Debordement)?;
        Ok(())
    }

    /// Sortie publique d'un pool : tourniquet puis disjoncteur.
    pub fn sortie(&mut self, id: PoolId, montant: u64, epoque: u64) -> Result<(), RefusGarde> {
        let p = self.pool_mut(id)?;
        if epoque < p.epoque {
            return Err(RefusGarde::EpoqueRegressive);
        }
        if let EtatPool::Gele(c) = &p.etat {
            return Err(RefusGarde::PoolGele(c.clone()));
        }
        p.passer_a(epoque);
        // 1. Tourniquet : jamais plus que le solde public. Un dépassement prouve une
        //    contrefaçon dans le pool → gel immédiat.
        if montant as u128 > p.solde {
            let cause = CauseGel::TourniquetDepasse {
                demande: montant,
                solde: p.solde,
            };
            p.etat = EtatPool::Gele(cause.clone());
            let solde = p.solde;
            self.journal.push(Evenement::Gel { pool: id, cause });
            return Err(RefusGarde::TourniquetDepasse {
                demande: montant,
                solde,
            });
        }
        // 2. Disjoncteur : borne par époque (pas de gel : simple limitation de débit).
        let plafond = p.plafond_epoque();
        let restant = plafond.saturating_sub(p.sorti_epoque);
        if montant as u128 > restant {
            return Err(RefusGarde::DisjoncteurOuvert {
                demande: montant,
                restant,
            });
        }
        p.solde -= montant as u128;
        p.sorti_epoque += montant as u128;
        Ok(())
    }

    /// Migration d'un pool (gelé ou non) vers un pool sain. Soumise au tourniquet,
    /// pas au disjoncteur.
    pub fn migrer(
        &mut self,
        depuis: PoolId,
        vers: PoolId,
        montant: u64,
        epoque: u64,
    ) -> Result<(), RefusGarde> {
        // La cible doit être active et ne dépendre d'aucune famille compromise.
        {
            let cible = self.pools.get(&vers).ok_or(RefusGarde::PoolInconnu(vers))?;
            let saine = cible.etat == EtatPool::Actif
                && cible.params.familles.is_disjoint(&self.compromises)
                && depuis != vers;
            if !saine {
                return Err(RefusGarde::CibleNonSaine(vers));
            }
        }
        let src = self.pool_mut(depuis)?;
        if epoque < src.epoque {
            return Err(RefusGarde::EpoqueRegressive);
        }
        src.passer_a(epoque);
        if montant as u128 > src.solde {
            let cause = CauseGel::TourniquetDepasse {
                demande: montant,
                solde: src.solde,
            };
            let solde = src.solde;
            if src.etat == EtatPool::Actif {
                src.etat = EtatPool::Gele(cause.clone());
                self.journal.push(Evenement::Gel {
                    pool: depuis,
                    cause,
                });
            }
            return Err(RefusGarde::TourniquetDepasse {
                demande: montant,
                solde,
            });
        }
        // Un pool ACTIF reste soumis au disjoncteur même en migration : sinon la
        // migration serait un contournement (une contrefaçon non encore détectée
        // pourrait vider le pool d'un coup vers un autre). Seul un pool GELÉ migre
        // sans limite de débit.
        if src.etat == EtatPool::Actif {
            let restant = src.plafond_epoque().saturating_sub(src.sorti_epoque);
            if montant as u128 > restant {
                return Err(RefusGarde::DisjoncteurOuvert {
                    demande: montant,
                    restant,
                });
            }
            src.sorti_epoque += montant as u128;
        }
        src.solde -= montant as u128;
        let dst = self.pool_mut(vers)?;
        dst.solde = dst
            .solde
            .checked_add(montant as u128)
            .ok_or(RefusGarde::Debordement)?;
        self.journal.push(Evenement::Migration {
            depuis,
            vers,
            montant,
        });
        Ok(())
    }

    /// Réclamation d'un canari. Si la preuve est valide, la famille est déclarée
    /// compromise et TOUS les pools qui en dépendent sont gelés. Renvoie ces pools.
    pub fn signaler_rupture(
        &mut self,
        index: usize,
        preuve: &PreuveRupture,
        ext: &dyn VerificateurRupture,
    ) -> Result<Vec<PoolId>, RefusGarde> {
        let canari = self
            .canaris
            .get(index)
            .ok_or(RefusGarde::CanariInconnu(index))?
            .clone();
        if !canari.verifier(preuve, ext) {
            return Err(RefusGarde::PreuveInvalide);
        }
        let famille = canari.famille;
        self.compromises.insert(famille);
        self.journal.push(Evenement::FamilleTombee {
            famille,
            canari: index,
        });
        let mut geles = Vec::new();
        for (id, p) in self.pools.iter_mut() {
            if p.params.familles.contains(&famille) && p.etat == EtatPool::Actif {
                let cause = CauseGel::FamilleCompromise(famille);
                p.etat = EtatPool::Gele(cause.clone());
                self.journal.push(Evenement::Gel { pool: *id, cause });
                geles.push(*id);
            }
        }
        Ok(geles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn params(familles: &[Famille], plafond_bp: u32, plancher: u64) -> ParametresPool {
        ParametresPool {
            familles: familles.iter().copied().collect(),
            plafond_bp,
            plancher,
        }
    }

    fn garde_avec_pool(solde: u64, plafond_bp: u32) -> Garde {
        let mut g = Garde::new();
        g.ouvrir_pool(
            PoolId(1),
            params(&[Famille::Reseaux, Famille::HachageCircuit], plafond_bp, 0),
            0,
        )
        .unwrap();
        g.entree(PoolId(1), solde).unwrap();
        g
    }

    #[test]
    fn tourniquet_refuse_et_gele_sur_depassement() {
        let mut g = garde_avec_pool(1_000, BP_TOTAL as u32);
        assert!(g.sortie(PoolId(1), 600, 1).is_ok());
        let err = g.sortie(PoolId(1), 401, 1).unwrap_err();
        assert!(matches!(
            err,
            RefusGarde::TourniquetDepasse { demande: 401, .. }
        ));
        assert!(matches!(g.etat(PoolId(1)), Some(EtatPool::Gele(_))));
        // Gelé : même une sortie légitime est refusée.
        assert!(matches!(
            g.sortie(PoolId(1), 1, 1),
            Err(RefusGarde::PoolGele(_))
        ));
        assert_eq!(g.solde(PoolId(1)), Some(400));
    }

    #[test]
    fn disjoncteur_borne_les_sorties_par_epoque_et_se_rearme() {
        // 5 % par époque d'un solde de 10 000 → 500.
        let mut g = garde_avec_pool(10_000, 500);
        assert!(g.sortie(PoolId(1), 300, 1).is_ok());
        assert!(g.sortie(PoolId(1), 200, 1).is_ok());
        assert!(matches!(
            g.sortie(PoolId(1), 1, 1),
            Err(RefusGarde::DisjoncteurOuvert { restant: 0, .. })
        ));
        // Le disjoncteur ne gèle pas : nouvelle époque, nouveau plafond (5 % de 9 500).
        assert_eq!(g.etat(PoolId(1)), Some(&EtatPool::Actif));
        assert!(g.sortie(PoolId(1), 475, 2).is_ok());
        assert!(g.sortie(PoolId(1), 1, 2).is_err());
    }

    #[test]
    fn plancher_permet_aux_petits_pools_de_sortir() {
        let mut g = Garde::new();
        g.ouvrir_pool(PoolId(7), params(&[Famille::Reseaux], 100, 50), 0)
            .unwrap();
        g.entree(PoolId(7), 100).unwrap();
        // 1 % de 100 = 1, mais le plancher autorise 50.
        assert!(g.sortie(PoolId(7), 50, 1).is_ok());
    }

    #[test]
    fn epoque_regressive_refusee() {
        let mut g = garde_avec_pool(1_000, BP_TOTAL as u32);
        g.sortie(PoolId(1), 10, 5).unwrap();
        assert_eq!(
            g.sortie(PoolId(1), 10, 4),
            Err(RefusGarde::EpoqueRegressive)
        );
    }

    #[test]
    fn canari_preimage_invalide_refuse_sans_effet() {
        let mut g = garde_avec_pool(1_000, BP_TOTAL as u32);
        let i = g.poser_canari(Canari::preimage_rescue(&[Felt::from_small(2026)]));
        let faux = PreuveRupture::Preimage(vec![Felt::from_small(2026)]);
        assert_eq!(
            g.signaler_rupture(i, &faux, &AucunVerificateur),
            Err(RefusGarde::PreuveInvalide)
        );
        assert!(g.familles_compromises().is_empty());
        assert_eq!(g.etat(PoolId(1)), Some(&EtatPool::Actif));
    }

    #[test]
    fn canari_collision_refuse_charges_identiques() {
        let mut g = Garde::new();
        let i = g.poser_canari(Canari {
            famille: Famille::HachageCircuit,
            defi: Defi::CollisionRescue,
        });
        let x = vec![Felt::from_small(1)];
        assert_eq!(
            g.signaler_rupture(
                i,
                &PreuveRupture::Collision(x.clone(), x),
                &AucunVerificateur
            ),
            Err(RefusGarde::PreuveInvalide)
        );
    }

    /// Vérifieur de test : accepte une preuve externe précise (simule une
    /// signature ML-DSA valide sous la clé « rien dans les manches » du canari).
    struct RuptureSimulee;
    impl VerificateurRupture for RuptureSimulee {
        fn verifier(&self, identifiant: &str, preuve: &[u8]) -> bool {
            identifiant == "ml-dsa-87/nums-v1" && preuve == b"signature-forgee"
        }
    }

    #[test]
    fn rupture_gele_exactement_les_pools_dependants_et_permet_la_migration() {
        let mut g = Garde::new();
        // Pool A : réseaux seuls. Pool B : réseaux + codes. Pool C : codes + hachage.
        g.ouvrir_pool(
            PoolId(1),
            params(&[Famille::Reseaux], BP_TOTAL as u32, 0),
            0,
        )
        .unwrap();
        g.ouvrir_pool(
            PoolId(2),
            params(&[Famille::Reseaux, Famille::Codes], BP_TOTAL as u32, 0),
            0,
        )
        .unwrap();
        g.ouvrir_pool(
            PoolId(3),
            params(&[Famille::Codes, Famille::HachageConsensus], 500, 0),
            0,
        )
        .unwrap();
        g.entree(PoolId(1), 1_000).unwrap();
        g.entree(PoolId(2), 2_000).unwrap();

        let i = g.poser_canari(Canari {
            famille: Famille::Reseaux,
            defi: Defi::Externe {
                identifiant: "ml-dsa-87/nums-v1",
            },
        });
        let geles = g
            .signaler_rupture(
                i,
                &PreuveRupture::Externe(b"signature-forgee".to_vec()),
                &RuptureSimulee,
            )
            .unwrap();
        assert_eq!(geles, vec![PoolId(1), PoolId(2)]);
        assert_eq!(g.etat(PoolId(3)), Some(&EtatPool::Actif));

        // Plus aucune sortie ordinaire depuis un pool gelé…
        assert!(matches!(
            g.sortie(PoolId(1), 1, 1),
            Err(RefusGarde::PoolGele(_))
        ));
        // …mais la migration vers un pool sain passe, sans disjoncteur (1 000 > 5 %).
        g.migrer(PoolId(1), PoolId(3), 1_000, 1).unwrap();
        assert_eq!(g.solde(PoolId(3)), Some(1_000));
        // Migration vers un pool dépendant de la famille tombée : refusée.
        assert_eq!(
            g.migrer(PoolId(2), PoolId(1), 10, 1),
            Err(RefusGarde::CibleNonSaine(PoolId(1)))
        );
        // Et plus personne ne peut ouvrir de pool sur cette famille.
        assert_eq!(
            g.ouvrir_pool(PoolId(9), params(&[Famille::Reseaux], 1, 0), 1),
            Err(RefusGarde::FamilleCompromise(Famille::Reseaux))
        );
    }

    #[test]
    fn migration_depuis_pool_actif_reste_soumise_au_disjoncteur() {
        // 5 % de 10 000 = 500 par époque : la migration ne contourne pas la borne.
        let mut g = garde_avec_pool(10_000, 500);
        g.ouvrir_pool(PoolId(2), params(&[Famille::Codes], 500, 0), 0)
            .unwrap();
        assert!(matches!(
            g.migrer(PoolId(1), PoolId(2), 501, 1),
            Err(RefusGarde::DisjoncteurOuvert { .. })
        ));
        g.migrer(PoolId(1), PoolId(2), 500, 1).unwrap();
        assert!(g.sortie(PoolId(1), 1, 1).is_err());
    }

    #[test]
    fn migration_soumise_au_tourniquet() {
        let mut g = garde_avec_pool(100, BP_TOTAL as u32);
        g.ouvrir_pool(PoolId(2), params(&[Famille::Codes], BP_TOTAL as u32, 0), 0)
            .unwrap();
        assert!(matches!(
            g.migrer(PoolId(1), PoolId(2), 101, 1),
            Err(RefusGarde::TourniquetDepasse { .. })
        ));
        assert_eq!(g.solde(PoolId(2)), Some(0));
    }

    #[derive(Clone, Debug)]
    enum Op {
        Entree(u32),
        Sortie(u32, u8),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0u32..10_000).prop_map(Op::Entree),
            ((0u32..20_000), (0u8..4)).prop_map(|(m, e)| Op::Sortie(m, e)),
        ]
    }

    proptest! {
        /// Invariants inconditionnels : (1) on ne sort jamais plus qu'il n'est entré ;
        /// (2) par époque, les sorties ne dépassent jamais le plafond de l'époque.
        #[test]
        fn invariants_tourniquet_et_disjoncteur(ops in prop::collection::vec(op(), 1..200), bp in 1u32..10_000) {
            let mut g = Garde::new();
            g.ouvrir_pool(PoolId(1), params(&[Famille::Reseaux], bp, 0), 0).unwrap();
            let (mut entre, mut sorti) = (0u128, 0u128);
            let mut epoque = 0u64;
            let mut sorti_epoque = 0u128;
            let mut debut_epoque = 0u128;
            for o in ops {
                match o {
                    Op::Entree(m) => {
                        if g.entree(PoolId(1), m as u64).is_ok() { entre += m as u128; }
                    }
                    Op::Sortie(m, de) => {
                        let e = epoque + de as u64;
                        if e > epoque { epoque = e; sorti_epoque = 0; debut_epoque = entre - sorti; }
                        if g.sortie(PoolId(1), m as u64, e).is_ok() {
                            sorti += m as u128;
                            sorti_epoque += m as u128;
                            prop_assert!(sorti_epoque <= debut_epoque * bp as u128 / BP_TOTAL);
                        }
                    }
                }
                prop_assert!(sorti <= entre);
                if let Some(s) = g.solde(PoolId(1)) { prop_assert_eq!(s, entre - sorti); }
            }
        }
    }
}
