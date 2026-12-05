//! Engagement **statistiquement masquant** de note (ADR-006, prototype hors circuit).
//!
//! # Pourquoi
//!
//! Le commitment actuel `cm = H(value ‖ owner ‖ rho ‖ r)` (P7) n'est masquant que
//! **calculatoirement** : un adversaire disposant d'une puissance de calcul illimitée
//! (ordinateur quantique futur, percée sur Rescue) pourrait, en principe, inverser
//! le hachage et retrouver le contenu des notes publiées. Pour une chaîne publique,
//! la perte serait **rétroactive** (cf. `docs/POST_QUANTIQUE.md`, « rétroactivité »).
//!
//! # Construction (type Halevi–Micali)
//!
//! On tire un aléa `x ∈ F_p^X_FELTS`, puis on publie :
//!
//! ```text
//! cm = ( tag = H_EngagementAlea(x) ,  masque_i = m_i + ⟨a_i, x⟩  pour i < MESSAGE_FELTS )
//! ```
//!
//! où les vecteurs `a_i ∈ F_p^X_FELTS` sont publics, dérivés « rien dans les
//! manches » par `H_EngagementVecteur(i, j)`.
//!
//! - **Masquage (statistique).** Après publication de `tag`, il reste à `x` au moins
//!   `(X_FELTS − DIGEST_FELTS)·log2(p)` bits d'entropie. La carte linéaire `x ↦ A·x`
//!   en extrait `MESSAGE_FELTS·log2(p)` bits quasi uniformes (lemme du hachage
//!   résiduel) : la distance statistique entre les engagements de deux messages
//!   quelconques est au plus `2^-securite_statistique_bits()`, **quelle que soit la
//!   puissance de calcul de l'adversaire**.
//! - **Liaison (calculatoire, inévitablement).** Ouvrir `cm` sur `m' ≠ m` exige un
//!   `x' ≠ x` avec `H(x') = H(x)`, donc une collision de Rescue. Un engagement ne
//!   peut pas être à la fois parfaitement masquant et parfaitement liant.
//!
//! # Hypothèses et limites (écrites, pas tues)
//!
//! - L'argument utilise le lemme du hachage résiduel avec une matrice `A` **fixe**
//!   dérivée de `H` ; la preuve rigoureuse traite `H` comme un oracle aléatoire. Une
//!   preuve dans le modèle standard est un livrable de la note de recherche.
//! - L'aléa `x` doit être **uniforme** (RNG du wallet) et **jamais réutilisé**.
//! - Prototype HORS circuit : la version AIR (une éponge Rescue sur `X_FELTS`
//!   éléments + `MESSAGE_FELTS` produits scalaires, contraintes de degré 1) est un
//!   jalon ultérieur. Le coût est faible : la partie masquante est linéaire.
//! - Ne remplace pas encore P7 : changer le commitment est un changement de pool
//!   (cf. ADR-005 et ADR-006, migration par tourniquet).

use std::sync::OnceLock;

use crate::digest::{Digest, DIGEST_FELTS};
use crate::domain::Domain;
use crate::felt::Felt;
use crate::rescue;
use winter_math::fields::f64::BaseElement;
use zeroize::Zeroize;

/// Nombre d'éléments de l'aléa `x`.
pub const X_FELTS: usize = 16;
/// Nombre d'éléments du message engagé : `value (1) ‖ owner (4) ‖ rho (4)`.
pub const MESSAGE_FELTS: usize = 1 + 2 * DIGEST_FELTS;
/// Bits d'entropie comptés par élément de Goldilocks (borne prudente : log2 p ≈ 64).
const BITS_PAR_FELT: usize = 63;
/// Sécurité statistique minimale exigée par ce prototype (bits).
pub const SECURITE_STATISTIQUE_MIN: usize = 80;

/// Borne de sécurité statistique du masquage, en bits, pour des dimensions données.
///
/// Lemme du hachage résiduel : `Δ ≤ 2^{-(H∞ − sortie)/2}` avec
/// `H∞ ≥ (x − digest)·63` et `sortie = message·64` (on surestime la sortie, on
/// sous-estime l'entropie : la borne est prudente des deux côtés).
pub const fn securite_statistique_bits_pour(x_felts: usize, message_felts: usize) -> usize {
    let entropie = (x_felts.saturating_sub(DIGEST_FELTS)) * BITS_PAR_FELT;
    let sortie = message_felts * 64;
    if entropie <= sortie {
        0
    } else {
        (entropie - sortie) / 2
    }
}

/// Borne pour les paramètres de ce module.
pub const fn securite_statistique_bits() -> usize {
    securite_statistique_bits_pour(X_FELTS, MESSAGE_FELTS)
}

// Garde de compilation : des paramètres trop faibles ne compilent pas.
const _: () = assert!(securite_statistique_bits() >= SECURITE_STATISTIQUE_MIN);

/// Aléa secret d'un engagement. Effacé de la mémoire au drop.
#[derive(Clone)]
pub struct AleaEngagement([u64; X_FELTS]);

impl AleaEngagement {
    /// Construit l'aléa à partir d'éléments canoniques (tirés par le RNG du wallet).
    pub fn from_felts(felts: [Felt; X_FELTS]) -> Self {
        let mut v = [0u64; X_FELTS];
        for (dst, f) in v.iter_mut().zip(felts.iter()) {
            *dst = f.as_u64();
        }
        AleaEngagement(v)
    }

    fn felts(&self) -> [Felt; X_FELTS] {
        let mut out = [Felt::ZERO; X_FELTS];
        for (dst, &x) in out.iter_mut().zip(self.0.iter()) {
            *dst = Felt::from_canonical_u64(x).expect("aléa canonique par construction");
        }
        out
    }
}

impl Drop for AleaEngagement {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Engagement statistiquement masquant publié sur la chaîne.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EngagementMasquant {
    /// `H_EngagementAlea(x)` : seule partie liante.
    pub tag: Digest,
    /// `m_i + ⟨a_i, x⟩` : partie masquante (statistiquement indépendante de `m`).
    pub masque: [Felt; MESSAGE_FELTS],
}

/// Message canonique d'une note : `value ‖ owner ‖ rho`.
/// `value < 2^60` (même borne que P6).
pub fn message_de_note(value: u64, owner: &Digest, rho: &Digest) -> [Felt; MESSAGE_FELTS] {
    let mut m = [Felt::ZERO; MESSAGE_FELTS];
    m[0] = Felt::from_canonical_u64(value).expect("value < p");
    m[1..1 + DIGEST_FELTS].copy_from_slice(&owner.0);
    m[1 + DIGEST_FELTS..].copy_from_slice(&rho.0);
    m
}

/// Matrice publique `A` (MESSAGE_FELTS × X_FELTS), dérivée une fois, mise en cache.
pub fn matrice_publique() -> &'static [[Felt; X_FELTS]; MESSAGE_FELTS] {
    static A: OnceLock<[[Felt; X_FELTS]; MESSAGE_FELTS]> = OnceLock::new();
    A.get_or_init(|| {
        let mut a = [[Felt::ZERO; X_FELTS]; MESSAGE_FELTS];
        for (i, ligne) in a.iter_mut().enumerate() {
            for (j, cell) in ligne.iter_mut().enumerate() {
                let d = rescue::hash(
                    Domain::EngagementVecteur,
                    &[Felt::from_small(i as u32), Felt::from_small(j as u32)],
                );
                *cell = d.0[0];
            }
        }
        a
    })
}

fn w(f: Felt) -> BaseElement {
    f.to_winter()
}

fn f(be: BaseElement) -> Felt {
    Felt::from_winter(be).expect("élément winter canonique")
}

/// Calcule la partie masquante `m + A·x`.
fn masquer(message: &[Felt; MESSAGE_FELTS], x: &[Felt; X_FELTS]) -> [Felt; MESSAGE_FELTS] {
    let a = matrice_publique();
    let mut out = [Felt::ZERO; MESSAGE_FELTS];
    for i in 0..MESSAGE_FELTS {
        let mut acc = w(message[i]);
        for j in 0..X_FELTS {
            acc += w(a[i][j]) * w(x[j]);
        }
        out[i] = f(acc);
    }
    out
}

/// S'engage sur `message` avec l'aléa `alea`.
pub fn engager(message: &[Felt; MESSAGE_FELTS], alea: &AleaEngagement) -> EngagementMasquant {
    let x = alea.felts();
    EngagementMasquant {
        tag: rescue::hash(Domain::EngagementAlea, &x),
        masque: masquer(message, &x),
    }
}

/// Vérifie l'ouverture `(message, alea)` de `cm`. Temps non constant : à n'utiliser
/// que sur des données publiques ou côté propriétaire (le circuit refera ce calcul).
pub fn verifier_ouverture(
    cm: &EngagementMasquant,
    message: &[Felt; MESSAGE_FELTS],
    alea: &AleaEngagement,
) -> bool {
    engager(message, alea) == *cm
}

#[cfg(test)]
mod tests {
    use super::*;
    use winter_math::FieldElement;

    fn felt(x: u64) -> Felt {
        Felt::from_canonical_u64(x).unwrap()
    }

    fn alea(seed: u64) -> AleaEngagement {
        let mut v = [Felt::ZERO; X_FELTS];
        for (j, cell) in v.iter_mut().enumerate() {
            // Valeurs déterministes dispersées (tests uniquement ; en vrai : RNG).
            let d = rescue::hash(Domain::Owner, &[felt(seed), felt(j as u64)]);
            *cell = d.0[1];
        }
        AleaEngagement::from_felts(v)
    }

    fn note(value: u64, k: u64) -> [Felt; MESSAGE_FELTS] {
        let owner = Digest([felt(k), felt(k + 1), felt(k + 2), felt(k + 3)]);
        let rho = Digest([felt(k + 10), felt(k + 11), felt(k + 12), felt(k + 13)]);
        message_de_note(value, &owner, &rho)
    }

    #[test]
    fn parametres_atteignent_la_securite_statistique_visee() {
        assert!(securite_statistique_bits() >= SECURITE_STATISTIQUE_MIN);
        assert_eq!(securite_statistique_bits(), 90); // (12·63 − 9·64)/2, valeur figée
                                                     // Avec un aléa trop court, la borne s'effondre : le paramètre compte.
        assert_eq!(securite_statistique_bits_pour(12, MESSAGE_FELTS), 0);
    }

    #[test]
    fn ouverture_correcte_acceptee() {
        let m = note(42, 1);
        let x = alea(7);
        let cm = engager(&m, &x);
        assert!(verifier_ouverture(&cm, &m, &x));
    }

    #[test]
    fn liaison_message_different_refuse() {
        let m = note(42, 1);
        let x = alea(7);
        let cm = engager(&m, &x);
        assert!(!verifier_ouverture(&cm, &note(43, 1), &x));
        assert!(!verifier_ouverture(&cm, &note(42, 2), &x));
    }

    #[test]
    fn liaison_alea_different_refuse() {
        let m = note(42, 1);
        let cm = engager(&m, &alea(7));
        assert!(!verifier_ouverture(&cm, &m, &alea(8)));
    }

    #[test]
    fn meme_message_alea_different_donne_engagement_different() {
        let m = note(42, 1);
        assert_ne!(engager(&m, &alea(7)), engager(&m, &alea(8)));
    }

    /// Démonstration constructive du masquage : pour TOUT autre message `m'`, il
    /// existe un aléa `x'` qui produit EXACTEMENT la même partie masquante. La partie
    /// masquante ne porte donc aucune information sur le message ; seule la partie
    /// `tag` (le hachage de `x`) différencie, et la confondre exigerait une collision.
    #[test]
    #[allow(clippy::needless_range_loop)] // Gauss–Jordan : indices explicites plus lisibles
    fn la_partie_masquante_seule_ne_revele_rien() {
        let m = note(42, 1);
        let m2 = note(1_000_000, 99);
        let x = alea(7);
        let cm = engager(&m, &x);

        // On cherche δ avec A·δ = m − m2, en résolvant sur les MESSAGE_FELTS
        // premières colonnes de A (sous-matrice carrée, inversible pour ces vecteurs).
        let a = matrice_publique();
        let n = MESSAGE_FELTS;
        let mut mat: Vec<Vec<BaseElement>> = (0..n)
            .map(|i| {
                let mut ligne: Vec<BaseElement> = (0..n).map(|j| w(a[i][j])).collect();
                ligne.push(w(m[i]) - w(m2[i]));
                ligne
            })
            .collect();
        // Élimination de Gauss–Jordan sur F_p.
        for col in 0..n {
            let pivot = (col..n)
                .find(|&r| mat[r][col] != BaseElement::ZERO)
                .expect("sous-matrice inversible");
            mat.swap(col, pivot);
            let inv = mat[col][col].inv();
            for k in col..=n {
                mat[col][k] *= inv;
            }
            for r in 0..n {
                if r != col && mat[r][col] != BaseElement::ZERO {
                    let fac = mat[r][col];
                    for k in col..=n {
                        let v = mat[col][k];
                        mat[r][k] -= fac * v;
                    }
                }
            }
        }
        let xs = x.felts();
        let mut x2 = xs;
        for j in 0..n {
            x2[j] = f(w(xs[j]) + mat[j][n]);
        }
        let x2 = AleaEngagement::from_felts(x2);
        let cm2 = engager(&m2, &x2);

        assert_eq!(
            cm.masque, cm2.masque,
            "même partie masquante pour deux messages"
        );
        assert_ne!(cm.tag, cm2.tag, "seul le tag (liant) les distingue");
        assert!(!verifier_ouverture(&cm, &m2, &x2));
    }

    #[test]
    fn matrice_publique_deterministe_et_sans_zero() {
        let a = matrice_publique();
        assert_eq!(a, matrice_publique());
        assert!(a.iter().flatten().all(|c| *c != Felt::ZERO));
    }
}
