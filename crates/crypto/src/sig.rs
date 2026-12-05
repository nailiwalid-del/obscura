//! Signature hybride : Ed25519 + ML-DSA-65 (FIPS 204, byte 0x02).
//! La vérification exige que LES DEUX signatures soient valides :
//! forger exige de casser les courbes elliptiques ET les réseaux euclidiens.
//!
//! Migration T1 (plan Testnet 0) : la version round-3 (Dilithium3, 0x01) est
//! REFUSÉE PAR SON NOM (`CryptoError::AlgoPerime`), jamais réinterprétée. La
//! signature grossit de 16 o (3309 vs 3293) — sous tous les majorants du dépôt.
//!
//! Backend (décembre 2026) : `ml-dsa` (RustCrypto, Rust pur) remplace
//! `pqcrypto-mldsa`, non maintenu et affecté par RUSTSEC-2026-0586 (la variante AVX2
//! acceptait des signatures non conformes, sans correctif disponible). Les
//! encodages FIPS 204 (clé publique 1952 o, signature 3309 o, clé secrète étendue
//! 4032 o) sont INCHANGÉS : aucun format de fil ni de fichier ne bouge, ce que
//! vérifient les vecteurs ACVP de `tests/acvp_mldsa65.rs`.
//!
//! Signature : variante DÉTERMINISTE de FIPS 204 (contexte vide). Le secret ML-DSA
//! est tenu dans un `ExpandedSigningKey`, effacé au drop (feature `zeroize`).

use crate::CryptoError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65,
    Seed, VerifyingKey as MlDsaVerifyingKey,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const ED25519_SIG_LEN: usize = 64;
/// Clé publique ML-DSA-65 encodée (FIPS 204, `pkEncode`).
pub const MLDSA65_PK_LEN: usize = 1952;
/// Signature ML-DSA-65 encodée (FIPS 204, `sigEncode`).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Clé secrète ML-DSA-65 étendue (FIPS 204, `skEncode`) — format des fichiers de clé.
pub const MLDSA65_SK_LEN: usize = 4032;

type MlDsaSignature = ml_dsa::Signature<MlDsa65>;

/// Taille EXACTE d'une [`HybridSignature`] sérialisée : `version (1) ‖ ed25519 (64) ‖
/// ml-dsa-65 (3309)` = 3 374 o.
///
/// # Pourquoi cette constante est publique
///
/// Le certificat de quorum d'un bloc porte `2f+1` de ces signatures, LINÉAIREMENT —
/// aucune signature post-quantique ne s'agrège. Toute couche qui doit RÉSERVER la
/// place d'un quorum dans un budget d'octets a donc besoin de la taille exacte, pas
/// d'un majorant : à `MAX_AUTORITES = 64`, majorer coûterait un quart de la capacité
/// d'un bloc en permanence (cf. `ledger::bloc::cout_certificat`).
///
/// [`HybridSignature::from_bytes`] valide contre CETTE constante : la valeur exposée
/// et la valeur exigée ne peuvent pas diverger. Un test la confronte à la taille
/// d'une signature réellement produite.
pub const TAILLE_SIGNATURE_HYBRIDE: usize = 1 + ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Identifiant d'algorithme (versioning explicite, cf. kem.rs). `0x01` = round-3,
/// PÉRIMÉ et refusé par son nom ; `0x02` = FIPS 204 (courant).
pub const SIG_ALGO_ID: &str = "ed25519+mldsa65-fips204";
pub const SIG_ALGO_VERSION: u8 = 0x02;
const SIG_ALGO_VERSION_PERIMEE: u8 = 0x01;

/// Contrôle de version (cf. `kem::verifier_version` — même règle).
fn verifier_version(b: &[u8], quoi: &'static str) -> Result<(), CryptoError> {
    match b.first() {
        Some(&SIG_ALGO_VERSION) => Ok(()),
        Some(&SIG_ALGO_VERSION_PERIMEE) => Err(CryptoError::AlgoPerime {
            quoi,
            version: SIG_ALGO_VERSION_PERIMEE,
        }),
        _ => Err(CryptoError::InvalidEncoding(quoi)),
    }
}

fn decoder_cle_publique_mldsa(b: &[u8]) -> Result<MlDsaVerifyingKey<MlDsa65>, CryptoError> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(b)
        .map_err(|_| CryptoError::InvalidEncoding("mldsa pk"))?;
    Ok(MlDsaVerifyingKey::decode(&enc))
}

fn decoder_signature_mldsa(b: &[u8]) -> Result<MlDsaSignature, CryptoError> {
    let enc = EncodedSignature::<MlDsa65>::try_from(b)
        .map_err(|_| CryptoError::InvalidEncoding("mldsa sig"))?;
    // `decode` refuse les signatures non conformes (indices d'indice mal formés,
    // coefficients hors borne) — exactement ce que la variante AVX2 de l'ancien
    // backend laissait passer.
    MlDsaSignature::decode(&enc).ok_or(CryptoError::InvalidEncoding("mldsa sig"))
}

#[derive(Clone)]
pub struct SigPublicKey {
    pub ed25519: VerifyingKey,
    pub mldsa: MlDsaVerifyingKey<MlDsa65>,
}

pub struct SigKeypair {
    pub public: SigPublicKey,
    ed25519: SigningKey,
    /// Secret ML-DSA étendu, effacé au drop.
    mldsa: ExpandedSigningKey<MlDsa65>,
}

#[derive(Clone)]
pub struct HybridSignature {
    pub ed25519: Signature,
    pub mldsa: MlDsaSignature,
}

impl SigKeypair {
    pub fn generate() -> Self {
        let mut b = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *b);
        let esk = SigningKey::from_bytes(&b);
        let epk = esk.verifying_key();
        // FIPS 204 ML-DSA.KeyGen : graine ξ de 32 octets uniformes.
        let mut xi = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *xi);
        let etendu = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(*xi));
        let mpk = etendu.verifying_key();
        SigKeypair {
            public: SigPublicKey {
                ed25519: epk,
                mldsa: mpk,
            },
            ed25519: esk,
            mldsa: etendu,
        }
    }

    /// Signe avec les deux algorithmes (message préfixé par domaine).
    pub fn sign(&self, domain: &str, msg: &[u8]) -> HybridSignature {
        let m = frame(domain, msg);
        HybridSignature {
            ed25519: self.ed25519.sign(&m),
            mldsa: self
                .mldsa
                .sign_deterministic(&m, &[])
                .expect("contexte vide : la signature ML-DSA ne peut pas échouer"),
        }
    }
}

fn frame(domain: &str, msg: &[u8]) -> Vec<u8> {
    let mut m = (domain.len() as u64).to_le_bytes().to_vec();
    m.extend_from_slice(domain.as_bytes());
    m.extend_from_slice(&(SIG_ALGO_ID.len() as u64).to_le_bytes());
    m.extend_from_slice(SIG_ALGO_ID.as_bytes());
    m.extend_from_slice(msg);
    m
}

/// Valide si et seulement si LES DEUX signatures sont valides.
pub fn verify(pk: &SigPublicKey, domain: &str, msg: &[u8], sig: &HybridSignature) -> bool {
    let m = frame(domain, msg);
    // `verify_strict` : rejette les S non canoniques et les clés d'ordre faible,
    // fermant la malléabilité de signature d'Ed25519 (RFC 8032 §5.4.5 / §8).
    let ed_ok = pk.ed25519.verify_strict(&m, &sig.ed25519).is_ok();
    let pq_ok = pk.mldsa.verify_with_context(&m, &[], &sig.mldsa);
    ed_ok && pq_ok
}

impl SigKeypair {
    /// Sérialise la paire COMPLÈTE, **clés secrètes comprises**.
    ///
    /// ⚠️ DANGER : le résultat est du MATÉRIEL DE CLÉ EN CLAIR. Quiconque l'obtient
    /// peut signer à la place de ce nœud. À n'écrire que dans un fichier aux
    /// permissions restreintes, jamais en journal, jamais sur le réseau.
    ///
    /// Existe pour qu'un nœud conserve son IDENTITÉ entre deux redémarrages : sans
    /// cela ses pairs ne le reconnaissent pas, et toute réputation accumulée est
    /// perdue à chaque lancement.
    ///
    /// Format (inchangé depuis T1) : `version ‖ ed25519_sk (32 o) ‖ mldsa_pk (1952 o)
    /// ‖ mldsa_sk étendue (4032 o)`. Les fichiers écrits par l'ancien backend se
    /// relisent tels quels.
    pub fn to_bytes_secret(&self) -> Vec<u8> {
        let mut v = vec![SIG_ALGO_VERSION];
        v.extend_from_slice(&self.ed25519.to_bytes());
        v.extend_from_slice(self.public.mldsa.encode().as_slice());
        #[allow(deprecated)] // format étendu conservé pour la compatibilité des fichiers
        let sk = Zeroizing::new(self.mldsa.to_expanded());
        v.extend_from_slice(sk.as_slice());
        v
    }

    /// Restaure une paire depuis `to_bytes_secret`. Un fichier round-3 (0x01) est
    /// refusé PAR SON NOM — le nœud dit quoi regénérer au lieu d'un « illisible ».
    ///
    /// La clé publique stockée doit être celle que DÉRIVE la clé secrète : un fichier
    /// incohérent (corruption, assemblage de deux paires) est refusé.
    pub fn from_bytes_secret(b: &[u8]) -> Result<Self, CryptoError> {
        verifier_version(b, "SigKeypair")?;
        if b.len() != 1 + 32 + MLDSA65_PK_LEN + MLDSA65_SK_LEN {
            return Err(CryptoError::InvalidEncoding("SigKeypair"));
        }
        let mut e = Zeroizing::new([0u8; 32]);
        e.copy_from_slice(&b[1..33]);
        let esk = SigningKey::from_bytes(&e);
        let epk = esk.verifying_key();
        let mpk = decoder_cle_publique_mldsa(&b[33..33 + MLDSA65_PK_LEN])?;
        let sk_enc = ExpandedSigningKeyBytes::<MlDsa65>::try_from(&b[33 + MLDSA65_PK_LEN..])
            .map_err(|_| CryptoError::InvalidEncoding("mldsa sk"))?;
        #[allow(deprecated)] // format étendu conservé pour la compatibilité des fichiers
        let msk = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk_enc);
        if msk.verifying_key() != mpk {
            return Err(CryptoError::InvalidEncoding("mldsa sk/pk incohérentes"));
        }
        Ok(SigKeypair {
            public: SigPublicKey {
                ed25519: epk,
                mldsa: mpk,
            },
            ed25519: esk,
            mldsa: msk,
        })
    }
}

impl SigPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![SIG_ALGO_VERSION];
        v.extend_from_slice(&self.ed25519.to_bytes());
        v.extend_from_slice(self.mldsa.encode().as_slice());
        v
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        verifier_version(b, "SigPublicKey")?;
        if b.len() != 1 + 32 + MLDSA65_PK_LEN {
            return Err(CryptoError::InvalidEncoding("SigPublicKey"));
        }
        let mut e = [0u8; 32];
        e.copy_from_slice(&b[1..33]);
        let ed =
            VerifyingKey::from_bytes(&e).map_err(|_| CryptoError::InvalidEncoding("ed25519 pk"))?;
        let ml = decoder_cle_publique_mldsa(&b[33..])?;
        Ok(SigPublicKey {
            ed25519: ed,
            mldsa: ml,
        })
    }
}

impl HybridSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![SIG_ALGO_VERSION];
        v.extend_from_slice(&self.ed25519.to_bytes());
        v.extend_from_slice(self.mldsa.encode().as_slice());
        v
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        verifier_version(b, "HybridSignature")?;
        if b.len() != TAILLE_SIGNATURE_HYBRIDE {
            return Err(CryptoError::InvalidEncoding("HybridSignature"));
        }
        let mut e = [0u8; 64];
        e.copy_from_slice(&b[1..65]);
        let ml = decoder_signature_mldsa(&b[65..])?;
        Ok(HybridSignature {
            ed25519: Signature::from_bytes(&e),
            mldsa: ml,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let kp = SigKeypair::generate();
        let sig = kp.sign("test/v1", b"message");
        assert!(verify(&kp.public, "test/v1", b"message", &sig));
        assert!(!verify(&kp.public, "test/v1", b"messagf", &sig));
        assert!(!verify(&kp.public, "autre/v1", b"message", &sig));
    }

    #[test]
    fn mauvaise_cle_rejette() {
        let kp1 = SigKeypair::generate();
        let kp2 = SigKeypair::generate();
        let sig = kp1.sign("test/v1", b"message");
        assert!(!verify(&kp2.public, "test/v1", b"message", &sig));
    }

    #[test]
    fn signature_partielle_rejetee() {
        // Une signature dont SEULE la partie Ed25519 est valide doit être rejetée.
        let kp = SigKeypair::generate();
        let sig_a = kp.sign("test/v1", b"message");
        let sig_b = kp.sign("test/v1", b"autre message");
        let hybride_invalide = HybridSignature {
            ed25519: sig_a.ed25519,
            mldsa: sig_b.mldsa,
        };
        assert!(!verify(
            &kp.public,
            "test/v1",
            b"message",
            &hybride_invalide
        ));
    }

    /// Roundtrip de la paire COMPLÈTE : une identité restaurée doit produire des
    /// signatures que l'ancienne clé publique vérifie — c'est ce qui permet à un
    /// nœud de rester LE MÊME pair après redémarrage.
    #[test]
    fn roundtrip_paire_secrete() {
        let kp = SigKeypair::generate();
        let restauree = SigKeypair::from_bytes_secret(&kp.to_bytes_secret()).unwrap();
        assert_eq!(
            restauree.public.to_bytes(),
            kp.public.to_bytes(),
            "identité publique préservée"
        );
        // Une signature de la paire restaurée vérifie sous la clé publique d'origine.
        let sig = restauree.sign("test/v1", b"apres redemarrage");
        assert!(verify(&kp.public, "test/v1", b"apres redemarrage", &sig));
    }

    /// Des octets tronqués ou d'une autre version sont rejetés sans panique.
    #[test]
    fn paire_secrete_malformee_rejetee() {
        let kp = SigKeypair::generate();
        let b = kp.to_bytes_secret();
        assert!(SigKeypair::from_bytes_secret(&b[..b.len() - 1]).is_err());
        assert!(SigKeypair::from_bytes_secret(&[]).is_err());
        let mut mauvaise_version = b.clone();
        mauvaise_version[0] = 0x03; // version FUTURE inconnue
        assert!(SigKeypair::from_bytes_secret(&mauvaise_version).is_err());

        // Un objet ROUND-3 (0x01) est refusé PAR SON NOM (T1.1).
        let mut round3 = b.clone();
        round3[0] = 0x01;
        assert!(matches!(
            SigKeypair::from_bytes_secret(&round3),
            Err(crate::CryptoError::AlgoPerime { version: 0x01, .. })
        ));
        let kp2 = SigKeypair::generate();
        let mut sig_round3 = kp2.sign("test/v1", b"m").to_bytes();
        sig_round3[0] = 0x01;
        assert!(matches!(
            HybridSignature::from_bytes(&sig_round3),
            Err(crate::CryptoError::AlgoPerime { version: 0x01, .. })
        ));
    }

    /// La constante exposée est la taille RÉELLE, pas une note à côté du code.
    ///
    /// C'est elle qui sert à réserver la place d'un quorum dans le budget d'un bloc :
    /// une constante trop basse produirait un bloc indiffusable, et l'état étant
    /// append-only, la panne serait définitive. Le test la confronte à une signature
    /// effectivement produite — ce que la relecture d'une addition ne fait pas.
    #[test]
    fn taille_de_signature_epinglee() {
        let kp = SigKeypair::generate();
        assert_eq!(
            kp.sign("test/v1", b"m").to_bytes().len(),
            TAILLE_SIGNATURE_HYBRIDE,
            "la constante doit valoir la taille d'une signature réelle"
        );
        assert_eq!(
            TAILLE_SIGNATURE_HYBRIDE, 3_374,
            "ed25519 + ML-DSA-65 (FIPS 204)"
        );
    }

    #[test]
    fn serialisation() {
        let kp = SigKeypair::generate();
        let sig = kp.sign("test/v1", b"m");
        let pk2 = SigPublicKey::from_bytes(&kp.public.to_bytes()).unwrap();
        let sig2 = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert!(verify(&pk2, "test/v1", b"m", &sig2));
    }
}
