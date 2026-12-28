//! RFC 9180 HPKE, base mode, single-shot, through the maintained `hpke`
//! crate (rust-hpke): DHKEM(P-256, HKDF-SHA256) (kem_id 0x0010),
//! HKDF-SHA256 (kdf_id 0x0001), and the explicit [`Aead`]: AES-256-GCM
//! (0x0002, the default) or ChaCha20-Poly1305 (0x0003). The aead_id is part
//! of the crate's key schedule `suite_id`, so a sealed value never opens
//! under another suite.
//!
//! The wire form is unchanged: `enc || ct`, `enc` the 65-byte uncompressed
//! ephemeral point, `ct` the ciphertext with its 16-byte tag.

use hpke::aead::{AesGcm256, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use mousse_net_core::identity::{PublicKey, SoftwareKey, PUBLIC_KEY_LEN};
use std::convert::Infallible;
use zeroize::Zeroizing;

use crate::{Aead, Error};

type Kem = DhP256HkdfSha256;

/// RFC 9180 §7.1: Nenc for DHKEM(P-256), an uncompressed SEC1 point.
pub(crate) const N_ENC: usize = PUBLIC_KEY_LEN;
/// RFC 9180 §7.3: Nt, the same for AES-256-GCM and ChaCha20-Poly1305.
pub(crate) const N_T: usize = 16;
/// RFC 9180 §7.1: Nsk, the bytes of keying material for one ephemeral key.
const N_SK: usize = 32;

/// The ephemeral keying material, drawn up front: the crate derives the
/// ephemeral key pair from exactly `N_SK` random bytes (RFC 9180 §4:
/// GenerateKeyPair as DeriveKeyPair(random(Nsk))). It hands out these
/// bytes once and then zeros.
struct Ikm {
    bytes: Zeroizing<[u8; N_SK]>,
    used: usize,
}

impl TryRng for Ikm {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst {
            *byte = self.bytes.get(self.used).copied().unwrap_or(0);
            self.used += 1;
        }
        Ok(())
    }
}
impl TryCryptoRng for Ikm {}

fn seal_with<A: hpke::aead::Aead>(
    recipient: &PublicKey,
    ikm_e: &[u8; N_SK],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let pk =
        <Kem as hpke::Kem>::PublicKey::from_bytes(recipient.as_bytes()).map_err(|_| Error::Key)?;
    let mut rng = Ikm {
        bytes: Zeroizing::new(*ikm_e),
        used: 0,
    };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<A, HkdfSha256, Kem>(
        &OpModeS::Base,
        &pk,
        info,
        plain,
        aad,
        &mut rng,
    )
    .map_err(|_| Error::Open)?;
    // Exactly the one ephemeral key was drawn.
    if rng.used != N_SK {
        return Err(Error::Random);
    }
    let mut out = Vec::with_capacity(N_ENC + ct.len());
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

fn seal_with_ikm(
    aead: Aead,
    recipient: &PublicKey,
    ikm_e: &[u8; N_SK],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    match aead {
        Aead::Aes256Gcm => seal_with::<AesGcm256>(recipient, ikm_e, info, aad, plain),
        Aead::ChaCha20Poly1305 => seal_with::<ChaCha20Poly1305>(recipient, ikm_e, info, aad, plain),
    }
}

/// RFC 9180 §6.1 single-shot Seal to `recipient` with a fresh ephemeral key.
pub(crate) fn seal(
    aead: Aead,
    recipient: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut ikm_e = Zeroizing::new([0u8; N_SK]);
    getrandom::fill(&mut ikm_e[..]).map_err(|_| Error::Random)?;
    seal_with_ikm(aead, recipient, &ikm_e, info, aad, plain)
}

fn open_with<A: hpke::aead::Aead>(
    recipient: &SoftwareKey,
    info: &[u8],
    aad: &[u8],
    enc: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let secret = recipient.secret_bytes();
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&secret[..]).map_err(|_| Error::Key)?;
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Open)?;
    hpke::single_shot_open::<A, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, info, ct, aad)
        .map(Zeroizing::new)
        .map_err(|_| Error::Open)
}

/// RFC 9180 §6.1 single-shot Open, from `concat(enc, ct)`.
pub(crate) fn open(
    aead: Aead,
    recipient: &SoftwareKey,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < N_ENC + N_T {
        return Err(Error::Open);
    }
    let (enc, ct) = sealed.split_at(N_ENC);
    match aead {
        Aead::Aes256Gcm => open_with::<AesGcm256>(recipient, info, aad, enc, ct),
        Aead::ChaCha20Poly1305 => open_with::<ChaCha20Poly1305>(recipient, info, aad, enc, ct),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::Kem as _;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("test hex")
    }

    fn ikm(s: &str) -> [u8; N_SK] {
        h(s).try_into().expect("32 bytes")
    }

    /// The recipient of a vector: derived from `ikmR` by the crate, checked
    /// against the vector's `skRm` and `pkRm`.
    fn recipient(ikm_r: &str, sk_rm: &str, pk_rm: &str) -> SoftwareKey {
        let (sk, pk) = Kem::derive_keypair(&h(ikm_r));
        assert_eq!(sk.to_bytes().to_vec(), h(sk_rm));
        assert_eq!(pk.to_bytes().to_vec(), h(pk_rm));
        SoftwareKey::from_secret_bytes(&h(sk_rm).try_into().unwrap()).unwrap()
    }

    struct Vector {
        aead: Aead,
        ikm_e: &'static str,
        pk_em: &'static str,
        ikm_r: &'static str,
        sk_rm: &'static str,
        pk_rm: &'static str,
        ct: &'static str,
    }

    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const AAD_0: &str = "436f756e742d30";

    /// Seal reproduces `enc || ct` of the first encryption exactly, and
    /// opens it again.
    fn check(v: &Vector) {
        let r = recipient(v.ikm_r, v.sk_rm, v.pk_rm);
        let sealed = seal_with_ikm(
            v.aead,
            &r.public_key(),
            &ikm(v.ikm_e),
            &h(INFO),
            &h(AAD_0),
            &h(PT),
        )
        .unwrap();
        let mut expected = h(v.pk_em);
        expected.extend_from_slice(&h(v.ct));
        assert_eq!(sealed, expected);
        assert_eq!(
            open(v.aead, &r, &h(INFO), &h(AAD_0), &sealed)
                .unwrap()
                .to_vec(),
            h(PT)
        );
    }

    /// RFC 9180 A.5.1: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    /// ChaCha20Poly1305, base mode, sequence number 0.
    #[test]
    fn rfc9180_a51_chacha20poly1305_base_vector() {
        check(&Vector {
            aead: Aead::ChaCha20Poly1305,
            ikm_e: "f1f1a3bc95416871539ecb51c3a8f0cf608afb40fbbe305c0a72819d35c33f1f",
            pk_em: "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824fc1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291",
            ikm_r: "61092f3f56994dd424405899154a9918353e3e008171517ad576b900ddb275e7",
            sk_rm: "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b",
            pk_rm: "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40bad9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006",
            ct: "6469c41c5c81d3aa85432531ecf6460ec945bde1eb428cb2fedf7a29f5a685b4ccb0d057f03ea2952a27bb458b",
        });
    }

    /// The default suite, AES-256-GCM (aead_id 0x0002): the CFRG HPKE test
    /// vector (draft-irtf-cfrg-hpke `test-vectors.json`, mode 0, kem 16,
    /// kdf 1, aead 2; RFC 9180's appendix has none for this exact suite).
    #[test]
    fn cfrg_p256_sha256_aes256gcm_base_vector() {
        check(&Vector {
            aead: Aead::Aes256Gcm,
            ikm_e: "a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c",
            pk_em: "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
            ikm_r: "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3",
            sk_rm: "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
            pk_rm: "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c",
            ct: "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
        });
    }

    fn device(seed: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap()
    }

    #[test]
    fn open_rejects_wrong_info_aad_key_or_bytes() {
        let (r, other) = (device(2), device(3));
        for aead in [Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
            let sealed = seal(aead, &r.public_key(), b"info", b"aad", b"secret").unwrap();
            assert_eq!(
                open(aead, &r, b"info", b"aad", &sealed).unwrap().to_vec(),
                b"secret"
            );
            assert!(matches!(
                open(aead, &r, b"other", b"aad", &sealed),
                Err(Error::Open)
            ));
            assert!(matches!(
                open(aead, &r, b"info", b"other", &sealed),
                Err(Error::Open)
            ));
            assert!(matches!(
                open(aead, &other, b"info", b"aad", &sealed),
                Err(Error::Open)
            ));
            let mut flipped = sealed.clone();
            *flipped.last_mut().unwrap() ^= 1;
            assert!(matches!(
                open(aead, &r, b"info", b"aad", &flipped),
                Err(Error::Open)
            ));
            assert!(matches!(
                open(aead, &r, b"info", b"aad", &sealed[..N_ENC + N_T - 1]),
                Err(Error::Open)
            ));
        }
    }

    /// The aead_id is in the key schedule: a value sealed under one suite
    /// never opens under the other.
    #[test]
    fn each_suite_opens_only_its_own_seal() {
        let r = device(2);
        let (aes, chacha) = (Aead::Aes256Gcm, Aead::ChaCha20Poly1305);
        for (this, other) in [(aes, chacha), (chacha, aes)] {
            let sealed = seal(this, &r.public_key(), b"info", b"aad", b"secret").unwrap();
            assert!(open(this, &r, b"info", b"aad", &sealed).is_ok());
            assert!(matches!(
                open(other, &r, b"info", b"aad", &sealed),
                Err(Error::Open)
            ));
        }
    }

    #[test]
    fn two_seals_differ_in_their_ephemeral_key() {
        let r = device(2);
        let a = seal(Aead::DEFAULT, &r.public_key(), b"i", b"a", b"p").unwrap();
        let b = seal(Aead::DEFAULT, &r.public_key(), b"i", b"a", b"p").unwrap();
        assert_ne!(a[..N_ENC], b[..N_ENC]);
    }
}
