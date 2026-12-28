//! RFC 9180 HPKE, base mode, single-shot, with DHKEM(P-256, HKDF-SHA256)
//! (kem_id 0x0010) and HKDF-SHA256 (kdf_id 0x0001). The AEAD is an explicit
//! [`Aead`] whose aead_id goes into the key schedule's suite_id, so a sealed
//! value never opens under another suite: AES-256-GCM (0x0002, the default)
//! or ChaCha20-Poly1305 (0x0003).
//!
//! Section numbers below are RFC 9180's. The exporter (§5.3) and the PSK and
//! Auth modes are not implemented: nothing here needs them.

use hkdf::Hkdf;
use mousse_net_core::identity::{PublicKey, SoftwareKey, PUBLIC_KEY_LEN};
use p256::elliptic_curve::point::AffineCoordinates;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Aead, Error};

/// §7.1: Nenc for DHKEM(P-256): an uncompressed SEC1 point.
pub(crate) const N_ENC: usize = PUBLIC_KEY_LEN;
/// §7.1: Nsecret and Nsk for DHKEM(P-256, HKDF-SHA256).
const N_SECRET: usize = 32;
const N_SK: usize = 32;
/// §7.2: Nh for HKDF-SHA256.
const N_H: usize = 32;
/// §7.3: Nk, Nn and Nt, the same for ChaCha20-Poly1305 and AES-256-GCM.
const N_K: usize = 32;
const N_N: usize = 12;
pub(crate) const N_T: usize = 16;

/// §4.1: suite_id = concat("KEM", I2OSP(kem_id, 2)) for the KEM's own
/// LabeledExtract/LabeledExpand calls.
const KEM_SUITE_ID: &[u8] = b"KEM\x00\x10";
/// §4: the version label every labeled KDF call carries.
const HPKE_V1: &[u8] = b"HPKE-v1";
/// §5.1, Table 1: mode_base.
const MODE_BASE: u8 = 0x00;

/// §5.1: suite_id = concat("HPKE", I2OSP(kem_id, 2), I2OSP(kdf_id, 2),
/// I2OSP(aead_id, 2)) for the key schedule.
fn hpke_suite_id(aead: Aead) -> [u8; 10] {
    let mut suite = *b"HPKE\x00\x10\x00\x01\x00\x00";
    suite[8..].copy_from_slice(&aead.id().to_be_bytes());
    suite
}

/// §4: LabeledExtract(salt, label, ikm) =
/// Extract(salt, concat("HPKE-v1", suite_id, label, ikm)).
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; N_H]> {
    let mut labeled = Zeroizing::new(Vec::with_capacity(
        HPKE_V1.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled.extend_from_slice(HPKE_V1);
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    // An empty salt is HMAC with an empty key, as §4 defines Extract("").
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    let mut out = Zeroizing::new([0u8; N_H]);
    out.copy_from_slice(&prk[..]);
    out
}

/// §4: LabeledExpand(prk, label, info, L) =
/// Expand(prk, concat(I2OSP(L, 2), "HPKE-v1", suite_id, label, info), L).
fn labeled_expand(suite_id: &[u8], prk: &[u8; N_H], label: &[u8], info: &[u8], out: &mut [u8]) {
    let length = u16::try_from(out.len())
        .expect("every output here is a few dozen bytes")
        .to_be_bytes();
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a 32-byte PRK is HashLen")
        .expand_multi_info(&[&length, HPKE_V1, suite_id, label, info], out)
        .expect("every output here is well under 255 * HashLen");
}

/// §7.1.3: DeriveKeyPair for P-256, rejection sampling over scalars.
/// `SoftwareKey::from_secret_bytes` rejects exactly `sk == 0` and
/// `sk >= order`, the loop condition of the RFC. The P-256 bitmask is 0xff,
/// so the masking step changes nothing and is left out.
pub(crate) fn derive_key_pair(ikm: &[u8]) -> Result<SoftwareKey, Error> {
    let dkp_prk = labeled_extract(KEM_SUITE_ID, b"", b"dkp_prk", ikm);
    for counter in 0..=u8::MAX {
        let mut candidate = Zeroizing::new([0u8; N_SK]);
        labeled_expand(
            KEM_SUITE_ID,
            &dkp_prk,
            b"candidate",
            &[counter],
            &mut candidate[..],
        );
        if let Ok(key) = SoftwareKey::from_secret_bytes(&candidate) {
            return Ok(key);
        }
    }
    // §7.1.3: DeriveKeyPairError. Probability about 2^-8192.
    Err(Error::Key)
}

/// §4.1 and §7.1: DH(skX, pkY) for P-256 is the x-coordinate of skX * pkY.
///
/// §7.1.4: `PublicKey` is validated on construction (on the curve, not the
/// point at infinity, uncompressed), and the secret is a non-zero scalar, so
/// on this prime-order curve the product is never the identity and needs no
/// separate check.
fn dh(secret: &SoftwareKey, public: &PublicKey) -> Zeroizing<[u8; N_SECRET]> {
    let point = p256::PublicKey::from_sec1_bytes(public.as_bytes()).expect("validated point");
    let secret_bytes = secret.secret_bytes();
    let scalar = p256::NonZeroScalar::from_repr((*secret_bytes).into())
        .into_option()
        .expect("validated secret");
    let product = (point.to_projective() * *scalar).to_affine();
    let mut out = Zeroizing::new([0u8; N_SECRET]);
    out.copy_from_slice(&product.x());
    out
}

/// §4.1: ExtractAndExpand(dh, kem_context).
fn extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Zeroizing<[u8; N_SECRET]> {
    let eae_prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh);
    let mut shared = Zeroizing::new([0u8; N_SECRET]);
    labeled_expand(
        KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        kem_context,
        &mut shared[..],
    );
    shared
}

/// §4.1: kem_context = concat(enc, pkRm), with SerializePublicKey the
/// uncompressed SEC1 point (§7.1.1).
fn kem_context(enc: &[u8; N_ENC], recipient: &PublicKey) -> [u8; 2 * N_ENC] {
    let mut context = [0u8; 2 * N_ENC];
    context[..N_ENC].copy_from_slice(enc);
    context[N_ENC..].copy_from_slice(recipient.as_bytes());
    context
}

/// §4.1: Encap(pkR) with the ephemeral key pair derived from `ikm_e`
/// (§4: GenerateKeyPair may be DeriveKeyPair(random(Nsk))).
fn encap_with_ikm(
    recipient: &PublicKey,
    ikm_e: &[u8],
) -> Result<([u8; N_ENC], Zeroizing<[u8; N_SECRET]>), Error> {
    let ephemeral = derive_key_pair(ikm_e)?;
    let dh = dh(&ephemeral, recipient);
    let enc = *ephemeral.public_key().as_bytes();
    let shared = extract_and_expand(&dh[..], &kem_context(&enc, recipient));
    Ok((enc, shared))
}

/// §4.1: Decap(enc, skR). DeserializePublicKey validates `enc` (§7.1.4).
fn decap(enc: &[u8; N_ENC], recipient: &SoftwareKey) -> Result<Zeroizing<[u8; N_SECRET]>, Error> {
    let ephemeral = PublicKey::from_sec1(enc).map_err(|_| Error::Open)?;
    let dh = dh(recipient, &ephemeral);
    Ok(extract_and_expand(
        &dh[..],
        &kem_context(enc, &recipient.public_key()),
    ))
}

/// The AEAD key and base nonce of a base-mode context.
struct Context {
    key: Zeroizing<[u8; N_K]>,
    base_nonce: [u8; N_N],
}

/// §5.1: KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "").
/// The exporter secret is not derived.
fn key_schedule(aead: Aead, shared: &[u8; N_SECRET], info: &[u8]) -> Context {
    let suite = hpke_suite_id(aead);
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let mut context = [0u8; 1 + 2 * N_H];
    context[0] = MODE_BASE;
    context[1..1 + N_H].copy_from_slice(&psk_id_hash[..]);
    context[1 + N_H..].copy_from_slice(&info_hash[..]);
    let secret = labeled_extract(&suite, shared, b"secret", b"");
    let mut key = Zeroizing::new([0u8; N_K]);
    labeled_expand(&suite, &secret, b"key", &context, &mut key[..]);
    let mut base_nonce = [0u8; N_N];
    labeled_expand(&suite, &secret, b"base_nonce", &context, &mut base_nonce);
    Context { key, base_nonce }
}

/// §6.1: Seal(pkR, info, aad, pt) = concat(enc, ct), single-shot. The one
/// message is sequence number 0, so by §5.2 ComputeNonce(0) is base_nonce.
fn seal_with_ikm(
    aead: Aead,
    recipient: &PublicKey,
    ikm_e: &[u8],
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let (enc, shared) = encap_with_ikm(recipient, ikm_e)?;
    let context = key_schedule(aead, &shared, info);
    let ct = aead.seal(&context.key, context.base_nonce, aad, plain)?;
    let mut out = Vec::with_capacity(N_ENC + ct.len());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// §6.1 single-shot Seal to `recipient`, with a fresh ephemeral key
/// (§4: GenerateKeyPair as DeriveKeyPair(random(Nsk))).
pub(crate) fn seal(
    aead: Aead,
    recipient: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut ikm_e = Zeroizing::new([0u8; N_SK]);
    getrandom::fill(&mut ikm_e[..]).map_err(|_| Error::Random)?;
    seal_with_ikm(aead, recipient, &ikm_e[..], info, aad, plain)
}

/// §6.1 single-shot Open(enc, skR, info, aad, ct), from `concat(enc, ct)`.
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
    let enc: &[u8; N_ENC] = enc.try_into().expect("split at N_ENC");
    let shared = decap(enc, recipient)?;
    let context = key_schedule(aead, &shared, info);
    aead.open(&context.key, context.base_nonce, aad, ct)
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: Aead = Aead::ChaCha20Poly1305;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("test hex")
    }

    // RFC 9180 Appendix A.5.1 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    // ChaCha20Poly1305, base mode), copied from the RFC text, and its first
    // encryption (A.5.1.1, sequence number 0).
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "f1f1a3bc95416871539ecb51c3a8f0cf608afb40fbbe305c0a72819d35c33f1f";
    const PK_EM: &str = "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824fc1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291";
    const SK_EM: &str = "7550253e1147aae48839c1f8af80d2770fb7a4c763afe7d0afa7e0f42a5b3689";
    const IKM_R: &str = "61092f3f56994dd424405899154a9918353e3e008171517ad576b900ddb275e7";
    const PK_RM: &str = "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40bad9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006";
    const SK_RM: &str = "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b";
    const SHARED_SECRET: &str = "806520f82ef0b03c823b7fc524b6b55a088f566b9751b89551c170f4113bd850";
    const KEY: &str = "a8f45490a92a3b04d1dbf6cf2c3939ad8bfc9bfcb97c04bffe116730c9dfe3fc";
    const BASE_NONCE: &str = "726b4390ed2209809f58c693";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const AAD_0: &str = "436f756e742d30";
    const CT_0: &str = "6469c41c5c81d3aa85432531ecf6460ec945bde1eb428cb2fedf7a29f5a685b4ccb0d057f03ea2952a27bb458b";

    #[test]
    fn rfc9180_a51_derive_key_pair() {
        let e = derive_key_pair(&h(IKM_E)).unwrap();
        assert_eq!(e.secret_bytes().to_vec(), h(SK_EM));
        assert_eq!(e.public_key().as_bytes().to_vec(), h(PK_EM));
        let r = derive_key_pair(&h(IKM_R)).unwrap();
        assert_eq!(r.secret_bytes().to_vec(), h(SK_RM));
        assert_eq!(r.public_key().as_bytes().to_vec(), h(PK_RM));
    }

    #[test]
    fn rfc9180_a51_encap_decap_and_key_schedule() {
        let r = derive_key_pair(&h(IKM_R)).unwrap();
        let (enc, shared) = encap_with_ikm(&r.public_key(), &h(IKM_E)).unwrap();
        assert_eq!(enc.to_vec(), h(PK_EM));
        assert_eq!(shared.to_vec(), h(SHARED_SECRET));
        assert_eq!(decap(&enc, &r).unwrap().to_vec(), h(SHARED_SECRET));
        let context = key_schedule(C, &shared, &h(INFO));
        assert_eq!(context.key.to_vec(), h(KEY));
        assert_eq!(context.base_nonce.to_vec(), h(BASE_NONCE));
    }

    /// The default suite, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    /// AES-256-GCM (aead_id 0x0002), base mode: the CFRG HPKE test vector
    /// (draft-irtf-cfrg-hpke `test-vectors.json`, mode 0, kem 16, kdf 1,
    /// aead 2; RFC 9180's appendix has no vector for this exact suite) and
    /// its first encryption.
    #[test]
    fn cfrg_p256_sha256_aes256gcm_base_vector() {
        let aes = Aead::Aes256Gcm;
        let info = h("4f6465206f6e2061204772656369616e2055726e");
        let ikm_e = h("a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c");
        let pk_em = h("04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0");
        let ikm_r = h("a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3");
        let pk_rm = h("04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c");
        let sk_rm = h("317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2");
        let pt = h("4265617574792069732074727574682c20747275746820626561757479");
        let aad = h("436f756e742d30");
        let ct = h("58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f");

        let e = derive_key_pair(&ikm_e).unwrap();
        assert_eq!(
            e.secret_bytes().to_vec(),
            h("90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e")
        );
        assert_eq!(e.public_key().as_bytes().to_vec(), pk_em);
        let r = derive_key_pair(&ikm_r).unwrap();
        assert_eq!(r.secret_bytes().to_vec(), sk_rm);
        assert_eq!(r.public_key().as_bytes().to_vec(), pk_rm);

        let (enc, shared) = encap_with_ikm(&r.public_key(), &ikm_e).unwrap();
        assert_eq!(enc.to_vec(), pk_em);
        assert_eq!(
            shared.to_vec(),
            h("48893fecd82f7c3456af6a42d8f56325d21e08c10fa81299986aaff54cde7b49")
        );
        let context = key_schedule(aes, &shared, &info);
        assert_eq!(
            context.key.to_vec(),
            h("ee16802a936d5f544771131900ee6973d0551de9e852ece2ef34bf0d5f9e1d1d")
        );
        assert_eq!(context.base_nonce.to_vec(), h("9bc50980832a7b4b58c40161"));

        let sealed = seal_with_ikm(aes, &r.public_key(), &ikm_e, &info, &aad, &pt).unwrap();
        let mut expected = pk_em.clone();
        expected.extend_from_slice(&ct);
        assert_eq!(sealed, expected);
        assert_eq!(open(aes, &r, &info, &aad, &sealed).unwrap().to_vec(), pt);
    }

    #[test]
    fn rfc9180_a51_single_shot_seal_and_open() {
        let r = derive_key_pair(&h(IKM_R)).unwrap();
        let sealed =
            seal_with_ikm(C, &r.public_key(), &h(IKM_E), &h(INFO), &h(AAD_0), &h(PT)).unwrap();
        let mut expected = h(PK_EM);
        expected.extend_from_slice(&h(CT_0));
        assert_eq!(sealed, expected);
        assert_eq!(
            open(C, &r, &h(INFO), &h(AAD_0), &sealed).unwrap().to_vec(),
            h(PT)
        );
    }

    #[test]
    fn open_rejects_wrong_info_aad_key_or_bytes() {
        let r = derive_key_pair(&h(IKM_R)).unwrap();
        let other = derive_key_pair(&h(IKM_E)).unwrap();
        let sealed = seal(C, &r.public_key(), b"info", b"aad", b"secret").unwrap();
        assert_eq!(
            open(C, &r, b"info", b"aad", &sealed).unwrap().to_vec(),
            b"secret"
        );
        assert!(matches!(
            open(C, &r, b"other", b"aad", &sealed),
            Err(Error::Open)
        ));
        assert!(matches!(
            open(C, &r, b"info", b"other", &sealed),
            Err(Error::Open)
        ));
        assert!(matches!(
            open(C, &other, b"info", b"aad", &sealed),
            Err(Error::Open)
        ));
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(matches!(
            open(C, &r, b"info", b"aad", &flipped),
            Err(Error::Open)
        ));
        assert!(matches!(
            open(C, &r, b"info", b"aad", &sealed[..N_ENC + N_T - 1]),
            Err(Error::Open)
        ));
    }

    #[test]
    fn suite_id_carries_the_aead() {
        assert_eq!(&hpke_suite_id(C), b"HPKE\x00\x10\x00\x01\x00\x03");
        assert_eq!(
            &hpke_suite_id(Aead::Aes256Gcm),
            b"HPKE\x00\x10\x00\x01\x00\x02"
        );
    }

    #[test]
    fn the_key_schedule_depends_on_the_suite() {
        let shared = [5u8; N_SECRET];
        let chacha = key_schedule(C, &shared, b"info");
        let aes = key_schedule(Aead::Aes256Gcm, &shared, b"info");
        assert_ne!(chacha.key.to_vec(), aes.key.to_vec());
        assert_ne!(chacha.base_nonce, aes.base_nonce);
    }

    #[test]
    fn each_suite_opens_only_its_own_seal() {
        let r = derive_key_pair(&h(IKM_R)).unwrap();
        let aes = Aead::Aes256Gcm;
        for (this, other) in [(aes, C), (C, aes)] {
            let sealed = seal(this, &r.public_key(), b"info", b"aad", b"secret").unwrap();
            assert_eq!(
                open(this, &r, b"info", b"aad", &sealed).unwrap().to_vec(),
                b"secret"
            );
            assert!(matches!(
                open(other, &r, b"info", b"aad", &sealed),
                Err(Error::Open)
            ));
        }
    }
}
