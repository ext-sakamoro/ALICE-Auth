//! Strict point validation of the Schnorr proofs: the public key and the commitment must be canonical
//! encodings of points of the prime-order subgroup other than the identity, and `verify_proof` and
//! `verify_batch` give the same answer.
//!
//! The points are built with curve25519-dalek (its `EIGHT_TORSION` table), the challenge is computed here from
//! the documented formula, so nothing below asks the crate under test what to expect.
#![cfg(feature = "nizk")]

use alice_auth::nizk::{verify_batch, verify_proof, SchnorrProof};
use alice_auth::AliceId;
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use std::io::Write;

/// The answer of `verify_proof` and of `verify_batch` on the proof twice
fn answers(id: &AliceId, msg: &[u8], proof: &SchnorrProof) -> (bool, bool) {
    (
        verify_proof(id, msg, proof),
        verify_batch(&[(id, msg, proof), (id, msg, proof)]),
    )
}

/// e = BLAKE3(R || P || message), 64 bytes, reduced
fn challenge(r: &[u8; 32], p: &[u8; 32], msg: &[u8]) -> Scalar {
    let input = [&r[..], &p[..], msg].concat();
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&alice_crypto::derive_key(
        "alice-schnorr-challenge-lo",
        &input,
    ));
    wide[32..].copy_from_slice(&alice_crypto::derive_key(
        "alice-schnorr-challenge-hi",
        &input,
    ));
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Encodings at the edges of the field and of the sign bit: y = 0, 1, 2, p - 1, p, p + 1, 2^255 - 1, with
/// and without the sign bit where it matters
fn edges() -> [[u8; 32]; 10] {
    let small = |y: u8, sign: u8| {
        let mut b = [0u8; 32];
        b[0] = y;
        b[31] |= sign;
        b
    };
    let near_p = |low: u8, high: u8| {
        let mut b = [0xff; 32];
        b[0] = low;
        b[31] = high;
        b
    };
    [
        small(1, 0),
        small(1, 0x80),
        near_p(0xec, 0x7f),
        near_p(0xec, 0xff),
        small(0, 0),
        near_p(0xed, 0x7f),
        near_p(0xee, 0x7f),
        near_p(0xee, 0xff),
        [0xff; 32],
        small(2, 0),
    ]
}

#[test]
fn no_edge_encoding_is_accepted_and_the_two_verifications_agree() {
    let (mut pairs, mut accepted, mut disagree) = (0, 0, 0);
    for p in edges() {
        for r in edges() {
            let proof = SchnorrProof {
                commitment: r,
                response: [0; 32],
            };
            let (single, batch) = answers(&AliceId::new(p), b"m", &proof);
            pairs += 1;
            accepted += usize::from(single || batch);
            disagree += usize::from(single != batch);
        }
    }
    assert_eq!((pairs, accepted, disagree), (100, 0, 0));
}

/// Proofs made per row
const PROOFS: u64 = 2000;

/// (accepted by `verify_proof`, accepted by `verify_batch`, disagreements) over [`PROOFS`] proofs made with the
/// secret, the key and / or the commitment shifted by a point of small order. The number of proofs compared is
/// asserted, and written to the standard error itself (which the test harness does not capture)
fn shifted(shift_key: bool, shift_commitment: bool) -> (usize, usize, usize) {
    let (mut one, mut many, mut disagree, mut compared) = (0, 0, 0, 0u64);
    for i in 0..PROOFS {
        let x = Scalar::from(1_000 + i % 7);
        let r = Scalar::from(5_000_000 + i);
        let shift = EIGHT_TORSION[1 + usize::try_from(i % 7).unwrap()];
        let mut key = EdwardsPoint::mul_base(&x);
        let mut commitment = EdwardsPoint::mul_base(&r);
        if shift_key {
            key += shift;
        }
        if shift_commitment {
            commitment += shift;
        }
        let (key, commitment) = (key.compress().0, commitment.compress().0);
        let proof = SchnorrProof {
            commitment,
            response: (r + challenge(&commitment, &key, b"m") * x).to_bytes(),
        };
        let (single, batch) = answers(&AliceId::new(key), b"m", &proof);
        one += usize::from(single);
        many += usize::from(batch);
        disagree += usize::from(single != batch);
        compared += 1;
    }
    assert_eq!(compared, 2000);
    let line = format!(
        "nizk_strict_points: {compared} proofs compared (key {shift_key}, commitment {shift_commitment})\n"
    );
    std::io::stderr().write_all(line.as_bytes()).unwrap();
    (one, many, disagree)
}

#[test]
fn proofs_over_prime_order_points_are_accepted() {
    assert_eq!(shifted(false, false), (2000, 2000, 0));
}

#[test]
fn proofs_over_shifted_points_are_refused_by_both_verifications() {
    assert_eq!(shifted(true, false), (0, 0, 0), "key");
    assert_eq!(shifted(false, true), (0, 0, 0), "commitment");
    assert_eq!(shifted(true, true), (0, 0, 0), "both");
}

/// A commitment that decodes to the identity (the nonce 0), in each of its encodings, under an honest key and
/// with the response that closes the equation
#[test]
fn a_commitment_to_the_identity_is_refused_by_both_verifications() {
    let x = Scalar::from(1_234_567u64);
    let key = EdwardsPoint::mul_base(&x).compress().0;
    let mut compared = 0;
    for i in [0, 1, 6, 7] {
        let commitment = edges()[i];
        let proof = SchnorrProof {
            commitment,
            response: (challenge(&commitment, &key, b"m") * x).to_bytes(),
        };
        assert_eq!(
            answers(&AliceId::new(key), b"m", &proof),
            (false, false),
            "edge {i}"
        );
        compared += 1;
    }
    assert_eq!(compared, 4);
}
