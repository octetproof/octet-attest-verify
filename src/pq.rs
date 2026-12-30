//! Post-quantum signature verification (feature `pq`): ML-DSA (FIPS 204) and
//! SLH-DSA (FIPS 205), pure, with a context string.
//!
//! Dormant. Nothing in this crate calls it yet, and its algorithms are
//! [`SigAlg::OPT_IN`]: [`verify`] refuses them unless the policy's accept list
//! names them, so a verifier can ship these before anything signs with them
//! and turn each on deliberately. Keys and signatures are the raw FIPS
//! encodings (`pkEncode` / `sigEncode`); the context is at most 255 bytes.
//! Tested against NIST's ACVP sigVer vectors.

use crate::error::{AttestError, Result};
use crate::sigalg::{AlgPolicy, SigAlg};

/// Verify `signature` over `message` and `context` under `public_key` with
/// `alg`, if `policy` allows `alg`.
///
/// `AlgorithmRefused` when the policy refuses it (every policy refuses these
/// algorithms unless it names them), `UnsupportedAlgorithm` when `alg` is not a
/// post-quantum algorithm, and `SignatureInvalid` when the key or signature is
/// not a valid encoding, the context is over 255 bytes, or the signature does
/// not verify.
pub fn verify(
    policy: &AlgPolicy,
    alg: SigAlg,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<()> {
    if !SigAlg::OPT_IN.contains(&alg) {
        return Err(AttestError::UnsupportedAlgorithm(alg));
    }
    if !policy.allows(alg) {
        return Err(AttestError::AlgorithmRefused(alg));
    }
    let ok = match alg {
        SigAlg::MlDsa44 => {
            ml_dsa_verify::<ml_dsa::MlDsa44>(public_key, message, context, signature)
        }
        SigAlg::MlDsa65 => {
            ml_dsa_verify::<ml_dsa::MlDsa65>(public_key, message, context, signature)
        }
        SigAlg::MlDsa87 => {
            ml_dsa_verify::<ml_dsa::MlDsa87>(public_key, message, context, signature)
        }
        SigAlg::SlhDsaSha2_128s => {
            slh_dsa_verify::<slh_dsa::Sha2_128s>(public_key, message, context, signature)
        }
        SigAlg::SlhDsaShake128s => {
            slh_dsa_verify::<slh_dsa::Shake128s>(public_key, message, context, signature)
        }
        _ => return Err(AttestError::UnsupportedAlgorithm(alg)),
    };
    if ok {
        Ok(())
    } else {
        Err(AttestError::SignatureInvalid(alg))
    }
}

fn ml_dsa_verify<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = ml_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&pk).verify_with_context(msg, ctx, &sig)
}

fn slh_dsa_verify<P: slh_dsa::ParameterSet>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    pk.try_verify_with_context(msg, ctx, &sig).is_ok()
}
