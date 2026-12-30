//! What a verifier refuses on top of the evidence checks: signature algorithms
//! ([`AlgPolicy`]) and distrusted pinned roots.
//!
//! [`TrustPolicy::default`] refuses only [`BUILTIN_DENY`](crate::sigalg::BUILTIN_DENY)
//! (empty today) and distrusts no root, and the plain verify functions apply
//! it, so they behave as before. To refuse more, pass a policy:
//! [`keyattest::verify_key_attestation_report_with_policy`](crate::keyattest)
//! for an Android chain, and [`TrustPolicy::check_app_attest`] for App Attest,
//! whose root and algorithms are fixed and so do not depend on the evidence.

use std::collections::BTreeSet;

use crate::error::{AttestError, Result};
use crate::sigalg::{AlgPolicy, SigAlg};

/// SHA-256 of Google's RSA-4096 hardware-attestation root (DER). Defined here
/// so a policy can name it without the `keyattest` feature;
/// `keyattest::ROOT_RSA_SHA256` is this constant.
pub const GOOGLE_RSA_ROOT_SHA256: [u8; 32] = [
    0xce, 0xdb, 0x1c, 0xb6, 0xdc, 0x89, 0x6a, 0xe5, 0xec, 0x79, 0x73, 0x48, 0xbc, 0xe9, 0x28, 0x67,
    0x53, 0xc2, 0xb3, 0x8e, 0xe7, 0x1c, 0xe0, 0xfb, 0xe3, 0x4a, 0x9a, 0x12, 0x48, 0x80, 0x0d, 0xfc,
];

/// SHA-256 of Google's EC P-384 `Key Attestation CA1` root (DER);
/// `keyattest::ROOT_EC_SHA256` is this constant.
pub const GOOGLE_EC_ROOT_SHA256: [u8; 32] = [
    0x6d, 0x9d, 0xb4, 0xce, 0x6c, 0x5c, 0x0b, 0x29, 0x31, 0x66, 0xd0, 0x89, 0x86, 0xe0, 0x57, 0x74,
    0xa8, 0x77, 0x6c, 0xeb, 0x52, 0x5d, 0x9e, 0x43, 0x29, 0x52, 0x0d, 0xe1, 0x2b, 0xa4, 0xbc, 0xc0,
];

/// Every root this crate pins, by name and SHA-256 fingerprint of its DER. A
/// root can be distrusted only if it is one of these.
pub const PINNED_ROOTS: &[(&str, [u8; 32])] = &[
    ("apple-app-attest", crate::root::ROOT_SHA256),
    ("google-rsa", GOOGLE_RSA_ROOT_SHA256),
    ("google-ec", GOOGLE_EC_ROOT_SHA256),
];

/// The algorithms and roots a verifier refuses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicy {
    /// Which signature algorithms are accepted.
    pub algorithms: AlgPolicy,
    distrusted_roots: BTreeSet<[u8; 32]>,
}

impl TrustPolicy {
    /// Distrust the pinned root with this SHA-256 fingerprint (64 hex digits,
    /// either case) or name (`apple-app-attest`, `google-rsa`, `google-ec`). A
    /// fingerprint that is not a pinned root is an error: distrusting a root
    /// this crate does not trust would silently do nothing.
    pub fn distrust_root(&mut self, root: &str) -> std::result::Result<(), String> {
        let root = root.trim();
        let fp = match PINNED_ROOTS.iter().find(|(name, _)| *name == root) {
            Some((_, fp)) => *fp,
            None => parse_fingerprint(root)?,
        };
        if !PINNED_ROOTS.iter().any(|(_, p)| *p == fp) {
            let names: Vec<&str> = PINNED_ROOTS.iter().map(|(n, _)| *n).collect();
            return Err(format!(
                "{root:?} is not a pinned root (pinned: {})",
                names.join(", ")
            ));
        }
        self.distrusted_roots.insert(fp);
        Ok(())
    }

    /// The distrusted roots' fingerprints.
    pub fn distrusted_roots(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.distrusted_roots.iter()
    }

    /// Whether this policy refuses nothing.
    pub fn is_default(&self) -> bool {
        self.algorithms.is_default() && self.distrusted_roots.is_empty()
    }

    /// `Err(RootDistrusted)` when the root with this fingerprint is distrusted.
    pub fn check_root(&self, fingerprint: &[u8; 32]) -> Result<()> {
        if self.distrusted_roots.contains(fingerprint) {
            Err(AttestError::RootDistrusted)
        } else {
            Ok(())
        }
    }

    /// `Err(AlgorithmRefused)` naming the first algorithm in `used` this policy
    /// refuses.
    pub fn check_algorithms(&self, used: &[SigAlg]) -> Result<()> {
        match self.algorithms.first_refused(used) {
            Some(alg) => Err(AttestError::AlgorithmRefused(alg)),
            None => Ok(()),
        }
    }

    /// Whether App Attest evidence can pass this policy at all: Apple's root
    /// must not be distrusted and every algorithm App Attest verification
    /// checks ([`APP_ATTEST_ALGORITHMS`](crate::appattest::APP_ATTEST_ALGORITHMS))
    /// must be accepted. App Attest has one root and a fixed set of
    /// algorithms, so the answer does not depend on the evidence; call it
    /// with the attestation and assertion checks.
    pub fn check_app_attest(&self) -> Result<()> {
        self.check_root(&crate::root::ROOT_SHA256)?;
        self.check_algorithms(crate::appattest::APP_ATTEST_ALGORITHMS)
    }
}

fn parse_fingerprint(s: &str) -> std::result::Result<[u8; 32], String> {
    let s = s.strip_prefix("sha256:").unwrap_or(s);
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{s:?} is neither a pinned root's name nor a SHA-256 fingerprint (64 hex digits)"
        ));
    }
    let mut fp = [0u8; 32];
    for (i, byte) in fp.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("checked hex");
    }
    Ok(fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(fp: &[u8; 32]) -> String {
        fp.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn the_default_refuses_nothing() {
        let p = TrustPolicy::default();
        assert!(p.is_default());
        assert_eq!(p.check_app_attest(), Ok(()));
        for (_, fp) in PINNED_ROOTS {
            assert_eq!(p.check_root(fp), Ok(()));
        }
        let classic: Vec<SigAlg> = SigAlg::ALL
            .iter()
            .copied()
            .filter(|a| !SigAlg::OPT_IN.contains(a))
            .collect();
        assert_eq!(p.check_algorithms(&classic), Ok(()));
        assert_eq!(
            p.check_algorithms(&[SigAlg::MlDsa44]),
            Err(AttestError::AlgorithmRefused(SigAlg::MlDsa44))
        );
    }

    #[test]
    fn a_root_is_distrusted_by_name_or_fingerprint() {
        let mut p = TrustPolicy::default();
        p.distrust_root("google-ec").unwrap();
        assert_eq!(
            p.check_root(&GOOGLE_EC_ROOT_SHA256),
            Err(AttestError::RootDistrusted)
        );
        assert_eq!(p.check_root(&GOOGLE_RSA_ROOT_SHA256), Ok(()));
        assert_eq!(
            p.check_app_attest(),
            Ok(()),
            "Apple's root is still trusted"
        );
        assert!(!p.is_default());

        let mut p = TrustPolicy::default();
        p.distrust_root(&hex(&crate::root::ROOT_SHA256).to_uppercase())
            .unwrap();
        assert_eq!(p.check_app_attest(), Err(AttestError::RootDistrusted));
        let mut q = TrustPolicy::default();
        q.distrust_root(&format!("sha256:{}", hex(&GOOGLE_RSA_ROOT_SHA256)))
            .unwrap();
        assert_eq!(
            q.check_root(&GOOGLE_RSA_ROOT_SHA256),
            Err(AttestError::RootDistrusted)
        );
    }

    #[test]
    fn only_a_pinned_root_can_be_distrusted() {
        let mut p = TrustPolicy::default();
        assert!(
            p.distrust_root(&"00".repeat(32)).is_err(),
            "not a pinned root"
        );
        assert!(p.distrust_root("google").is_err());
        assert!(p.distrust_root(&"0g".repeat(32)).is_err());
        assert!(p.distrust_root("").is_err());
        assert!(p.is_default(), "a refused entry changes nothing");
    }

    #[test]
    fn app_attest_needs_all_its_algorithms() {
        let mut p = TrustPolicy::default();
        p.algorithms.deny(SigAlg::RsaPkcs1v15Sha256);
        assert_eq!(p.check_app_attest(), Ok(()));
        p.algorithms.deny(SigAlg::EcdsaP384Sha256);
        assert_eq!(
            p.check_app_attest(),
            Err(AttestError::AlgorithmRefused(SigAlg::EcdsaP384Sha256))
        );
    }
}
