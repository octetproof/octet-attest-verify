//! Unified verification config (feature `config`).
//!
//! A single TOML file is the one place a developer sets everything needed to
//! verify proofs from *their* app — so neither this crate nor `octet-verify`
//! hardcodes any identity or Google-project detail. The library itself stays
//! parameter-based; this module just loads the file into those parameters.
//!
//! ```toml
//! # octet-attest-verify.toml
//! [app_attest]
//! team_id     = "ABCDE12345"
//! bundle_id   = "com.example.app"
//! environment = "production"        # "development" | "production" | "any"
//!
//! [play_integrity]                  # optional; only for the Android path
//! cloud_project_number = 123456789012
//! # One or more accepted package names — the decoded token's requestPackageName
//! # must be one of these (e.g. a public + an internal build variant).
//! package_names        = ["com.example.app", "com.example.app.internal"]
//! # Path to the service-account JSON used to decode tokens. NEVER commit this
//! # file — keep it local and reference it by path.
//! service_account_json = "/secrets/play-integrity-sa.json"
//!
//! [algorithms]                      # optional; the default accepts everything
//! # accept = ["ecdsa-p256-sha256", "ecdsa-p384-sha384"]   # only these
//! deny     = ["rsa-pkcs1v15-sha384"]                     # never these
//!
//! [roots]                           # optional; every pinned root is trusted
//! distrust = ["google-rsa"]         # a name, or the root's SHA-256 (hex)
//! ```

use serde::Deserialize;
use std::path::Path;

/// Top-level config, loaded from one TOML file.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// iOS Apple App Attest expectations. Optional so an Android-only
    /// integrator can omit it.
    pub app_attest: Option<AppAttestConfig>,
    /// Android Play Integrity settings. Optional so an iOS-only integrator can
    /// omit it.
    pub play_integrity: Option<PlayIntegrityConfig>,
    /// Accepted signature algorithms. Optional; read it with
    /// [`Config::alg_policy`].
    pub algorithms: Option<AlgorithmsConfig>,
    /// Distrusted pinned roots. Optional; read it, with `[algorithms]`, through
    /// [`Config::trust_policy`].
    pub roots: Option<RootsConfig>,
}

/// The `[roots]` section. Unknown keys, and an entry that is not a pinned
/// root, are errors when the file is loaded.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootsConfig {
    /// Distrust these pinned roots: a name from
    /// [`PINNED_ROOTS`](crate::trust::PINNED_ROOTS) or a SHA-256 fingerprint
    /// of the root's DER (64 hex digits).
    #[serde(default)]
    pub distrust: Vec<String>,
}

/// The `[algorithms]` section: names from [`crate::sigalg::SigAlg::name`].
/// Unknown keys and unknown names are errors when the file is loaded.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlgorithmsConfig {
    /// Accept only these. Unset accepts every algorithm not denied; an empty
    /// list is an error.
    pub accept: Option<Vec<String>>,
    /// Never accept these.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// Expected iOS app identity + environment.
#[derive(Debug, Clone, Deserialize)]
pub struct AppAttestConfig {
    /// Apple Developer Team ID, e.g. `"ABCDE12345"`.
    pub team_id: String,
    /// App bundle identifier, e.g. `"com.example.app"`.
    pub bundle_id: String,
    /// Which App Attest environment to accept. Defaults to `Any`.
    #[serde(default)]
    pub environment: Environment,
}

/// Which App Attest environment a verifier accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Accept only attestations from the development environment.
    Development,
    /// Accept only attestations from the production environment.
    Production,
    /// Accept either. Default — most permissive, useful while integrating.
    #[default]
    Any,
}

impl From<Environment> for crate::appattest::AcceptEnvironment {
    fn from(e: Environment) -> Self {
        match e {
            Environment::Development => crate::appattest::AcceptEnvironment::Development,
            Environment::Production => crate::appattest::AcceptEnvironment::Production,
            Environment::Any => crate::appattest::AcceptEnvironment::Any,
        }
    }
}

/// Google Play Integrity decode settings (used by the `playintegrity` layer).
#[derive(Debug, Clone, Deserialize)]
pub struct PlayIntegrityConfig {
    /// The Cloud project number the app's Play Integrity is linked to.
    pub cloud_project_number: u64,
    /// The app package name(s) the token is accepted for — the decoded token's
    /// `requestPackageName` must be one of these. A set so a public build and an
    /// internal/variant build (e.g. `…` and `….internal`) can share one config.
    pub package_names: Vec<String>,
    /// Path to the service-account JSON used to decode tokens. Referenced by
    /// path only — the file is never read into config and never committed.
    pub service_account_json: Option<String>,
}

impl Config {
    /// Load and parse the config from a TOML file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path.as_ref())
            .map_err(|e| ConfigError::Io(e.to_string()))?;
        Self::from_toml_str(&text)
    }

    /// Parse the config from a TOML string.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.trust_policy()?;
        Ok(cfg)
    }

    /// The [`TrustPolicy`](crate::trust::TrustPolicy) from `[algorithms]` and
    /// `[roots]`; the default (only the built-in refusals) when neither is set.
    pub fn trust_policy(&self) -> Result<crate::trust::TrustPolicy, ConfigError> {
        let mut policy = crate::trust::TrustPolicy::default();
        policy.algorithms = self.alg_policy()?;
        for root in self.roots.iter().flat_map(|r| &r.distrust) {
            policy
                .distrust_root(root)
                .map_err(|e| ConfigError::Parse(format!("[roots] distrust: {e}")))?;
        }
        Ok(policy)
    }

    /// The [`AlgPolicy`](crate::sigalg::AlgPolicy) from the `[algorithms]`
    /// section; the default (everything accepted) when there is none.
    pub fn alg_policy(&self) -> Result<crate::sigalg::AlgPolicy, ConfigError> {
        match &self.algorithms {
            None => Ok(crate::sigalg::AlgPolicy::default()),
            Some(a) => crate::sigalg::AlgPolicy::from_names(a.accept.as_deref(), &a.deny)
                .map_err(|e| ConfigError::Parse(format!("[algorithms]: {e}"))),
        }
    }

    /// The expected [`AppId`](crate::appattest::AppId) hash from the
    /// `[app_attest]` section, if configured.
    pub fn expected_app_id(&self) -> Option<crate::appattest::AppId> {
        self.app_attest
            .as_ref()
            .map(|a| crate::appattest::AppId::from_team_and_bundle(&a.team_id, &a.bundle_id))
    }
}

/// Config load/parse failures.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading config file: {0}")]
    Io(String),
    #[error("parsing config TOML: {0}")]
    Parse(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg = Config::from_toml_str(
            r#"
            [app_attest]
            team_id = "6ZH5F97PWU"
            bundle_id = "com.octetproof.tester"
            environment = "development"

            [play_integrity]
            cloud_project_number = 123456789012
            package_names = ["com.octetproof.tester", "com.octetproof.tester.internal"]
            service_account_json = "/secrets/sa.json"
            "#,
        )
        .expect("valid config");

        let aa = cfg.app_attest.as_ref().unwrap();
        assert_eq!(aa.team_id, "6ZH5F97PWU");
        assert_eq!(aa.environment, Environment::Development);
        let pi = cfg.play_integrity.as_ref().unwrap();
        assert_eq!(pi.cloud_project_number, 123456789012);
        assert_eq!(
            pi.package_names,
            vec!["com.octetproof.tester".to_string(), "com.octetproof.tester.internal".to_string()]
        );
        // expected_app_id matches the documented App ID hash.
        assert_eq!(
            cfg.expected_app_id().unwrap(),
            crate::appattest::AppId::from_team_and_bundle("6ZH5F97PWU", "com.octetproof.tester")
        );
    }

    #[test]
    fn environment_defaults_to_any() {
        let cfg = Config::from_toml_str(
            r#"
            [app_attest]
            team_id = "T"
            bundle_id = "b"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.app_attest.unwrap().environment, Environment::Any);
    }

    #[test]
    fn algorithms_section_builds_the_policy() {
        use crate::sigalg::SigAlg;
        let none = Config::from_toml_str("[app_attest]\nteam_id=\"T\"\nbundle_id=\"b\"\n").unwrap();
        assert!(none.alg_policy().unwrap().is_default());

        let cfg = Config::from_toml_str(
            "[algorithms]\naccept = [\"ecdsa-p256-sha256\", \"ecdsa-p384-sha384\"]\ndeny = [\"ecdsa-p384-sha384\"]\n",
        )
        .unwrap();
        let p = cfg.alg_policy().unwrap();
        assert!(p.allows(SigAlg::EcdsaP256Sha256));
        assert!(!p.allows(SigAlg::EcdsaP384Sha384));
        assert!(!p.allows(SigAlg::RsaPkcs1v15Sha256));
    }

    #[test]
    fn algorithms_section_fails_closed() {
        for bad in [
            "[algorithms]\ndeny = [\"rsa\"]\n",
            "[algorithms]\naccept = []\n",
            "[algorithms]\ndenied = [\"ed25519\"]\n",
        ] {
            assert!(Config::from_toml_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn roots_section_builds_the_trust_policy() {
        use crate::trust::{GOOGLE_EC_ROOT_SHA256, GOOGLE_RSA_ROOT_SHA256};
        let none = Config::from_toml_str("[app_attest]\nteam_id=\"T\"\nbundle_id=\"b\"\n").unwrap();
        assert!(none.trust_policy().unwrap().is_default());

        let ec: String = GOOGLE_EC_ROOT_SHA256
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let cfg = Config::from_toml_str(&format!(
            "[roots]\ndistrust = [\"google-rsa\", \"{ec}\"]\n[algorithms]\ndeny = [\"ed25519\"]\n"
        ))
        .unwrap();
        let p = cfg.trust_policy().unwrap();
        assert!(p.check_root(&GOOGLE_RSA_ROOT_SHA256).is_err());
        assert!(p.check_root(&GOOGLE_EC_ROOT_SHA256).is_err());
        assert!(p.check_app_attest().is_ok());
        assert!(!p.algorithms.allows(crate::sigalg::SigAlg::Ed25519));

        for bad in [
            "[roots]\ndistrust = [\"google\"]\n",
            "[roots]\ndistrust = [\"0000000000000000000000000000000000000000000000000000000000000000\"]\n",
            "[roots]\ndistrusted = [\"google-rsa\"]\n",
        ] {
            assert!(Config::from_toml_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ios_only_config_omits_play_integrity() {
        let cfg = Config::from_toml_str(
            "[app_attest]\nteam_id=\"T\"\nbundle_id=\"b\"\n",
        )
        .unwrap();
        assert!(cfg.play_integrity.is_none());
    }
}
