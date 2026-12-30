# Changelog

All notable changes to `octet-attest-verify` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/); versioning is
[SemVer](https://semver.org/).

## [2.12.0] - 2026-12-29

Post-quantum signature verifiers, dormant until named. Results for every
algorithm verified before are unchanged.

### Added
- **Feature `pq`** (off by default): `pq::verify(policy, alg, public_key,
  message, context, signature)` for ML-DSA-44/65/87 (FIPS 204) and
  SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s (FIPS 205), pure, with a context
  string, over the raw FIPS key and signature encodings. RustCrypto `ml-dsa`
  0.1.3 and `slh-dsa` 0.2.0; tested against NIST's ACVP sigVer vectors.
  Nothing in the crate calls it yet.
  With `pq`, the lockfile holds `keccak` at 0.2.2, the last that builds on
  Rust 1.88; a fresh resolve may pick a later one that needs 1.89.
- **`SigAlg` names** `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`,
  `slh-dsa-sha2-128s`, `slh-dsa-shake-128s`, and **`SigAlg::OPT_IN`**: no
  `AlgPolicy` accepts these unless its accept list names them (a deny list
  alone does not), so `pq::verify` refuses them by default with
  `AlgorithmRefused`.
- `AttestError::SignatureInvalid(SigAlg)` and
  `AttestError::UnsupportedAlgorithm(SigAlg)`; slugs `signature_invalid` and
  `unsupported_algorithm` in the Python binding 0.4.1 and the wasm binding
  0.2.1 (no other binding change).

### Changed
- `AlgPolicy::allows` refuses an `OPT_IN` algorithm unless the accept list
  names it. `AlgPolicy::default().first_refused(SigAlg::ALL)` is now
  `Some(ml-dsa-44)`; for every algorithm before 2.12.0 nothing changes.

## [2.11.0] - 2026-12-29

Refuse an algorithm or distrust a pinned root through the crate, the wheel and
the wasm binding. Without a policy, results are unchanged.

### Added
- **`trust::TrustPolicy`**: the signature algorithms (`AlgPolicy`) and pinned
  roots a verifier refuses. `distrust_root` takes a root's name
  (`apple-app-attest`, `google-rsa`, `google-ec`) or the SHA-256 of its DER;
  anything that is not a pinned root is an error. `trust::PINNED_ROOTS` lists
  them.
- **`keyattest::verify_key_attestation_report_with_policy`**: once the chain
  verifies, a chain anchored to a distrusted root fails with `RootDistrusted`
  and one verified with a refused algorithm (any link, up to the root) with
  `AlgorithmRefused`, both with the chain's details.
- **`TrustPolicy::check_app_attest`**: App Attest has one root and a fixed set
  of algorithms, so a policy either allows App Attest or refuses all of it.
- **`[roots] distrust = [...]`** in the config file, and
  `Config::trust_policy` (with `[algorithms]`).
- `AttestError::AlgorithmRefused` and `AttestError::RootDistrusted`.
- Python binding 0.4.0: `deny_algorithms`, `accept_algorithms` and
  `distrust_roots` on every verify function; slugs `algorithm_refused` and
  `root_distrusted`; an unknown name raises `ValueError`.
- wasm binding 0.2.0: `denyAlgorithms`, `acceptAlgorithms` and `distrustRoots`
  in `verifyAndroidKeyAttestation`'s options, and a new optional `options`
  argument on `verifyAppAttestAttestation` and `verifyAppAttestAssertion`;
  codes `algorithm_refused` and `root_distrusted`.

### Changed
- The plain verify functions apply `TrustPolicy::default()`, so they refuse
  whatever `sigalg::BUILTIN_DENY` lists (nothing today), App Attest included.
- `keyattest::ROOT_RSA_SHA256` and `ROOT_EC_SHA256` are now defined as
  `trust::GOOGLE_RSA_ROOT_SHA256` and `GOOGLE_EC_ROOT_SHA256` (same values).

## [2.10.0] - 2026-12-29

A built-in deny list for the day an algorithm breaks. Verification results do
not change.

### Added
- **`sigalg::BUILTIN_DENY`**: algorithms every `AlgPolicy` refuses, whatever an
  operator sets. Empty today. A release that retires an algorithm adds it here,
  so the change is one line; operator settings add to it and cannot lift it
  (an `accept` list naming it does not bring it back).
- Python binding 0.3.5: no API change.

### Changed
- `AlgPolicy::is_default` is false when the built-in list is not empty, so a
  verifier reports the built-in refusal like any other.
- **Minimum supported Rust version: 1.88**, now declared as `rust-version`.
  It has been the effective minimum since 2.8.0, whose `rsa` 0.10 pulls in
  `sha2` 0.11; 1.87 and older fail to build. No code change.

## [2.9.1] - 2026-12-24

Android chains from devices whose leaf certificate is not strict DER now verify.

### Fixed
- **A leaf's extension `critical` flag encoded as BER TRUE** (`0x01` instead of
  DER's `0xFF`, seen on a StrongBox leaf's Key Usage extension) no longer fails
  the whole chain with "ASN.1 BOOLEAN not canonically encoded as DER". The leaf
  is the certificate the device generates itself, so only the leaf, and only
  this flag, is read leniently: issuers, roots and the attestation extension
  stay strict DER.
- **Certificate signatures are checked over the bytes as presented.** They were
  checked over a re-encoding of the parsed certificate, which is the same thing
  for strict DER but not for a leaf read leniently; a flag the device did not
  sign cannot pass.
- Python binding 0.3.4: the same fix.

## [2.9.0] - 2026-12-23

Signature algorithms by name, and a policy over them. Additive: verification
results do not change.

### Added
- **`sigalg`**: `SigAlg`, the signature algorithms the Octet verifiers check, each
  with a stable name (`ecdsa-p256-sha256`, `ecdsa-p256-sha384`,
  `ecdsa-p384-sha256`, `ecdsa-p384-sha384`, `rsa-pkcs1v15-sha256`,
  `rsa-pkcs1v15-sha384`, `ed25519`), and `AlgPolicy`, an accept/deny policy over
  them. The default policy accepts everything. Unknown names and an empty accept
  list are errors.
- **`ChainDetails::signature_algorithms`**: the algorithm of each signature in a
  verified Android chain, leaf first, up to the pinned root. Chain verification
  now picks its verifier through `SigAlg`; the accepted set is unchanged.
- **`appattest::APP_ATTEST_ALGORITHMS`**: the algorithms App Attest verification
  may check.
- **`[algorithms]`** in the config file (`accept`, `deny`) and
  `Config::alg_policy`. An unknown key or name fails the load.
- Python binding 0.3.3: `signature_algorithms` (names) in the
  `verify_key_attestation_details` dict and in `AttestationError.details`.

### Changed
- `config::Config` has a new field, `algorithms`.

## [2.8.0] - 2026-12-22

The Android chain check now uses `rsa` 0.10. Verification results are the
same for every chain in the test corpus; the Rust API is unchanged.

### Changed
- **`rsa` 0.9 → 0.10** (feature `keyattest`), so nothing depending on this
  crate pulls `rsa` 0.9 any more. `rsa` 0.9 carries the Marvin timing advisory
  (GHSA-c38w-74pg-36hr), which concerns private-key operations; this crate
  only verifies signatures with public keys, so it was not exploitable here.
  `rsa` is now built verify-only (no `getrandom`).
- An RSA issuer key in a chain must be 1024 to 8192 bits. `rsa` 0.9 accepted
  up to 4096 bits with no lower limit. Google's RSA root is 4096 bits.
- Minimum Rust version is now 1.87, the version `rsa` 0.10 requires.
- Python binding 0.3.2: rebuilt on `rsa` 0.10; API unchanged.
- The wasm binding's bytes change with the new dependency, so a pinned
  `.wasm` SHA-256 must be updated when moving to this release.

### Fixed
- Docs: Google's revocation list is at
  `https://android.googleapis.com/attestation/status`; the docs named a path
  that does not exist.

## [2.7.1] - 2026-11-27

### Added
- **`ChainDetails::attestation_version`**: `attestationVersion` from the
  KeyDescription, the KeyMint/Keymaster version of the implementation that
  signed the leaf (`200` for KeyMint 2, Android 13; `3` or `4` for
  Keymaster 4.x). It follows the vendor implementation, so it usually stays at
  the device's launch release after OS updates, unlike `os_version`. Like the
  other details, it is also returned with a refusal.
- Python binding 0.3.1: `attestation_version` in the
  `verify_key_attestation_details` dict and in `AttestationError.details`.

## [2.7.0] - 2026-11-27

Additive: what a verified Android key-attestation chain says, for a caller
looking for a leaked keybox. Existing functions behave as before.

### Added
- **`keyattest::verify_key_attestation_report`**, **`KeyAttestReport`** and
  **`ChainDetails`**: the result of `verify_key_attestation_with`, plus the
  chain's read-only details whenever the chain itself verified, refused or not:
  - `provisioning` (**`Provisioning`**): `RemotelyProvisioned` when the
    certificate the pinned root issued is Google's RKP CA
    (`O=Google LLC, CN=Droid CA2`), `Factory` (a keybox) otherwise;
  - `attestation_cert_serial` and `attestation_cert_issuer`: `chain[1]`, the
    certificate that signed the leaf, its serial as lowercase hex with no
    leading zeros (the revocation-list format);
  - `attestation_security_level`, and `os_version`, `os_patch_level`,
    `vendor_patch_level` and `boot_patch_level` from `teeEnforced` only;
  - `root_of_trust` and `leaf_pubkey_sec1`.

  On a verified-boot refusal, `details.root_of_trust` says which state caused
  it. A chain that fails before the policy checks (validity, linkage, anchor,
  attestation extension) has no details.
- Python binding 0.3.0: **`verify_key_attestation_details`** returns the same
  as `verify_key_attestation` plus these details, as a dict. A refusal raises
  `AttestationError` with `details` set when the chain itself verified.

### Changed
- Python binding: an `attestation_unverified_boot` or
  `attestation_bootloader_unlocked` refusal now ends its `detail` with the state
  that caused it, e.g. `verified_boot_state=self_signed, device_locked=true`.
  The slugs are unchanged.
- **README rewritten** as a starting point: what the crate checks, a quick
  start, how the layers differ, features and where the docs are. It also states
  that Octet proves and your backend decides.

## [2.6.0] - 2026-10-30

Additive: stateless verification for an app-to-web bridge. Existing functions
behave as before.

### Added
- **`appattest::verify_attestation_with_client_data_hash`** and
  **`VerifiedAttestation`**: verify an attestation object over a caller-supplied
  `clientDataHash`, for a verifier that keeps no state. It also checks the chain's
  dates at a given time, except the leaf's `notAfter` (the leaf lasts about 3
  days; the key much longer), and returns the environment and the chain's dates.
  `attStmt.receipt` is not read, so an object with the receipt removed verifies.
- **`appattest::verify_assertion_with_client_data_hash`**: verify an assertion
  over a caller-supplied `clientDataHash`. With the key the attestation returns
  (counter 0), the counter must be above 0, so nothing needs storing.
- **`appattest::se_binding_client_data_hash`** (`SE_BINDING_DOMAIN`):
  `SHA256("octet-se-binding-v1" ‖ se_pub)`, the `clientDataHash` of the assertion
  that binds a Secure Enclave key to an App Attest key.
- **`bridge`** module: `bridge_preimage` and `verify_bridge_signature` for the
  bridge signature (spec §5).
- **`keyattest::verify_key_attestation_with`** and **`KeyAttestOptions`**: the
  challenge check is optional; revoked serials are checked without requiring
  verified boot or a locked bootloader; a Software security level can be
  accepted on request. `KeyAttestation` gains `attestation_challenge`.
- Golden vectors under `test-vectors/bridge/`, made independently by
  `generate.py`, including the real iPhone 11 attestation object with its receipt
  removed (5,728 → 1,793 bytes).

### Changed
- Python binding bumped to 0.2.9 for wheel-artefact identity only; its API is
  unchanged.

## [2.5.0] - 2026-10-07

Additive: a helper to date an App Attest attestation object's certificate chain.
Existing verification behaviour and the Python binding's API are unchanged.

### Added
- **`appattest::attestation_chain_validity`** and **`ChainValidity`**: read when
  an App Attest attestation object's certificate chain (leaf, intermediate and the
  embedded Apple root) is valid, as Unix seconds. `verify_attestation` checks the
  chain's signatures but not its dates, since the leaf is valid for only about 3
  days from attestation; a caller with a trusted time for the attestation (such as
  when the object was anchored) checks it with `ChainValidity::contains`. The
  function parses the object without verifying it: use it on an object
  `verify_attestation` has accepted.

### Changed
- Python binding bumped to 0.2.8 for wheel-artefact identity only; its API is
  unchanged.

## [2.4.1] - 2026-10-01

Release-hygiene patch. **No change to the crate's Rust API, the Python binding's
API, or verification logic vs 2.4.0** — the match-any work from 2.4.0 is intact.

### Changed
- The release pipeline now strips internal tracker references and the in-progress
  changelog section from the published snapshot and crate, with a fail-closed
  scan backstop, so neither can reach the public mirror or crates.io. Supersedes
  2.4.0 (yanked); use 2.4.1.
- Python binding bumped to 0.2.7 for wheel-artefact identity only; its API is
  unchanged.

## [2.4.0] - 2026-09-30

Additive Rust API for binding a key to any of several registered app identities;
existing behaviour and the Python binding's API are unchanged.

### Added
- **`verify_key_attestation_multi`** — verify an Android key-attestation chain
  against a **set** of expected app identities, accepting the key iff its
  attested `attestationApplicationId` matches ONE listed identity in full (that
  identity's package **and** its own signing-cert digest). The match is
  per-identity atomic: it is deliberately not a cross-product of the listed
  packages with the listed certs, so a package paired with a *different* listed
  identity's cert is rejected (the case that arises when a licence registers
  release and debug certs across multiple package flavours). An empty set is the
  hardware-root-only posture.

### Changed
- `verify_key_attestation` is now a thin wrapper over
  `verify_key_attestation_multi` — its `expected_app: Option<…>` is exactly the
  set-of-one (or empty) case. Signature and behaviour are unchanged; existing
  callers need no change.
- Python binding bumped to 0.2.6 for wheel-artefact identity only (it wraps the
  new crate version); the binding's Python API is unchanged.

## [2.3.3] - 2026-09-29

Additive Python-binding change; **no change to the crate's Rust API or
verification logic** vs 2.3.2 (the value was already computed on
`KeyAttestation.leaf_pubkey_sec1`).

### Changed
- **Python binding: `verify_key_attestation` now also returns the attested leaf
  key** as `device_key_sec1` (raw SEC1) — `(package_names, cert_sha256_digests,
  device_key_sec1)`. It is the device key that was attested (not the app-signing
  cert), **device-stable across attestations of the same hardware key and
  independent of the per-attestation challenge**, so a consumer can hash it into a
  stable key identity (e.g. to bind a client-supplied device fingerprint). Always
  present on success. Wheel/binding bumped to 0.2.5.

Hygiene patch. **No change to the crate's Rust API or verification logic** vs
2.3.1.

### Fixed
- The Play Integrity golden-vector test (`tests/playintegrity_vectors.rs`) now
  **skips cleanly when its vector fixture is absent**, matching the other vector
  tests. The fixtures are a private, unpublished dependency, so on a published
  checkout `cargo test --features playintegrity` previously failed on the missing
  file; it now skips (the crate's `playintegrity` unit tests carry the logic).

### Changed
- Documentation and test-comment wording clarified.
- Python binding version `0.2.3` → `0.2.4` (one distinguishable wheel per release).

## [2.3.1] - 2026-09-18

Wheel-identity patch. **No change to the crate's Rust API or verification logic**
vs 2.3.0. Bumps the Python binding version (`0.2.2` → `0.2.3`) so the binding
changes already in 2.3.0 (the Play Integrity `MEETS_STRONG_INTEGRITY` fix in
`check_play_integrity`) ship in a distinguishable wheel — the 2.3.0 wheel publish
was blocked by the self-identifying-wheel guard because the binding version
had not moved.

### Changed
- Python binding version `0.2.2` → `0.2.3` (one distinguishable wheel per release).

## [2.3.0] - 2026-09-16

Play Integrity pass-policy gate + offline-primitive extensions, toward
verifiable per-proof PI. Offline-only; no new runtime dependencies; no change to
any existing verification path. pins the pass-policy golden vectors as a
shared cross-implementation reference.

### Added
- `IntegrityVerdict::check_binding_packages(nonce, Option<&[&str]>)` — accept a
  **set** of allowed packages (`requestPackageName` ∈ set), so a public build and an
  internal/variant build can share one config. The single-package `check_binding`
  is kept as a convenience wrapper (backward-compatible).
- `IntegrityVerdict` now parses `requestDetails.timestampMillis` (exposed as
  `timestamp_ms`) and gains `check_freshness(now_ms, max_age_ms)` — a **window**
  freshness check (a Play Integrity token is reused across proofs within a cadence
  window, so this is deliberately not a per-proof uniqueness check; each proof binds
  independently via its device-attestation signature). Missing/implausible timestamps
  fail closed via new `PlayIntegrityError::{MissingTimestamp, TimestampOutOfWindow}`
  (wheel slugs `integrity_missing_timestamp` / `integrity_timestamp_out_of_window`).
- `IntegrityVerdict::check_device_integrity()` — the **shared reference** for the
  device-integrity gate: passes on
  `MEETS_DEVICE_INTEGRITY` **or** `MEETS_STRONG_INTEGRITY`; `MEETS_BASIC_INTEGRITY`,
  an empty verdict array, and an absent `deviceIntegrity` field all fail closed via
  new `PlayIntegrityError::DeviceIntegrityInsufficient`.
- New `DeviceIntegrity::MeetsStrong` variant so `MEETS_STRONG_INTEGRITY` is
  recognised (previously unmodelled — a STRONG-only token misclassified as `None`).
  Classification now picks the strongest label present.
- `test-vectors/playintegrity/vectors.json` + `tests/playintegrity_vectors.rs` — the
  15 pass-policy vectors + 1 malformed-JSON case, a shared cross-implementation
  reference kept in lockstep across the crate and the mobile clients.

### Fixed
- The `playintegrity` Python binding (`check_play_integrity`) rejected
  `MEETS_STRONG_INTEGRITY`-only tokens as `device_integrity_insufficient` — the
  strongest verdict was falling through to the reject arm. STRONG now passes the gate.

### Changed
- **Breaking (feature `playintegrity` config, no current consumer):**
  `PlayIntegrityConfig.package_name: String` → `package_names: Vec<String>`
  (TOML: `package_name = "…"` → `package_names = ["…", …]`). No proof-verification
  behaviour changes.

## [2.2.1] - 2026-08-28

Release-tooling patch. **No change to the crate's verification logic** — the Rust
API and behaviour are identical to 2.2.0. This release exists to publish a
**self-identifying Python wheel**: 2.1.1 and 2.2.0 shipped an identically named
wheel (same filename and version string), so a fetched artefact could not be told
apart from its name alone.

### Changed
- The PyO3 wheel now stamps the wrapped crate version, exposed as
  `octet_attest_verify.__attest_crate_version__` (plus `__version__` for the
  binding), and the binding version is `0.2.2` — so every release ships a
  distinguishable, self-identifying wheel.
- The wheel publish workflow fails closed on version drift (the stamped crate
  version must equal the release tag's `VERSION`) and on a wheel-filename
  collision across releases, and records the wheel SHA-256 as a release asset so
  a consumer can pin the artefact by hash.

## [2.2.0] - 2026-08-24

Adds an iOS App Attest **signing-key binding** for the live per-proof assertion.
Additive: the existing `verify_assertion` signature is unchanged, so current
callers keep the nonce-only behaviour.

### Added
- **`bound_assertion_client_data_hash(nonce, signing_key_sec1)`** — reconstructs
  the bound `clientDataHash = SHA256(nonce ‖ signing_key)`, which commits the
  Secure-Enclave proof-signing key (`certificate_chain[0]`) into the live
  per-proof App Attest assertion, tying the window assertion to the key that
  signs each proof.
- **`AssertionBinding`** (`NonceOnly` / `PreferBound` / `RequireBound`) and
  **`verify_assertion_with_binding(..)`** — select how the assertion
  `clientDataHash` is reconstructed and how strictly the binding is enforced.
  `NonceOnly` is the enrol / attestation-object path; `PreferBound` accepts the
  bound or the legacy nonce-only form; `RequireBound` accepts only the bound
  form. `verify_assertion(..)` now delegates to
  `verify_assertion_with_binding(.., NonceOnly)`.

### Notes
- iOS only. Android's StrongBox key both signs and is attested, so its
  attestation is already bound to the signing key; no change there.
- The spec's §2.2 / §2.4 (`spec/attestation-verification.md`) document the bound
  form as the live-assertion contract.

## [2.1.1] - 2026-08-21

Security fix for the Android key-attestation path (`verify_key_attestation`).
Two hardening changes; the public Rust API is unchanged. 2.1.0 is published with
these flaws, so 2.1.1 supersedes it.

### Fixed
- **Chain-extension attack: a genuine device leaf could sign a forged leaf.**
  The chain walk verified each link's signature but not that a signer was
  permitted to issue certificates, so a real, Google-signed device leaf — whose
  private key is usable through the ordinary KeyStore signing API — could sign a
  sub-certificate carrying an attacker-authored attestation extension
  (challenge, `rootOfTrust`, app identity), and the forged chain was accepted.
  The extension's **position** is now constrained: the attestation extension
  (`1.3.6.1.4.1.11129.2.1.17`) may appear only on the target leaf, and any
  issuer carrying it is rejected. This matches Google's own certificate-path
  validator, and the chain-length bound is kept. Deliberately **not** added: an
  RFC 5280 `basicConstraints cA=TRUE` / `keyUsage` requirement on issuers — real
  devices ship non-CA batch certificates, so that check rejects genuine
  hardware, which is why Google's verifier omits it too.
- **RootOfTrust trust order: `softwareEnforced` was consulted before
  `teeEnforced`.** `extract_root_of_trust` returned the first `rootOfTrust` it
  found and searched the framework-populated `softwareEnforced` list first, so a
  device whose hardware `teeEnforced` reported Unverified / unlocked could carry
  `Verified` + locked in `softwareEnforced` and pass the bootstrap verified-boot
  gate. The `rootOfTrust` is now read from `teeEnforced` only; a copy found
  solely in `softwareEnforced` is treated as absent, so the gate fails closed.

### Note on validation
Certificate-path validation is now covered by a captured genuine-device corpus
(both pinned roots, TEE and StrongBox security levels, and the RKP chain shape),
so the hardening is demonstrated not to reject real hardware.

## [2.1.0] - 2026-08-20

Delivers the bootstrap key-attestation path to the **Python** consumer. The Rust
API is unchanged from 2.0.0 — this is a binding and packaging release.

### Added
- **`verify_key_attestation` on the Python binding.** 2.0.0 shipped the Rust
  function but the binding exposed only App Attest, so a Python consumer could
  not reach the Android key-attestation path at all. Callers resolve the
  attribute lazily, so a 2.0.0 wheel imports cleanly and then raises on first
  use. Anything consuming the wheel needs 2.1.0 or later.
- **The wheel ships as a release asset.** Built inside `python:3.12-slim` so
  the compiled extension is not linked against a newer glibc than the image it
  has to load on, and import-checked on that same image before it is attached.

### Changed
- pyo3 0.26.0 → 0.29.0, and `Cargo.lock` refreshed.

### Note on scope
Certificate-chain path validation is not changed in this release. Hardening it
is tracked separately and needs a captured genuine chain first, so that the
change can be shown not to reject real devices; see `test-vectors/`.

## [2.0.0] - 2026-08-14

Adds the **bootstrap attestation posture** for the attested-bootstrap licence
model. Android key-attestation gains a stricter mode for minting a licence,
distinct from the softer proof path.

### Changed (breaking)
- **`verify_key_attestation` takes an `AttestMode` parameter.** `AttestMode::Proof`
  is the previous behaviour; `AttestMode::Bootstrap { revoked_serials }` adds the
  strict checks below — call sites must now pass a mode. `KeyAttestation` also
  gains `app_identity` and `root_of_trust` fields.

### Added
- **Bootstrap verified-boot gate.** Parses `RootOfTrust` (from `teeEnforced` or
  `softwareEnforced`, `[704]`) and, on `Bootstrap`, requires
  `verifiedBootState == Verified` and `deviceLocked == true`; an absent RootOfTrust
  fails closed. New errors `AttestationUnverifiedBoot` /
  `AttestationBootloaderUnlocked`. The proof path is unchanged.
- **Bootstrap revocation.** Rejects (`AttestationRevoked`) if any chain cert's
  serial is in the caller-supplied `revoked_serials`. The crate stays fully
  offline: the caller fetches Google's `attestkey/v1/status`, caches it, and owns
  the fail-closed-on-fetch-failure policy; the crate only extracts serials and
  checks membership (leading-zero-insensitive).
- **`AttestedAppIdentity` accessor.** `KeyAttestation.app_identity` emits the parsed
  `attestationApplicationId` as `{ package_names: Vec<String>, cert_sha256_digests:
  Vec<[u8; 32]> }` for the caller to compare against a registered
  `(package_name, signing_cert_sha256)` pair — multiple signers preserved.
  Complements the existing opt-in `ExpectedAppIdentity` match.

## [1.1.0] - 2026-07-29

### Added
- **Android app-identity binding (opt-in).** `verify_key_attestation` gains an
  `Option<&ExpectedAppIdentity>` (`{ package_name, signing_cert_sha256 }`). When
  supplied, the Keystore attestation's `attestationApplicationId` (parsed from the
  `softwareEnforced` authorization list at context tag `[709]`) must name that
  package and include that signing-cert SHA-256 among its `signatureDigests`; a
  mismatch — or an absent/unparseable id when one was required — fails closed
  (`AndroidAppIdentityMismatch`). This binds an attested key to a specific app
  (the Android analog of App Attest's `appId`). When omitted, behavior is
  unchanged (hardware root only). The `attestationApplicationId` is parsed
  best-effort so it can never weaken the strict challenge / security-level checks.

## [1.0.0] - 2026-06-25

First public release: an offline verifier for the mobile device-attestation
evidence carried on an Octet `LocationProof` — Apple App Attest (validated to
Apple's embedded root), offline Android key-attestation chain validation (to
embedded Google roots), and a Google Play Integrity decode helper. The default
build is a lean, network-free, secret-free trust anchor; Android key attestation,
Play Integrity, and config are opt-in features. Real-device Apple attestations
verify end-to-end.

### Added
- Initial crate scaffold: offline Apple App Attest verification layer (default)
  and a feature-gated Google Play Integrity decode helper (`playintegrity`).
- App Attest verification vocabulary: expected app identity (`AppId`), proof
  evidence (`AppAttestEvidence`), cached attested key, and verdict types.
- Pure challenge-reconstruction functions matching the SDK wire contract
  (`SHA256(nonce)` for the assertion; `SHA256(commitment ‖ ts ‖ nonce)` for the
  Secure Enclave signature), with unit tests pinning the byte layout.
- Language-agnostic verification spec under `spec/`.
- Embedded Apple App Attestation Root CA (fingerprint-pinned) as the offline
  trust anchor.
- Single-file TOML config (`config` feature) so app identity and Google-project
  settings are never hardcoded.
- App Attest verification: attestation-object CBOR parse, X.509 chain validation
  to the embedded root (P-384/SHA-384), Apple nonce-extension binding, App ID
  and key-id checks, AAGUID environment policy, and assertion signature +
  monotonic-counter verification. Synthetic-vector tested; the full
  real-device attestation-object path is exercised end-to-end separately.
- `verify_device_signature` + `DEVICE_ATTESTATION_DOMAIN`: verify the per-proof
  device-key signature (`DeviceAttestation.signature`, field 2) — ECDSA-P256
  over `DOMAIN ‖ SHA256(commitment ‖ ts ‖ nonce)` — against the device public
  key. Accepts DER and raw signatures and high-S. Confirms the device key signed
  this commitment/timestamp/nonce (and that the top-level timestamp wasn't
  tampered). Spec §2.5 updated with the exact preimage + shared domain constant.
- Play Integrity (`playintegrity` feature): parse a *decoded* token payload
  (bare or `tokenPayloadExternal`-wrapped) into a normalised `IntegrityVerdict`
  (device integrity, app recognition, package, nonce) and bind it to the proof
  (nonce + package). The token decode/decrypt step (Google API or local keys)
  is wired separately once a Cloud project + real token exist.
- Android key attestation (`keyattest` feature): `verify_key_attestation`
  validates an Android Keystore certificate chain offline — signatures leaf → …
  → an embedded, fingerprint-pinned Google hardware-attestation root (both the
  RSA-4096 root and the ECDSA P-384 root effective 2026-02-01), validity windows,
  and the leaf's KeyDescription extension (challenge match + TEE/StrongBox
  security level). Synthetic-vector and reject-path tested; the real-device
  accept path is validated on hardware separately (spec §3.1). Revocation
  (Google's online status list) and verified-boot are out of scope.
