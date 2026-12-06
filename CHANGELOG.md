# Changelog

All notable changes to `SwiftSecp384k1` are documented in this file.

## [Unreleased]

### Added
- Stage 0 repository and engineering environment modeled on `swift-pqc` and
  hardened after dual peer review (Claude & Codex):
  - `Package.swift` (SwiftPM 5.9+, zero dependencies, zero library `resources`,
    true zero-`Foundation` Swift-standard-library-only artifact)
  - Compile-time profile-isolated `Secp384k1Profile` (`CallebtcSecp384k1` and
    `RoasbeefSecp384k1`), `CanonicalFieldBytes<Profile>`,
    `CanonicalScalarBytes<Profile>`, `SwiftSecp384k1Error`, and `internal`
    6-limb storage (`UInt384Limbs`) verified on Swift 5.9, 6.0, and 6.4
  - [ADR-001](docs/adr/ADR-001-curve-and-encoding-spec.md) and
    [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) documenting the
    dual-profile specification, clean-room licensing boundary, and verification
    logs
  - Hardened gates (`check-source-headers.py`, `check-no-deps.py` with
    evaluated manifest + comment-aware import scanner + `otool -L`/`ldd`
    linkage check, `verify-curve-params.py` with 40-round Miller-Rabin & Hasse
    uniqueness & full `CurveSpec.swift` field parity, `check-vectors.py` with
    schema + orphan detection, `check-repeatable-build.sh`,
    `llvm-cov-to-sonar.py`, `reproduce-upstream-checks.sh`)
  - GitHub Actions CI (`macos`, `ios-simulator`, `linux` Swift 5.9 & 6.0),
    security (`-swift-version 6`, `libFuzzer + ASan`, repeatable build,
    `readelf -lW` PIE/RELRO/NX-stack, zero-`Foundation` linkage), CodeQL,
    Scorecard, and unconditional >= 80% coverage gating in SonarQube workflow
  - Standalone directory-name-independent `Examples/SwiftSecp384k1Consumer` and
    `Fuzz` packages with synthetic dual-profile seeds
