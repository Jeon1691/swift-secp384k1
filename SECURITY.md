# Security Policy

## Supported Versions

Security fixes apply to the `main` branch and any tagged pre-releases.

> **Important:** `SwiftSecp384k1` is an **experimental, unaudited** pure-Swift
> implementation of a **non-standard** 384-bit curve and experimental Schnorr
> verification scheme. It is **not** post-quantum, has **not** undergone
> independent cryptographic or side-channel review, and **must not** be used
> with real private keys, wallets, or production assets.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately using GitHub Security
Advisories on this repository (or open an issue requesting a private contact
without publishing exploit details or sensitive material).

Include:
- Affected commit or version tag
- Reproduction steps using synthetic inputs only
- Expected vs. observed behavior (for example, malformed signature acceptance
  or decoder crash)
- Swift version, OS, and CPU architecture

See [docs/security.md](docs/security.md) for trust boundaries, non-goals, and
verification limits.

## Response and Disclosure

The maintainer listed in [GOVERNANCE.md](GOVERNANCE.md) handles reports
privately on a best-effort basis (single-maintainer project; no continuous
monitoring or SLA is claimed):

1. Acknowledge receipt and reproduce against synthetic test inputs.
2. Assess whether the issue affects input validation, curve arithmetic,
   SHA-384 hashing, or Go reference compatibility.
3. Develop a focused fix with boundary regression tests and verify all CI gates.
4. Publish the fix and advisory notes, crediting reporters if desired.
