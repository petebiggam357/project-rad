# Security Policy — Project RAD OS

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.0.1-alpha` (Pre-Release) | Active Development |

## Threat Model & Security Boundaries

Project RAD is designed around **defense-in-depth** and **structural containment**:
- **Hybrid Post-Quantum Signing (`crates/rad-pq`):** Hash-based `WOTS+-SHA256-MERKLE16` paired with classical `Ed25519` co-signatures (`rad-sign`).
- **Zero-Trust Execution (`crates/rad-run`):** Bubblewrap (`--unshare-all`, `--new-session`, `--die-with-parent`), ephemeral `/home/rad`, Linux Landlock LSM, and `dm-verity` read-only OS images.
- **AI-Agent & Crypto Guardrails:** Strict secret redaction (`.env`, `*.key`, `*.pem`, `.ssh`), loopback-only Control Center (`127.0.0.1` + 256-bit CSRF token), and hash-chained **x402** spending caps.

## Reporting a Vulnerability

**Please do not open public GitHub Issues for security vulnerabilities.**

Instead, report security issues privately using **GitHub Security Advisories** ("Report a vulnerability" under the **Security** tab of `petebiggam357/project-rad`). Include:
1. Affected crate or script (`rad-pq`, `rad-run`, `rad-flasher`, or `os-builder`).
2. Steps to reproduce or proof-of-concept.
3. Expected vs. actual security boundary behavior.

We aim to acknowledge reports within **48 hours** and coordinate a fix before public disclosure.
