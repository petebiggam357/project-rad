# Contributing to Project RAD OS

Thank you for helping build a compact, cross-platform, Post-Quantum, AI-Agent & Crypto-Native OS!

## Core Engineering Principles
1. **Zero-Dependency Core:** Keep `rad-pq`, `rad-run`, and `rad-flasher` lean, auditable, and fast to compile offline with zero unnecessary crate bloat.
2. **Zero-Trust by Default:** Never weaken default network isolation (`--unshare-all`), `$HOME` hiding, or x402 human-approval guardrails.
3. **Radical Honesty:** Document real compatibility limits clearly (e.g., macOS/iOS frameworks, kernel anti-cheat) without hype.
4. **Keep Docs Synced:** Update `README.md` whenever adding new CLI subcommands, crates, or OS artifacts.

## Local Development Workflow

```bash
# Run all workspace unit tests
cargo test --workspace

# Build all release binaries (`rad-run`, `rad-sign`, `rad-flasher`)
cargo build --release --workspace

# Verify offline signed core image pipeline
./os-builder/build-usb-image.sh --local-demo
```

## Pull Request Checklist
- [ ] `cargo test --workspace` passes with **0 warnings**.
- [ ] New security/parser logic includes unit tests.
- [ ] No private keys (`*.key`, `*.pem`), `.env` files, or build artifacts (`os-builder/dist/`, `target/`) are committed.
