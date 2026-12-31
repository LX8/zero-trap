# Contributing to `zero-trap`

Thank you for helping make local-first AI tooling safer!

## Architectural Guardrails (Non-Negotiable)

1. **Zero external crates:** `Cargo.toml` must keep `[dependencies]` strictly empty — pure Rust `std` only for both native CLI and WebAssembly.
2. **Zero `unsafe` in core logic:** `src/rules.rs`, `src/scanner.rs`, `src/sanitize.rs`, `src/sarif.rs`, `src/self_test.rs`, and `src/main.rs` enforce `#![forbid(unsafe_code)]`.
3. **Zero cloud telemetry / zero network calls:** `zero-trap` runs 100% offline.
4. **Every new rule or bypass fix ships a Mayo mutant:** Add a planted attack case AND a benign clean negative control in `src/self_test.rs` so `S_Mayo = 1.0000` and `FPR = 0.0000` hold continuously in CI.
5. **Dogfood clean:** Never break `zero_trap_scans_own_repository_cleanly_without_false_positives`.

## Local Verification Checklist

```bash
cargo test --release
cargo build --release
./target/release/zero-trap self-test
./target/release/zero-trap scan skills README.md .github/workflows --fail-on medium
```

## License

Contributions are licensed under `AGPL-3.0-or-later` (see [LICENSE](LICENSE)) and abide by the peace, non-harm, and cooperation standards in [ETHICS.md](ETHICS.md).
