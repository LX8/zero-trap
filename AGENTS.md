<!-- SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira) -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AGENTS.md — `zero-trap` (Lx8 Labs)

_Per-project agent instructions enforcing **STD-07 Testing DNA** and **STD-17 Bounded-RSI v3 (`15/15` Mayo)**._

## Project Facts

- **Role:** Zero-dependency offline Rust CLI & WASM scanner/sanitizer detecting Unicode/Emoji/ANSI prompt injections, MCPTox, ClickFix, reverse shells, GitHub Actions injections, and secret leaks (`LX8/zero-trap`).
- **Stack:** Pure-`std` Rust (`#![forbid(unsafe_code)]`, MSRV `1.70`, `rlib` + `cdylib` WASM).
- **Governance:** Leader Alexei Ferreira · Zero-PII · `outbound_transmitted = false` · `dark_spend_eur = 0.00` · Human Operator Gate mandatory.

## Build, Verification & Telemetry Gates (STD-07 + STD-17 v3)

```bash
make test       # Full scanner/sanitizer + STD-17 v3 (15/15 Mayo) Rust test suite
make test-rsi   # STD-17 Bounded-RSI v3 (15/15 Mayo mutants, RSI01-RSI15)
make clippy     # Strict zero-warning Clippy gate (-D warnings)
make telemetry  # Run tests and emit zero-PII JSON telemetry receipt
```

<!-- aimem:memory-protocol v2 -->
## Memory Protocol (`aimem`)

At conversation start, call `aimem_pretask_brief` (or `aimem_briefing`) once and use `aimem_search` (`pin_core: false`) before guessing past facts. Before shared edits, run `aimem claims --all` and `aimem claim "<scope>" --hours 2` (`--release` when finished). Never write secrets or credentials.
<!-- /aimem:memory-protocol v2 -->
