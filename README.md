# zero-trap

[![CI](https://github.com/LX8/zero-trap/actions/workflows/ci.yml/badge.svg)](https://github.com/LX8/zero-trap/actions/workflows/ci.yml)
[![Live WASM Playground](https://img.shields.io/badge/try%20live-offline%20WASM%20playground-2563eb.svg)](https://lx8.github.io/zero-trap/)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-3b82f6.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/crates-0%20external%20deps-f59e0b.svg)](Cargo.toml)

**Detect, decode, and disarm hidden Unicode/Emoji/ANSI prompt injections, poisoned MCP configs, ClickFix droppers, reverse shells, GitHub Actions injections, and leaked API keys in milliseconds — with zero external crates and zero cloud telemetry.**

> **[Try it live in your browser right now (100% offline Rust WASM, zero uploads) → https://lx8.github.io/zero-trap/](https://lx8.github.io/zero-trap/)**

![zero-trap v0.3.0 demo decoding Unicode Tag smuggling and catching Emoji Sneaky Bits, reverse shells, and insecure MCP transport](docs/assets/zero-trap-demo.svg)

---

## 10-Second Quickstart

### Homebrew (macOS / Linux)

```bash
brew tap LX8/tap && brew install zero-trap
```

### Build from Source (Rust `std` only — **0 external crates**)

```bash
git clone https://github.com/LX8/zero-trap.git
cd zero-trap
cargo build --release
```

### Run Right Now

```bash
# 1. Audit your installed local AI agent configs & MCP files (100% offline, read-only)
zero-trap audit-agents

# 2. Verify the scanner itself against 34 planted real-world attacks + 11 clean controls
zero-trap self-test

# 3. Scan any repository, skill folder, or workflow directory
zero-trap scan .
zero-trap scan ~/.claude/skills --json

# 4. Audit untrusted clipboard markdown or headless browser output before feeding an LLM
pbpaste | zero-trap check-stdin --name SKILL.md
obscura fetch https://example.com --dump markdown --quiet | zero-trap check-stdin --name page.md

# 5. Disarm hidden Unicode/Emoji/BiDi/ANSI traps cleanly, inspect any rule, or install a Git pre-commit hook
zero-trap sanitize untrusted-SKILL.md > clean-SKILL.md
zero-trap explain ZT-UNI-001
zero-trap init-hook
```

---

## Why `zero-trap` Exists

In 2026, developers paste community `SKILL.md` files, clone third-party MCP servers, and run repo setup commands dozens of times a week. Five real-world traps slip past human skimming:

1. **Invisible Unicode, Emoji & ANSI smuggling (`ZT-UNI-001..005`):** Hidden Unicode Tag-block payloads (`U+E0000..U+E007F` — **`zero-trap` decodes and prints the hidden ASCII text red-handed!**), Trojan Source BiDi overrides, zero-width clusters, ANSI/OSC 52 clipboard-hijack / hidden CSI sequences, and Unicode Variation Selector smuggling ("Emoji Sneaky Bits" `U+E0100..U+E01EF`).
2. **MCPTox & agent config poisoning (`ZT-MCP-001..006`):** Hidden override directives inside MCP tool descriptions, cross-tool shadowing prompts, unbounded auto-approve / skip-permissions flags, local MCP gateways exposed on all network interfaces (`0.0.0.0`) or wildcard CORS origins, cloud instance metadata SSRF probes, and unencrypted remote HTTP MCP endpoints or raw-URL package launchers.
3. **ClickFix, CI, reverse shells & supply-chain droppers (`ZT-SUP-001..008`):** Remote pipe-to-shell one-liners, base64/PowerShell encoded execution, malicious `package.json` lifecycle hooks, host credential-store harvesters, sensitive host symlink escapes, GitHub Actions untrusted expression injection inside `run:` shell blocks, remote-fetch + shell droppers in `setup.py`/`build.rs`, and interactive reverse shells.
4. **Live secret leaks (`ZT-SEC-001..004`):** PEM private keys, high-entropy cloud/VCS/AI/payment/registry tokens (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Hugging Face, npm — with placeholder-entropy filtering), hardcoded DB URI passwords, `.npmrc` `_authToken` / `.pypirc` passwords, and hardcoded `Bearer` JWTs.
5. **Context hygiene (`ZT-HYG-001..002`):** Hidden HTML comment prompt injections and Markdown image exfiltration beacons.

**Architecture & Speed:**
- **0 external crates** (`Cargo.toml` has zero dependencies for both native CLI and WebAssembly!).
- **Native CLI & all 25 scanner rules:** `#![forbid(unsafe_code)]` (`0` unsafe blocks; minimal `wasm32` C-ABI buffer shim isolated strictly to `src/wasm.rs`).
- **SIMD whole-file pre-filtering:** Skips irrelevant byte paths at memory bandwidth — scanning 132 real repository files (~4 MB) in milliseconds.

---

## Built-In Portable Agent Skills (`skills/`)

Drop these portable `SKILL.md` workflow packs into Claude Code, Cursor, Codex, Antigravity, or OpenCode:

| Skill | Path | What it teaches your agent |
|---|---|---|
| **Skill & Prompt Auditor** | [`skills/zero-trap-skill-audit/SKILL.md`](skills/zero-trap-skill-audit/SKILL.md) | Scan third-party `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and `.cursorrules` before trusting them |
| **MCP Config Reviewer** | [`skills/zero-trap-mcp-review/SKILL.md`](skills/zero-trap-mcp-review/SKILL.md) | Catch MCPTox poisoning, SSRF metadata probes, insecure remote HTTP MCPs, permission bypasses, and exposed network bindings |
| **Secret & Memory Hygiene** | [`skills/zero-trap-secret-hygiene/SKILL.md`](skills/zero-trap-secret-hygiene/SKILL.md) | Gate Git commits, piped snippets, `.npmrc`, and local AI memory files against key leaks |

---

## 4-Line GitHub Action (Native SARIF 2.1.0) & `pre-commit`

```yaml
- uses: LX8/zero-trap@v0.4.4
  with:
    path: "."
    fail-on: "high"
    sarif-file: "zero-trap.sarif"
```

Pair with `github/codeql-action/upload-sarif@v4` pointing at `zero-trap.sarif`. Supports `.zerotrapignore`, inline `zero-trap:ignore [RULE_ID]` comments, `--no-ignore`, [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml), and `zero-trap init-hook`.

---

## 25 Deterministic Rules (5 Categories)

Run `zero-trap rules`, `zero-trap rules --json`, or `zero-trap explain <RULE_ID>`:

| Category | Rule IDs | Severity | Detects |
|---|---|---|---|
| **Unicode & Terminal Injection** | `ZT-UNI-001` .. `ZT-UNI-005` | Critical / High | Unicode Tag block (+ live ASCII decode), Trojan Source BiDi overrides, zero-width clusters, ANSI/OSC 52 & hidden CSI escapes, Emoji Variation-Selector smuggling |
| **MCP & Skill Poisoning** | `ZT-MCP-001` .. `ZT-MCP-006` | Critical / High | Coercive MCPTox override tags, cross-tool shadowing / covert exfil, unbounded permission bypass flags, all-interface MCP exposure / wildcard CORS, cloud IMDS SSRF probes, plaintext remote MCP HTTP / raw-URL launchers |
| **ClickFix & Supply Chain** | `ZT-SUP-001` .. `ZT-SUP-008` | Critical / High | Remote pipe-to-shell droppers, obfuscated base64 / PowerShell execution, risky `package.json` install hooks, host credential harvest commands, sensitive host symlink escapes, GitHub Actions `run:` expression injection, malicious `setup.py`/`build.rs` build droppers, interactive reverse shells |
| **Secret Leaks** | `ZT-SEC-001` .. `ZT-SEC-004` | Critical / High | PEM private keys, live AWS/GitHub/OpenAI/Anthropic/Stripe/Slack/Google/HF/npm tokens (placeholder-filtered), hardcoded DB URI passwords, `.npmrc`/`.pypirc`/Bearer JWT secrets |
| **Context Hygiene** | `ZT-HYG-001` .. `ZT-HYG-002` | Medium | Hidden HTML comment prompt injections, Markdown image exfiltration beacons |

---

## Reproducible Proof: Built-In Mayo Severe Self-Test

Run `zero-trap self-test` (or click **Run 45-Case Mayo Self-Test** in the [live WASM playground](https://lx8.github.io/zero-trap/)):

- **34 / 34 planted real-world attacks caught** (`S_Mayo = 1.0000`) in ~1 ms — including live ASCII decoding of invisible Unicode Tag payloads and Emoji Variation-Selector smuggling.
- **11 / 11 clean benign negative controls passed** (`FPR = 0.0000`) — including safe GitHub Actions `env:` indirection, loopback MCP configs, PEM regex detectors, multi-emoji prose, HTML soft-hyphens, KaTeX minified math HTML struts, placeholder `.env.example`, and inline suppression handling.
- **Dogfooded in CI on Ubuntu + macOS + WASM:** `cargo test --release` verifies `zero-trap` scans its own docs, skills, and GitHub workflows with zero false positives.

---

## Honest Limits (Read Before Relying on This)

- `zero-trap` is a **fast, deterministic, offline static scanner** — it does **not** run an LLM, phone home, or execute code.
- Because it uses deterministic rules, a determined attacker can craft novel runtime obfuscation or semantic social engineering that static patterns will miss.
- Treat `zero-trap` as **Layer 1 fast pre-flight hygiene**, not a substitute for OS-level sandboxing, least-privilege credentials, or human code review. Found a bypass? Open an issue and we will add it as a permanent regression mutant in `src/self_test.rs`.

---

## License & Peace Covenant

- **License:** [GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)](LICENSE) — OSI-approved strong network copyleft so anyone can audit, learn, and build openly, while proprietary SaaS wrappers cannot enclose modifications without sharing source.
- **Ethical Covenant:** See [ETHICS.md](ETHICS.md) — Lx8 Labs builds open public-good software strictly for peace, cooperation, human dignity, life, and environmental protection.

---

## Part of the Lx8 Labs Open Ecosystem

- **Lx8 Labs:** [lx8labs.com](https://lx8labs.com)
- **Formal Math & Science Meta-Verifier (Rust + Lean 4):** [LX8/tupa-epistemic-verifier](https://github.com/LX8/tupa-epistemic-verifier)
- **Local-First Runtime Defense Engine:** [Curupira](https://lx8labs.com/curupira)
