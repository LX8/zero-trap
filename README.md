# zero-trap

[![CI](https://github.com/LX8/zero-trap/actions/workflows/ci.yml/badge.svg)](https://github.com/LX8/zero-trap/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-2563eb.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/crates-0%20external%20deps-f59e0b.svg)](Cargo.toml)

**Catch hidden Unicode/ANSI prompt injections, poisoned MCP configs, ClickFix droppers, GitHub Actions injections, and leaked API keys in milliseconds — with zero external crates, zero `unsafe` blocks, and zero cloud telemetry.**

> **One job, done honestly:** Audit your installed AI coding agent configs (`zero-trap audit-agents`) and scan untrusted `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `mcp.json`, `package.json`, `setup.py`, `build.rs`, and `.github/workflows/*.yml` *before* your agent or terminal trusts them.

![zero-trap v0.2.0 demo decoding Unicode Tag smuggling and catching MCPTox, GitHub Actions injection, and live API secrets in under 2 ms](docs/assets/zero-trap-demo.svg)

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

# 2. Verify the scanner itself against 30 planted real-world attacks + 6 clean controls
zero-trap self-test

# 3. Scan any repository, skill folder, or workflow directory
zero-trap scan .
zero-trap scan ~/.claude/skills --json

# 4. Audit untrusted clipboard markdown before saving it locally
pbpaste | zero-trap check-stdin --name SKILL.md

# 5. Install a clean, auditable Git pre-commit hook in one command
zero-trap init-hook
```

---

## Why `zero-trap` Exists

In 2026, developers paste community `SKILL.md` files, clone third-party MCP servers, and run repo setup commands dozens of times a week. Five real-world traps slip past human skimming:

1. **Invisible Unicode & ANSI smuggling (`ZT-UNI-001..004`):** Hidden Unicode Tag-block payloads (`U+E0000..U+E007F` — **`zero-trap` decodes and prints the smuggled ASCII text red-handed!**), Trojan Source BiDi overrides, clustered zero-width stealth chars, and ANSI/OSC 52 clipboard-hijack or hidden CSI escape sequences.
2. **MCPTox & agent config poisoning (`ZT-MCP-001..005`):** Hidden override directives inside MCP tool descriptions, cross-tool shadowing prompts, unbounded auto-approve / skip-permissions flags, local MCP gateways exposed on all network interfaces (`0.0.0.0`) or wildcard CORS origins, and cloud instance metadata SSRF probes.
3. **ClickFix, CI & supply-chain droppers (`ZT-SUP-001..007`):** Remote pipe-to-shell one-liners, base64/PowerShell encoded execution, malicious `package.json` lifecycle hooks, host credential-store harvesters, sensitive host symlink escapes, GitHub Actions untrusted expression injection inside `run:` shell blocks, and remote-fetch + shell droppers inside Python `setup.py` or Rust `build.rs`.
4. **Live secret leaks (`ZT-SEC-001..004`):** PEM private keys, high-entropy cloud/VCS/AI/payment/registry tokens (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Hugging Face, npm — with automatic placeholder-entropy filtering), hardcoded DB URI passwords, `.npmrc` `_authToken` / `.pypirc` passwords, and hardcoded `Bearer` JWTs.
5. **Context hygiene (`ZT-HYG-001..002`):** Hidden HTML comment prompt injections and Markdown image exfiltration beacons.

`zero-trap` compiles to a single **~450 KiB** stripped binary with **0 third-party crates** — so your security scanner cannot itself become a supply-chain attack surface.

---

## Built-In Portable Agent Skills (`skills/`)

Drop these portable `SKILL.md` workflow packs into Claude Code, Cursor, Codex, Antigravity, or OpenCode:

| Skill | Path | What it teaches your agent |
|---|---|---|
| **Skill & Prompt Auditor** | [`skills/zero-trap-skill-audit/SKILL.md`](skills/zero-trap-skill-audit/SKILL.md) | Scan third-party `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and `.cursorrules` before trusting them |
| **MCP Config Reviewer** | [`skills/zero-trap-mcp-review/SKILL.md`](skills/zero-trap-mcp-review/SKILL.md) | Catch MCPTox poisoning, SSRF metadata probes, permission bypasses, and exposed network bindings |
| **Secret & Memory Hygiene** | [`skills/zero-trap-secret-hygiene/SKILL.md`](skills/zero-trap-secret-hygiene/SKILL.md) | Gate Git commits, piped snippets, `.npmrc`, and local AI memory files against key leaks |

---

## 4-Line GitHub Action (Native SARIF 2.1.0) & `pre-commit`

### GitHub Code Scanning Action

```yaml
- uses: LX8/zero-trap@v0.2.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "zero-trap.sarif"
```

Pair with `github/codeql-action/upload-sarif@v3` pointing at `zero-trap.sarif`.

### `.zerotrapignore` & Inline Suppressions

- Place a `.zerotrapignore` file at your repo root (one path/prefix or `*suffix` per line) to skip fixtures or vendor test suites.
- Suppress an intentional single-line test fixture with an explicit trailing comment naming the rule ID (`zero-trap:ignore ZT-SUP-001`), or pass `--no-ignore` in strict CI audits.
- Works with the `pre-commit` framework via [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) or natively via `zero-trap init-hook`.

---

## 22 Deterministic Rules (5 Categories)

Run `zero-trap rules` or `zero-trap rules --json` at any time:

| Category | Rule IDs | Severity | Detects |
|---|---|---|---|
| **Unicode & Terminal Injection** | `ZT-UNI-001` .. `ZT-UNI-004` | Critical / High | Unicode Tag block (`U+E0000..E007F` + live ASCII decode), Trojan Source BiDi overrides, clustered zero-width chars, ANSI/OSC 52 clipboard hijack & hidden CSI escapes |
| **MCP & Skill Poisoning** | `ZT-MCP-001` .. `ZT-MCP-005` | Critical / High | Coercive MCPTox override tags, cross-tool shadowing / covert exfil prompts, unbounded permission bypass flags, all-interface MCP exposure / wildcard CORS, cloud IMDS metadata SSRF probes |
| **ClickFix & Supply Chain** | `ZT-SUP-001` .. `ZT-SUP-007` | Critical / High | Remote pipe-to-shell droppers, obfuscated base64 / encoded PowerShell execution, risky `package.json` install hooks, host credential harvest commands, sensitive host symlink escapes, GitHub Actions `run:` expression injection, malicious `setup.py`/`build.rs` build droppers |
| **Secret Leaks** | `ZT-SEC-001` .. `ZT-SEC-004` | Critical / High | PEM private keys, live AWS/GitHub/OpenAI/Anthropic/Stripe/Slack/Google/HF/npm tokens (placeholder-filtered), hardcoded DB URI passwords, `.npmrc`/`.pypirc`/Bearer JWT secrets |
| **Context Hygiene** | `ZT-HYG-001` .. `ZT-HYG-002` | Medium | Hidden HTML comment prompt injections, Markdown image exfiltration beacons |

---

## Reproducible Proof: Built-In Mayo Severe Self-Test

Instead of vague claims, `zero-trap` embeds its adversarial regression suite directly inside the binary (`zero-trap self-test`):

- **30 / 30 planted real-world attacks caught** (`S_Mayo = 1.0000`) in ~1.2 ms — including verified ASCII decoding of invisible Unicode Tag smuggling.
- **6 / 6 clean benign negative controls passed** (`FPR = 0.0000`) — including safe GitHub Actions `env:` indirection, placeholder `.env.example`, clean `SKILL.md`, and inline suppression handling.
- **Dogfooded in CI on Ubuntu + macOS:** `cargo test --release` verifies `zero-trap` scans its own docs, skills, and GitHub workflow files with zero false positives.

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
