# zero-trap

**Catch hidden AI prompt injections, poisoned MCP configs, ClickFix droppers, and leaked API keys in milliseconds — with zero external crates, zero `unsafe` blocks, and zero cloud telemetry.**

> **One job, done honestly:** Scan untrusted `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `mcp.json`, `package.json`, and workspace repositories *before* your coding agent or terminal trusts them.

![zero-trap demo catching Unicode Tag smuggling, MCPTox tool poisoning, ClickFix droppers, and live API secrets in under 2 ms](docs/assets/zero-trap-demo.svg)

---

## 10-Second Quickstart

Requires only `rustc` / `cargo` (Rust standard library only — **0 external crates in `Cargo.toml`**):

```bash
git clone https://github.com/LX8/zero-trap.git
cd zero-trap
cargo build --release

# 1. Verify the scanner itself against 26 planted attacks + 4 clean benign controls
./target/release/zero-trap self-test

# 2. Scan any repository, skill directory, or MCP config in milliseconds
./target/release/zero-trap scan .
./target/release/zero-trap scan ~/.claude/skills --json

# 3. Audit clipboard / web markdown before saving it locally
pbpaste | ./target/release/zero-trap check-stdin --name SKILL.md
```

---

## Why `zero-trap` Exists

In 2026, developers paste third-party `SKILL.md` files, clone community MCP servers, and run quick-start repo commands dozens of times a week. Four real-world traps routinely slip past human skimming:

1. **Invisible Unicode smuggling:** Hidden Unicode Tag-block payloads (`U+E0000..U+E007F`), Trojan Source BiDi overrides, and clustered zero-width characters invisible in GitHub/IDE diffs.
2. **MCPTox & agent config poisoning:** Hidden override directives embedded inside MCP tool descriptions, cross-tool shadowing prompts, unbounded auto-approve / skip-permissions flags, and local MCP gateways exposed on all network interfaces (`0.0.0.0`) or wildcard CORS origins.
3. **ClickFix & supply-chain droppers:** Remote pipe-to-shell commands, base64-decoded or encoded PowerShell execution one-liners, malicious `package.json` install lifecycle scripts, sensitive symlink escapes, and credential-store harvesters.
4. **Live secret leaks:** PEM private keys, high-entropy cloud/VCS/AI/payment tokens (with built-in placeholder-entropy filtering), hardcoded database passwords, and Markdown image exfiltration beacons.

`zero-trap` compiles in ~2 seconds with **zero third-party dependencies** — so your security scanner cannot itself become a supply-chain attack surface.

---

## Built-In Portable Agent Skills (`skills/`)

Copy or install the included `SKILL.md` workflow packs for Claude Code, Cursor, Codex, Antigravity, or OpenCode:

| Skill | Path | What it teaches your agent |
|---|---|---|
| **Skill & Prompt Auditor** | [`skills/zero-trap-skill-audit/SKILL.md`](skills/zero-trap-skill-audit/SKILL.md) | Scan third-party `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, and `.cursorrules` before trusting them |
| **MCP Config Reviewer** | [`skills/zero-trap-mcp-review/SKILL.md`](skills/zero-trap-mcp-review/SKILL.md) | Catch MCPTox tool poisoning, permission bypasses, and exposed network bindings |
| **Secret & Memory Hygiene** | [`skills/zero-trap-secret-hygiene/SKILL.md`](skills/zero-trap-secret-hygiene/SKILL.md) | Gate Git commits, piped snippets, and local AI memory files against key leaks |

---

## 4-Line GitHub Action (Native SARIF 2.1.0)

Upload findings straight to the GitHub **Security -> Code Scanning** tab:

```yaml
- uses: LX8/zero-trap@v0.1.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "zero-trap.sarif"
```

Pair with `github/codeql-action/upload-sarif@v3` pointing at `zero-trap.sarif`.

---

## 17 Deterministic Rules (5 Categories)

Run `zero-trap rules` at any time to list every active rule:

| Category | Rule IDs | Severity | Detects |
|---|---|---|---|
| **Unicode Injection** | `ZT-UNI-001` .. `ZT-UNI-003` | Critical / High | Unicode Tag block (`U+E0000..E007F`), Trojan Source BiDi overrides, clustered zero-width stealth characters |
| **MCP & Skill Poisoning** | `ZT-MCP-001` .. `ZT-MCP-004` | Critical / High | Coercive MCPTox override tags, cross-tool shadowing / covert exfil prompts, unbounded permission bypass flags, all-interface MCP exposure / wildcard CORS |
| **ClickFix & Supply Chain** | `ZT-SUP-001` .. `ZT-SUP-005` | Critical / High | Remote pipe-to-shell droppers, obfuscated base64 / encoded PowerShell execution, risky `package.json` install hooks, host credential harvest commands, sensitive host symlink escapes |
| **Secret Leaks** | `ZT-SEC-001` .. `ZT-SEC-003` | Critical / High | PEM private keys, live AWS/GitHub/OpenAI/Anthropic/Stripe/Slack/Google API tokens (with placeholder filtering), hardcoded DB URIs with embedded passwords |
| **Context Hygiene** | `ZT-HYG-001` .. `ZT-HYG-002` | Medium | Hidden HTML comment prompt injections, Markdown image exfiltration beacons |

---

## Reproducible Proof: Built-In Mayo Severe Self-Test

Instead of vague marketing claims, `zero-trap` ships its own adversarial test suite inside the binary (`zero-trap self-test`):

- **26 / 26 planted real-world attacks caught** (`S_Mayo = 1.0000`)
- **4 / 4 clean benign negative controls passed** (`FPR = 0.0000`) — including normal UTF-8 prose, dummy placeholder tokens, clean MCP configs bound to `127.0.0.1`, and safe scripts.
- **Dogfooded in CI:** `cargo test --release` verifies `zero-trap` scans its own docs, skills, and workflow config with zero false positives.

---

## Honest Limits (Read Before Relying on This)

- `zero-trap` is a **fast, deterministic, offline static scanner** — it does **not** run an LLM, phone home, or execute code.
- Because it uses deterministic rules, a determined attacker can craft novel runtime obfuscation or semantic social engineering that static patterns will miss.
- Treat `zero-trap` as **Layer 1 fast pre-flight hygiene**, not a substitute for OS-level sandboxing, least-privilege credentials, or human code review.

---

## License & Peace Covenant

- **License:** [GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)](LICENSE) — OSI-approved strong network copyleft so anyone can audit, learn, and build openly, while proprietary SaaS wrappers cannot enclose modifications without sharing source.
- **Ethical Covenant:** See [ETHICS.md](ETHICS.md) — Lx8 Labs builds open public-good software strictly for peace, cooperation, human dignity, life, and environmental protection.

---

## Part of the Lx8 Labs Open Ecosystem

- **Lx8 Labs:** [lx8labs.com](https://lx8labs.com)
- **Formal Math & Science Meta-Verifier (Rust + Lean 4):** [LX8/tupa-epistemic-verifier](https://github.com/LX8/tupa-epistemic-verifier)
- **Local-First Runtime Defense Engine:** [Curupira](https://lx8labs.com/curupira)
