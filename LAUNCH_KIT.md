# zero-trap v0.2.0 — Synchronized Launch Kit (Jan 5–7, 2027 Peak Window)

> **Social/HN Outbound Lock:** `outbound_transmitted = false` · `auto_send_allowed = false` · `founder_signoff_required = true`
> **Why NOT New Year's Eve:** Empirical Uirapuru data (`ops/oss_virality_patterns_2026.v1.json`) shows holiday/off-peak submissions lose 70%+ of initial HN front-page velocity. Optimal launch window: **Tue Jan 5 or Wed Jan 6, 2027 at `15:30 CET` (`09:30 EST`)** when US East + Europe + Brazil engineers return to work.

---

## 1. Show HN Submission (Tue Jan 5, 2027 · `15:30 CET` / `09:30 EST`)

- **Title:** `Show HN: Zero-Trap – 0-dependency Rust CLI to audit AI skills, MCP configs & CI traps`
- **URL:** `https://github.com/LX8/zero-trap`
- **Founder First Comment (post within 60 seconds):**

> Hi HN — I built `zero-trap` because every week I clone community MCP servers or paste `SKILL.md` files into Claude Code, Cursor, or Codex, and I wanted a fast pre-flight trust gate that didn't itself pull in 80 transitive packages or phone home to a cloud LLM.
>
> So `zero-trap` is strictly **0 external crates** (Rust `std` only), `#![forbid(unsafe_code)]`, ~378 KiB stripped, 100% offline, and emits human text, `--json`, or GitHub Code Scanning `--sarif` 2.1.0 in ~2 ms.
>
> The fastest way to try it on your own machine:
>
> ```bash
> brew tap LX8/tap && brew install zero-trap
> zero-trap audit-agents   # read-only offline scan of ~/.claude, ~/.cursor, ~/.codex, MCP configs
> zero-trap self-test      # 30 planted real-world attacks + 6 clean benign controls (~1 ms)
> ```
>
> What its 22 deterministic rules catch:
> - Invisible Unicode Tag-block smuggling (`U+E0000..U+E007F` — decodes & prints the hidden ASCII payload red-handed), Trojan Source BiDi overrides, zero-width clusters, and ANSI/OSC 52 terminal escape injections
> - MCPTox hidden override tags, cross-tool shadowing, permission-bypass flags, exposed `0.0.0.0` / wildcard CORS local MCP binds, and cloud IMDS metadata SSRF probes
> - ClickFix pipe-to-shell droppers, base64/PowerShell encoded commands, risky `package.json` install hooks, GitHub Actions untrusted `run:` expression injections, malicious `setup.py` / `build.rs` build droppers, and credential-store harvesters
> - PEM private keys, live cloud/AI/VCS/registry API keys (with placeholder filtering), DB URI passwords, `.npmrc` / `.pypirc` / Bearer JWT leaks, and Markdown image exfil beacons
>
> Also includes `.zerotrapignore`, inline rule suppressions, `zero-trap init-hook` for Git pre-commit, 3 drop-in `SKILL.md` packs, and a 4-line GitHub SARIF Action under OSI `AGPL-3.0-or-later`.
>
> Honest limitation: deterministic static rules will not catch novel runtime obfuscation or semantic social engineering — it's Layer 1 fast pre-flight hygiene, not a sandbox replacement. If you find a bypass, open an issue and I'll turn it into a permanent regression test in `src/self_test.rs`.

---

## 2. Staggered Reddit Cross-Launch (Same Day +2h / +4h)

- **`r/rust` (`17:30 CET`):** `zero-trap v0.2.0: 0-dependency std-only Rust CLI (~378 KiB, forbid(unsafe_code)) scanning AI agent skills, MCP configs & GitHub Actions for prompt/supply-chain traps`
- **`r/LocalLLaMA` & `r/ClaudeAI` (`19:00 CET`):** `Run "zero-trap audit-agents" to offline-audit your ~/.claude, ~/.cursor, and MCP configs for invisible Unicode prompt injections & MCPTox in ~2ms (0 deps)`
- **`r/netsec` (Wed Jan 6 `15:30 CET`):** `zero-trap (AGPL-3.0): 0-dep Rust scanner with 30 built-in adversarial self-tests for Unicode Tag smuggling (with live ASCII decoder), OSC 52, MCPTox, ClickFix & GHA injection`

---

## 3. Evergreen Directory PRs (Wed–Thu Jan 6–7)

1. **`This Week in Rust` (`rust-lang/this-week-in-rust`)** — Project Updates PR:
   `[zero-trap v0.2.0](https://github.com/LX8/zero-trap) — 0-dependency std-only Rust CLI, Homebrew formula & SARIF scanner decoding hidden Unicode prompt injections and blocking MCPTox, ClickFix, GitHub Actions injections, and secret leaks in ~2 ms.`
2. **`Awesome-MCP-Servers` / `Awesome-Claude-Skills` / `Awesome-AI-Security`:**
   `- [zero-trap](https://github.com/LX8/zero-trap) — Offline 0-dependency Rust CLI (audit-agents + SARIF Action + 3 SKILL.md packs) catching Unicode smuggling, MCPTox & ClickFix traps (AGPL-3.0).`

---

## 4. LinkedIn Launch Post (Tue Jan 5 `13:30 CET` — Repo Link in Comment #1)

> Before you paste another community `SKILL.md` or clone an MCP server into Claude Code, Cursor, or Codex, run one offline command:
>
> `zero-trap audit-agents`
>
> We just released **zero-trap v0.2.0** at Lx8 Labs (open source under `AGPL-3.0-or-later` + our Peace, Life & Environment Covenant):
> - **0 external crates** (pure Rust standard library, `#![forbid(unsafe_code)]`, ~378 KiB binary)
> - **22 deterministic rules** catching & decoding invisible Unicode Tag injections, ANSI/OSC 52 tricks, MCPTox tool poisoning, ClickFix droppers, GitHub Actions injections, malicious `setup.py`/`build.rs` hooks, and live API secrets
> - **30 / 30** planted attacks caught + **6 / 6** clean controls in `zero-trap self-test` (~1 ms)
> - Ships with **Homebrew install**, **`zero-trap init-hook`**, **3 portable `SKILL.md` packs**, and a **4-line GitHub SARIF Action**
> - **100% offline, zero cloud telemetry**
>
> GitHub repo + Homebrew install command in the first comment. Red-team it and send us any bypass you find!
