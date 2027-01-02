# zero-trap v0.4.4 — Synchronized Launch Kit (Jan 6–7, 2027 Peak Window)

> **Social/HN Outbound Lock:** `outbound_transmitted = false` · `auto_send_allowed = false` · `founder_signoff_required = true`
> **Optimal launch window:** **Thu Jan 7, 2027 at `15:30 CET` (`09:30 EST`)** (48h after Tue Jan 5 `tupa-epistemic-verifier` Show HN #1 so neither cannibalizes the other).

---

## 1. Show HN Submission (Thu Jan 7, 2027 · `15:30 CET` / `09:30 EST`)

- **Title:** `Show HN: Zero-Trap – 0-dep Rust CLI + WASM scanner for AI/MCP/ClickFix traps`
- **URL:** `https://github.com/LX8/zero-trap` (with live zero-upload browser WASM demo linked right at the top: `https://lx8.github.io/zero-trap/`)
- **Founder First Comment (post within 60 seconds):**

> Hi HN — I built `zero-trap` because every week I paste community `SKILL.md` files or clone third-party MCP servers into Claude Code, Cursor, or Codex, and I wanted a fast pre-flight trust gate that didn't itself pull in 80 transitive packages or phone home to a cloud LLM.
>
> You can try it immediately in browser RAM with zero installs and zero uploads (compiled from the exact same zero-dependency Rust crate to WebAssembly):
> https://lx8.github.io/zero-trap/
>
> Or run it locally on your own machine:
>
> ```bash
> brew tap LX8/tap && brew install zero-trap
> zero-trap audit-agents               # read-only offline scan across 40 Claude/Cursor/Codex/Antigravity/Windsurf/Zed/Obscura/Hermes MCP paths
> zero-trap sanitize SKILL.md > ok.md  # deterministically disarm hidden Unicode/Emoji/BiDi/ANSI traps
> zero-trap self-test                  # 34 planted real-world attacks + 11 clean benign controls (~1.3 ms)
> ```
>
> What its 25 deterministic rules catch:
> - Invisible Unicode Tag smuggling (`U+E0000..U+E007F` — decodes & prints the hidden ASCII payload red-handed), Emoji Variation-Selector smuggling ("Sneaky Bits"), Trojan Source BiDi overrides, zero-width clusters, and ANSI/OSC 52 terminal escape injections
> - MCPTox hidden override tags, cross-tool shadowing, permission-bypass flags, exposed `0.0.0.0` / wildcard CORS local MCP binds, cloud IMDS metadata SSRF probes, and plaintext remote HTTP MCPs / raw-URL launchers
> - ClickFix pipe-to-shell droppers, base64/PowerShell encoded commands, risky `package.json` install hooks, GitHub Actions untrusted `run:` expression injections, malicious `setup.py` / `build.rs` build droppers, and interactive reverse shells
> - PEM private keys, live cloud/AI/VCS/registry API keys (placeholder-filtered), DB URI passwords, `.npmrc` / `.pypirc` / Bearer JWT leaks, and Markdown image exfil beacons
>
> Zero external crates (`Cargo.toml` has 0 dependencies), native CLI + all 25 rules are `#![forbid(unsafe_code)]`, plus `.zerotrapignore`, inline rule suppressions, `zero-trap explain <RULE>`, `zero-trap init-hook`, 3 drop-in `SKILL.md` packs, and a 4-line GitHub SARIF Action under OSI `AGPL-3.0-or-later`.
>
> Honest limitation: deterministic static rules will not catch novel runtime obfuscation or semantic social engineering — it's Layer 1 fast pre-flight hygiene, not a sandbox replacement. If you find a bypass, open an issue and I'll turn it into a permanent regression test in `src/self_test.rs`.

---

## 2. Staggered Reddit Cross-Launch (Thu Jan 7 +2h / +4h)

- **`r/rust` (`17:30 CET`):** `zero-trap v0.4.4: 0-dependency std-only Rust CLI + 64.2 KiB WASM scanner & sanitizer for AI skills, MCP configs & GitHub Actions`
- **`r/LocalLLaMA` & `r/ClaudeAI` (`19:00 CET`):** `Try zero-trap in browser WASM (zero uploads) or run "zero-trap audit-agents" across 40 local agent paths (incl. Obscura & Hermes) to catch invisible Unicode/Emoji prompt injections & poisoned MCP configs`
- **`r/netsec` (Fri Jan 8 `15:30 CET`):** `zero-trap v0.4.4 (AGPL-3.0): 0-dep Rust + WASM detector & sanitizer with 45 built-in Mayo self-tests (34 attacks + 11 clean controls) for Unicode Tag decoding, Emoji Sneaky Bits, OSC 52, MCPTox, ClickFix, reverse shells & GHA injection`

---

## 3. Evergreen Directory PRs (Wed Jan 6 `11:30 CET`)

1. **`This Week in Rust` (`rust-lang/this-week-in-rust`):**
   `[zero-trap v0.4.4](https://github.com/LX8/zero-trap) — 0-dependency std-only Rust CLI, live 64.2 KiB WebAssembly playground, Homebrew formula & SARIF scanner/sanitizer auditing 40 local AI agent config paths and disarming Unicode/Emoji prompt injections, MCPTox, ClickFix, reverse shells, GitHub Actions injections & secret leaks.`
2. **`Awesome-MCP-Servers` / `Awesome-Claude-Skills` / `Awesome-AI-Security`:**
   `- [zero-trap](https://github.com/LX8/zero-trap) — Offline 0-dependency Rust CLI & live WASM playground (audit-agents + SARIF Action + 3 SKILL.md packs) catching Unicode/Emoji smuggling, MCPTox & ClickFix traps (AGPL-3.0).`
