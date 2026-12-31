# zero-trap — Staged Launch Kit (Founder Sign-Off Required)

> **Epistemic & Outbound Lock:** `outbound_transmitted = false` · `auto_send_allowed = false` · `founder_signoff_required = true`
> Nothing in this kit has been published or pushed to any remote forge, Hacker News, Reddit, or social channel.

---

## 1. Pre-Publish Commands (GitHub + Codeberg Dual-Forge Mirror)

Run only after founder review:

```bash
cd ~/lx8/zero-trap

# 1. Create public GitHub repo under LX8 org and push
gh repo create LX8/zero-trap --public \
  --description "Catch hidden Unicode prompt injections, MCPTox tool poisoning, ClickFix traps & secret leaks in <3ms (0-dep Rust CLI + portable SKILL.md + SARIF)" \
  --source=. --remote=origin --push

# 2. Set GitHub discovery topics (high-signal 2026 search terms)
gh repo edit LX8/zero-trap \
  --add-topic rust --add-topic security --add-topic mcp --add-topic claude-code \
  --add-topic cursor --add-topic ai-agents --add-topic prompt-injection \
  --add-topic sarif --add-topic supply-chain-security --add-topic zero-dependencies

# 3. Tag v0.1.0 release (enables `uses: LX8/zero-trap@v0.1.0` Action)
git tag -a v0.1.0 -m "v0.1.0: 0-dep Rust CLI + 3 portable SKILL.md packs + SARIF Action + 26/26 Mayo self-test"
git push origin v0.1.0

# 4. Push resilient non-Big-Tech mirror to Codeberg (lx8labs/zero-trap)
# (after creating empty repo lx8labs/zero-trap on codeberg.org)
git remote add codeberg git@codeberg.org:lx8labs/zero-trap.git
git push codeberg main --tags
```

---

## 2. Show HN Submission (Optimal Window: Tue–Thu `15:00–16:30 CET` / `09:00–10:30 EST`)

- **Title:** `Show HN: Zero-Trap – 0-dependency Rust CLI + skills to catch AI/MCP/ClickFix traps`
- **URL:** `https://github.com/LX8/zero-trap`
- **Founder First Comment (post within 60 seconds of submission):**

> Hi HN — I built `zero-trap` because I got tired of blindly pasting community `SKILL.md` files, cloning third-party MCP servers, and auditing untrusted repos before letting a coding agent read them.
>
> Most existing scanners pull in dozens of Python/Node transitive packages or ask for an API key to send your repo to a cloud LLM. That felt backwards for a pre-flight trust gate.
>
> So `zero-trap` is strictly **0 external crates** (Rust `std` only), `#![forbid(unsafe_code)]`, offline, and emits human text, `--json`, or GitHub Code Scanning `--sarif` 2.1.0 in ~2 ms.
>
> What it checks across 17 deterministic rules:
> - Invisible Unicode Tag-block smuggling (`U+E0000..U+E007F`), Trojan Source BiDi overrides, and clustered zero-width stealth characters
> - MCPTox hidden override tags, cross-tool shadowing prompts, permission-bypass flags, and exposed `0.0.0.0` / wildcard CORS local MCP binds
> - ClickFix pipe-to-shell droppers, obfuscated base64/PowerShell execution, risky `package.json` install hooks, host credential harvest commands, and symlink escapes
> - PEM private keys, live high-entropy API tokens (with placeholder filtering), hardcoded DB passwords, and Markdown image exfil beacons
>
> It also ships 3 drop-in `SKILL.md` packs so Claude Code / Cursor / Codex can run it automatically, a 4-line GitHub Action, and a built-in `zero-trap self-test` (26 planted real-world attacks + 4 clean benign controls = 26/26 caught, 0 false positives).
>
> Honest limitation: deterministic rules won't catch novel semantic social engineering or obfuscated runtime exploits — it's Layer 1 fast static hygiene, not a sandbox replacement. If you find an evasion pattern, drop an issue and I'll turn it into a permanent regression case in `self_test.rs`.

---

## 3. Reddit Cross-Launch (Same Day, Staggered +2h / +4h)

### `r/rust`
- **Title:** `zero-trap: a 0-dependency Rust CLI (std-only, forbid(unsafe_code)) to scan AI agent skills, MCP configs & repos for prompt/supply-chain traps`
- **Focus:** Highlight zero-crate architecture, ~2 ms cold scan, SARIF 2.1.0 serializer written with zero serde/regex dependencies, and `cargo test --release` dogfooding its own docs with 0 false positives.

### `r/LocalLLaMA` & `r/ClaudeAI`
- **Title:** `I built a 0-dependency offline Rust scanner + SKILL.md pack to catch invisible Unicode prompt injections & poisoned MCP configs in ~2ms`
- **Focus:** Highlight `zero-trap scan ~/.claude/skills`, `pbpaste | zero-trap check-stdin`, `zero-trap self-test`, and 100% offline local-first guarantee.

### `r/netsec`
- **Title:** `zero-trap (AGPL-3.0): std-only Rust static scanner with 26 built-in adversarial self-tests for Unicode Tag smuggling, MCPTox & ClickFix`
- **Focus:** Honest threat model + invite red-teamers to submit evasion bypasses as new `self_test.rs` regression cases.

---

## 4. Evergreen Discovery PRs (Day 2–3)

1. **`This Week in Rust` (`rust-lang/this-week-in-rust`)** — Crate/Tool of the Week / Project Updates bullet:
   `[zero-trap](https://github.com/LX8/zero-trap) — 0-dependency Rust CLI & SARIF scanner catching hidden Unicode prompt injections, MCPTox poisoning, ClickFix traps, and secret leaks in <3 ms.`
2. **`Awesome-MCP-Servers` / `Awesome-Claude-Skills` / `Awesome-AI-Security`:**
   `- [zero-trap](https://github.com/LX8/zero-trap) — Offline 0-dependency Rust CLI, GitHub Action, and 3 portable SKILL.md packs for auditing skills & MCP configs (AGPL-3.0).`

---

## 5. LinkedIn Post (Personal + Lx8 Labs — Link in Comment #1)

> Every week developers clone a community MCP server or paste a `SKILL.md` file straight into Claude Code, Cursor, or Codex — and invisible Unicode tags, hidden tool-poisoning directives, and ClickFix one-liners slip straight past human review.
>
> So we built **zero-trap** at Lx8 Labs:
> - **0 external crates** (pure Rust standard library, `#![forbid(unsafe_code)]`)
> - **~2 ms offline scan** across 17 deterministic rules (Unicode Tag smuggling, BiDi Trojan Source, MCPTox, permission bypasses, ClickFix droppers, live API keys)
> - **26 / 26** planted real-world attacks caught in built-in `zero-trap self-test` (0 false positives on clean controls)
> - Ships with **3 drop-in `SKILL.md` agent workflows** + a **4-line GitHub SARIF Action**
> - Open source under **AGPL-3.0-or-later** + our Peace, Life & Environment Covenant (100% offline, zero cloud telemetry)
>
> Repo + quickstart link in the first comment. Red-team it and send us any bypass you find!
