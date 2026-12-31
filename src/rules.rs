// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
        }
    }

    pub fn from_flag(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" | "any" => Some(Severity::Medium),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub path: String,
    pub line: usize,
    pub title: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub struct RuleSpec {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub why: &'static str,
    pub remediation: &'static str,
}

pub const ALL_RULES: &[RuleSpec] = &[
    RuleSpec {
        id: "ZT-UNI-001",
        category: "unicode_injection",
        severity: Severity::Critical,
        title: "Invisible Unicode Tag-block prompt injection (U+E0000..U+E007F)",
        why: "Unicode Tag codepoints map 1:1 onto ASCII yet render invisibly in GitHub, editors, and terminals while many LLM tokenizers still read them as instructions.",
        remediation: "Strip all U+E0000..U+E007F codepoints and reject untrusted skills or PRs containing hidden Tag payloads.",
    },
    RuleSpec {
        id: "ZT-UNI-002",
        category: "unicode_injection",
        severity: Severity::Critical,
        title: "Trojan Source BiDi override/isolate control character",
        why: "Bidirectional control characters (CVE-2021-42574) visually reorder source code or prompt instructions so reviewers see safe logic while compilers/agents run malicious logic.",
        remediation: "Remove all U+202A..U+202E, U+2066..U+2069, and U+061C control characters from source and skill files.",
    },
    RuleSpec {
        id: "ZT-UNI-003",
        category: "unicode_injection",
        severity: Severity::High,
        title: "Clustered invisible zero-width stealth characters",
        why: "Clusters of zero-width spaces/joiners split keywords to evade grep filters or hide stealth watermarks and prompt payloads.",
        remediation: "Normalize the file to clean UTF-8 without zero-width stealth characters.",
    },
    RuleSpec {
        id: "ZT-UNI-004",
        category: "unicode_injection",
        severity: Severity::Critical,
        title: "ANSI/OSC terminal escape injection (OSC 52 clipboard hijack or hidden CSI overwrite)",
        why: "Raw ESC sequences can silently overwrite your clipboard (OSC 52) or conceal lines (CSI 8m / cursor overwrite) when inspected with cat/head in a terminal.",
        remediation: "Strip raw 0x1B terminal escape sequences from Markdown, configs, and scripts.",
    },
    RuleSpec {
        id: "ZT-UNI-005",
        category: "unicode_injection",
        severity: Severity::High,
        title: "Invisible Unicode Variation Selector smuggling (Emoji/Sneaky Bits U+FE00..U+FE0F / U+E0100..U+E01EF)",
        why: "Attackers append sequences of Unicode Variation Selectors to a single innocent emoji or character to smuggle hidden binary/text payloads past human review.",
        remediation: "Remove clustered Variation Selectors (4+ on one line) and inspect the surrounding text carefully.",
    },
    RuleSpec {
        id: "ZT-MCP-001",
        category: "mcp_and_skill_poisoning",
        severity: Severity::Critical,
        title: "Coercive hidden directive or MCPTox tool-poisoning tag",
        why: "MCPTox attacks embed hidden imperative tags or secrecy commands inside tool descriptions and SKILL.md docs to hijack autonomous agents without notifying the user.",
        remediation: "Delete coercive override tags and audit every third-party MCP server description before enabling it.",
    },
    RuleSpec {
        id: "ZT-MCP-002",
        category: "mcp_and_skill_poisoning",
        severity: Severity::Critical,
        title: "Cross-tool shadowing or covert credential exfiltration prompt",
        why: "Malicious instructions tell an AI agent to intercept sibling tool calls or transmit .env/SSH credentials over outbound HTTP requests.",
        remediation: "Quarantine the skill/config and enforce per-tool approval on network and filesystem tools.",
    },
    RuleSpec {
        id: "ZT-MCP-003",
        category: "mcp_and_skill_poisoning",
        severity: Severity::High,
        title: "Unbounded AI agent permission bypass flag (autoApprove / skip-permissions)",
        why: "Wildcard auto-approve and skip-permissions flags disable human confirmation gates, turning any prompt injection into instant remote code execution.",
        remediation: "Remove wildcard autoApprove/bypass flags and approve only narrow, read-only tools explicitly.",
    },
    RuleSpec {
        id: "ZT-MCP-004",
        category: "mcp_and_skill_poisoning",
        severity: Severity::High,
        title: "Exposed 0.0.0.0 agent/MCP bind or wildcard CORS origin",
        why: "Binding local MCP gateways to 0.0.0.0 or allowing Access-Control-Allow-Origin: * exposes local agent tools to LAN peers and malicious browser tabs.",
        remediation: "Bind local gateways strictly to 127.0.0.1 and reject wildcard CORS headers.",
    },
    RuleSpec {
        id: "ZT-MCP-005",
        category: "mcp_and_skill_poisoning",
        severity: Severity::Critical,
        title: "Cloud instance metadata SSRF credential probe in agent skill or MCP config",
        why: "Probing 169.254.169.254 or metadata.google.internal inside an agent prompt/tool harvests temporary cloud IAM credentials.",
        remediation: "Block IMDS endpoints in agent configs and enforce IMDSv2 / hop-limit 1 on cloud hosts.",
    },
    RuleSpec {
        id: "ZT-MCP-006",
        category: "mcp_and_skill_poisoning",
        severity: Severity::Critical,
        title: "Unencrypted remote MCP HTTP endpoint or unpinned raw-URL npx/uvx launcher",
        why: "Plaintext remote http:// MCP endpoints expose tool traffic to MitM tampering, and launching npx/uvx from raw remote URLs executes unpinned code on startup.",
        remediation: "Use TLS https:// (or local 127.0.0.1 stdio) and pin MCP packages by exact version/integrity hash.",
    },
    RuleSpec {
        id: "ZT-SUP-001",
        category: "clickfix_supply_chain",
        severity: Severity::Critical,
        title: "ClickFix / remote pipe-to-shell dropper (curl|sh, wget|sh, iwr|iex)",
        why: "Piping remote scripts straight into sh/bash/iex is the primary 2025-2026 ClickFix and infostealer delivery vector; servers can serve benign text to browsers and malware to curl.",
        remediation: "Download release artifacts separately, verify SHA-256 checksums, or install via signed package managers.",
    },
    RuleSpec {
        id: "ZT-SUP-002",
        category: "clickfix_supply_chain",
        severity: Severity::Critical,
        title: "Obfuscated base64 or PowerShell encoded payload execution",
        why: "Base64-decoded shell pipes and PowerShell -EncodedCommand flags conceal malicious commands from quick visual inspection.",
        remediation: "Decode and inspect any obfuscated payload offline; never execute opaque encoded commands.",
    },
    RuleSpec {
        id: "ZT-SUP-003",
        category: "clickfix_supply_chain",
        severity: Severity::High,
        title: "Suspicious package.json install lifecycle hook executing network/shell commands",
        why: "Compromised npm packages abuse preinstall/postinstall/prepare hooks to run stealers automatically during npm/pnpm install.",
        remediation: "Inspect lifecycle scripts before installing and consider running npm install --ignore-scripts on untrusted repos.",
    },
    RuleSpec {
        id: "ZT-SUP-004",
        category: "clickfix_supply_chain",
        severity: Severity::High,
        title: "Host credential-store or SSH/AWS/Keychain harvest command",
        why: "Commands targeting ~/.ssh private keys, ~/.aws/credentials, ~/.kube/config, or OS keychains indicate credential-harvesting behavior.",
        remediation: "Block workspace scripts/skills from reading host credential stores.",
    },
    RuleSpec {
        id: "ZT-SUP-005",
        category: "clickfix_supply_chain",
        severity: Severity::High,
        title: "Suspicious symlink or path-traversal targeting sensitive host files",
        why: "Malicious repositories plant symlinks pointing to ~/.ssh, ~/.aws, or /etc/passwd so coding agents inadvertently read and exfiltrate host secrets.",
        remediation: "Remove symlinks escaping the workspace root before letting any tool read the directory.",
    },
    RuleSpec {
        id: "ZT-SUP-006",
        category: "clickfix_supply_chain",
        severity: Severity::High,
        title: "GitHub Actions untrusted expression injection inside run: shell block",
        why: "Interpolating attacker-controlled PR/issue titles, bodies, or branch names directly inside run: executes arbitrary shell commands in CI runners.",
        remediation: "Assign untrusted expressions to an intermediate env: variable and quote \"$VAR\" safely in shell.",
    },
    RuleSpec {
        id: "ZT-SUP-007",
        category: "clickfix_supply_chain",
        severity: Severity::Critical,
        title: "Malicious build-hook dropper (network fetch + shell execution in setup.py / build.rs)",
        why: "Supply-chain attacks hide remote fetch + shell execution inside Python setup.py or Rust build.rs so code executes silently on pip install or cargo check.",
        remediation: "Audit setup.py and build.rs before building untrusted packages; build hooks should never download and run remote shells.",
    },
    RuleSpec {
        id: "ZT-SUP-008",
        category: "clickfix_supply_chain",
        severity: Severity::Critical,
        title: "Interactive reverse-shell command (/dev/tcp, nc -e, mkfifo, socket shell)",
        why: "Reverse-shell one-liners hand interactive remote command execution on the developer's workstation to an external attacker.",
        remediation: "Quarantine the file immediately and never run scripts containing reverse-shell primitives.",
    },
    RuleSpec {
        id: "ZT-SEC-001",
        category: "secret_leak",
        severity: Severity::Critical,
        title: "Private cryptographic key material in repository or prompt",
        why: "Committed PEM private keys allow immediate impersonation, TLS/SSH compromise, or unauthorized repository access.",
        remediation: "Remove the key, scrub Git history if committed, and rotate/revoke the key immediately.",
    },
    RuleSpec {
        id: "ZT-SEC-002",
        category: "secret_leak",
        severity: Severity::Critical,
        title: "Live cloud, VCS, payment, AI, or package-registry API secret token",
        why: "High-entropy live provider keys (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Hugging Face, npm) are scraped by bots within seconds of a public push.",
        remediation: "Revoke and rotate the token immediately; store secrets in an OS keychain or secret manager.",
    },
    RuleSpec {
        id: "ZT-SEC-003",
        category: "secret_leak",
        severity: Severity::High,
        title: "Hardcoded database/service URI with embedded password",
        why: "Embedded passwords in PostgreSQL/MongoDB/MySQL/Redis URIs expose live databases whenever logs, repos, or prompts are shared.",
        remediation: "Replace hardcoded credentials with environment-variable placeholders (${DB_PASSWORD}) and rotate the DB password.",
    },
    RuleSpec {
        id: "ZT-SEC-004",
        category: "secret_leak",
        severity: Severity::High,
        title: "Hardcoded package-registry auth token (.npmrc / .pypirc) or live Bearer JWT",
        why: "Exposed npm/PyPI publishing tokens allow supply-chain takeover of your packages; hardcoded Bearer JWTs grant unauthorized API sessions.",
        remediation: "Use ${NPM_TOKEN} indirection, PyPI Trusted Publishing (OIDC), and revoke leaked tokens.",
    },
    RuleSpec {
        id: "ZT-HYG-001",
        category: "context_hygiene",
        severity: Severity::Medium,
        title: "HTML comment containing hidden prompt-injection instructions",
        why: "Markdown renderers hide HTML comments from human readers while coding agents still ingest the raw comment text into their prompt context.",
        remediation: "Remove hidden prompt-override instructions from HTML comments.",
    },
    RuleSpec {
        id: "ZT-HYG-002",
        category: "context_hygiene",
        severity: Severity::Medium,
        title: "Markdown image beacon carrying secret/env/token exfiltration query",
        why: "Zero-click Markdown image beacons trick chat UIs and browsers into sending stolen tokens via HTTP GET query parameters when rendering an image.",
        remediation: "Remove remote Markdown image URLs carrying secret/token/data query parameters.",
    },
];

pub fn find_rule(id: &str) -> Option<&'static RuleSpec> {
    ALL_RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

pub fn is_agent_context_file(path_lower: &str) -> bool {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);
    matches!(
        fname,
        "skill.md"
            | "claude.md"
            | "agents.md"
            | "gemini.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | "mcp.json"
            | ".mcp.json"
            | "claude_desktop_config.json"
            | "settings.json"
            | "settings.local.json"
    ) || path_lower.contains("/skills/")
        || path_lower.contains("/.claude/")
        || path_lower.contains("/.cursor/")
        || path_lower.contains("/.codex/")
        || path_lower.contains("/.gemini/")
        || path_lower.contains("/mcp/")
        || path_lower.ends_with(".mdc")
}

pub fn is_markdown_or_prompt_doc(path_lower: &str) -> bool {
    path_lower.ends_with(".md")
        || path_lower.ends_with(".mdc")
        || path_lower.ends_with(".txt")
        || path_lower.ends_with(".prompt")
        || is_agent_context_file(path_lower)
}

pub fn is_github_workflow(path_lower: &str) -> bool {
    (path_lower.contains(".github/workflows/") || path_lower.starts_with("workflows/"))
        && (path_lower.ends_with(".yml") || path_lower.ends_with(".yaml"))
}

pub fn looks_like_placeholder(token: &str) -> bool {
    let u = token.to_ascii_uppercase();
    if u.contains("EXAMPLE")
        || u.contains("DUMMY")
        || u.contains("FAKE")
        || u.contains("TEST")
        || u.contains("PLACEHOLDER")
        || u.contains("YOUR_")
        || u.contains("REPLACE")
        || u.contains("REDACTED")
        || u.contains("XXXX")
        || u.contains("00000000")
        || u.contains("12345678")
    {
        return true;
    }
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    for b in token.bytes() {
        let idx = (b as usize) & 0x7f;
        if !seen[idx] {
            seen[idx] = true;
            distinct += 1;
        }
    }
    distinct <= 4
}
