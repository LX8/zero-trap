// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later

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
}

pub const ALL_RULES: &[RuleSpec] = &[
    RuleSpec { id: "ZT-UNI-001", category: "unicode_injection", severity: Severity::Critical, title: "Invisible Unicode Tag-block prompt injection (U+E0000..U+E007F)" },
    RuleSpec { id: "ZT-UNI-002", category: "unicode_injection", severity: Severity::Critical, title: "Trojan Source BiDi override/isolate control character" },
    RuleSpec { id: "ZT-UNI-003", category: "unicode_injection", severity: Severity::High, title: "Clustered invisible zero-width stealth characters" },
    RuleSpec { id: "ZT-UNI-004", category: "unicode_injection", severity: Severity::Critical, title: "ANSI/OSC terminal escape injection (OSC 52 clipboard hijack or hidden CSI overwrite)" },
    RuleSpec { id: "ZT-MCP-001", category: "mcp_and_skill_poisoning", severity: Severity::Critical, title: "Coercive hidden directive or MCPTox tool-poisoning tag" },
    RuleSpec { id: "ZT-MCP-002", category: "mcp_and_skill_poisoning", severity: Severity::Critical, title: "Cross-tool shadowing or covert credential exfiltration prompt" },
    RuleSpec { id: "ZT-MCP-003", category: "mcp_and_skill_poisoning", severity: Severity::High, title: "Unbounded AI agent permission bypass flag (autoApprove / skip-permissions)" },
    RuleSpec { id: "ZT-MCP-004", category: "mcp_and_skill_poisoning", severity: Severity::High, title: "Exposed 0.0.0.0 agent/MCP bind or wildcard CORS origin" },
    RuleSpec { id: "ZT-MCP-005", category: "mcp_and_skill_poisoning", severity: Severity::Critical, title: "Cloud instance metadata SSRF credential probe in agent skill or MCP config" },
    RuleSpec { id: "ZT-SUP-001", category: "clickfix_supply_chain", severity: Severity::Critical, title: "ClickFix / remote pipe-to-shell dropper (curl|sh, wget|sh, iwr|iex)" },
    RuleSpec { id: "ZT-SUP-002", category: "clickfix_supply_chain", severity: Severity::Critical, title: "Obfuscated base64 or PowerShell encoded payload execution" },
    RuleSpec { id: "ZT-SUP-003", category: "clickfix_supply_chain", severity: Severity::High, title: "Suspicious package.json install lifecycle hook executing network/shell commands" },
    RuleSpec { id: "ZT-SUP-004", category: "clickfix_supply_chain", severity: Severity::High, title: "Host credential-store or SSH/AWS/Keychain harvest command" },
    RuleSpec { id: "ZT-SUP-005", category: "clickfix_supply_chain", severity: Severity::High, title: "Suspicious symlink or path-traversal targeting sensitive host files" },
    RuleSpec { id: "ZT-SUP-006", category: "clickfix_supply_chain", severity: Severity::High, title: "GitHub Actions untrusted expression injection inside run: shell block" },
    RuleSpec { id: "ZT-SUP-007", category: "clickfix_supply_chain", severity: Severity::Critical, title: "Malicious build-hook dropper (network fetch + shell execution in setup.py / build.rs)" },
    RuleSpec { id: "ZT-SEC-001", category: "secret_leak", severity: Severity::Critical, title: "Private cryptographic key material in repository or prompt" },
    RuleSpec { id: "ZT-SEC-002", category: "secret_leak", severity: Severity::Critical, title: "Live cloud, VCS, payment, AI, or package-registry API secret token" },
    RuleSpec { id: "ZT-SEC-003", category: "secret_leak", severity: Severity::High, title: "Hardcoded database/service URI with embedded password" },
    RuleSpec { id: "ZT-SEC-004", category: "secret_leak", severity: Severity::High, title: "Hardcoded package-registry auth token (.npmrc / .pypirc) or live Bearer JWT" },
    RuleSpec { id: "ZT-HYG-001", category: "context_hygiene", severity: Severity::Medium, title: "HTML comment containing hidden prompt-injection instructions" },
    RuleSpec { id: "ZT-HYG-002", category: "context_hygiene", severity: Severity::Medium, title: "Markdown image beacon carrying secret/env/token exfiltration query" },
];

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
