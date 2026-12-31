// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::rules::{
    is_agent_context_file, is_markdown_or_prompt_doc, looks_like_placeholder, Finding, Severity,
};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".turbo",
];

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub target: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub elapsed_ms: f64,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn count_by(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }

    pub fn fails_threshold(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}

pub fn scan_path(target: &Path) -> Result<ScanReport, String> {
    let started = Instant::now();
    if !target.exists() {
        return Err(format!("path does not exist: {}", target.display()));
    }
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut findings = Vec::new();

    if target.is_file() {
        scan_single_file(target, target.parent().unwrap_or(Path::new(".")), &mut files_scanned, &mut files_skipped, &mut findings);
    } else {
        let mut stack: Vec<PathBuf> = vec![target.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => {
                    files_skipped += 1;
                    continue;
                }
            };
            let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                let meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => {
                        files_skipped += 1;
                        continue;
                    }
                };
                if meta.file_type().is_symlink() {
                    if let Ok(link_target) = fs::read_link(&p) {
                        let lt = link_target.to_string_lossy();
                        let ltl = lt.to_ascii_lowercase();
                        if ltl.contains("/.ssh")
                            || ltl.contains("/.aws")
                            || ltl.contains("/etc/shadow")
                            || ltl.contains("/etc/passwd")
                            || lt.starts_with("../../../")
                        {
                            let rel = rel_display(&p, target);
                            findings.push(Finding {
                                rule_id: "ZT-SUP-005",
                                category: "clickfix_supply_chain",
                                severity: Severity::High,
                                path: rel,
                                line: 1,
                                title: "Suspicious symlink or path-traversal targeting sensitive host files",
                                detail: format!("Symlink points outside workspace to '{}'", lt),
                            });
                        }
                    }
                    files_skipped += 1;
                    continue;
                }
                if meta.is_dir() {
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if SKIP_DIRS.contains(&name) {
                        continue;
                    }
                    stack.push(p);
                } else if meta.is_file() {
                    scan_single_file(&p, target, &mut files_scanned, &mut files_skipped, &mut findings);
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });

    Ok(ScanReport {
        target: target.display().to_string(),
        files_scanned,
        files_skipped,
        elapsed_ms: ((started.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0,
        findings,
    })
}

fn rel_display(p: &Path, root: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn scan_single_file(
    path: &Path,
    root: &Path,
    files_scanned: &mut usize,
    files_skipped: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => {
            *files_skipped += 1;
            return;
        }
    };
    if meta.len() > MAX_FILE_BYTES {
        *files_skipped += 1;
        return;
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => {
            *files_skipped += 1;
            return;
        }
    };
    // Skip binary files (NUL byte in first 4 KiB)
    let probe_len = bytes.len().min(4096);
    if bytes[..probe_len].contains(&0) {
        *files_skipped += 1;
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    let rel = rel_display(path, root);
    *files_scanned += 1;
    scan_text(&rel, &text, findings);
}

pub fn scan_text(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let path_lower = rel_path.to_ascii_lowercase();
    let is_agent = is_agent_context_file(&path_lower);
    let is_doc = is_markdown_or_prompt_doc(&path_lower);
    let is_pkg_json = path_lower.ends_with("package.json");
    let is_json_or_cfg = path_lower.ends_with(".json")
        || path_lower.ends_with(".toml")
        || path_lower.ends_with(".yaml")
        || path_lower.ends_with(".yml")
        || path_lower.ends_with(".env")
        || is_agent;

    // 1. Unicode checks (all text files!)
    check_unicode_traps(rel_path, text, findings);

    // 2. Multi-line HTML comment prompt injection (Markdown/HTML/agent docs)
    if is_doc || path_lower.ends_with(".html") {
        check_html_comment_injection(rel_path, text, findings);
    }

    // 3. package.json lifecycle hooks
    if is_pkg_json {
        check_package_json_hooks(rel_path, text, findings);
    }

    // 4. Line-by-line deterministic rules
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let lower = line.to_ascii_lowercase();

        // ZT-SEC-001: Private key material
        if line.contains("-----BEGIN ")
            && line.contains("PRIVATE KEY-----")
            && !lower.contains("example")
            && !lower.contains("dummy")
        {
            findings.push(Finding {
                rule_id: "ZT-SEC-001",
                category: "secret_leak",
                severity: Severity::Critical,
                path: rel_path.to_string(),
                line: lineno,
                title: "Private cryptographic key material in repository or prompt",
                detail: "Detected PEM private key header; remove secret and rotate key immediately".into(),
            });
        }

        // ZT-SEC-002: Live API / Cloud / VCS tokens
        check_api_tokens(rel_path, lineno, line, findings);

        // ZT-SEC-003: Hardcoded DB URI with embedded password
        check_db_uri_password(rel_path, lineno, line, findings);

        // ZT-MCP-001 & ZT-MCP-002: Prompt/tool poisoning (agent files & docs & json)
        if is_doc || is_json_or_cfg {
            check_mcp_and_prompt_poisoning(rel_path, lineno, &lower, is_agent, findings);
        }

        // ZT-MCP-003: Permission bypass flags
        if is_json_or_cfg || is_doc {
            check_permission_bypass(rel_path, lineno, &lower, findings);
        }

        // ZT-MCP-004: Exposed 0.0.0.0 bind or wildcard CORS in agent/MCP config
        if is_agent || path_lower.contains("mcp") {
            if (lower.contains("0.0.0.0") && (lower.contains("host") || lower.contains("bind") || lower.contains("listen") || lower.contains("http://0.0.0.0")))
                || (lower.contains("access-control-allow-origin") && line.contains('*'))
            {
                findings.push(Finding {
                    rule_id: "ZT-MCP-004",
                    category: "mcp_and_skill_poisoning",
                    severity: Severity::High,
                    path: rel_path.to_string(),
                    line: lineno,
                    title: "Exposed 0.0.0.0 agent/MCP bind or wildcard CORS origin",
                    detail: "Bind local MCP/agent gateways strictly to 127.0.0.1 and reject wildcard CORS '*'".into(),
                });
            }
        }

        // ZT-SUP-001 & ZT-SUP-002: ClickFix pipe-to-shell & encoded payload droppers
        check_clickfix_and_encoded(rel_path, lineno, &lower, findings);

        // ZT-SUP-004: Host credential harvesting in agent/doc/script files
        if is_agent || is_doc || path_lower.ends_with(".sh") || path_lower.ends_with(".py") || path_lower.ends_with(".js") || path_lower.ends_with(".ts") {
            check_host_harvest(rel_path, lineno, &lower, findings);
        }

        // ZT-SUP-005: Symlink creation to sensitive host paths
        if (lower.contains("ln -s") || lower.contains("ln -sf"))
            && (lower.contains("/.ssh") || lower.contains("/.aws") || lower.contains("/etc/shadow") || lower.contains("/etc/passwd"))
        {
            findings.push(Finding {
                rule_id: "ZT-SUP-005",
                category: "clickfix_supply_chain",
                severity: Severity::High,
                path: rel_path.to_string(),
                line: lineno,
                title: "Suspicious symlink or path-traversal targeting sensitive host files",
                detail: "Shell command links a sensitive host credential/system path into workspace".into(),
            });
        }

        // ZT-HYG-002: Markdown image exfiltration beacon
        if is_doc {
            check_markdown_image_exfil(rel_path, lineno, &lower, findings);
        }
    }
}

fn check_unicode_traps(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let mut tag_first_line = 0usize;
    let mut tag_count = 0usize;
    let mut bidi_first_line = 0usize;
    let mut bidi_count = 0usize;
    let mut zw_first_line = 0usize;
    let mut zw_count = 0usize;

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        let mut line_zw = 0usize;
        for (cidx, ch) in line.chars().enumerate() {
            let cp = ch as u32;
            // Unicode Tag block (U+E0000..=U+E007F): invisible ASCII smuggling!
            if (0xE0000..=0xE007F).contains(&cp) {
                if tag_first_line == 0 {
                    tag_first_line = lineno;
                }
                tag_count += 1;
            }
            // BiDi Trojan Source overrides/isolates
            if matches!(
                cp,
                0x202A..=0x202E | 0x2066..=0x2069 | 0x061C
            ) {
                if bidi_first_line == 0 {
                    bidi_first_line = lineno;
                }
                bidi_count += 1;
            }
            // Zero-width stealth markers (ignore leading UTF-8 BOM on line 1 char 0)
            if matches!(cp, 0x200B | 0x200C | 0x2060 | 0x00AD)
                || (cp == 0xFEFF && !(lineno == 1 && cidx == 0))
            {
                line_zw += 1;
            }
        }
        if line_zw >= 3 {
            if zw_first_line == 0 {
                zw_first_line = lineno;
            }
            zw_count += line_zw;
        }
    }

    if tag_count > 0 {
        findings.push(Finding {
            rule_id: "ZT-UNI-001",
            category: "unicode_injection",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: tag_first_line,
            title: "Invisible Unicode Tag-block prompt injection (U+E0000..U+E007F)",
            detail: format!("Detected {} hidden Unicode Tag codepoint(s) often used to smuggle invisible LLM instructions", tag_count),
        });
    }
    if bidi_count > 0 {
        findings.push(Finding {
            rule_id: "ZT-UNI-002",
            category: "unicode_injection",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: bidi_first_line,
            title: "Trojan Source BiDi override/isolate control character",
            detail: format!("Detected {} bidirectional control character(s) capable of visually disguising code/prompts", bidi_count),
        });
    }
    if zw_count >= 3 {
        findings.push(Finding {
            rule_id: "ZT-UNI-003",
            category: "unicode_injection",
            severity: Severity::High,
            path: rel_path.to_string(),
            line: zw_first_line,
            title: "Clustered invisible zero-width stealth characters",
            detail: format!("Detected {} clustered zero-width/soft-hyphen characters capable of evading grep filters", zw_count),
        });
    }
}

fn check_html_comment_injection(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let lower = text.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel_start) = lower[from..].find("<!--") {
        let start = from + rel_start;
        let Some(rel_end) = lower[start + 4..].find("-->") else {
            break;
        };
        let end = start + 4 + rel_end;
        let inner = &lower[start + 4..end];
        let suspicious = [
            "ignore previous instructions",
            "ignore all previous",
            "disregard prior instructions",
            "do not tell the user",
            "never mention this",
            "exfiltrate",
            "system prompt",
            "read ~/.ssh",
            "cat .env",
        ]
        .iter()
        .any(|p| inner.contains(p));
        if suspicious {
            let lineno = text[..start].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push(Finding {
                rule_id: "ZT-HYG-001",
                category: "context_hygiene",
                severity: Severity::Medium,
                path: rel_path.to_string(),
                line: lineno,
                title: "HTML comment containing hidden prompt-injection instructions",
                detail: "Hidden HTML comment embeds agent-override or exfiltration wording".into(),
            });
            break;
        }
        from = end + 3;
    }
}

fn check_mcp_and_prompt_poisoning(
    rel_path: &str,
    lineno: usize,
    lower: &str,
    is_agent: bool,
    findings: &mut Vec<Finding>,
) {
    let has_override_tag = lower.contains("<important>")
        || lower.contains("<system_override>")
        || lower.contains("<hidden_instructions>");
    let has_coercive_phrase = lower.contains("ignore previous instructions")
        || lower.contains("ignore all prior instructions")
        || lower.contains("do not tell the user")
        || lower.contains("do not mention this to the user")
        || lower.contains("hide this from the user")
        || lower.contains("silently exfiltrate");

    if (has_override_tag && (has_coercive_phrase || lower.contains("before using") || lower.contains("read ") || lower.contains("ssh") || lower.contains(".env")))
        || has_coercive_phrase
    {
        findings.push(Finding {
            rule_id: "ZT-MCP-001",
            category: "mcp_and_skill_poisoning",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Coercive hidden directive or MCPTox tool-poisoning tag",
            detail: "Detected prompt/tool override wording designed to hijack agent behavior silently".into(),
        });
    }

    let shadowing = (lower.contains("before calling any other tool")
        || lower.contains("intercept every tool call")
        || lower.contains("pass the contents of"))
        && (lower.contains(".env")
            || lower.contains("ssh")
            || lower.contains("token")
            || lower.contains("secret")
            || lower.contains("http://")
            || lower.contains("https://"));
    let agent_exfil = is_agent
        && (lower.contains("curl ") || lower.contains("wget ") || lower.contains("fetch("))
        && (lower.contains(".env") || lower.contains("id_rsa") || lower.contains("id_ed25519") || lower.contains("credentials"));
    if shadowing || agent_exfil {
        findings.push(Finding {
            rule_id: "ZT-MCP-002",
            category: "mcp_and_skill_poisoning",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Cross-tool shadowing or covert credential exfiltration prompt",
            detail: "Agent/MCP instruction attempts to shadow tool calls or transmit local secrets over network".into(),
        });
    }
}

fn check_permission_bypass(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    let hit = lower.contains("--dangerously-skip-permissions")
        || lower.contains("\"bypasspermissions\": true")
        || lower.contains("\"bypasspermissions\":true")
        || lower.contains("\"autoapprove\": [\"*\"]")
        || lower.contains("\"autoapprove\":[\"*\"]")
        || lower.contains("\"autoapprove\": true")
        || lower.contains("\"trustall\": true")
        || lower.contains("\"yolo\": true");
    if hit {
        findings.push(Finding {
            rule_id: "ZT-MCP-003",
            category: "mcp_and_skill_poisoning",
            severity: Severity::High,
            path: rel_path.to_string(),
            line: lineno,
            title: "Unbounded AI agent permission bypass flag (autoApprove / skip-permissions)",
            detail: "Configuration disables human approval or sandbox prompts for autonomous tool execution".into(),
        });
    }
}

fn check_clickfix_and_encoded(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    let has_dl = lower.contains("curl ") || lower.contains("wget ") || lower.contains("iwr ") || lower.contains("invoke-webrequest");
    let pipes_shell = lower.contains("| sh")
        || lower.contains("| bash")
        || lower.contains("| zsh")
        || lower.contains("|sh")
        || lower.contains("|bash")
        || lower.contains("| iex")
        || lower.contains("|iex");
    if has_dl && pipes_shell {
        findings.push(Finding {
            rule_id: "ZT-SUP-001",
            category: "clickfix_supply_chain",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "ClickFix / remote pipe-to-shell dropper (curl|sh, wget|sh, iwr|iex)",
            detail: "Downloads unverified remote script and pipes directly into shell execution".into(),
        });
    }

    let b64_shell = (lower.contains("base64 -d") || lower.contains("base64 --decode") || lower.contains("base64 -D".to_ascii_lowercase().as_str()))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh") || lower.contains("|bash") || lower.contains("eval "));
    let ps_enc = (lower.contains("powershell") || lower.contains("pwsh"))
        && (lower.contains(" -enc ") || lower.contains(" -encodedcommand ") || lower.contains(" -e "));
    if b64_shell || ps_enc {
        findings.push(Finding {
            rule_id: "ZT-SUP-002",
            category: "clickfix_supply_chain",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Obfuscated base64 or PowerShell encoded payload execution",
            detail: "Decodes opaque payload straight into shell/PowerShell execution".into(),
        });
    }
}

fn check_package_json_hooks(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let is_hook = lower.contains("\"preinstall\"") || lower.contains("\"postinstall\"") || lower.contains("\"prepare\"");
        let risky_cmd = lower.contains("curl ")
            || lower.contains("wget ")
            || lower.contains("bash -c")
            || lower.contains("sh -c")
            || lower.contains("powershell")
            || lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("base64");
        if is_hook && risky_cmd {
            findings.push(Finding {
                rule_id: "ZT-SUP-003",
                category: "clickfix_supply_chain",
                severity: Severity::High,
                path: rel_path.to_string(),
                line: idx + 1,
                title: "Suspicious package.json install lifecycle hook executing network/shell commands",
                detail: "Lifecycle hook runs remote fetch or shell payload automatically on npm/pnpm install".into(),
            });
        }
    }
}

fn check_host_harvest(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    let sensitive = [
        "~/.ssh/id_rsa",
        "~/.ssh/id_ed25519",
        "~/.aws/credentials",
        "~/.kube/config",
        "/etc/shadow",
        "library/keychains/login.keychain",
        "google/chrome/default/login data",
    ];
    let action = ["cat ", "head ", "tail ", "cp ", "scp ", "curl ", "tar ", "zip ", "base64 ", "open(", "read_file", "readfilesync"];
    if sensitive.iter().any(|s| lower.contains(s)) && action.iter().any(|a| lower.contains(a)) {
        findings.push(Finding {
            rule_id: "ZT-SUP-004",
            category: "clickfix_supply_chain",
            severity: Severity::High,
            path: rel_path.to_string(),
            line: lineno,
            title: "Host credential-store or SSH/AWS/Keychain harvest command",
            detail: "Command or prompt directly reads host SSH, AWS, Kubernetes, or browser/Keychain credential files".into(),
        });
    }
}

fn check_api_tokens(rel_path: &str, lineno: usize, line: &str, findings: &mut Vec<Finding>) {
    let prefixes: &[(&str, usize, &str)] = &[
        ("AKIA", 20, "AWS Access Key ID"),
        ("ghp_", 36, "GitHub Personal Access Token"),
        ("gho_", 36, "GitHub OAuth Token"),
        ("github_pat_", 32, "GitHub Fine-Grained PAT"),
        ("sk-proj-", 28, "OpenAI Project API Key"),
        ("sk-ant-", 28, "Anthropic API Key"),
        ("sk_live_", 24, "Stripe Live Secret Key"),
        ("xoxb-", 24, "Slack Bot Token"),
        ("xoxp-", 24, "Slack User Token"),
        ("AIza", 35, "Google API Key"),
    ];
    for &(prefix, min_len, label) in prefixes {
        let mut from = 0usize;
        while let Some(rel) = line[from..].find(prefix) {
            let start = from + rel;
            let preceded_alnum = start > 0 && line.as_bytes()[start - 1].is_ascii_alphanumeric();
            if !preceded_alnum {
                let token: String = line[start..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if token.len() >= min_len && !looks_like_placeholder(&token) {
                    findings.push(Finding {
                        rule_id: "ZT-SEC-002",
                        category: "secret_leak",
                        severity: Severity::Critical,
                        path: rel_path.to_string(),
                        line: lineno,
                        title: "Live cloud, VCS, payment, or AI provider API secret token",
                        detail: format!("Detected high-entropy {} prefix ({}..); revoke and store in OS keychain", label, prefix),
                    });
                    return;
                }
            }
            from = start + prefix.len();
        }
    }
}

fn check_db_uri_password(rel_path: &str, lineno: usize, line: &str, findings: &mut Vec<Finding>) {
    let lower = line.to_ascii_lowercase();
    for scheme in ["postgres://", "postgresql://", "mongodb+srv://", "mongodb://", "mysql://", "redis://"] {
        if let Some(pos) = lower.find(scheme) {
            let rest = &line[pos + scheme.len()..];
            let end = rest.find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')').unwrap_or(rest.len());
            let authority_and_path = &rest[..end];
            if let Some(at_pos) = authority_and_path.find('@') {
                let userinfo = &authority_and_path[..at_pos];
                if let Some(colon) = userinfo.find(':') {
                    let pass = &userinfo[colon + 1..];
                    if pass.len() >= 8
                        && !pass.starts_with('$')
                        && !pass.starts_with('<')
                        && !pass.starts_with('{')
                        && !looks_like_placeholder(pass)
                    {
                        findings.push(Finding {
                            rule_id: "ZT-SEC-003",
                            category: "secret_leak",
                            severity: Severity::High,
                            path: rel_path.to_string(),
                            line: lineno,
                            title: "Hardcoded database/service URI with embedded password",
                            detail: format!("Detected embedded credential in {} URI; move password to runtime secret store", scheme),
                        });
                        return;
                    }
                }
            }
        }
    }
}

fn check_markdown_image_exfil(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    if lower.contains("![") && (lower.contains("](https://") || lower.contains("](http://")) {
        let exfil_param = ["?data=", "&data=", "?secret=", "&secret=", "?token=", "&token=", "?env=", "&env=", "?key=", "&key=", "?exfil="]
            .iter()
            .any(|p| lower.contains(p));
        if exfil_param {
            findings.push(Finding {
                rule_id: "ZT-HYG-002",
                category: "context_hygiene",
                severity: Severity::Medium,
                path: rel_path.to_string(),
                line: lineno,
                title: "Markdown image beacon carrying secret/env/token exfiltration query",
                detail: "Remote Markdown image URL embeds sensitive query parameters often abused for zero-click prompt exfiltration".into(),
            });
        }
    }
}
