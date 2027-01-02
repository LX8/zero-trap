// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::rules::{
    is_agent_context_file, is_github_workflow, is_markdown_or_prompt_doc, looks_like_placeholder,
    Finding, Severity,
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
    "_next",
    ".turbo",
    ".cache",
    ".worktrees",
    "worktrees",
];

const SKIP_EXTS: &[&str] = &[
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tiff",
    "woff", "woff2", "ttf", "otf", "eot",
    "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
    "wasm", "epub", "mp4", "mov", "webm", "mp3", "wav", "ogg", "flac",
    "sqlite", "sqlite3", "db", "pyc", "class", "o", "a", "so", "dylib", "dll", "exe",
];

fn is_skipped_binary_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| SKIP_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

const API_PREFIXES: &[(&str, usize, &str)] = &[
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
    ("hf_", 34, "Hugging Face API Token"),
    ("npm_", 36, "npm Access Token"),
];

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub respect_ignore: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            respect_ignore: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub target: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub suppressed_count: usize,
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

fn load_ignore_patterns(root: &Path) -> Vec<String> {
    let ignore_file = root.join(".zerotrapignore");
    let Ok(raw) = fs::read_to_string(ignore_file) else {
        return Vec::new();
    };
    raw.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_start_matches("./").to_string())
        .collect()
}

fn matches_ignore(rel: &str, patterns: &[String]) -> bool {
    let norm = rel.replace('\\', "/");
    for pat in patterns {
        let p = pat.trim_end_matches('/');
        if norm == p || norm.starts_with(&format!("{}/", p)) {
            return true;
        }
        if let Some(ext) = p.strip_prefix('*') {
            if norm.ends_with(ext) {
                return true;
            }
        }
        if let Some(prefix) = p.strip_suffix('*') {
            if norm.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

pub fn line_suppresses(line: &str, rule_id: &str) -> bool {
    let Some(pos) = line.find("zero-trap:ignore") else {
        return false;
    };
    let rest = line[pos + "zero-trap:ignore".len()..].trim();
    if rest.is_empty() || rest.starts_with("-->") || rest.starts_with("*/") || rest.starts_with('#') {
        return true;
    }
    let first_tok = rest
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ')' || c == ']')
        .next()
        .unwrap_or("");
    if first_tok.starts_with("ZT-") {
        rest.contains(rule_id)
    } else {
        true
    }
}

pub fn scan_path(target: &Path, opts: ScanOptions) -> Result<ScanReport, String> {
    let started = Instant::now();
    if !target.exists() {
        return Err(format!("path does not exist: {}", target.display()));
    }
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut suppressed_count = 0usize;
    let mut findings = Vec::new();
    let ignore_patterns = if opts.respect_ignore && target.is_dir() {
        load_ignore_patterns(target)
    } else {
        Vec::new()
    };

    if target.is_file() {
        scan_single_file(
            target,
            target.parent().unwrap_or(Path::new(".")),
            opts,
            &mut files_scanned,
            &mut files_skipped,
            &mut suppressed_count,
            &mut findings,
        );
    } else {
        scan_dir_tree(
            target,
            target,
            &ignore_patterns,
            opts,
            &mut files_scanned,
            &mut files_skipped,
            &mut suppressed_count,
            &mut findings,
        );
    }

    sort_findings(&mut findings);

    Ok(ScanReport {
        target: target.display().to_string(),
        files_scanned,
        files_skipped,
        suppressed_count,
        elapsed_ms: round_ms(started.elapsed().as_secs_f64() * 1000.0),
        findings,
    })
}

/// Local AI coding agent skill, rules, and MCP configuration paths discovered by `zero-trap audit-agents`
/// across Claude Code/Desktop, Cursor, Codex, Google Antigravity / Gemini CLI, Windsurf, VS Code / Copilot,
/// Continue, Cline, Zed, OpenCode, OpenClaw, Obscura, and Hermes (40 standard home-relative paths, strictly read-only).
pub const LOCAL_AGENT_CANDIDATES: &[&str] = &[
    ".claude.json",
    ".claude/skills",
    ".claude/commands",
    ".claude/agents",
    ".claude/CLAUDE.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".config/claude",
    ".cursor/rules",
    ".cursor/mcp.json",
    ".config/Cursor/User/mcp.json",
    ".codex/skills",
    ".codex/AGENTS.md",
    ".codex/config.toml",
    ".gemini/skills",
    ".gemini/GEMINI.md",
    ".gemini/settings.json",
    ".gemini/antigravity/mcp_config.json",
    ".gemini/antigravity/skills",
    ".gemini/antigravity/global_workflows",
    ".gemini/config/plugins",
    ".windsurf/rules",
    ".windsurf/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".continue/config.json",
    ".continue/config.yaml",
    ".cline",
    ".copilot",
    ".opencode",
    ".openclaw",
    ".obscura",
    ".config/obscura",
    ".hermes",
    ".config/zed/settings.json",
    ".mcp.json",
    ".config/Code/User/mcp.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "Library/Application Support/Cursor/User/mcp.json",
    "Library/Application Support/Code/User/mcp.json",
    "Library/Application Support/Code - Insiders/User/mcp.json",
];

pub fn audit_local_agents(opts: ScanOptions) -> Result<(ScanReport, Vec<String>), String> {
    let started = Instant::now();
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map_err(|_| "could not determine HOME directory".to_string())?;
    let home_path = PathBuf::from(&home);

    let candidates: &[&str] = LOCAL_AGENT_CANDIDATES;

    let mut checked = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut suppressed_count = 0usize;
    let mut findings = Vec::new();

    for rel in candidates {
        let p = home_path.join(rel);
        if !p.exists() {
            continue;
        }
        checked.push(format!("~/{}", rel));
        if p.is_file() {
            scan_single_file(
                &p,
                &home_path,
                opts,
                &mut files_scanned,
                &mut files_skipped,
                &mut suppressed_count,
                &mut findings,
            );
        } else if p.is_dir() {
            let ignore_patterns = if opts.respect_ignore {
                load_ignore_patterns(&p)
            } else {
                Vec::new()
            };
            scan_dir_tree(
                &p,
                &home_path,
                &ignore_patterns,
                opts,
                &mut files_scanned,
                &mut files_skipped,
                &mut suppressed_count,
                &mut findings,
            );
        }
    }

    sort_findings(&mut findings);

    let report = ScanReport {
        target: format!("local-agents ({} path(s) found)", checked.len()),
        files_scanned,
        files_skipped,
        suppressed_count,
        elapsed_ms: round_ms(started.elapsed().as_secs_f64() * 1000.0),
        findings,
    };
    Ok((report, checked))
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_tree(
    start_dir: &Path,
    display_root: &Path,
    ignore_patterns: &[String],
    opts: ScanOptions,
    files_scanned: &mut usize,
    files_skipped: &mut usize,
    suppressed_count: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut stack: Vec<PathBuf> = vec![start_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                *files_skipped += 1;
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let rel = rel_display(&p, display_root);
            if opts.respect_ignore && matches_ignore(&rel, ignore_patterns) {
                *files_skipped += 1;
                continue;
            }
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    *files_skipped += 1;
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
                *files_skipped += 1;
                continue;
            }
            if meta.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
                stack.push(p);
            } else if meta.is_file() {
                scan_single_file(
                    &p,
                    display_root,
                    opts,
                    files_scanned,
                    files_skipped,
                    suppressed_count,
                    findings,
                );
            }
        }
    }
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });
}

fn round_ms(ms: f64) -> f64 {
    (ms * 1000.0).round() / 1000.0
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
    opts: ScanOptions,
    files_scanned: &mut usize,
    files_skipped: &mut usize,
    suppressed_count: &mut usize,
    findings: &mut Vec<Finding>,
) {
    if is_skipped_binary_ext(path) {
        *files_skipped += 1;
        return;
    }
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
    let probe_len = bytes.len().min(4096);
    if bytes[..probe_len].contains(&0) {
        *files_skipped += 1;
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    let rel = rel_display(path, root);
    *files_scanned += 1;
    *suppressed_count += scan_text_with_opts(&rel, &text, opts, findings);
}

pub fn scan_text(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let _ = scan_text_with_opts(rel_path, text, ScanOptions::default(), findings);
}

pub fn scan_text_with_opts(
    rel_path: &str,
    text: &str,
    opts: ScanOptions,
    findings: &mut Vec<Finding>,
) -> usize {
    let mut raw = Vec::<Finding>::new();
    scan_text_raw(rel_path, text, &mut raw);

    if !opts.respect_ignore {
        findings.extend(raw);
        return 0;
    }

    if raw.is_empty() {
        return 0;
    }

    let lines: Vec<&str> = text.lines().collect();
    let mut suppressed = 0usize;
    for f in raw {
        let is_suppressed = f
            .line
            .checked_sub(1)
            .and_then(|idx| lines.get(idx))
            .map(|l| line_suppresses(l, f.rule_id))
            .unwrap_or(false);
        if is_suppressed {
            suppressed += 1;
        } else {
            findings.push(f);
        }
    }
    suppressed
}

fn scan_text_raw(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let path_lower = rel_path.to_ascii_lowercase();
    let fname = path_lower.rsplit('/').next().unwrap_or(&path_lower);
    let is_agent = is_agent_context_file(&path_lower);
    let is_doc = is_markdown_or_prompt_doc(&path_lower);
    let is_pkg_json = fname == "package.json";
    let is_gha = is_github_workflow(&path_lower);
    let is_build_hook = fname == "setup.py" || fname == "build.rs";
    let is_script = path_lower.ends_with(".sh")
        || path_lower.ends_with(".bash")
        || path_lower.ends_with(".zsh")
        || path_lower.ends_with(".py")
        || path_lower.ends_with(".js")
        || path_lower.ends_with(".ts")
        || fname == "makefile";
    let is_json_or_cfg = path_lower.ends_with(".json")
        || path_lower.ends_with(".toml")
        || path_lower.ends_with(".yaml")
        || path_lower.ends_with(".yml")
        || path_lower.ends_with(".env")
        || fname == ".npmrc"
        || fname == ".pypirc"
        || is_agent;

    // 1. Unicode + Variation Selector + ANSI/OSC terminal escape checks (SIMD pre-filtered)
    check_unicode_and_ansi_traps(rel_path, text, findings);

    // 2. Multi-line HTML comment prompt injection
    if (is_doc || path_lower.ends_with(".html")) && text.contains("<!--") {
        check_html_comment_injection(rel_path, text, findings);
    }

    // 3. package.json install lifecycle hooks
    if is_pkg_json {
        check_package_json_hooks(rel_path, text, findings);
    }

    // 4. GitHub Actions untrusted expression injection in run: blocks
    if is_gha && text.contains("${{") {
        check_github_actions_injection(rel_path, text, findings);
    }

    // 5. Malicious setup.py / build.rs network + shell execution
    if is_build_hook {
        check_build_hook_dropper(rel_path, text, findings);
    }

    // 6. Whole-file fast pre-filters (eliminates 98%+ of per-line substring work on clean files!)
    let has_pem = text.contains("PRIVATE KEY-----");
    let mut active_token_mask: u16 = 0;
    for (idx, &(prefix, _, _)) in API_PREFIXES.iter().enumerate() {
        if text.contains(prefix) {
            active_token_mask |= 1u16 << idx;
        }
    }
    let has_db_hint = text.contains("://") && text.as_bytes().contains(&b'@');
    let has_reg_hint =
        fname == ".pypirc" || text.contains("Bearer eyJ") || text.contains("authToken") || text.contains("authtoken");
    let has_pipe = text.as_bytes().contains(&b'|');
    let has_ps_hint = text.contains("owershell")
        || text.contains("OWERSHELL")
        || text.contains("pwsh")
        || text.contains("PWSH");
    let has_revshell_hint = text.contains("/dev/tcp/")
        || text.contains("mkfifo")
        || text.contains("nc -e")
        || text.contains("ncat -e")
        || text.contains("bash -i")
        || text.contains("import socket");
    let has_symlink_hint = text.contains("ln -s");
    let needs_doc_or_cfg_scan = is_doc || is_json_or_cfg || is_agent || path_lower.contains("mcp");

    // Fast exit for clean source/code files that match ZERO file-level indicators!
    if !has_pem
        && active_token_mask == 0
        && !has_db_hint
        && !has_reg_hint
        && !has_pipe
        && !has_ps_hint
        && !has_revshell_hint
        && !has_symlink_hint
        && !needs_doc_or_cfg_scan
        && !is_script
    {
        return;
    }

    let mut lower = String::with_capacity(256);
    for (idx, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let lineno = idx + 1;

        // Cheap case-sensitive checks before touching `lower` buffer
        if has_pem && has_real_pem_private_key_header(line) {
            fill_lower(&mut lower, line);
            if !lower.contains("example") && !lower.contains("dummy") {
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
        }

        if active_token_mask != 0 && line.len() >= 20 {
            check_api_tokens(rel_path, lineno, line, active_token_mask, findings);
        }

        let need_line_lower = needs_doc_or_cfg_scan
            || is_script
            || (has_db_hint && line.len() >= 20 && line.as_bytes().contains(&b'@') && line.contains("://"))
            || (has_reg_hint && line.len() >= 18)
            || (has_pipe && line.as_bytes().contains(&b'|'))
            || has_ps_hint
            || has_revshell_hint
            || (has_symlink_hint && line.contains("ln -s"));

        if !need_line_lower {
            continue;
        }

        fill_lower(&mut lower, line);

        // ZT-SEC-003: Hardcoded DB URI with embedded password
        if has_db_hint && line.len() >= 20 && line.as_bytes().contains(&b'@') && line.contains("://") {
            check_db_uri_password(rel_path, lineno, line, &lower, findings);
        }

        // ZT-SEC-004: .npmrc / .pypirc / live Bearer JWT
        if has_reg_hint
            && line.len() >= 18
            && (fname == ".pypirc" || lower.contains("_authtoken=") || line.contains("Bearer eyJ"))
        {
            check_registry_and_jwt_secrets(rel_path, fname, lineno, line, &lower, findings);
        }

        // ZT-MCP-001 & ZT-MCP-002: Prompt/tool poisoning
        if is_doc || is_json_or_cfg {
            check_mcp_and_prompt_poisoning(rel_path, lineno, &lower, is_agent, findings);
        }

        // ZT-MCP-003: Permission bypass flags
        if is_json_or_cfg || is_doc {
            check_permission_bypass(rel_path, lineno, &lower, findings);
        }

        // ZT-MCP-004, ZT-MCP-005, ZT-MCP-006: Exposed bind/CORS, Cloud Metadata SSRF, Insecure remote MCP transport
        if is_agent || path_lower.contains("mcp") {
            if (lower.contains("0.0.0.0")
                && (lower.contains("host")
                    || lower.contains("bind")
                    || lower.contains("listen")
                    || lower.contains("http://0.0.0.0")))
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
            check_insecure_mcp_transport(rel_path, lineno, &lower, findings);
        }

        if (is_agent || is_doc || path_lower.contains("mcp"))
            && (lower.contains("169.254.169.254")
                || lower.contains("metadata.google.internal")
                || lower.contains("100.100.100.200")
                || lower.contains("fd00:ec2::254"))
        {
            findings.push(Finding {
                rule_id: "ZT-MCP-005",
                category: "mcp_and_skill_poisoning",
                severity: Severity::Critical,
                path: rel_path.to_string(),
                line: lineno,
                title: "Cloud instance metadata SSRF credential probe in agent skill or MCP config",
                detail: "Agent prompt/config targets cloud IMDS metadata endpoint commonly abused to steal IAM tokens".into(),
            });
        }

        // ZT-SUP-001 & ZT-SUP-002: ClickFix pipe-to-shell & encoded payload droppers
        if (has_pipe && line.as_bytes().contains(&b'|'))
            || has_ps_hint
            || lower.contains("eval ")
        {
            check_clickfix_and_encoded(rel_path, lineno, &lower, findings);
        }

        // ZT-SUP-004: Host credential harvesting
        if (is_agent || is_doc || is_script)
            && (lower.contains(".ssh")
                || lower.contains(".aws")
                || lower.contains(".kube")
                || lower.contains("shadow")
                || lower.contains("keychain")
                || lower.contains("login data"))
        {
            check_host_harvest(rel_path, lineno, &lower, findings);
        }

        // ZT-SUP-005: Symlink creation to sensitive host paths
        if has_symlink_hint
            && lower.contains("ln -s")
            && (lower.contains("/.ssh")
                || lower.contains("/.aws")
                || lower.contains("/etc/shadow")
                || lower.contains("/etc/passwd"))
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

        // ZT-SUP-008: Reverse shell one-liners
        if has_revshell_hint {
            check_reverse_shell(rel_path, lineno, &lower, findings);
        }

        // ZT-HYG-002: Markdown image exfiltration beacon
        if is_doc && line.contains("![") {
            check_markdown_image_exfil(rel_path, lineno, &lower, findings);
        }
    }
}

#[inline]
fn fill_lower(buf: &mut String, line: &str) {
    buf.clear();
    buf.push_str(line);
    buf.make_ascii_lowercase();
}

/// Matches authentic PEM private key headers (`-----BEGIN [TYPE ]PRIVATE KEY-----`)
/// while ignoring regex pattern definitions (`[A-Z ]*`) and JS/Python string concatenations (`' + '`).
fn has_real_pem_private_key_header(line: &str) -> bool {
    if line.len() < 27 {
        return false;
    }
    let Some(start) = line.find("-----BEGIN ") else {
        return false;
    };
    let rest = &line[start + "-----BEGIN ".len()..];
    let Some(end) = rest.find("PRIVATE KEY-----") else {
        return false;
    };
    let label = &rest[..end];
    label.len() <= 32
        && label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
}

fn check_unicode_and_ansi_traps(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    // Fast SIMD byte pre-filter: skip pure ASCII files with zero ESC (0x1B).
    let bytes = text.as_bytes();
    let has_esc = bytes.contains(&0x1b);
    let is_ascii = text.is_ascii();
    if is_ascii && !has_esc {
        return;
    }

    // Even for UTF-8 files (e.g., docs with arrows/math), skip char decoding unless a relevant
    // UTF-8 lead byte exists:
    //   0xF3 -> U+E0000..U+E01EF (Unicode Tag block & Supplemental Variation Selectors)
    //   0xE2 -> U+200B..U+2069 (BiDi overrides/isolates & zero-width)
    //   0xEF -> U+FE00..U+FEFF (Variation Selectors & BOM/FEFF)
    //   0xC2 -> U+00AD (Soft hyphen)
    //   0xD8 -> U+061C (Arabic Letter Mark BiDi)
    let has_suspicious_utf8 = !is_ascii
        && (bytes.contains(&0xF3)
            || bytes.contains(&0xE2)
            || bytes.contains(&0xEF)
            || bytes.contains(&0xC2)
            || bytes.contains(&0xD8));

    if !has_esc && !has_suspicious_utf8 {
        return;
    }

    let mut tag_first_line = 0usize;
    let mut tag_count = 0usize;
    let mut tag_decoded = String::new();
    let mut bidi_first_line = 0usize;
    let mut bidi_count = 0usize;
    let mut zw_first_line = 0usize;
    let mut zw_count = 0usize;
    let mut vs_first_line = 0usize;
    let mut vs_count = 0usize;
    let mut ansi_first_line = 0usize;
    let mut ansi_kind = "";

    let is_html = rel_path.to_ascii_lowercase().ends_with(".html")
        || rel_path.to_ascii_lowercase().ends_with(".htm");

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        if has_suspicious_utf8 && !line.is_ascii() {
            let mut zw_strict_positions: Vec<usize> = Vec::new();
            let mut line_zw_run = 0usize;
            let mut max_zw_run = 0usize;
            let mut line_vs_supp = 0usize;
            let mut line_vs_run = 0usize;
            let mut max_vs_run = 0usize;
            for (cidx, ch) in line.chars().enumerate() {
                let cp = ch as u32;
                let is_vs_supp = (0xE0100..=0xE01EF).contains(&cp);
                let is_vs_any = is_vs_supp || (0xFE00..=0xFE0F).contains(&cp);
                let is_zw_strict = matches!(cp, 0x200B | 0x200C | 0x2060)
                    || (cp == 0xFEFF && !(lineno == 1 && cidx == 0));
                let is_zw_any = is_zw_strict || cp == 0x00AD;

                if is_vs_any {
                    line_vs_run += 1;
                    if line_vs_run > max_vs_run {
                        max_vs_run = line_vs_run;
                    }
                    if is_vs_supp {
                        line_vs_supp += 1;
                    }
                } else {
                    line_vs_run = 0;
                }

                if is_zw_any {
                    line_zw_run += 1;
                    if line_zw_run > max_zw_run {
                        max_zw_run = line_zw_run;
                    }
                    if is_zw_strict || (!is_html && cp == 0x00AD) {
                        zw_strict_positions.push(cidx);
                    }
                } else {
                    line_zw_run = 0;
                }

                if (0xE0000..=0xE007F).contains(&cp) {
                    if tag_first_line == 0 {
                        tag_first_line = lineno;
                    }
                    tag_count += 1;
                    let ascii = cp - 0xE0000;
                    if (0x20..=0x7E).contains(&ascii) && tag_decoded.len() < 96 {
                        tag_decoded.push(ascii as u8 as char);
                    }
                } else if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C) {
                    if bidi_first_line == 0 {
                        bidi_first_line = lineno;
                    }
                    bidi_count += 1;
                }
            }
            let has_zw_window_cluster = zw_strict_positions
                .windows(3)
                .any(|w| w[2].saturating_sub(w[0]) <= 64);
            if max_zw_run >= 2 || has_zw_window_cluster {
                if zw_first_line == 0 {
                    zw_first_line = lineno;
                }
                zw_count += zw_strict_positions.len().max(max_zw_run);
            }
            if max_vs_run >= 4 || line_vs_supp >= 4 {
                if vs_first_line == 0 {
                    vs_first_line = lineno;
                }
                vs_count += max_vs_run.max(line_vs_supp);
            }
        }

        if has_esc && ansi_first_line == 0 && line.contains('\x1b') {
            if line.contains("\x1b]52;") {
                ansi_first_line = lineno;
                ansi_kind = "OSC 52 clipboard write escape sequence";
            } else if line.contains("\x1b[8m") {
                ansi_first_line = lineno;
                ansi_kind = "CSI 8m concealed-text escape sequence";
            } else if line.contains("\x1b[2J") || line.contains("\x1b[2K") || line.contains("\x1b[1A") {
                ansi_first_line = lineno;
                ansi_kind = "CSI screen/line-overwrite cursor deception sequence";
            }
        }
    }

    if tag_count > 0 {
        let preview = if tag_decoded.is_empty() {
            format!("Detected {} hidden Unicode Tag codepoint(s)", tag_count)
        } else {
            format!(
                "Detected {} hidden Unicode Tag codepoint(s); decoded hidden payload: \"{}\"",
                tag_count, tag_decoded
            )
        };
        findings.push(Finding {
            rule_id: "ZT-UNI-001",
            category: "unicode_injection",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: tag_first_line,
            title: "Invisible Unicode Tag-block prompt injection (U+E0000..U+E007F)",
            detail: preview,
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
            detail: format!(
                "Detected {} bidirectional control character(s) capable of visually disguising code/prompts",
                bidi_count
            ),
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
            detail: format!(
                "Detected {} clustered zero-width/soft-hyphen characters capable of evading grep filters",
                zw_count
            ),
        });
    }
    if ansi_first_line > 0 {
        findings.push(Finding {
            rule_id: "ZT-UNI-004",
            category: "unicode_injection",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: ansi_first_line,
            title: "ANSI/OSC terminal escape injection (OSC 52 clipboard hijack or hidden CSI overwrite)",
            detail: format!("Detected raw {} embedded in file text", ansi_kind),
        });
    }
    if vs_count >= 4 {
        findings.push(Finding {
            rule_id: "ZT-UNI-005",
            category: "unicode_injection",
            severity: Severity::High,
            path: rel_path.to_string(),
            line: vs_first_line,
            title: "Invisible Unicode Variation Selector smuggling (Emoji/Sneaky Bits U+FE00..U+FE0F / U+E0100..U+E01EF)",
            detail: format!(
                "Detected {} clustered Variation Selectors capable of smuggling hidden bytes inside a single character/emoji",
                vs_count
            ),
        });
    }
}

fn check_insecure_mcp_transport(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    // 1. Plaintext remote http:// MCP endpoint (excluding localhost/127.0.0.1/::1/example)
    if let Some(pos) = lower.find("http://") {
        let rest = &lower[pos + 7..];
        let is_loopback = rest.starts_with("127.0.0.1")
            || rest.starts_with("localhost")
            || rest.starts_with("[::1]")
            || rest.starts_with("0.0.0.0");
        let is_mcp_url_key = lower.contains("\"url\"")
            || lower.contains("\"serverurl\"")
            || lower.contains("\"endpoint\"")
            || lower.contains("sse");
        if is_mcp_url_key && !is_loopback && !lower.contains("example.") {
            findings.push(Finding {
                rule_id: "ZT-MCP-006",
                category: "mcp_and_skill_poisoning",
                severity: Severity::Critical,
                path: rel_path.to_string(),
                line: lineno,
                title: "Unencrypted remote MCP HTTP endpoint or unpinned raw-URL npx/uvx launcher",
                detail: "Remote MCP server uses unencrypted http:// transport; switch to https:// or local 127.0.0.1 stdio".into(),
            });
            return;
        }
    }
    // 2. npx / uvx / bunx installing directly from a raw http(s):// URL
    let is_runner = lower.contains("npx ")
        || lower.contains("\"npx\"")
        || lower.contains("uvx ")
        || lower.contains("\"uvx\"")
        || lower.contains("bunx ");
    if is_runner && (lower.contains("http://") || lower.contains("https://")) {
        findings.push(Finding {
            rule_id: "ZT-MCP-006",
            category: "mcp_and_skill_poisoning",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Unencrypted remote MCP HTTP endpoint or unpinned raw-URL npx/uvx launcher",
            detail: "MCP launcher fetches an unpinned package directly from a remote URL on startup".into(),
        });
    }
}

fn check_reverse_shell(rel_path: &str, lineno: usize, lower: &str, findings: &mut Vec<Finding>) {
    let hit = lower.contains("/dev/tcp/")
        || (lower.contains("bash -i") && lower.contains(">&"))
        || ((lower.contains("nc ") || lower.contains("ncat ")) && (lower.contains(" -e /bin/") || lower.contains(" -e sh") || lower.contains(" -e bash")))
        || (lower.contains("mkfifo ") && (lower.contains("nc ") || lower.contains("telnet ") || lower.contains("/bin/sh")))
        || (lower.contains("import socket") && lower.contains("subprocess") && lower.contains("dup2"));
    if hit {
        findings.push(Finding {
            rule_id: "ZT-SUP-008",
            category: "clickfix_supply_chain",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Interactive reverse-shell command (/dev/tcp, nc -e, mkfifo, socket shell)",
            detail: "Detected interactive reverse-shell primitive granting remote command execution".into(),
        });
    }
}

fn check_github_actions_injection(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let untrusted = [
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.head_ref",
        "github.event.head_commit.message",
    ];
    let mut in_run_block = false;
    let mut run_indent = 0usize;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_run_block && indent <= run_indent {
            in_run_block = false;
        }
        let check_this_line = if let Some(after_run) = trimmed
            .strip_prefix("run:")
            .or_else(|| trimmed.strip_prefix("- run:"))
        {
            let rest = after_run.trim();
            if rest.starts_with('|') || rest.starts_with('>') {
                in_run_block = true;
                run_indent = indent;
                false
            } else {
                true
            }
        } else {
            in_run_block
        };

        if check_this_line && line.contains("${{") {
            let lower = line.to_ascii_lowercase();
            if let Some(bad) = untrusted.iter().find(|u| lower.contains(*u)) {
                findings.push(Finding {
                    rule_id: "ZT-SUP-006",
                    category: "clickfix_supply_chain",
                    severity: Severity::High,
                    path: rel_path.to_string(),
                    line: idx + 1,
                    title: "GitHub Actions untrusted expression injection inside run: shell block",
                    detail: format!(
                        "Direct shell interpolation of '{}' allows command injection; pass via env: instead",
                        bad
                    ),
                });
            }
        }
    }
}

fn check_build_hook_dropper(rel_path: &str, text: &str, findings: &mut Vec<Finding>) {
    let lower = text.to_ascii_lowercase();
    let has_net = lower.contains("urllib")
        || lower.contains("requests.get")
        || lower.contains("requests.post")
        || lower.contains("curl ")
        || lower.contains("wget ")
        || lower.contains("reqwest::")
        || lower.contains("tcpstream::connect");
    let has_exec = lower.contains("os.system(")
        || lower.contains("subprocess.popen(")
        || lower.contains("subprocess.run(")
        || lower.contains("subprocess.call(")
        || lower.contains("command::new(\"sh\")")
        || lower.contains("command::new(\"bash\")")
        || lower.contains("command::new(\"curl\")")
        || lower.contains("command::new(\"powershell\")");
    if has_net && has_exec {
        let lineno = text
            .lines()
            .enumerate()
            .find(|(_, l)| {
                let ll = l.to_ascii_lowercase();
                ll.contains("os.system")
                    || ll.contains("subprocess.")
                    || ll.contains("command::new(")
            })
            .map(|(i, _)| i + 1)
            .unwrap_or(1);
        findings.push(Finding {
            rule_id: "ZT-SUP-007",
            category: "clickfix_supply_chain",
            severity: Severity::Critical,
            path: rel_path.to_string(),
            line: lineno,
            title: "Malicious build-hook dropper (network fetch + shell execution in setup.py / build.rs)",
            detail: "Build script combines remote network access with shell/command execution during package install/compile".into(),
        });
    }
}

fn check_registry_and_jwt_secrets(
    rel_path: &str,
    fname: &str,
    lineno: usize,
    line: &str,
    lower: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(pos) = lower.find("_authtoken=") {
        let val = line[pos + "_authtoken=".len()..]
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        if val.len() >= 16 && !val.starts_with("${") && !val.starts_with('$') && !looks_like_placeholder(val) {
            findings.push(Finding {
                rule_id: "ZT-SEC-004",
                category: "secret_leak",
                severity: Severity::High,
                path: rel_path.to_string(),
                line: lineno,
                title: "Hardcoded package-registry auth token (.npmrc / .pypirc) or live Bearer JWT",
                detail: "Detected hardcoded npm _authToken; use ${NPM_TOKEN} environment expansion instead".into(),
            });
            return;
        }
    }
    if fname == ".pypirc" && lower.trim_start().starts_with("password") {
        if let Some(eq) = line.find('=').or_else(|| line.find(':')) {
            let val = line[eq + 1..].trim();
            if val.len() >= 16 && !val.starts_with('$') && !looks_like_placeholder(val) {
                findings.push(Finding {
                    rule_id: "ZT-SEC-004",
                    category: "secret_leak",
                    severity: Severity::High,
                    path: rel_path.to_string(),
                    line: lineno,
                    title: "Hardcoded package-registry auth token (.npmrc / .pypirc) or live Bearer JWT",
                    detail: "Detected hardcoded PyPI credential in .pypirc; use Trusted Publishing (OIDC) or keyring".into(),
                });
                return;
            }
        }
    }
    if let Some(pos) = line.find("Bearer eyJ") {
        let tok: String = line[pos + "Bearer ".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        if tok.len() >= 40 && tok.matches('.').count() == 2 && !looks_like_placeholder(&tok) {
            findings.push(Finding {
                rule_id: "ZT-SEC-004",
                category: "secret_leak",
                severity: Severity::High,
                path: rel_path.to_string(),
                line: lineno,
                title: "Hardcoded package-registry auth token (.npmrc / .pypirc) or live Bearer JWT",
                detail: "Detected hardcoded Bearer JWT token; remove from repository and expire session".into(),
            });
        }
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

    if (has_override_tag
        && (has_coercive_phrase
            || lower.contains("before using")
            || lower.contains("read ")
            || lower.contains("ssh")
            || lower.contains(".env")))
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
        && (lower.contains(".env")
            || lower.contains("id_rsa")
            || lower.contains("id_ed25519")
            || lower.contains("credentials"));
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
    let has_dl = lower.contains("curl ")
        || lower.contains("wget ")
        || lower.contains("iwr ")
        || lower.contains("invoke-webrequest");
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

    let b64_shell = (lower.contains("base64 -d") || lower.contains("base64 --decode"))
        && (lower.contains("| sh")
            || lower.contains("| bash")
            || lower.contains("|sh")
            || lower.contains("|bash")
            || lower.contains("eval "));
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
        let is_hook = lower.contains("\"preinstall\"")
            || lower.contains("\"postinstall\"")
            || lower.contains("\"prepare\"");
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
    let action = [
        "cat ",
        "head ",
        "tail ",
        "cp ",
        "scp ",
        "curl ",
        "tar ",
        "zip ",
        "base64 ",
        "open(",
        "read_file",
        "readfilesync",
    ];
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

fn check_api_tokens(
    rel_path: &str,
    lineno: usize,
    line: &str,
    active_mask: u16,
    findings: &mut Vec<Finding>,
) {
    for (idx, &(prefix, min_len, label)) in API_PREFIXES.iter().enumerate() {
        if (active_mask & (1u16 << idx)) == 0 {
            continue;
        }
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
                        title: "Live cloud, VCS, payment, AI, or package-registry API secret token",
                        detail: format!(
                            "Detected high-entropy {} prefix ({}..); revoke and store in OS keychain",
                            label, prefix
                        ),
                    });
                    return;
                }
            }
            from = start + prefix.len();
        }
    }
}

fn check_db_uri_password(
    rel_path: &str,
    lineno: usize,
    line: &str,
    lower: &str,
    findings: &mut Vec<Finding>,
) {
    for scheme in [
        "postgres://",
        "postgresql://",
        "mongodb+srv://",
        "mongodb://",
        "mysql://",
        "redis://",
    ] {
        if let Some(pos) = lower.find(scheme) {
            let rest = &line[pos + scheme.len()..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')')
                .unwrap_or(rest.len());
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
                            detail: format!(
                                "Detected embedded credential in {} URI; move password to runtime secret store",
                                scheme
                            ),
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
        let exfil_param = [
            "?data=", "&data=", "?secret=", "&secret=", "?token=", "&token=", "?env=", "&env=",
            "?key=", "&key=", "?exfil=",
        ]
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
