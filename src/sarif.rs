// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::rules::{ALL_RULES, Severity};
use crate::scanner::ScanReport;

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_json(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": \"lx8.zero-trap.scan.v1\",\n");
    out.push_str(&format!("  \"version\": \"{}\",\n", env!("CARGO_PKG_VERSION")));
    out.push_str("  \"zero_deps\": true,\n");
    out.push_str("  \"zero_unsafe\": true,\n");
    out.push_str("  \"zero_network\": true,\n");
    out.push_str(&format!("  \"target\": \"{}\",\n", json_escape(&report.target)));
    out.push_str(&format!("  \"files_scanned\": {},\n", report.files_scanned));
    out.push_str(&format!("  \"files_skipped\": {},\n", report.files_skipped));
    out.push_str(&format!("  \"elapsed_ms\": {:.3},\n", report.elapsed_ms));
    out.push_str(&format!("  \"ok\": {},\n", report.findings.is_empty()));
    out.push_str(&format!("  \"findings_total\": {},\n", report.findings.len()));
    out.push_str("  \"severity_counts\": {\n");
    out.push_str(&format!("    \"critical\": {},\n", report.count_by(Severity::Critical)));
    out.push_str(&format!("    \"high\": {},\n", report.count_by(Severity::High)));
    out.push_str(&format!("    \"medium\": {}\n", report.count_by(Severity::Medium)));
    out.push_str("  },\n");
    out.push_str("  \"findings\": [\n");
    for (i, f) in report.findings.iter().enumerate() {
        let comma = if i + 1 < report.findings.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"rule_id\":\"{}\",\"category\":\"{}\",\"severity\":\"{}\",\"path\":\"{}\",\"line\":{},\"title\":\"{}\",\"detail\":\"{}\"}}{}\n",
            json_escape(f.rule_id),
            json_escape(f.category),
            f.severity.as_str(),
            json_escape(&f.path),
            f.line,
            json_escape(f.title),
            json_escape(&f.detail),
            comma
        ));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

pub fn render_sarif(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"zero-trap\",\n");
    out.push_str(&format!("          \"version\": \"{}\",\n", env!("CARGO_PKG_VERSION")));
    out.push_str("          \"informationUri\": \"https://github.com/LX8/zero-trap\",\n");
    out.push_str("          \"rules\": [\n");
    for (i, r) in ALL_RULES.iter().enumerate() {
        let comma = if i + 1 < ALL_RULES.len() { "," } else { "" };
        out.push_str(&format!(
            "            {{\"id\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"defaultConfiguration\":{{\"level\":\"{}\"}}}}{}\n",
            r.id,
            json_escape(r.title),
            r.severity.sarif_level(),
            comma
        ));
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"results\": [\n");
    for (i, f) in report.findings.iter().enumerate() {
        let comma = if i + 1 < report.findings.len() { "," } else { "" };
        out.push_str(&format!(
            "        {{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}: {}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}{}\n",
            f.rule_id,
            f.severity.sarif_level(),
            json_escape(f.title),
            json_escape(&f.detail),
            json_escape(&f.path),
            f.line.max(1),
            comma
        ));
    }
    out.push_str("      ]\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

pub fn render_human(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "zero-trap v{} · 0 external crates · 0 unsafe · 0 network\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str(&format!(
        "Target: {} · Scanned: {} file(s) ({} skipped) in {:.2} ms\n",
        report.target, report.files_scanned, report.files_skipped, report.elapsed_ms
    ));
    if report.findings.is_empty() {
        out.push_str("Status: CLEAN (0 traps found)\n");
        return out;
    }
    out.push_str(&format!(
        "Status: BLOCKED ({} finding(s): {} critical, {} high, {} medium)\n\n",
        report.findings.len(),
        report.count_by(Severity::Critical),
        report.count_by(Severity::High),
        report.count_by(Severity::Medium)
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "  [{:<8}] {}  {}:{}  {}\n             {}\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id,
            f.path,
            f.line,
            f.title,
            f.detail
        ));
    }
    out
}
