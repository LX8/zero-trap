# Security Policy

## Scope

`zero-trap` is an offline, zero-dependency Rust static analyzer (`#![forbid(unsafe_code)]`) with zero network calls and zero telemetry.

Security issues in scope include:
- **Scanner bypasses / evasion techniques** (e.g., valid Unicode smuggling, MCPTox payload variants, or ClickFix patterns that evade existing rules).
- **Denial-of-service bugs** (e.g., panics, stack overflows, or unbounded memory/CPU consumption on malformed UTF-8, deeply nested directories, or cyclic symlinks).
- **False-negative regressions** in `self-test` or SARIF output escaping bugs.

## Reporting a Vulnerability or New Trap Pattern

- For non-sensitive evasion patterns or new 2026 trap signatures, open a GitHub issue with a minimal safe reproducer — every confirmed bypass becomes a permanent regression case in `src/self_test.rs`.
- For sensitive security reports, contact **security@lx8labs.com** or open a GitHub Private Vulnerability Report.
