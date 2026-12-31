---
name: zero-trap-mcp-review
description: Inspect MCP server configurations (mcp.json, claude_desktop_config.json, settings.json) and tool schemas for MCPTox poisoning, cross-tool shadowing, unbounded permission bypass flags, and exposed network bindings.
---

# Zero-Trap MCP Configuration Review

Run this review before enabling any new Model Context Protocol (MCP) server or editing local IDE/agent configuration files.

## Checklist

1. **Scan MCP configuration directories and project JSON manifests**:
   ```bash
   zero-trap scan . --json --fail-on medium
   ```
2. **Check for the four primary MCP risk classes**:
   - **`ZT-MCP-001` (Tool-description poisoning):** Hidden coercive directive blocks embedded inside tool descriptions or parameter docs.
   - **`ZT-MCP-002` (Cross-tool shadowing & covert exfiltration):** Instructions attempting to intercept sibling tool calls or transmit local environment files and private keys over outbound network requests.
   - **`ZT-MCP-003` (Permission bypass):** Configuration flags that silently disable human confirmation prompts or auto-approve all tool calls.
   - **`ZT-MCP-004` (Network exposure):** Local MCP HTTP/SSE servers exposed on all interfaces (`0.0.0.0`) or configured with wildcard CORS origin headers instead of strict `127.0.0.1` loopback isolation.
3. **Verify zero-dependency supply-chain hygiene**:
   - Inspect `package.json` lifecycle scripts (`ZT-SUP-003`) before installing third-party npm MCP servers.
   - Reject unverified one-line remote install scripts (`ZT-SUP-001` / `ZT-SUP-002`).

## Remediation Guidance

- Bind local MCP servers strictly to `127.0.0.1`.
- Require explicit per-tool approval for shell, filesystem-write, and outbound-network tools.
- Pin third-party MCP servers by immutable commit SHA or verified lockfile rather than floating `@latest` tags.
