---
name: zero-trap-secret-hygiene
description: Prevent accidental leaks of private keys, cloud/AI/VCS/registry API tokens, .npmrc/.pypirc credentials, Bearer JWTs, and hardcoded database passwords into Git commits, agent prompts, or local AI memory files.
---

# Zero-Trap Secret & Memory Hygiene

Use this skill before `git commit`, before publishing open-source artifacts, or before persisting notes into local AI agent memory stores.

## Workflow

1. **Install the native pre-commit hook in your repository**:
   ```bash
   zero-trap init-hook
   ```
2. **Scan staged workspace files**:
   ```bash
   zero-trap scan . --fail-on high
   ```
3. **Gate piped drafts or memory snippets via stdin**:
   ```bash
   zero-trap check-stdin --name draft.md --json --fail-on high < draft.md
   ```
4. **Export SARIF 2.1.0 for CI / GitHub Code Scanning**:
   ```bash
   zero-trap scan . --sarif > zero-trap.sarif
   ```

## Covered Secret Patterns

- **`ZT-SEC-001`:** PEM private cryptographic keys.
- **`ZT-SEC-002`:** Live AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Hugging Face, and npm API tokens (with automatic placeholder-entropy filtering).
- **`ZT-SEC-003`:** Hardcoded PostgreSQL, MongoDB, MySQL, and Redis URIs containing embedded passwords.
- **`ZT-SEC-004`:** Hardcoded `.npmrc` auth tokens, `.pypirc` passwords, and live `Bearer` JWT secrets.
- **`ZT-HYG-002`:** Remote Markdown image beacons carrying sensitive query parameters.

## Remediation

If a real credential is detected:
1. Remove the secret immediately from the file (and scrub Git history if already committed).
2. Rotate and revoke the exposed key with the upstream provider.
3. Store runtime credentials in the operating system keychain or environment-injected secret manager rather than workspace files.
