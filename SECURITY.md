# Security Policy

## Supported Versions

Security fixes are applied to the active development branch (`master`, `0.1.x`). Earlier snapshots are not supported.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

- **Proposed Private Reporting Channel:** GitHub Security Advisories (`https://github.com/SuryaDev-code/FeatureGuard/security/advisories/new`).
- **Availability Note:** At the time this policy was authored, public access to `/security/advisories` returned `404 Not Found`. Repository maintainers should verify that **Private vulnerability reporting** is enabled under *Repository Settings → Code security and analysis* before relying on this channel.

### What to Include in a Report

- Affected module, CLI command, or persistence component.
- Minimal reproduction steps or proof-of-concept input.
- Observed behavior vs. expected security boundary behavior.
- Potential impact (e.g., SSRF bypass, path traversal, approval bypass, credential leakage).

### Response Process

Maintainers will review reported issues on a best-effort basis, assess severity and affected components, and coordinate remediation before public disclosure.

## Security Scope & Known Limitations

- **No Candidate Code Execution:** Static Code Intelligence (`code_intel`) uses AST inspection only and never imports or executes candidate code.
- **Local-Only AI Inference:** `OllamaProvider` permits only local loopback endpoints (`127.0.0.1` / `::1`) with `allow_cloud_fallback=False`.
- **Human Approval Boundary:** `reviewer_id` in `ModelApprovalRecord` is caller-supplied audit metadata, not cryptographic authentication.
- **Source-Grounding Boundary:** `SourceSpan` validation verifies character/line offsets in normalized requirement text, not semantic entailment.
- **Credential Hygiene:** Plaintext credentials are rejected in project/global configs and persisted `ActionBinding` headers (`{{var}}` placeholders are required).
