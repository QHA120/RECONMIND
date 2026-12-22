# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities, exploit details, or sensitive scan data.

Report vulnerabilities privately via GitHub Security Advisories:
https://github.com/QHA120/RECONMIND/security/advisories/new

Please include:
- Affected component or endpoint
- Steps to reproduce or a minimal proof of concept
- Impact assessment and any suggested remediation

## Authorized Use

RECONMIND is built to parse, enrich, and visualize security scan artifacts from systems you own or have explicit written authorization to assess.

## Data & External AI Handling

- Local mode stores imported scan data in SQLite (`RECONMIND_DB_PATH`).
- External AI analysis is opt-in and disabled by default (`RECONMIND_AI_EXTERNAL_ANALYSIS=false`). When enabled, prompts pass through redaction before leaving your machine.
- Never commit `.env` files, API keys, certificates, or real scan exports to version control.
