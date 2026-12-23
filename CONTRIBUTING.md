# Contributing to RECONMIND

Thanks for contributing! RECONMIND is a local-first, single-user attack surface analysis tool—keep changes small, tested, and aligned with the local-only security model in [SECURITY.md](SECURITY.md) and [DECISIONS.md](DECISIONS.md).

## Safety & Repository Rules

- **Authorized targets & synthetic data only:** Never commit real scan exports, internal IP ranges, credentials, certificates, or `.env` files. Use or extend synthetic fixtures under `tests/fixtures/`.
- **Preserve opt-in egress defaults:** Do not add automatic outbound HTTP calls, third-party CDN scripts, or external fonts. Any new external integration must default to disabled.
- **Security bugs:** Report vulnerabilities privately via [SECURITY.md](SECURITY.md) rather than public issues.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

For browser E2E tests (optional unless touching `web/` or API payloads consumed by the UI):

```bash
npm ci
npx playwright install chromium
```

## Checks Before Opening a PR

```bash
python -m ruff check .
python -m pytest -q
npm run test:e2e
```

## Branches & Commits

- Open pull requests against `main` from short-lived topic branches (`feat/...`, `fix/...`, `docs/...`, `test/...`, `ci/...`, `chore/...`).
- Keep commit messages concise and scoped (for example, `fix(security): ...`, `docs: ...`, `test(benchmark): ...`).
- Update relevant documentation (`README.md`, `DEPLOYMENT.md`, `SECURITY.md`, `.env.example`) when changing CLI flags, routes, or environment variables.
