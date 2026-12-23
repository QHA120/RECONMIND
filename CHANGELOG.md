# Changelog

All notable changes to RECONMIND are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- **CI:** Added manual `workflow_dispatch` graph benchmark workflow (#26).
- **CI:** Upgraded GitHub Actions to Node 24 `@v7` major versions (#27).
- **Benchmarks:** Isolated per-artifact DOM state and switched heap measurement to CDP `JSHeapUsedSize` (#28).
- **Docs:** Expanded `README.md` with Mermaid data-flow diagram, CLI subcommand reference, Playwright instructions, and doc index; added `CHANGELOG.md` and `CONTRIBUTING.md`; populated `pyproject.toml` metadata; fixed backtick-wrapped links in `DEPLOYMENT.md` and `DECISIONS.md`; redacted personal LAN addresses in `docs/lab-setup.md`; removed stale Phase 0/1 setup notes.

## [0.1.0] - 2026-12-23

First local-first baseline release of RECONMIND (`5542211`). Runs locally on FastAPI + SQLite (`RECONMIND_MODE=local`) bound to `127.0.0.1`, with no cloud account, external CDN assets, or billing setup required.

### Changed
- Completed local-only transition and cleaned up remaining cosmetic SaaS labels and unused `shared_posture_pages` config keys (#25).
