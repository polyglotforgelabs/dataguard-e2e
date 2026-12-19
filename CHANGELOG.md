# Changelog — Dataguard E2E Public

All notable changes to this project are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com) and [Semantic Versioning](https://semver.org).

## [1.2.2] - 2026-12-07
### Added
- `2026-12-20`: Synced hardened `ai_guardrail_engine.py` runtime (`Gate 3.6` zero-leak verified) and refreshed release archive.
- Malformed and singular numeric dataset resilience (`NonFiniteNumericValue`, `NumericOverflowDetected`, and zero-variance correlation guards).
- SQLite WAL incremental AST/hash caching and `156/156` Wave-3 adversarial security gate verification.
- Automated pre-publish documentation, changelog, and version-parity verification (`Gate 3.6`).

### Security
- Enforced zero-exposure sanitization across public release documentation, changelogs, and packaged archives.
