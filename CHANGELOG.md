# Changelog — Dataguard E2E Private

All notable changes to this project are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com) and [Semantic Versioning](https://semver.org).

## [1.2.2] - 2026-12-07
### Added
- `2026-12-20`: Synced Gate 1.5 `DuplicateCentralFile` parity check, `+STR` full SARIF v2.1.0 schema URI, and leak-free `ai_guardrail_engine.py`.
- Malformed and singular numeric dataset resilience (`NonFiniteNumericValue`, `NumericOverflowDetected`, and zero-variance correlation guards).
- SQLite WAL incremental AST/hash caching and `156/156` Wave-3 adversarial security gate verification.
- Automated pre-publish documentation, changelog, and version-parity verification (`Gate 3.6`).

### Security
- Enforced zero-exposure sanitization across public release documentation, changelogs, and packaged archives.
