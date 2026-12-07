# DataGuard E2E (Community) (`v1.2.1`) — Technical Architecture

- **Core Engine (`dataguard_audit.py` & `dataguard_registry.py`):** Vectorized `pandas` + `blake2b` 7-level dataset auditor (`CSV`, `Parquet`, `JSONL`, `SQLite`) with `L1` shebang hardening, `500`-entry LRU cache, and dual `Ed25519 + Gumroad API` (`0o600` 24h local cache) license verification.
- **TurboGuard KV-Slot Engine (`turboguard_accel.py` — Pro/Team/Enterprise):** Pinned KV prefix, 12-token micro-slot expansion, active mid-stream token interception (`stream=True`), and SQLite WAL cache (`<1ms` warm hit).

---
*Verified 2026 Release (v1.2.2) — PolyglotForge Labs.*
