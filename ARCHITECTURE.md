# DataGuard E2E — Multi-Format 7-Level Dataset Auditor & Grounded AI Interpreter (`Tier=L7/L7`)

## Core Architecture
- `dataguard_audit.py` — Vectorized `pandas` + `blake2b` incremental dataset engine supporting **`CSV`, `Parquet`, `JSONL`, and `SQLite`** across 7 deterministic levels (`L1:Schema`, `L2:Invariants`, `L3:PIIScan`, `L4:DriftGaps`, `L5:MultiTable`, `L6:Leakage`, `L7:GroundedAI`).
- **Non-Destructive Auto-Repair (`--fix-ohlc`):** Repairs DST-split/wick-clipped OHLC bars and deduplicates primary keys into `cleaned_samples/<stem>_cleaned.csv` while leaving source files untouched.
- **Zero-Hallucination Grounded AI Interpreter (`--interpret`):** Routes audit digests to local LLM endpoints or `local://deterministic-grounded-synthesizer` under a strict **`GroundingScore=100.0%`** numeric verification gate.
- `run_e2e_audit.py` — Self-protecting `Tier=L7/L7` code gate (`3 PASS | 0 FAIL`).
