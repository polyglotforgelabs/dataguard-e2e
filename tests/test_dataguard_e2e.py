#!/usr/bin/env python3
"""Automated E2E Regression & Release Gate Suite for DataGuard E2E + TurboGuard."""
import json, os, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dataguard_audit import audit_dataset_file, verify_numeric_grounding
from dataguard_registry import require_feature, verify_license

class TestDataGuardRelease(unittest.TestCase):
    def test_01_multiformat_csv_jsonl_parquet_sqlite(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            df = pd.DataFrame({"timestamp": ["2026-01-01T00:00:00Z"]*5, "open": [10.0]*5, "high": [9.0]*5, "low": [11.0]*5, "close": [10.0]*5, "notes": ["alice@example.com"]*5})
            csv_f, jl_f, pq_f, sq_f = p/"a.csv", p/"a.jsonl", p/"a.parquet", p/"a.sqlite"
            df.to_csv(csv_f, index=False); df.to_json(jl_f, orient="records", lines=True); df.to_parquet(pq_f, index=False)
            conn = sqlite3.connect(str(sq_f)); df.to_sql("bars", conn, index=False); df.iloc[:2].to_sql("meta", conn, index=False); conn.close()
            for f in (csv_f, jl_f, pq_f, sq_f):
                fnds, _ = audit_dataset_file(str(f))
                rules = {x["rule"] for x in fnds}
                self.assertIn("OHLCBarViolation", rules, f"Failed on {f.name}")
                self.assertIn("PIILeakDetected", rules, f"PII missed on {f.name}")

    def test_02_key_bound_numeric_swap_detection(self):
        dig = {"total_files": 1, "total_findings": 5, "by_level": {"L2": 3, "L3": 2}, "sample_findings": []}
        sc, bad = verify_numeric_grounding("L2: 2 and L3: 3", dig)
        self.assertLess(sc, 100.0)
        self.assertTrue(any("!=expected(" in b for b in bad))

    def test_03_open_core_license_enforcement(self):
        os.environ.pop("DATAGUARD_LICENSE_KEY", None)
        self.assertEqual(verify_license("COMMUNITY-CHECK")["edition"], "COMMUNITY")
        with self.assertRaises(PermissionError): require_feature("fix_ohlc_gaps", "COMMUNITY-CHECK")
        self.assertEqual(verify_license("DG-PRO-forged-AAAA")["edition"], "COMMUNITY")

    def test_05_cross_platform_clean(self):
        sys.path.insert(0, str(ROOT / 'vendor'))
        from ai_guardrail_engine import audit_cross_platform
        for fn in ('dataguard_audit.py', 'dataguard_registry.py', 'dataguard_server.py', ):
            self.assertEqual(audit_cross_platform((ROOT / fn).read_text(encoding='utf-8')), [], f'Cross-platform issue in {fn}')

    def test_07_resilient_empty_csv(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.csv"; p.write_text("timestamp,open,high,low,close\n", encoding="utf-8")
            self.assertIsInstance(audit_dataset_file(str(p))[0], list)

if __name__ == "__main__":
    unittest.main()
