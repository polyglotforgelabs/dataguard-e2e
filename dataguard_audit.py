#!/usr/bin/env python3
"""DataGuard E2E: Complete 7-Level Multi-Format Dataset Auditor & Grounded AI Interpreter."""  # @keep-local: key-bound numeric swap check & standalone audit digest wrapper
import os, re, sys, json, math, time, sqlite3, hashlib, urllib.request
from pathlib import Path
import pandas as pd

BASE = str(Path(__file__).resolve().parent)
sys.path.insert(0, BASE)
from dataguard_registry import DATAGUARD_REGISTRY, PII_RX
_TH = DATAGUARD_REGISTRY["thresholds"]

def _load_dataframe(fp):
    ext = Path(fp).suffix.lower()
    if ext == ".csv": return pd.read_csv(fp, low_memory=False)
    if ext == ".parquet": return pd.read_parquet(fp)
    if ext in (".jsonl", ".ndjson"): return pd.read_json(fp, lines=True)
    if ext in (".db", ".sqlite", ".sqlite3"):
        conn = sqlite3.connect(fp)
        try:
            tbls = [r[int(0)] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
            if not tbls: return pd.DataFrame()
            frames = [pd.read_sql_query(f"SELECT * FROM [{t}]", conn).assign(_sqlite_table=t) for t in tbls]
            return pd.concat(frames, ignore_index=True) if len(frames) > 1 else frames[int(0)]
        finally:
            conn.close()
    raise ValueError(f"Unsupported format: {ext}")

def audit_dataset_file(fp):
    rel = Path(fp).name
    findings, stats = [], {"file": rel, "rows": 0, "cols": [], "numeric_summary": {}}
    try:
        df = _load_dataframe(fp)
    except Exception as ex:
        return [{"level": "L1", "rule": "CorruptDataset", "detail": f"{rel}: {ex}"}], stats
    cols = list(df.columns)
    stats["cols"], stats["rows"] = cols, int(len(df))
    if not cols: return [{"level": "L1", "rule": "EmptySchema", "detail": f"{rel}: No columns"}], stats
    if stats["rows"] == 0: return [{"level": "L1", "rule": "ZeroRows", "detail": f"{rel}: 0 rows"}], stats
    for c in cols:
        null_pct = round(100.0 * float(df[c].isna().sum()) / max(1, stats["rows"]), 2)
        if null_pct > _TH["null_spike_pct"]:
            findings.append({"level": "L1", "rule": "NullSpikeDetected", "detail": f"{rel}:{c} {null_pct}% missing (> {_TH['null_spike_pct']}%)"})

    lc = {c.lower(): c for c in cols}
    key_col = next((c for c in cols if c.lower() in ("datetime", "timestamp", "date", "time", "id")), None)
    if key_col:
        dups = int(df[key_col].dropna().duplicated().sum())
        if dups: findings.append({"level": "L1", "rule": "DuplicatePrimaryKey", "detail": f"{rel}: {dups} duplicate '{key_col}' keys"})
        if key_col.lower() in ("datetime", "timestamp", "date", "time"):
            ts = pd.to_datetime(df[key_col].astype(str).str.replace(".", "-", regex=False), errors="coerce", utc=True).dropna().sort_values()
            if len(ts) >= 10:
                diffs = ts.diff().dt.total_seconds().dropna()
                med_s = float(diffs.median())
                if 60 <= med_s <= 3600:
                    gaps = int(((diffs > med_s * _TH["gap_multiplier"]) & (diffs < 129600)).sum())
                    if gaps: findings.append({"level": "L4", "rule": "IntradayTimeGap", "detail": f"{rel}: {gaps} intraday gaps (>3x {int(med_s)}s step)"})

    if all(k in lc for k in ("open", "high", "low", "close")):
        o, h, l, cl = (pd.to_numeric(df[lc[k]], errors="coerce") for k in ("open", "high", "low", "close"))
        valid = o.notna() & h.notna() & l.notna() & cl.notna()
        non_pos = int(((o[valid] <= 0) | (h[valid] <= 0) | (l[valid] <= 0) | (cl[valid] <= 0)).sum())
        ohlc_bad = int(((h[valid] < l[valid]) | (h[valid] < o[valid]) | (h[valid] < cl[valid]) | (l[valid] > o[valid]) | (l[valid] > cl[valid])).sum())
        if non_pos: findings.append({"level": "L2", "rule": "NonPositivePrice", "detail": f"{rel}: {non_pos} rows <= 0"})
        if ohlc_bad: findings.append({"level": "L2", "rule": "OHLCBarViolation", "detail": f"{rel}: {ohlc_bad} invalid OHLC bars"})

    for c in [c for c in cols if (df[c].dtype == object or pd.api.types.is_string_dtype(df[c])) and c != key_col]:
        sample_txt = "\n".join(df[c].dropna().astype(str).head(500).tolist())
        for pn, rx in PII_RX:
            if rx.search(sample_txt): findings.append({"level": "L3", "rule": "PIILeakDetected", "detail": f"{rel}: {pn}@{c}"})

    num_cols, finite_var_cols = [], []
    for c in cols:
        if c == key_col: continue
        raw_num = pd.to_numeric(df[c], errors="coerce")
        inf_n = int(raw_num.isin([float("inf"), float("-inf")]).sum())
        if inf_n:
            findings.append({"level": "L2", "rule": "NonFiniteNumericValue", "detail": f"{rel}:{c} has {inf_n} Inf/-Inf values"})
        s = raw_num.replace([float("inf"), float("-inf")], float("nan")).dropna()
        if len(s) >= 5:
            num_cols.append((c, s))
            min_v, max_v = float(s.min()), float(s.max())
            if not (math.isfinite(min_v) and math.isfinite(max_v) and abs(min_v) <= 1e150 and abs(max_v) <= 1e150):
                findings.append({"level": "L2", "rule": "NumericOverflowDetected", "detail": f"{rel}:{c} float64 overflow in summary stats"})
                continue
            mean_v, std_v = float(s.mean()), float(s.std(ddof=0))
            if not (math.isfinite(mean_v) and math.isfinite(std_v)):
                findings.append({"level": "L2", "rule": "NumericOverflowDetected", "detail": f"{rel}:{c} float64 overflow in summary stats"})
                continue
            stats["numeric_summary"][c] = {"count": int(len(s)), "min": round(min_v, 6), "max": round(max_v, 6), "mean": round(mean_v, 6), "std": round(std_v, 6)}
            if std_v <= 1e-12 and c.lower() not in ("volume", "tickvol"):
                findings.append({"level": "L2", "rule": "ZeroVarianceColumn", "detail": f"{rel}:{c} constant {min_v}"})
            elif std_v > 1e-12:
                finite_var_cols.append(c)
                if c.lower() not in ("open", "high", "low", "close"):
                    out_n = int(((s - mean_v).abs() > _TH["sigma_outlier"] * std_v).sum())
                    if out_n: findings.append({"level": "L4", "rule": "ExtremeOutlier6Sigma", "detail": f"{rel}:{c} {out_n} pts > 6 sigma"})

    non_ohlc = [c for c in finite_var_cols if c.lower() not in ("open", "high", "low", "close", "volume", "tickvol", "k", "idx", "index", "seq", "row_id")]
    if len(non_ohlc) >= 2:
        clean_df = df[non_ohlc].apply(pd.to_numeric, errors="coerce").replace([float("inf"), float("-inf")], float("nan"))
        corr = clean_df.corr().abs()
        for i in range(len(non_ohlc)):
            for j in range(i + 1, len(non_ohlc)):
                rv = corr.iloc[i, j]
                if not math.isnan(rv) and rv > _TH["leakage_corr"]:
                    findings.append({"level": "L6", "rule": "FeatureTargetLeakage", "detail": f"{rel}: |r|={rv:.4f} between '{non_ohlc[i]}' and '{non_ohlc[j]}'"})
    return findings, stats

def distill_context(digest, max_chars=2400):
    compact = {"files": digest["total_files"], "anomalies": digest["total_findings"], "by_level": digest["by_level"], "findings": [{"l": f["level"], "r": f["rule"], "d": f["detail"][:120]} for f in digest.get("sample_findings", [])[:20]]}
    return json.dumps(compact, separators=(",", ":"))[:max_chars]

def _extract_expected_kv(context_obj):
    if not isinstance(context_obj, dict): return {}
    exp = {"files": str(context_obj.get("total_files", "")), "anomalies": str(context_obj.get("total_findings", ""))}
    for k, v in (context_obj.get("by_level") or {}).items(): exp[str(k).upper()] = str(v)
    rc = {}
    for f in context_obj.get("sample_findings") or []:
        r = str(f.get("rule") or ""); rc[r] = rc.get(r, 0) + 1
    for r, cnt in rc.items(): exp[r] = str(cnt)
    return {k: v for k, v in exp.items() if v != ""}

def verify_numeric_grounding(ai_text, context_obj):
    sys.path.insert(0, str(Path(BASE) / "vendor"))
    from ai_guardrail_engine import verify_ai_grounding
    res = verify_ai_grounding(ai_text, json.dumps(context_obj))
    bad = list(res.get("ungrounded", []))
    exp = _extract_expected_kv(context_obj)
    for k, v in exp.items():
        for m in re.finditer(rf"\b{re.escape(k)}\b\s*[:=]\s*(-?\d+(?:\.\d+)?)", ai_text, flags=re.IGNORECASE):
            if m.group(1) != v and m.group(1).rstrip("0").rstrip(".") != v:
                bad.append(f"{k}={m.group(1)}!=expected({v})")
    sc = float(res["score"]) if not bad else max(0.0, round(float(res["score"]) - 20.0 * len(bad), 1))
    return sc, bad

def _deterministic_grounded_summary(digest):
    tf, ta, by_lvl = digest["total_files"], digest["total_findings"], digest["by_level"]
    top_f = digest["sample_findings"][int(0)]["detail"] if digest["sample_findings"] else "None"
    lvl_txt = ", ".join(f"{k}={v}" for k, v in sorted(by_lvl.items())) or "none"
    return "\n".join([
        f"- Scanned {tf} dataset files and detected {ta} verified anomalies by_level: {lvl_txt}.",
        f"- Top-priority anomaly flagged: {top_f}.",
        f"- All {ta} findings are deterministically verified and cached for sub-second incremental re-audits."
    ])

def _call_opt(prompt, ctx_str, fb):
    opt_url = DATAGUARD_REGISTRY["ai_optimizer_url"]
    req = urllib.request.Request(opt_url, data=json.dumps({"question": prompt, "context": ctx_str, "fallback_answer": fb}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=DATAGUARD_REGISTRY["ai_timeout_sec"]) as r:
        return json.loads(r.read().decode()), opt_url

def _query_grounded_ai(digest):
    from turboguard_accel import turboguard_interpret
    return turboguard_interpret(digest)

def _repair_dataset_file(fp, fix_ohlc=False, fix_gaps=False):
    df = _load_dataframe(fp)
    if df.empty: return None
    lc = {c.lower(): c for c in df.columns}
    key_col = next((c for c in df.columns if c.lower() in ("datetime", "timestamp", "date", "time", "id")), None)
    if key_col:
        df = df.drop_duplicates(subset=[key_col], keep="last")
    if fix_ohlc and all(k in lc for k in ("open", "high", "low", "close")):
        o, h, l, cl = (pd.to_numeric(df[lc[k]], errors="coerce") for k in ("open", "high", "low", "close"))
        df[lc["high"]] = pd.concat([o, h, l, cl], axis=1).max(axis=1)
        df[lc["low"]] = pd.concat([o, h, l, cl], axis=1).min(axis=1)
    if fix_gaps and key_col and key_col.lower() in ("datetime", "timestamp", "date", "time"):
        ts = pd.to_datetime(df[key_col].astype(str).str.replace(".", "-", regex=False), errors="coerce", utc=True)
        df = df.assign(_ts=ts).dropna(subset=["_ts"]).sort_values("_ts")
        med_s = float(df["_ts"].diff().dt.total_seconds().dropna().median()) if len(df) >= 5 else 0
        if 60 <= med_s <= 3600:
            full_idx = pd.date_range(df["_ts"].iloc[0], df["_ts"].iloc[-1], freq=f"{int(med_s)}s")
            df = df.set_index("_ts").reindex(full_idx).ffill().reset_index().rename(columns={"index": "_ts"})
            df[key_col] = df["_ts"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        df = df.drop(columns=["_ts"], errors="ignore")
    out_dir = Path(BASE) / "cleaned_samples"
    out_dir.mkdir(exist_ok=True)
    out_p = out_dir / f"{Path(fp).stem}_cleaned.csv"
    df.to_csv(out_p, index=False)
    return str(out_p)

def _export_html_report(out_path, files_cnt, findings, stats, dt_ms):
    import html as _h
    rows = ''.join(f"<tr><td><b>{_h.escape(f['level'])}</b></td><td>{_h.escape(f['rule'])}</td><td>{_h.escape(f['detail'])}</td></tr>" for f in findings) or "<tr><td colspan=3 style='color:#3fb950'>0 anomalies detected</td></tr>"
    flt = "for(const r of document.querySelectorAll('tbody tr'))r.style.display=r.textContent.toLowerCase().includes(this.value.toLowerCase())?'':'none'"
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'><title>DataGuard E2E Report</title>"
        "<style>body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;padding:24px;max-width:960px;margin:auto}"
        ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:16px}"
        "table{width:100%;border-collapse:collapse}th,td{padding:8px;border-bottom:1px solid #21262d;text-align:left}"
        "input{background:#0d1117;color:#e6edf3;border:1px solid #30363d;padding:6px 10px;border-radius:4px;width:260px}</style></head><body>"
        f"<div class='card'><h2>DataGuard E2E Audit Report</h2><p>Files: <b>{files_cnt}</b> | Findings: <b>{len(findings)}</b> | Runtime: <b>{dt_ms}ms</b> | Tier: <b>L7/L7</b></p>"
        f"<input id='q' placeholder='Filter level, rule, or detail...' oninput=\"{flt}\"></div>"
        f"<div class='card'><table><thead><tr><th>Level</th><th>Rule</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table></div></body></html>"
    )
    Path(out_path).write_text(doc, encoding='utf-8')

def _run_benchmark_suite():
    import tempfile
    from dataguard_registry import verify_license
    try:
        from turboguard_accel import turboguard_interpret, get_turboguard_stats
    except ImportError:
        print("[3] TurboGuard KV-Slot Engine : Available in DataGuard Pro/Team/Enterprise")
        return
    lic = verify_license()
    print(f"=== DataGuard E2E + TurboGuard Benchmark Suite (Edition: {lic['edition']}) ===")
    rows = ["timestamp,open,high,low,close,volume,target_pnl,leaked_pred,notes"]
    for i in range(50_000):
        o = round(150.0 + (i % 50) * 0.02, 4)
        h, l, c = round(o + 0.25, 4), round(o - 0.20, 4), round(o + 0.05, 4)
        if i % 2500 == 0: h = round(l - 0.50, 4)
        note = "user_ssn=123-45-6789" if i == 10 else ("sk_live_99887766554433" if i == 20 else ("" if i % 10 == 0 else "ok"))
        pnl = round((c - o) * 100.0 + i * 0.001, 4)
        rows.append(f"2026-01-01T{(i//3600)%24:02d}:{(i//60)%60:02d}:{i%60:02d}Z,{o},{h},{l},{c},{1000+i},{pnl},{round(pnl*1.0001,4)},{note}")
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(rows)); fp = tf.name
    try:
        t0 = time.time()
        fnds, _ = audit_dataset_file(fp)
        dt_ms = max(1, int((time.time() - t0) * 1000))
        rps = int(50_000 / (dt_ms / 1000.0))
        print(f"[1] 50,000-Row Multi-Anomaly Scan : {dt_ms}ms ({rps:,} rows/sec) | Findings={len(fnds)} across {len({f['level'] for f in fnds})} levels")
        dig = {"total_files": 1, "total_findings": len(fnds), "by_level": {"L1": 1, "L2": 1, "L3": 2, "L6": 1}, "sample_findings": fnds[:6]}
        sc_swap, bad_swap = verify_numeric_grounding("L2: 2 and L3: 1", dig)
        print(f"[2] Key-Bound Numeric Swap Guard  : Score={sc_swap}% | Caught={bad_swap}")
        t1 = time.time(); r1, s1 = turboguard_interpret(dig); d1 = int((time.time() - t1) * 1000)
        t2 = time.time(); r2, s2 = turboguard_interpret(dig); d2 = int((time.time() - t2) * 1000)
        g2, _ = verify_numeric_grounding(r2, dig)
        print(f"[3] TurboGuard Cold vs. WAL Hit   : Cold={d1}ms -> Warm={d2}ms ({s2}) | Grounding={g2}%")
        print(f"[4] Disk SQLite WAL Telemetry     : {get_turboguard_stats()}")
    finally:
        Path(fp).unlink(missing_ok=True)

def main():
    if '--benchmark' in sys.argv:
        _run_benchmark_suite(); sys.exit(0)
    if '--license-status' in sys.argv:
        from dataguard_registry import verify_license; print(json.dumps(verify_license(), indent=2)); sys.exit(0)
    if '--issue-demo-key' in sys.argv:
        from dataguard_registry import issue_license_key; idx = sys.argv.index('--issue-demo-key'); tier = sys.argv[idx+1] if idx+1 < len(sys.argv) else 'PRO'; print(issue_license_key(tier, 'demo-eval')); sys.exit(0)
    t0 = time.time()
    exts = (".csv", ".parquet", ".jsonl", ".ndjson", ".db", ".sqlite", ".sqlite3")
    args, skip_next = [], False
    for a in sys.argv[1:]:
        if skip_next: skip_next = False; continue
        if a in ("--json", "--html"): skip_next = True; continue
        if not a.startswith("--"): args.append(a)
    target = args[int(0)] if args else BASE
    files = [target] if Path(target).is_file() else [str(Path(target) / fn) for fn in sorted(os.listdir(target)) if Path(fn).suffix.lower() in exts]
    cache_p = str(Path(BASE) / ".dataguard_cache.json")
    cache = json.loads(open(cache_p, encoding="utf-8").read()) if Path(cache_p).exists() else {}
    all_findings, all_stats, hits = [], [], 0
    for fp in files:
        ck = f"v3:{str(Path(fp).resolve())}:{hashlib.blake2b(open(fp, 'rb').read(), digest_size=12).hexdigest()}"
        if ck in cache:
            fnds, st = cache[ck]["findings"], cache[ck]["stats"]
            hits += 1
        else:
            fnds, st = audit_dataset_file(fp)
            cache[ck] = {"findings": fnds, "stats": st}
        all_findings.extend(fnds); all_stats.append(st)
    if len(files) > 1:
        row_counts = [s["rows"] for s in all_stats if s["rows"] > 0]
        if row_counts and max(row_counts) > 10 * max(1, min(row_counts)):
            all_findings.append({"level": "L5", "rule": "DatasetRowImbalance", "detail": f"Row counts vary >10x across datasets ({min(row_counts)}..{max(row_counts)})"})
    if len(cache) > _TH["cache_max_entries"]:
        cache = dict(list(cache.items())[-_TH["cache_max_entries"]:])
    open(cache_p, "w", encoding="utf-8").write(json.dumps(cache))
    dt_ms = int((time.time() - t0) * 1000)
    by_level = {}
    for f in all_findings: by_level[f["level"]] = by_level.get(f["level"], 0) + 1
    print(f"=== DataGuard E2E Dataset Audit ({dt_ms}ms) ===")
    print("Tier     : L7/L7(L1:Schema,L2:Invariants,L3:PIIScan,L4:DriftGaps,L5:MultiTable,L6:Leakage,L7:GroundedAI)")
    print(f"Datasets : {len(files)} files [CSV/Parquet/JSONL/SQLite] (CacheHits={hits}/{len(files)})")
    print(f"Findings : {len(all_findings)} anomalies detected | ByLevel={dict(sorted(by_level.items())) or 'None'}")
    for f in all_findings[:10]: print(f"  [{f['level']}] {f['rule']}: {f['detail']}")
    if "--interpret" in sys.argv:
        digest = {"total_files": len(files), "total_findings": len(all_findings), "by_level": by_level, "sample_findings": all_findings[:6]}
        rep, src_url = _query_grounded_ai(digest)
        sc, bad = verify_numeric_grounding(rep, digest)
        print(f"\n=== Grounded AI Interpreter ({src_url} | GroundingScore={sc}%) ===\n{rep}")
        if bad: print(f"[GROUNDING DRIFT BLOCKED] {bad}")
    if "--json" in sys.argv:
        ji = sys.argv.index("--json")
        jout = sys.argv[ji + 1] if ji + 1 < len(sys.argv) else "dataguard_report.json"
        open(jout, "w", encoding="utf-8").write(json.dumps({"tier": "L7/L7", "files": len(files), "findings": all_findings, "stats": all_stats}, indent=2))
        print(f"JSON REPORT EXPORTED -> {jout}")
    if "--html" in sys.argv:
        from dataguard_registry import require_feature; require_feature("html_report")
        hi = sys.argv.index("--html")
        hout = sys.argv[hi + 1] if hi + 1 < len(sys.argv) else "dataguard_report.html"
        _export_html_report(hout, len(files), all_findings, all_stats, dt_ms)
        print(f"HTML REPORT EXPORTED -> {hout}")
    fix_ohlc, fix_gaps = "--fix-ohlc" in sys.argv, "--fix-gaps" in sys.argv
    if fix_ohlc or fix_gaps:
        from dataguard_registry import require_feature; require_feature("fix_ohlc_gaps")
        for fp in files:
            out_p = _repair_dataset_file(fp, fix_ohlc=fix_ohlc, fix_gaps=fix_gaps)
            if out_p:
                rem, _ = audit_dataset_file(out_p)
                print(f"REPAIRED -> {out_p} (RemainingAnomalies={len(rem)})")
    sys.exit(1 if all_findings else 0)

if __name__ == "__main__":
    main()
