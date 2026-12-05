#!/usr/bin/env python3
"""Standalone Interactive Sandbox & Deviance Report Viewer for DataGuard E2E (:8097)."""
import json, re, socket, subprocess, sys, tempfile, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from dataguard_registry import DATAGUARD_REGISTRY, require_feature, verify_license
from dataguard_audit import _load_dataframe, _query_grounded_ai, _repair_dataset_file, audit_dataset_file, verify_numeric_grounding
from turboguard_accel import get_turboguard_stats

PRESETS = {
    "clean": "timestamp,open,high,low,close,volume\n" + "\n".join(f"2026-12-05T00:{i:02d}:00Z,{100+i*0.1:.2f},{100.3+i*0.1:.2f},{99.8+i*0.1:.2f},{100.1+i*0.1:.2f},{1200+i*10}" for i in range(12)),
    "stress": "timestamp,open,high,low,close,target_pnl,leaked_pred,notes\n" + "\n".join(
        f"2026-12-05T00:{i:02d}:00Z,{150+i*0.1:.2f},{(149.0 if i in (2,7) else 150.4+i*0.1):.2f},{149.8+i*0.1:.2f},{150.2+i*0.1:.2f},{10+i:.2f},{(10+i)*1.0001:.4f},{'ssn=123-45-6789 key=sk_live_99887766554433' if i==4 else ('' if i%3==0 else 'ok')}"
        for i in range(14) if i not in (5, 6)
    ),
    "jsonl": '\n'.join(json.dumps({"id": i if i != 3 else 2, "email": "alice@example.com" if i == 1 else "redacted", "score": 10.0 + i}) for i in range(8)),
}

def _list_workspace_datasets(limit=60):
    out, seen, exts = [], set(), set(DATAGUARD_REGISTRY["supported_exts"])
    roots = [BASE / "cleaned_samples", BASE, Path.home() / "Projects"]
    for rt in roots:
        if not rt.exists(): continue
        for p in sorted(rt.rglob("*")):
            if p.is_file() and str(p) not in seen and p.suffix.lower() in exts and "venv" not in p.parts and ".git" not in p.parts:
                seen.add(str(p)); out.append({"name": f"{p.parent.name}/{p.name}", "path": str(p)})
                if len(out) >= limit: return out
    return out

def _analyze_payload(raw_text: str, ext: str = ".csv", use_ai: bool = False, is_b64: bool = False, file_path: str = ""):
    t0 = time.time()
    import base64
    if file_path and Path(file_path).is_file():
        fp, cleanup = Path(file_path), False
    else:
        suffix = ext if ext in DATAGUARD_REGISTRY["supported_exts"] else ".csv"
        with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tf:
            tf.write(base64.b64decode(raw_text) if is_b64 else raw_text.encode("utf-8")); fp, cleanup = Path(tf.name), True
    try:
        fnds, st = audit_dataset_file(str(fp))
        df = _load_dataframe(str(fp))
        import pandas as _pd
        total_rows = max(1, int(len(df)))
        bad_mask = _pd.Series(False, index=df.index)
        for c in df.columns: bad_mask = bad_mask | df[c].isna()
        lc = {c.lower(): c for c in df.columns}
        key_c = next((c for c in df.columns if c.lower() in ("datetime", "timestamp", "date", "time", "id")), None)
        if key_c: bad_mask = bad_mask | df[key_c].duplicated(keep="first")
        if all(k in lc for k in ("open", "high", "low", "close")):
            o, h, l, cl = (_pd.to_numeric(df[lc[k]], errors="coerce") for k in ("open", "high", "low", "close"))
            bad_mask = bad_mask | (o <= 0) | (h <= 0) | (l <= 0) | (cl <= 0) | (h < l) | (h < o) | (h < cl) | (l > o) | (l > cl)
        max_z, max_r, num_cs = 0.0, 0.0, []
        for c in df.columns:
            if c == key_c: continue
            s = _pd.to_numeric(df[c], errors="coerce")
            if s.notna().sum() >= 5:
                sd = float(s.std(ddof=0))
                if sd > 0 and c.lower() not in ("open", "high", "low", "close"):
                    z = (s - float(s.mean())).abs() / sd
                    max_z = max(max_z, round(float(z.max()), 2))
                    bad_mask = bad_mask | (z > DATAGUARD_REGISTRY["thresholds"]["sigma_outlier"])
                if c.lower() not in ("open", "high", "low", "close", "volume", "tickvol", "k", "idx", "index", "seq", "row_id"): num_cs.append(c)
        if len(num_cs) >= 2:
            cm = df[num_cs].apply(_pd.to_numeric, errors="coerce").corr().abs()
            for i in range(len(num_cs)):
                for j in range(i + 1, len(num_cs)):
                    rv = float(cm.iloc[i, j])
                    if rv == rv: max_r = max(max_r, round(rv, 4))
        bad_rows = int(bad_mask.sum())
        succ_pct = round(100.0 * (total_rows - bad_rows) / total_rows, 2)
        fail_pct = round(100.0 - succ_pct, 2)
        trig_lvls = sorted({f["level"] for f in fnds})
        rule_succ = round(100.0 * (7 - len(trig_lvls)) / 7.0, 1)
        max_null = round(max([100.0 * float(df[c].isna().sum()) / total_rows for c in df.columns] or [0.0]), 2)
        ai_out = None
        if use_ai:
            by_lvl = {}
            for f in fnds: by_lvl[f["level"]] = by_lvl.get(f["level"], 0) + 1
            dig = {"total_files": 1, "total_findings": len(fnds), "by_level": by_lvl, "sample_findings": fnds[:6]}
            rep, src_u = _query_grounded_ai(dig)
            sc, _ = verify_numeric_grounding(rep, dig)
            ai_out = {"reply": rep, "source": src_u, "score": sc}
        return {
            "ok": True, "ms": int((time.time() - t0) * 1000), "rows": int(len(df)), "cols": list(df.columns),
            "findings": fnds, "success_rate": succ_pct, "fail_rate": fail_pct, "rule_pass_rate": rule_succ,
            "bad_rows": bad_rows, "deviance": {"max_null_pct": max_null, "null_limit": DATAGUARD_REGISTRY["thresholds"]["null_spike_pct"], "max_z": max_z, "sigma_limit": DATAGUARD_REGISTRY["thresholds"]["sigma_outlier"], "max_r": max_r, "leakage_limit": DATAGUARD_REGISTRY["thresholds"]["leakage_corr"], "triggered_levels": trig_lvls},
            "ai": ai_out, "turboguard": get_turboguard_stats(),
        }
    finally:
        if cleanup: fp.unlink(missing_ok=True)

HTML = """<!doctype html><html><head><meta charset="utf-8"><title>DataGuard E2E — Sandbox & Deviance Report Viewer</title>
<style>
body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;margin:0;padding:18px}
.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #30363d;padding-bottom:12px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:1fr 1.2fr;gap:16px}.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin-bottom:14px}
textarea{width:100%;height:210px;background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:10px;font-family:monospace;font-size:12px;box-sizing:border-box}
button{background:#21262d;color:#e6edf3;border:1px solid #363b42;border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px}
button.pri{background:#1f6f34;border-color:#2ea043}button.warn{background:#9e6a03;border-color:#d29922}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:12px}.kpi{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px}
.bar{height:14px;background:#f85149;border-radius:7px;overflow:hidden;margin:8px 0}.fill{height:100%;background:#3fb950;transition:width .25s}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:7px;border-bottom:1px solid #21262d;text-align:left}
</style></head><body>
<div class="top"><div><b>DataGuard E2E</b> <span style="color:#8b949e">— Interactive Capability Sandbox & Deviance Report Viewer (:8097)</span></div>
<div><span id="st" style="font-size:12px;color:#8b949e;margin-right:10px">Ready</span><button id="btnRst" onclick="restartDgDaemon()">🔁 Restart</button></div></div>
<div class="grid"><div><div class="card"><div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">
<button onclick="loadPreset('clean')">Clean OHLCV</button><button onclick="loadPreset('stress')">Multi-Anomaly Stress</button><button onclick="loadPreset('jsonl')">JSONL Events</button>
<button onclick="clearSandbox()">New / Custom</button><label style="background:#21262d;border:1px solid #363b42;border-radius:6px;padding:6px 10px;cursor:pointer;font-size:12px">Browse File...<input type="file" id="filePick" accept=".csv,.jsonl,.ndjson,.parquet,.db,.sqlite,.sqlite3" style="display:none" onchange="browseLocalFile(this)"></label><select id="fileSel" onchange="loadWorkspaceFile(this.value)" style="max-width:200px;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:4px 8px"><option value="">-- Workspace Dataset --</option></select><select id="fmt" style="background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:4px 8px"><option value=".csv">.csv</option><option value=".jsonl">.jsonl</option><option value=".parquet">.parquet</option><option value=".sqlite">.sqlite</option></select>
</div><textarea id="raw"></textarea><div style="display:flex;gap:10px;align-items:center;margin-top:10px;flex-wrap:wrap">
<label style="font-size:12px"><input type="checkbox" id="useAi"> L7 Grounded AI (:8095)</label>
<button class="pri" onclick="runSandbox()">Run Sandbox Audit</button><button class="warn" onclick="repairSandbox()">Repair (--fix-ohlc + --fix-gaps)</button>
</div></div></div><div><div class="card"><div class="kpis">
<div class="kpi"><div style="font-size:11px;color:#8b949e">Success Rate</div><div id="kSucc" style="font-size:18px;font-weight:700;color:#3fb950">--</div></div>
<div class="kpi"><div style="font-size:11px;color:#8b949e">Fail Rate</div><div id="kFail" style="font-size:18px;font-weight:700;color:#f85149">--</div></div>
<div class="kpi"><div style="font-size:11px;color:#8b949e">L1-L7 Rule Pass</div><div id="kRule" style="font-size:18px;font-weight:700;color:#58a6ff">--</div></div>
<div class="kpi"><div style="font-size:11px;color:#8b949e">Null Deviance</div><div id="kDev" style="font-size:18px;font-weight:700;color:#e3b341">--</div></div>
</div><div style="font-size:12px;color:#8b949e">Success vs. Fail Deviance Bar</div><div class="bar"><div id="barFill" class="fill" style="width:100%"></div></div>
<div id="devMeta" style="font-size:12px;color:#8b949e"></div></div>
<div class="card" id="aiBox" style="display:none;font-size:12px"></div>
<div class="card"><table><thead><tr><th>Level</th><th>Rule</th><th>Detail</th></tr></thead><tbody id="tbody"></tbody></table></div>
<div class="card" id="repBox" style="display:none"><div style="font-size:12px;margin-bottom:6px;color:#3fb950" id="repHdr"></div><textarea id="repOut" style="height:120px"></textarea></div>
</div></div>
<script>
let PRESETS={}, SEL_PATH='', UP_B64='';
async function init(){ const s=await fetch('/api/state').then(r=>r.json()); PRESETS=s.presets||{}; const sel=document.getElementById('fileSel'); if(sel) sel.innerHTML='<option value="">-- Workspace Dataset --</option>'+(s.files||[]).map(f=>`<option value="${f.path}">${f.name}</option>`).join(''); loadPreset('stress'); }
function clearSandbox(){ SEL_PATH=''; UP_B64=''; document.getElementById('raw').value=''; document.getElementById('st').textContent='Paste or type custom rows, or click Browse File...'; }
function loadPreset(k){ SEL_PATH=''; UP_B64=''; document.getElementById('fmt').value=(k==='jsonl'?'.jsonl':'.csv'); document.getElementById('raw').value=PRESETS[k]||''; runSandbox(); }
async function loadWorkspaceFile(p){ if(!p) return; const r=await fetch('/api/load-file?path='+encodeURIComponent(p)).then(x=>x.json()); if(!r.ok) return; SEL_PATH=r.path; UP_B64=''; document.getElementById('fmt').value=r.ext; document.getElementById('raw').value=r.preview; runSandbox(); }
function browseLocalFile(inp){ const f=inp.files&&inp.files[0]; if(!f) return; SEL_PATH=''; const ext='.'+f.name.split('.').pop().toLowerCase(); document.getElementById('fmt').value=ext; const rd=new FileReader(); if(['.parquet','.db','.sqlite','.sqlite3'].includes(ext)){ rd.onload=()=>{ UP_B64=rd.result.split(',')[1]||''; document.getElementById('raw').value=`[Loaded binary file: ${f.name} (${f.size} bytes)]`; runSandbox(); }; rd.readAsDataURL(f); } else { rd.onload=()=>{ UP_B64=''; document.getElementById('raw').value=rd.result; runSandbox(); }; rd.readAsText(f); } }
async function runSandbox(){
  document.getElementById('st').textContent='Auditing...';
  const r=await fetch('/api/audit-sandbox',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({raw:UP_B64||document.getElementById('raw').value,ext:document.getElementById('fmt').value,use_ai:document.getElementById('useAi').checked,is_b64:Boolean(UP_B64),file_path:SEL_PATH})}).then(x=>x.json());
  document.getElementById('st').textContent=`Audited ${r.rows} rows in ${r.ms}ms`;
  document.getElementById('kSucc').textContent=r.success_rate+'%'; document.getElementById('kFail').textContent=r.fail_rate+'%';
  document.getElementById('kRule').textContent=r.rule_pass_rate+'%'; document.getElementById('kDev').textContent=r.deviance.max_null_pct+'% / '+r.deviance.null_limit+'%';
  document.getElementById('barFill').style.width=r.success_rate+'%';
  document.getElementById('devMeta').textContent=`Bad Rows: ${r.bad_rows}/${r.rows} | Max Z: ${r.deviance.max_z} / ${r.deviance.sigma_limit} | Max |r|: ${r.deviance.max_r} / ${r.deviance.leakage_limit} | Triggered: ${(r.deviance.triggered_levels||[]).join(', ')||'None'}`;
  document.getElementById('tbody').innerHTML=(r.findings||[]).map(f=>`<tr><td><b>${f.level}</b></td><td>${f.rule}</td><td>${f.detail}</td></tr>`).join('')||'<tr><td colspan=3 style="color:#3fb950">0 anomalies detected — 100% clean</td></tr>';
  const ab=document.getElementById('aiBox');
  if(r.ai){ const tg=r.turboguard||{}; ab.style.display='block'; ab.innerHTML=`<b>⚡ TurboGuard KV-Slot (${r.ai.source} | Score=${r.ai.score}% | WAL=${tg.wal_cached_slots||0} | DiskFree=${tg.disk_free_gb||0}GB)</b><pre style="white-space:pre-wrap;margin:6px 0 0">${r.ai.reply}</pre>`; } else { ab.style.display='none'; }
}
async function repairSandbox(){
  const r=await fetch('/api/repair-sandbox',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({raw:document.getElementById('raw').value,file_path:SEL_PATH})}).then(x=>x.json());
  const rb=document.getElementById('repBox'); rb.style.display='block';
  document.getElementById('repHdr').textContent=`Repaired CSV (${r.rows} rows | Remaining Anomalies: ${r.remaining})`;
  document.getElementById('repOut').value=(r.repaired_csv||'').split('\\n').slice(0,120).join('\\n');
}
async function restartDgDaemon(){
  const t0=performance.now(), btn=document.getElementById('btnRst'); let ph='dispatching'; btn.disabled=true;
  const iv=setInterval(()=>{ btn.textContent=`${((performance.now()-t0)/1000).toFixed(1)}s · ${ph}`; },100);
  try{ await fetch('/api/restart-daemon',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}); }catch(_){ ph='restarting'; }
  for(let i=0;i<30;i++){ await new Promise(w=>setTimeout(w,350)); try{ const s=await fetch('/api/restart-status').then(r=>r.json()); ph=s.phase; if(s.online&&i>=1){ clearInterval(iv); btn.disabled=false; btn.textContent='🔁 Restart'; init(); return; } }catch(_){} }
  clearInterval(iv); btn.disabled=false; btn.textContent='🔁 Restart';
}
init();
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return None
    def _send(self, code, body, ctype="application/json"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.path in ("/", "/index.html"): return self._send(200, HTML, "text/html; charset=utf-8")
        if self.path == "/api/whoami": return self._send(401, '{"ok":false,"error":"Unauthorized"}')
        if self.path == "/api/state": return self._send(200, json.dumps({"ok": True, "license": verify_license(), "registry": DATAGUARD_REGISTRY, "presets": PRESETS, "files": _list_workspace_datasets()}))
        if self.path.startswith("/api/load-file"):
            from urllib.parse import parse_qs, urlparse
            fp = Path(parse_qs(urlparse(self.path).query).get("path", [""])[0]).resolve()
            allowed_roots = (BASE.resolve(), (Path.home() / "Projects").resolve(), Path(tempfile.gettempdir()).resolve())
            if not any(fp == rt or rt in fp.parents for rt in allowed_roots):
                return self._send(403, '{"ok":false,"error":"Path outside allowed workspace roots"}')
            if not fp.is_file(): return self._send(404, '{"ok":false,"error":"File not found"}')
            is_bin = fp.suffix.lower() in (".parquet", ".db", ".sqlite", ".sqlite3")
            preview = f"[Binary dataset selected: {fp.name} ({fp.stat().st_size} bytes) — click Run Sandbox Audit]" if is_bin else "\n".join(fp.read_text(encoding="utf-8", errors="ignore").splitlines()[:120])
            return self._send(200, json.dumps({"ok": True, "ext": fp.suffix.lower(), "path": str(fp), "is_binary": is_bin, "preview": preview}))
        if self.path.startswith("/api/restart-status"):
            sf = Path(tempfile.gettempdir()) / "restart_status_8097.json"
            st = json.loads(sf.read_text(encoding="utf-8")) if sf.exists() else {"phase": "online", "detail": ""}
            try:
                with socket.create_connection(("127.0.0.1", 8097), timeout=0.2): st["online"] = True
            except Exception as _e:
                _ = _e; st["online"] = False
            return self._send(200, json.dumps(st))
        self._send(404, '{"error":"Not found"}')
    def do_POST(self):
        bd = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/api/protected": return self._send(401, '{"ok":false,"error":"Unauthorized"}')
        if self.path == "/api/audit-sandbox":
            return self._send(200, json.dumps(_analyze_payload(bd.get("raw", ""), bd.get("ext", ".csv"), bool(bd.get("use_ai")), bool(bd.get("is_b64")), str(bd.get("file_path") or ""))))
        if self.path == "/api/repair-sandbox":
            try: require_feature("fix_ohlc_gaps")
            except PermissionError as pe: return self._send(402, json.dumps({"ok": False, "error": str(pe)}))
            sel_p = str(bd.get("file_path") or "")
            if sel_p and Path(sel_p).is_file(): fp, cleanup = Path(sel_p), False
            else:
                with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as tf: tf.write(bd.get("raw", "")); fp, cleanup = Path(tf.name), True
            try:
                out_p = _repair_dataset_file(str(fp), fix_ohlc=True, fix_gaps=True)
                rem, _ = audit_dataset_file(out_p) if out_p else ([], {})
                txt = Path(out_p).read_text(encoding="utf-8") if out_p else ""
                if out_p: Path(out_p).unlink(missing_ok=True)
                return self._send(200, json.dumps({"ok": True, "remaining": len(rem), "rows": max(0, len(txt.splitlines()) - 1), "repaired_csv": txt}))
            finally:
                if cleanup: fp.unlink(missing_ok=True)
        if self.path == "/api/restart-daemon":
            sp, vd = str(Path(__file__).resolve()), str(BASE / "vendor")
            cmd = f"import os,signal,subprocess,time;time.sleep(0.2);os.kill({os.getpid()},signal.SIGTERM);time.sleep(0.3);subprocess.Popen([{sys.executable!r},{sp!r}],start_new_session=True)"
            subprocess.Popen([sys.executable, "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return self._send(200, '{"ok":true}')
        self._send(404, '{"error":"Unknown route"}')

def run_server(port: int = 8097):
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()

if __name__ == "__main__":
    run_server()
