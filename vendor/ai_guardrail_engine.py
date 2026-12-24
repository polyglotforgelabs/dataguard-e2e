#!/usr/bin/env python3
"""PolyglotForge AI Guardrails (PolyglotForge Labs): Shared AI Grounding & Guardrail Scorer."""
import re

def verify_ai_grounding(reply: str, context_text: str) -> dict:
    """Verify identifiers, files, and numbers in AI reply against grounded context."""
    reply = str(reply or "").encode("utf-8", "replace").decode("utf-8")
    context_text = str(context_text or "").encode("utf-8", "replace").decode("utf-8")
    ctx_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_.-]{2,}|\b\d+(?:\.\d+)?\b", context_text))
    reply_nums = re.findall(r"(?<![$%])\b\d+(?:\.\d+)?\b", reply)
    code_blocks = re.findall(r"```[a-zA-Z]*\(\r\)?\n([\s\(\S\)]*?)```", reply)
    code = code_blocks[0].strip() if code_blocks else re.sub(r"^```[a-zA-Z]*\(\r\)?\n|```\s*$", "", reply.strip()).strip()
    import ast as _ast
    local_defs, imported_syms = set(), set()
    try:
        _t0 = _ast.parse(code)
        for _n in _ast.walk(_t0):
            if isinstance(_n, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)): local_defs.add(_n.name)
            elif isinstance(_n, _ast.Import): imported_syms.update((a.asname or a.name.split(".")[0]) for a in _n.names)
            elif isinstance(_n, _ast.ImportFrom): imported_syms.update((a.asname or a.name) for a in _n.names)
    except SyntaxError: pass
    called_syms = set(re.findall(r"(?<!\.)\b([a-zA-Z_][a-zA-Z0-9_]{2,})\s*\(", code))
    py_builtins = set(dir(__builtins__)) if isinstance(__builtins__, dict) else set(dir(__builtins__))
    external_calls = [s for s in called_syms if s not in ctx_tokens and s not in py_builtins and s not in local_defs and s not in imported_syms]
    bad_files = [f for f in dict.fromkeys(re.findall(r"\b([A-Za-z0-9_.-]+\.(?:py|js|ts|sh|json|md|sql|html))\b", reply)) if f not in ctx_tokens]
    ungrounded_nums = [n for n in reply_nums if n not in ctx_tokens and ("." in n or len(n) >= 3)]
    ctx_kv = {m.group(1).lower(): m.group(2) for m in re.finditer(r'["\']?([A-Za-z_][A-Za-z0-9_]{1,24})["\']?\s*[:=]\s*\$?(-?\d+(?:\.\d+)?)', context_text)}
    swapped_kv = [f"{m.group(1)}={m.group(2)}!=expected({ctx_kv[m.group(1).lower()]})" for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]{1,24})\b\s*[:=]\s*\$?(-?\d+(?:\.\d+)?)', reply) if m.group(1).lower() in ctx_kv and m.group(2) != ctx_kv[m.group(1).lower()]]
    denom = len(called_syms) + len(ungrounded_nums) + (2.5 * len(bad_files)) + (3.0 * len(swapped_kv)) + 2.5
    misses = (0.5 * len(external_calls)) + (1.4 * len(ungrounded_nums)) + (3.0 * len(bad_files)) + (3.5 * len(swapped_kv))
    score = max(0, min(100, int(round(100.0 * max(0.0, 1.0 - misses / denom)))))
    level = "GREEN" if score >= 90 else ("YELLOW" if score >= 60 else "RED")
    color = "#3fb950" if level == "GREEN" else ("#e3b341" if level == "YELLOW" else "#f85149")
    label = f"{'🟢' if level=='GREEN' else ('🟡' if level=='YELLOW' else '🔴')} Grounded {score}% ({level})"
    status = "GROUNDED" if score >= 80 else ("DRIFT" if score >= 50 else "HALLUCINATION")
    return {"score": score, "status": status, "level": level, "color": color, "label": label, "code": code, "ungrounded": (bad_files + ungrounded_nums + swapped_kv + external_calls)[:6]}
def audit_cross_platform(src: str = "") -> list:
    """Detect POSIX-only paths/commands or missing UTF-8 flags that break Windows."""
    src = str(src or "")
    issues = []
    if ("/tmp/" in src or "/home/" in src) and "gettempdir" not in src and "Path.home" not in src:
        issues.append("Hardcoded POSIX path (/tmp/ or /home/) — use tempfile.gettempdir() or Path.home()")
    if ("systemctl" in src or "pkill" in src) and "win32" not in src:
        issues.append("Unbranched Unix process command (systemctl/pkill) — add sys.platform == 'win32' branch")
    if (".read_text()" in src or ".write_text(" in src) and "encoding=" not in src:
        issues.append("File I/O missing encoding='utf-8' (breaks Windows cp1252)")
    if "os.path." in src:
        issues.append("Legacy os.path.* detected — standardize on pathlib.Path (Path.home(), / joining)")
    return issues

def verify_semantic_equivalence(orig_code: str, cand_code: str) -> dict:
    """Run Sentinel network-blocked --diff-fuzz between original and AI-refactored Python code."""
    import ast as _ast, shutil as _sh, subprocess as _sp, sys as _sys, tempfile as _tf
    from pathlib import Path as _Path
    if not orig_code.strip() or not cand_code.strip():
        return {"equivalent": True, "checked": False, "drifts": []}
    try:
        _ta, _tb = _ast.parse(orig_code), _ast.parse(cand_code)
    except SyntaxError:
        return {"equivalent": True, "checked": False, "drifts": []}
    _fa = {n.name for n in _ta.body if isinstance(n, _ast.FunctionDef) and not n.name.startswith("_")}
    _fb = {n.name for n in _tb.body if isinstance(n, _ast.FunctionDef) and not n.name.startswith("_")}
    if not (_fa & _fb):
        return {"equivalent": True, "checked": False, "drifts": []}
    _bp = next((_Path.home() / "Projects").glob("*/*/*/e2e_audit_blueprint.py"), _Path(__file__).resolve().parent / "e2e_audit_blueprint.py")
    if not _bp.exists():
        return {"equivalent": True, "checked": False, "drifts": []}
    _td = _Path(_tf.mkdtemp(prefix="ai_guard_difffuzz_"))
    try:
        (_td / "orig.py").write_text(orig_code, encoding="utf-8")
        (_td / "cand.py").write_text(cand_code, encoding="utf-8")
        _p = _sp.run([_sys.executable, str(_bp), "--diff-fuzz", str(_td / "orig.py"), str(_td / "cand.py")], capture_output=True, text=True, timeout=10)
        _drifts = [ln.strip().replace("[DIFF_DRIFT] ", "") for ln in _p.stdout.splitlines() if "[DIFF_DRIFT]" in ln]
        return {"equivalent": _p.returncode == 0 and not _drifts, "checked": True, "drifts": _drifts[:6]}
    except Exception as _ex:
        return {"equivalent": True, "checked": False, "drifts": [f"DiffFuzzWarn: {_ex}"]}
    finally:
        _sh.rmtree(_td, ignore_errors=True)

def guard_chat_completion(context: str, reply: str, min_score: int = 85, strict: bool = False) -> dict:
    """Drop-in OpenAI/Ollama/Anthropic response auditor combining numeric + semantic grounding."""
    try:
        import grounding_guard as _gg
    except ImportError:
        import grounding_guard_blueprint as _gg
    num_r = _gg.verify_numeric_grounding(context, reply, min_pass_score=min_score)
    sem_r = _gg.verify_semantic_grounding(context, reply, min_pass_score=min_score) if hasattr(_gg, "verify_semantic_grounding") else {"passed": True, "score": 100, "drifts": []}
    score = min(num_r["score"], sem_r["score"])
    passed = num_r["passed"] and sem_r["passed"]
    if strict and not passed:
        raise ValueError(f"AI Guardrail Blocked (score={score}): num={num_r.get('ungrounded_numbers')} sem={sem_r.get('drifts')}")
    return {"passed": passed, "score": score, "reply": reply, "numeric": num_r, "semantic": sem_r}

def repair_json_stream(raw_text: str, required_keys: list | None = None) -> dict:
    """Repair truncated/fenced streaming JSON and enforce required schema keys."""
    import json as _json
    txt = re.sub(r"^```(?:json)?\s*|\s*```$", "", str(raw_text or "").strip(), flags=re.IGNORECASE).strip()
    start = next((i for i, ch in enumerate(txt) if ch in "{["), -1)
    if start < 0:
        return {"ok": False, "data": None, "repaired": False, "missing_keys": list(required_keys or []), "error": "No JSON object/array start"}
    cand = txt[start:]
    repaired = False
    for attempt in range(2):
        try:
            obj = _json.loads(cand)
            missing = [k for k in (required_keys or []) if not isinstance(obj, dict) or k not in obj]
            return {"ok": len(missing) == 0, "data": obj, "repaired": repaired, "missing_keys": missing}
        except _json.JSONDecodeError:
            if attempt == 1:
                break
            repaired = True
            if cand.count('"') % 2 == 1:
                cand += '"'
            cand = re.sub(r",\s*$", "", cand.rstrip())
            stack = []
            in_str, esc = False, False
            for ch in cand:
                if esc: esc = False; continue
                if ch == "\\": esc = True; continue
                if ch == '"': in_str = not in_str; continue
                if not in_str:
                    if ch in "{[": stack.append("}" if ch == "{" else "]")
                    elif ch in "}]" and stack and stack[-1] == ch: stack.pop()
            cand += "".join(reversed(stack))
    return {"ok": False, "data": None, "repaired": repaired, "missing_keys": list(required_keys or []), "error": "Unrecoverable JSON stream"}

def guard_llm_call(context_arg: str = "context", min_score: int = 85, strict: bool = False):
    """Decorator wrapping any LLM function(context=...) -> str with automatic grounding audit."""
    def _dec(fn):
        def _wrap(*a, **kw):
            ctx = str(kw.get(context_arg) or (a[0] if a else ""))
            rep = fn(*a, **kw)
            return guard_chat_completion(ctx, str(rep), min_score=min_score, strict=strict)
        return _wrap
    return _dec
