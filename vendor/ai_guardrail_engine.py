#!/usr/bin/env python3
"""Shared AI Grounding & Guardrail Scorer across ~/Projects."""
import re

def verify_ai_grounding(reply: str, context_text: str) -> dict:
    """Verify identifiers and numbers in AI reply against grounded context."""
    ctx_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}|\b\d+(?:\.\d+)?\b", context_text))
    reply_nums = re.findall(r"\b\d+(?:\.\d+)?\b", reply)
    code_blocks = re.findall(r"```[a-zA-Z]*\r?\n([\s\S]*?)```", reply)
    code = code_blocks[0].strip() if code_blocks else re.sub(r"^```[a-zA-Z]*\r?\n|```\s*\$", "", reply.strip()).strip()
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
    ungrounded_nums = [n for n in reply_nums if n not in ctx_tokens]
    ctx_kv = {m.group(1).lower(): m.group(2) for m in re.finditer(r'["\']?([A-Za-z_][A-Za-z0-9_]{1,24})["\']?\s*[:=]\s*\$?(-?\d+(?:\.\d+)?)', context_text)}
    swapped_kv = [f"{m.group(1)}={m.group(2)}!=expected({ctx_kv[m.group(1).lower()]})" for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]{1,24})\b\s*[:=]\s*\$?(-?\d+(?:\.\d+)?)', reply) if m.group(1).lower() in ctx_kv and m.group(2) != ctx_kv[m.group(1).lower()]]
    total_checks = max(len(called_syms) + len(reply_nums) + len(swapped_kv), 1)
    misses = len(external_calls) + len(ungrounded_nums) + len(swapped_kv)
    score = max(0, min(100, int(round(100 * (1.0 - misses / total_checks)))))
    level = "GREEN" if score >= 90 else ("YELLOW" if score >= 60 else "RED")
    color = "#3fb950" if level == "GREEN" else ("#e3b341" if level == "YELLOW" else "#f85149")
    label = f"{'🟢' if level=='GREEN' else ('🟡' if level=='YELLOW' else '🔴')} Grounded {score}% ({level})"
    status = "GROUNDED" if score >= 80 else ("DRIFT" if score >= 50 else "HALLUCINATION")
    return {"score": score, "status": status, "level": level, "color": color, "label": label, "code": code, "ungrounded": (external_calls + ungrounded_nums + swapped_kv)[:6]}

def audit_cross_platform(src: str) -> list:
    """Detect POSIX-only paths/commands or missing UTF-8 flags that break Windows."""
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
