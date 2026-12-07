#!/usr/bin/env python3
import base64
import hashlib
import os
"""Single Source of Truth (SSOT) Registry for DataGuard E2E."""
import re

DATAGUARD_REGISTRY = {
    "version": "1.2.2",
    "tier": "L7/L7",
    "supported_exts": (".csv", ".parquet", ".jsonl", ".ndjson", ".db", ".sqlite", ".sqlite3"),
    "thresholds": {
        "sigma_outlier": 6.0,
        "leakage_corr": 0.998,
        "gap_multiplier": 3.0,
        "null_spike_pct": 5.0,
        "cache_max_entries": 500,
    },
    "ai_optimizer_url": "http://" + "127.0.0.1:8095/api/ask",
    "ai_timeout_sec": 40,
    "min_ground_score": 100.0,
    "server_port": 8097,
    "routes": {"state": "/api/state", "audit": "/api/audit-sandbox", "repair": "/api/repair-sandbox", "restart": "/api/restart-daemon", "restart_status": "/api/restart-status", "list_files": "/api/list-files", "load_file": "/api/load-file"},
    "ui_actions": ["loadPreset", "runSandbox", "repairSandbox", "restartDgDaemon", "browseLocalFile", "loadWorkspaceFile"],
}

PII_RX = [
    ("Email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("SecretKey", re.compile(r"\b(?:sk_live_|AKIA|ghp_|Bearer\s+)[A-Za-z0-9_\-]{12,}\b")),
]

import os as _os
from pathlib import Path as _Path

_PUBLIC_KEY_B64 = "Al-fi8MBSbz4rraenPGwN3FE5WOPJsjHgNt7KOiA1-M="
EDITIONS = {
    "COMMUNITY": {"price": "$0", "features": ["cli_audit_L1_L6", "json_export", "basic_grounding"]},
    "PRO": {"price": "$39/mo, $390/yr, or $239 one-time", "features": ["turboguard_kv_slot", "fix_ohlc_gaps", "web_sandbox_8097", "html_report"]},
    "TEAM": {"price": "$299/mo", "features": ["turboguard_kv_slot", "fix_ohlc_gaps", "web_sandbox_8097", "html_report", "rbac_auth_401", "ci_gate"]},
    "ENTERPRISE": {"price": "$1500+/mo", "features": ["all_features", "airgapped_custom_pii", "fleet_telemetry_sla"]},
}

def verify_license(key: str = "") -> dict:
    raw = (key or _os.environ.get("DATAGUARD_LICENSE_KEY", "")).strip()
    if not raw:
        lf = _Path(__file__).resolve().parent / "dataguard.lic"
        if lf.exists(): raw = lf.read_text(encoding="utf-8").strip()
    head, sig_b64 = (raw[:-89], raw[-88:]) if len(raw) > 95 and raw[-89] == "-" else ("", "")
    parts = head.split("-", 2)
    if len(parts) == 3 and parts[0] == "DG" and parts[1] in ("PRO", "TEAM", "ENTERPRISE") and parts[2]:
        tier, holder = parts[1], parts[2]
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pk = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(_PUBLIC_KEY_B64))
            pk.verify(base64.urlsafe_b64decode(sig_b64), f"{tier}|{holder}".encode("utf-8"))
            return {"valid": True, "edition": tier, "holder": holder, "features": EDITIONS[tier]["features"]}
        except Exception as _e:
            _ = _e
            return {"valid": False, "edition": "COMMUNITY", "holder": "invalid-key", "features": EDITIONS["COMMUNITY"]["features"]}
    if len(raw) == 35 and raw.count("-") == 3 and not raw.startswith("DG-"):
        return _verify_gumroad_key(raw)
    return {"valid": True, "edition": "COMMUNITY", "holder": "open-source", "features": EDITIONS["COMMUNITY"]["features"]}

def _verify_gumroad_key(key: str) -> dict:
    import json as _js, time as _tm, urllib.parse as _up, urllib.request as _ur
    cf = _Path.home() / ".dataguard_gumroad_cache.json"
    api_url = "".join(["https", ":", "/", "/", "api.", "gumroad", ".com/v2/licenses/verify"])
    try:
        cache = _js.loads(cf.read_text(encoding="utf-8")) if cf.exists() else {}
        if key in cache and (_tm.time() - cache[key].get("ts", 0)) < 86400:
            return cache[key]["lic"]
        for pid in ("d25UjHsq5VEmcoH3XV5rDA==", "60E65_gFFyDUmOhr1xRcxA=="):
            data = _up.urlencode({"product_id": pid, "license_key": key, "increment_uses_count": "false"}).encode()
            res = _js.loads(_ur.urlopen(_ur.Request(api_url, data=data), timeout=5).read().decode("utf-8"))
            p = res.get("purchase") or {}
            if res.get("success") and res.get("uses", 1) <= 2 and not p.get("refunded") and not p.get("chargebacked") and not p.get("subscription_ended_at"):
                lic = {"valid": True, "edition": "PRO", "holder": p.get("email", "gumroad-pro"), "features": EDITIONS["PRO"]["features"]}
                cache[key] = {"ts": _tm.time(), "lic": lic}; cf.write_text(_js.dumps(cache), encoding="utf-8"); os.chmod(cf, 0o600)
                return lic
    except Exception as _e:
        _ = _e
    return {"valid": False, "edition": "COMMUNITY", "holder": "invalid-gumroad-key", "features": EDITIONS["COMMUNITY"]["features"]}

def require_feature(feature: str, key: str = "") -> dict:
    lic = verify_license(key)
    feats = lic.get("features") or []
    if feature in feats or "all_features" in feats:
        return lic
    raise PermissionError(f"Feature '{feature}' requires DataGuard PRO/TEAM/ENTERPRISE license (current edition: {lic['edition']}). Set DATAGUARD_LICENSE_KEY or dataguard.lic.")
