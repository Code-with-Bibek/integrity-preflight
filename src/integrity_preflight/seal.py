"""Sealed-truth commitment + hash-chained append-only ledger (feedback budget / provenance)."""
from __future__ import annotations
import hashlib, json, os
from datetime import datetime, timezone
from pathlib import Path
from .audit import read_csv

def _sha(b: bytes) -> str: return hashlib.sha256(b).hexdigest()
def canonical_csv_bytes(path) -> bytes:
    cols, rows = read_csv(path)
    lines = [",".join(cols)] + [",".join(r[c] for c in cols) for r in rows]
    return ("\n".join(lines) + "\n").encode()

def seal(truth_path, id_col=None, target_col=None):
    cols, rows = read_csv(truth_path)
    return {"format": "integrity-preflight/seal@1", "file": Path(truth_path).name,
            "sha256": _sha(canonical_csv_bytes(truth_path)), "rows": len(rows), "columns": cols,
            "id_col": id_col, "target_col": target_col,
            "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
            "note": "Publish this hash before the event starts. It commits to exact truth contents without revealing them. It does not prove the truth is correct."}

def verify_seal(truth_path, seal_obj):
    actual = _sha(canonical_csv_bytes(truth_path))
    return actual == seal_obj.get("sha256"), actual

# --- hash-chained ledger: each entry commits to previous entry hash ---
GENESIS = "0" * 64
def _entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return _sha(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())

def ledger_read(path):
    p = Path(path)
    if not p.exists(): return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]

def ledger_append(path, kind, data):
    entries = ledger_read(path)
    ok, err = ledger_verify_entries(entries)
    if not ok: raise ValueError(f"refusing to append to broken ledger: {err}")
    entry = {"seq": len(entries), "kind": kind, "at_utc": datetime.now(timezone.utc).isoformat(),
             "data": data, "prev": entries[-1]["hash"] if entries else GENESIS}
    entry["hash"] = _entry_hash(entry)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n"); fh.flush(); os.fsync(fh.fileno())
    return entry

def ledger_verify_entries(entries):
    prev = GENESIS
    for i, e in enumerate(entries):
        if e.get("seq") != i: return False, f"seq gap at {i}"
        if e.get("prev") != prev: return False, f"prev-hash mismatch at seq {i}"
        if e.get("hash") != _entry_hash(e): return False, f"hash mismatch at seq {i} (tampered entry)"
        prev = e["hash"]
    return True, f"{len(entries)} entries, chain intact"

def ledger_verify(path): return ledger_verify_entries(ledger_read(path))

# --- feedback budget on top of ledger ---
def budget_record(path, team, max_feedback):
    entries = ledger_read(path)
    used = sum(1 for e in entries if e["kind"] == "feedback" and e["data"].get("team") == team)
    if used >= max_feedback:
        return None, used
    return ledger_append(path, "feedback", {"team": team, "n": used + 1, "max": max_feedback}), used + 1
