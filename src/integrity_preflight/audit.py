"""Dataset leakage / split audit. Stdlib only, offline, deterministic."""
from __future__ import annotations
import csv, hashlib, math, re
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

SUSPICIOUS = re.compile(r"(target|label|outcome|answer|ground.?truth|is_.*(fraud|churn|default)|future|post.?event|leak)", re.I)

@dataclass
class Finding:
    check: str; severity: str; detail: str; evidence: dict = field(default_factory=dict)

@dataclass
class Report:
    verdict: str; findings: list; stats: dict
    def to_dict(self): return {"verdict": self.verdict, "findings": [asdict(f) for f in self.findings], "stats": self.stats}

def read_csv(path):
    # utf-8-sig strips Excel BOM (a real DataArena intake failure)
    with open(path, newline="", encoding="utf-8-sig") as fh:
        r = csv.DictReader(fh)
        if not r.fieldnames: raise ValueError(f"{path}: no header row")
        rows = []
        for i, row in enumerate(r, 2):
            if None in row: raise ValueError(f"{path}:{i}: more fields than header")
            if any(v is None for v in row.values()): raise ValueError(f"{path}:{i}: fewer fields than header")
            rows.append({k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items()})
    if not rows: raise ValueError(f"{path}: no data rows")
    return r.fieldnames, rows

def _hash_row(row, cols): return hashlib.sha256("\x1f".join(row.get(c, "") for c in cols).encode()).hexdigest()
def _num(v):
    try: return float(v)
    except (TypeError, ValueError): return None
def _time(v):
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y/%m/%d"):
        try: return datetime.strptime(v, fmt)
        except ValueError: pass
    n = _num(v); return datetime.fromtimestamp(n) if n is not None else None

def audit(train_path, test_path, target=None, group=None, time_col=None, id_col=None, shift_threshold=1.0):
    tcols, train = read_csv(train_path); scols, test = read_csv(test_path)
    findings = []
    for name, col in (("target", target), ("group", group), ("time", time_col), ("id", id_col)):
        if col and col not in tcols: raise ValueError(f"{name} column {col!r} not in train header {tcols}")
    shared = [c for c in tcols if c in scols and c != target]
    # 1 exact duplicate rows across split (feature columns shared)
    th = Counter(_hash_row(r, shared) for r in train); sh = Counter(_hash_row(r, shared) for r in test)
    dup = sum((th & sh).values())
    if dup: findings.append(Finding("exact_duplicate_across_split", "hold", f"{dup} test row(s) exactly duplicate train rows on shared columns", {"count": dup, "columns": shared}))
    # within-split duplicates (warn)
    for label, rows in (("train", train), ("test", test)):
        c = Counter(_hash_row(r, shared) for r in rows); d = sum(v-1 for v in c.values() if v > 1)
        if d: findings.append(Finding("duplicate_within_split", "warn", f"{label}: {d} duplicate row(s)", {"count": d}))
    # 2 id overlap / duplicate ids
    if id_col:
        ti = [r[id_col] for r in train]; si = [r[id_col] for r in test if id_col in scols]
        overlap = sorted(set(ti) & set(si))
        if overlap: findings.append(Finding("id_overlap", "hold", f"{len(overlap)} id(s) in both train and test", {"examples": overlap[:5]}))
        for label, ids in (("train", ti), ("test", si)):
            d = [k for k, v in Counter(ids).items() if v > 1]
            if d: findings.append(Finding("duplicate_id", "warn", f"{label}: {len(d)} duplicated id(s)", {"examples": d[:5]}))
    # 3 group overlap
    if group and group in scols:
        overlap = sorted(set(r[group] for r in train) & set(r[group] for r in test))
        if overlap: findings.append(Finding("group_overlap", "hold", f"{len(overlap)} group(s) appear in both splits; use a group split", {"examples": overlap[:5], "count": len(overlap)}))
    # 4 temporal leakage: train contains rows at/after earliest test time
    if time_col and time_col in scols:
        tt = [t for t in (_time(r[time_col]) for r in train) if t]; st = [t for t in (_time(r[time_col]) for r in test) if t]
        if len(tt) != len(train) or len(st) != len(test):
            findings.append(Finding("temporal_unparseable", "warn", "some time values unparseable; temporal check partial", {}))
        if tt and st and max(tt) >= min(st):
            n = sum(1 for t in tt if t >= min(st))
            findings.append(Finding("temporal_leakage", "hold", f"{n} train row(s) at/after earliest test time {min(st).isoformat()}; split by time", {"train_max": max(tt).isoformat(), "test_min": min(st).isoformat(), "count": n}))
    # 5 target leakage in train features
    if target:
        y = [r[target] for r in train]
        for col in tcols:
            if col in (target, id_col, group, time_col): continue
            vals = [r[col] for r in train]
            if vals == y:
                findings.append(Finding("target_copy_column", "hold", f"column {col!r} exactly copies target", {"column": col})); continue
            # deterministic mapping col -> target (each col value maps to one target, many distinct)
            mapping = {}
            deterministic = True
            for v, t in zip(vals, y):
                if mapping.setdefault(v, t) != t: deterministic = False; break
            if deterministic and len(mapping) > 1 and len(set(y)) > 1 and len(mapping) <= max(20, len(train)//2):
                # only flag if mapping is informative beyond majority class
                majority = Counter(y).most_common(1)[0][1] / len(y)
                if majority < 0.999:
                    findings.append(Finding("target_proxy_column", "hold", f"column {col!r} deterministically predicts target in train", {"column": col, "distinct": len(mapping)})); continue
            xn = [_num(v) for v in vals]; yn = [_num(v) for v in y]
            if all(v is not None for v in xn+yn) and len(set(xn)) > 2 and len(set(yn)) > 2:
                mx, my = sum(xn)/len(xn), sum(yn)/len(yn)
                num = sum((a-mx)*(b-my) for a, b in zip(xn, yn))
                den = math.sqrt(sum((a-mx)**2 for a in xn) * sum((b-my)**2 for b in yn))
                if den and abs(num/den) >= 0.999:
                    findings.append(Finding("target_correlation", "hold", f"column {col!r} |r|={abs(num/den):.4f} with target", {"column": col}))
            if SUSPICIOUS.search(col) and col != target:
                findings.append(Finding("suspicious_column_name", "warn", f"column {col!r} name suggests post-outcome data; verify provenance", {"column": col}))
    # 6 distribution shift (warn only, never hold: shift can be legitimate)
    for col in [c for c in shared if c not in (id_col, group, time_col)]:
        a = [_num(r[col]) for r in train]; b = [_num(r[col]) for r in test]
        if all(v is not None for v in a+b) and len(a) > 2 and len(b) > 2:
            ma, mb = sum(a)/len(a), sum(b)/len(b)
            sd = math.sqrt(sum((v-ma)**2 for v in a)/len(a))
            if sd > 0 and abs(mb-ma)/sd > shift_threshold:
                findings.append(Finding("distribution_shift", "warn", f"column {col!r} mean shift {abs(mb-ma)/sd:.2f} train SDs", {"column": col, "train_mean": ma, "test_mean": mb}))
    verdict = "HOLD" if any(f.severity == "hold" for f in findings) else "PASS"
    return Report(verdict, findings, {"train_rows": len(train), "test_rows": len(test), "train_columns": tcols, "test_columns": scols,
                                      "holds": sum(f.severity=="hold" for f in findings), "warnings": sum(f.severity=="warn" for f in findings)})
