from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from .audit import audit
from .seal import seal, verify_seal, ledger_append, ledger_verify, budget_record

def main(argv=None):
    p = argparse.ArgumentParser(prog="integrity-preflight", description="Offline competition integrity preflight: leakage audit, sealed truth, feedback budget, provenance. Exit 0=PASS/ok, 1=HOLD/failed check, 2=usage/input error.")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="leakage/split audit of train vs test CSV")
    a.add_argument("train"); a.add_argument("test")
    a.add_argument("--target"); a.add_argument("--group"); a.add_argument("--time", dest="time_col"); a.add_argument("--id", dest="id_col")
    a.add_argument("--json", action="store_true")
    s = sub.add_parser("seal", help="hash-commit a truth CSV (publish hash before event)")
    s.add_argument("truth"); s.add_argument("--id", dest="id_col"); s.add_argument("--target", dest="target_col"); s.add_argument("--out")
    v = sub.add_parser("verify-seal", help="verify truth CSV against seal JSON")
    v.add_argument("truth"); v.add_argument("seal_json")
    b = sub.add_parser("budget", help="record one feedback/score reveal for a team under a cap")
    b.add_argument("ledger"); b.add_argument("--team", required=True); b.add_argument("--max", type=int, required=True)
    pr = sub.add_parser("provenance", help="append a provenance event to hash-chained ledger")
    pr.add_argument("ledger"); pr.add_argument("--event", required=True); pr.add_argument("--detail", default="")
    lv = sub.add_parser("verify-ledger", help="verify hash-chained ledger integrity")
    lv.add_argument("ledger")
    args = p.parse_args(argv)
    try:
        if args.cmd == "audit":
            r = audit(args.train, args.test, args.target, args.group, args.time_col, args.id_col)
            if args.json: print(json.dumps(r.to_dict(), indent=2))
            else:
                print(f"VERDICT: {r.verdict}  train={r.stats['train_rows']} test={r.stats['test_rows']} holds={r.stats['holds']} warnings={r.stats['warnings']}")
                for f in r.findings: print(f"[{f.severity.upper()}] {f.check}: {f.detail}")
                if not r.findings: print("No leakage findings. This checks known classes only; it does not prove the dataset is clean.")
            return 0 if r.verdict == "PASS" else 1
        if args.cmd == "seal":
            obj = seal(args.truth, args.id_col, args.target_col)
            text = json.dumps(obj, indent=2)
            if args.out: Path(args.out).write_text(text + "\n", encoding="utf-8")
            print(text); return 0
        if args.cmd == "verify-seal":
            obj = json.loads(Path(args.seal_json).read_text(encoding="utf-8"))
            ok, actual = verify_seal(args.truth, obj)
            print(("PASS seal matches " if ok else "FAIL seal mismatch, actual ") + actual)
            return 0 if ok else 1
        if args.cmd == "budget":
            if args.max < 1: print("error: --max must be >=1", file=sys.stderr); return 2
            entry, used = budget_record(args.ledger, args.team, args.max)
            if entry is None:
                print(f"HOLD feedback budget exhausted for {args.team}: {used}/{args.max} already revealed"); return 1
            print(f"OK feedback {used}/{args.max} recorded for {args.team} (seq {entry['seq']})"); return 0
        if args.cmd == "provenance":
            e = ledger_append(args.ledger, "provenance", {"event": args.event, "detail": args.detail})
            print(f"OK provenance seq {e['seq']} hash {e['hash']}"); return 0
        if args.cmd == "verify-ledger":
            ok, msg = ledger_verify(args.ledger)
            print(("PASS " if ok else "FAIL ") + msg); return 0 if ok else 1
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
