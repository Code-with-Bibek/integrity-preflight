import json, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from integrity_preflight.audit import audit
from integrity_preflight.seal import seal, verify_seal, ledger_append, ledger_verify, budget_record
from integrity_preflight.cli import main
EX = Path(__file__).resolve().parents[1] / "examples"

class AuditTests(unittest.TestCase):
    def test_clean_fixture_no_false_hold(self):
        r = audit(EX/"clean_train.csv", EX/"clean_test.csv", target="passed", group="school", time_col="date", id_col="id")
        self.assertEqual(r.verdict, "PASS", r.to_dict())
        self.assertEqual(r.stats["holds"], 0)
    def test_leaky_fixture_holds_all_classes(self):
        r = audit(EX/"leaky_train.csv", EX/"leaky_test.csv", target="passed", group="school", time_col="date", id_col="id")
        checks = {f.check for f in r.findings if f.severity == "hold"}
        self.assertEqual(r.verdict, "HOLD")
        self.assertTrue({"group_overlap","temporal_leakage","id_overlap","exact_duplicate_across_split"} <= checks, checks)
        self.assertTrue(checks & {"target_proxy_column","target_copy_column","target_correlation"}, checks)
    def test_bom_and_bad_rows(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"a.csv").write_bytes(b"\xef\xbb\xbfid,x,y\n1,2,0\n2,2,1\n3,4,0\n4,4,1\n")
            (p/"b.csv").write_text("id,x\n9,2\n")
            self.assertEqual(audit(p/"a.csv", p/"b.csv", target="y", id_col="id").verdict, "PASS")
            (p/"bad.csv").write_text("id,x\n1\n")
            with self.assertRaises(ValueError): audit(p/"bad.csv", p/"b.csv")
    def test_missing_column_is_error_not_pass(self):
        with self.assertRaises(ValueError):
            audit(EX/"clean_train.csv", EX/"clean_test.csv", target="nope")
    def test_shift_is_warn_not_hold(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p/"a.csv").write_text("id,x,y\n" + "".join(f"{i},{i%3},{i%2}\n" for i in range(30)))
            (p/"b.csv").write_text("id,x\n" + "".join(f"{100+i},99\n" for i in range(10)))
            r = audit(p/"a.csv", p/"b.csv", target="y", id_col="id")
            self.assertEqual(r.verdict, "PASS")
            self.assertIn("distribution_shift", {f.check for f in r.findings})

class SealLedgerTests(unittest.TestCase):
    def test_seal_verify_and_tamper(self):
        s = seal(EX/"truth.csv", "id", "passed")
        ok, _ = verify_seal(EX/"truth.csv", s); self.assertTrue(ok)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"t.csv"; p.write_text((EX/"truth.csv").read_text().replace("60,0", "60,1"))
            ok, _ = verify_seal(p, s); self.assertFalse(ok)
    def test_ledger_chain_and_tamper_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            led = str(Path(d)/"led.jsonl")
            ledger_append(led, "provenance", {"event": "dataset frozen"})
            ledger_append(led, "provenance", {"event": "seal published"})
            ok, _ = ledger_verify(led); self.assertTrue(ok)
            lines = Path(led).read_text().splitlines()
            e = json.loads(lines[0]); e["data"]["event"] = "rewritten"
            Path(led).write_text(json.dumps(e) + "\n" + lines[1] + "\n")
            ok, msg = ledger_verify(led); self.assertFalse(ok)
            with self.assertRaises(ValueError): ledger_append(led, "provenance", {"event": "x"})
    def test_feedback_budget_cap(self):
        with tempfile.TemporaryDirectory() as d:
            led = str(Path(d)/"led.jsonl")
            self.assertIsNotNone(budget_record(led, "alpha", 2)[0])
            self.assertIsNotNone(budget_record(led, "alpha", 2)[0])
            entry, used = budget_record(led, "alpha", 2)
            self.assertIsNone(entry); self.assertEqual(used, 2)
            self.assertIsNotNone(budget_record(led, "beta", 2)[0])  # per-team

class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(main(["audit", str(EX/"clean_train.csv"), str(EX/"clean_test.csv"), "--target","passed","--group","school","--time","date","--id","id"]), 0)
        self.assertEqual(main(["audit", str(EX/"leaky_train.csv"), str(EX/"leaky_test.csv"), "--target","passed","--group","school","--time","date","--id","id"]), 1)
        self.assertEqual(main(["audit", "/nonexistent.csv", str(EX/"clean_test.csv")]), 2)
    def test_module_entrypoint(self):
        r = subprocess.run([sys.executable, "-m", "integrity_preflight", "audit",
                            str(EX/"clean_train.csv"), str(EX/"clean_test.csv"), "--target", "passed"],
                           capture_output=True, text=True,
                           env={"PYTHONPATH": str(Path(__file__).resolve().parents[1]/"src"), "PATH": "/usr/bin:/bin"})
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("VERDICT: PASS", r.stdout)

if __name__ == "__main__":
    unittest.main()
