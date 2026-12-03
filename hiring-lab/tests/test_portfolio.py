"""Contract, CLI and regression tests. Run from the hiring-lab directory."""
import copy
import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import lab
from packs.studio import projects as studio

ROOT = Path(__file__).resolve().parents[1]


class CatalogContract(unittest.TestCase):
    def test_registry_is_complete(self):
        rows = lab.catalog()
        self.assertEqual(list(range(1, 101)), [p["id"] for p in rows])
        self.assertEqual(100, len({p["slug"] for p in rows}))
        for name in lab.PACKS:
            self.assertEqual(25, sum(p["pack"] == name for p in rows))
        for p in rows:
            self.assertRegex(p["slug"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
            for key in ("sample", "expected", "edge", "edge_expected"):
                self.assertIsInstance(p[key], dict)
            for key in ("title", "pitch", "focus", "role", "function"):
                self.assertTrue(p[key].strip())
            self.assertNotEqual(p["sample"], p["edge"])

    def test_all_fixtures(self):
        for row in lab.catalog():
            for key, oracle in (("sample", "expected"), ("edge", "edge_expected")):
                with self.subTest(project=row["id"], case=key):
                    data = copy.deepcopy(row[key])
                    self.assertTrue(lab.same(lab.evaluate(row, data), row[oracle]))
                    self.assertEqual(data, row[key])


class EntryPoints(unittest.TestCase):
    def cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(ROOT / "lab.py"), *args], text=True,
                              input=stdin, capture_output=True, cwd=tempfile.gettempdir())

    def test_custom_input_via_stdin_and_file(self):
        payload = '{"lines":{"coffee":500,"tea":300},"discount_cents":7}'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_text(payload)
            for source in ("-", str(path)):
                result = self.cli("run", "086", "--input", source, stdin=payload)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual({"coffee":4, "tea":3}, json.loads(result.stdout)["discount_by_line"])

    def test_friendly_errors(self):
        for args, stdin in ((["run", "1000"], None), (["run","86","--input","-"],"[]"),
                            (["run","86","--input","-"],"{"), (["run","86","--input","-"],"{}")):
            result = self.cli(*args, stdin=stdin)
            self.assertEqual(2, result.returncode)
            self.assertNotIn("Traceback", result.stderr)

    def test_identity_filter_and_sample(self):
        result = self.cli("list", "--pack", "studio")
        self.assertEqual(25, len(result.stdout.splitlines()))
        sample = self.cli("sample", "runbook-map", "--edge")
        self.assertEqual(lab.locate(lab.catalog(), "76")["edge"], json.loads(sample.stdout))
        details = self.cli("show", "026")
        self.assertEqual(26, json.loads(details.stdout)["id"])


class BoundaryCases(unittest.TestCase):
    def test_discount_conserves_every_cent(self):
        randomizer = random.Random(42)
        for _ in range(160):
            prices = {str(i): randomizer.randrange(100) for i in range(randomizer.randint(1,12))}
            discount = randomizer.randrange(sum(prices.values())+1)
            shares = studio.discount_split({"lines":prices, "discount_cents":discount})["discount_by_line"]
            self.assertEqual(discount, sum(shares.values()))
            self.assertTrue(all(0 <= shares[k] <= price for k, price in prices.items()))

    def test_already_migrated_save_is_stable(self):
        sample = {"version": 1, "level":"pier", "items":["x","y","x"], "mod":{"on":True}}
        first = studio.save_upgrade({"save":sample})["save"]
        second = studio.save_upgrade({"save":first})
        self.assertEqual(0, second["migrations"])
        self.assertEqual(first, second["save"])
        self.assertEqual(1, sample["version"])

    def test_cycle_with_a_lost_flag_uses_its_own_state(self):
        data = {"start":"pier","endings":["home"],"routes":[
            {"from":"pier","to":"dock","choice":"board","sets":["pass"]},
            {"from":"dock","to":"pier","choice":"return","clears":["pass"]},
            {"from":"pier","to":"home","choice":"open","requires":["pass"]}]}
        self.assertEqual(["home"],studio.ending_routes(data)["unreachable_endings"])

    def test_correlation_is_invariant_to_input_order(self):
        row = lab.locate(lab.catalog(), "1")
        data = copy.deepcopy(row["sample"])
        data["events"].reverse()
        self.assertEqual(row["expected"], lab.evaluate(row, data))

    def test_release_gate_requires_all_four_evidence_sources(self):
        row = lab.locate(lab.catalog(), "26")
        for field in ("jenkins", "junit", "rollout", "canary"):
            data = copy.deepcopy(row["sample"])
            del data[field]
            result = lab.evaluate(row, data)
            self.assertEqual("BLOCK", result["decision"])
            self.assertIn(field+"_missing", result["blockers"])

    def test_no_traffic_has_no_measured_availability(self):
        row = lab.locate(lab.catalog(), "51")
        data = {**row["sample"], "buckets":[]}
        result = lab.evaluate(row, data)
        self.assertIsNone(result["meets_target"])
        self.assertIsNone(result["available_bps"])

    def test_leap_second_is_not_silently_reinterpreted(self):
        row = lab.locate(lab.catalog(), "1")
        data = copy.deepcopy(row["sample"])
        data["events"][0]["time"] = "2025-01-01T00:00:60Z"
        with self.assertRaises(ValueError):
            lab.evaluate(row, data)


if __name__ == "__main__":
    unittest.main()
