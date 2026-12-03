import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from release_replay import junit_summary

ROOT = Path(__file__).resolve().parents[1]


class ReleaseBundle(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.bundle = Path(self.temp.name) / "bundle"
        shutil.copytree(ROOT / "examples" / "release", self.bundle)

    def replay(self):
        return subprocess.run([sys.executable, str(ROOT / "release_replay.py"), str(self.bundle)],
                              text=True, capture_output=True)

    def update_json(self, filename, changes):
        path = self.bundle / filename
        data = json.loads(path.read_text())
        changes(data)
        path.write_text(json.dumps(data))

    def test_replay_success_at_threshold(self):
        result = self.replay()
        self.assertEqual(0,result.returncode,result.stderr)
        self.assertEqual("PASS",json.loads(result.stdout)["decision"])
        evidence = junit_summary(self.bundle / "junit.xml")
        self.assertEqual((3,1),(evidence["tests"],evidence["skipped"]))

    def test_block_missing_and_changed_build(self):
        (self.bundle / "canary.json").unlink()
        junit = self.bundle / "junit.xml"
        junit.write_text(junit.read_text().replace('value="42"','value="41"'))
        result = self.replay()
        self.assertEqual(1,result.returncode,result.stderr)
        self.assertEqual({"canary_missing","junit_build_unverified"},set(json.loads(result.stdout)["blockers"]))

    def test_surge_in_errors_blocks_release(self):
        canary = self.bundle / "canary.json"
        data = json.loads(canary.read_text())
        data.update(errors=2)
        canary.write_text(json.dumps(data))
        result=self.replay()
        self.assertEqual(1,result.returncode)
        self.assertIn("canary_error_rate_exceeded",json.loads(result.stdout)["blockers"])

    def test_invalid_xml_exits_with_diagnostic(self):
        (self.bundle / "junit.xml").write_text("<testsuite")
        result = self.replay()
        self.assertEqual(2,result.returncode)
        self.assertIn("Invalid evidence:",result.stderr)


    def test_available_old_replicas_do_not_complete_the_candidate_rollout(self):
        self.update_json("deployment.json", lambda record: record["status"].update(replicas=3))
        result = self.replay()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual(["rollout_incomplete"], json.loads(result.stdout)["blockers"])

    def test_missing_replica_total_does_not_prove_all_replicas_are_updated(self):
        self.update_json("deployment.json", lambda record: record["status"].pop("replicas"))
        result = self.replay()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual(["rollout_incomplete"], json.loads(result.stdout)["blockers"])

    def test_still_building_cannot_pass_even_with_success_result(self):
        self.update_json("jenkins.json", lambda record: record.update(building=True))
        result = self.replay()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual(["jenkins_result_not_success"], json.loads(result.stdout)["blockers"])

    def test_failed_or_duplicate_deployment_conditions_cannot_pass(self):
        failure = {"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded"}
        self.update_json("deployment.json", lambda record: record["status"]["conditions"].append(failure))
        result = self.replay()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertEqual(["rollout_incomplete"], json.loads(result.stdout)["blockers"])
        duplicate = {"type": "Available", "status": "False"}
        self.update_json("deployment.json", lambda record: record["status"]["conditions"].append(duplicate))
        result = self.replay()
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("conditions require unique types", result.stderr)

    def test_junit_counter_disagreement_is_invalid_evidence(self):
        path = self.bundle / "junit.xml"
        path.write_text(path.read_text().replace('failures="0"', 'failures="1"'))
        result = self.replay()
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("declared failures does not match", result.stderr)

    def test_nested_junit_suites_cannot_disagree_on_identity(self):
        path = self.bundle / "junit.xml"
        xml = path.read_text().split("?>", 1)[1]
        path.write_text(f"<testsuites tests='6' skipped='2'>{xml}{xml}</testsuites>")
        self.assertEqual(0, self.replay().returncode)
        other_build = xml.replace('value="42"', 'value="41"')
        path.write_text(f"<testsuites tests='6' skipped='2'>{xml}{other_build}</testsuites>")
        result = self.replay()
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("consistent build identity", result.stderr)

    def test_duplicate_json_keys_are_rejected(self):
        path = self.bundle / "canary.json"
        path.write_text(path.read_text().replace('"errors": 1', '"errors": 2, "errors": 1'))
        result = self.replay()
        self.assertEqual(2, result.returncode, result.stderr)
        self.assertIn("duplicate JSON key 'errors'", result.stderr)


if __name__ == "__main__":
    unittest.main()
