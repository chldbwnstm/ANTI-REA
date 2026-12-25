"""Opt-in end-to-end tests on the repository's owned script CLI samples."""
import json
import os
from pathlib import Path
import unittest

from antirea.projects import ProjectService


@unittest.skipUnless(os.environ.get("ANTIREA_RUN_LANGUAGE_E2E") == "1",
                     "explicit owned Python/Node application execution opt-in required")
class ScriptSourceWorkflowTests(unittest.TestCase):
    def test_owned_application_samples(self):
        root = Path(__file__).resolve().parents[1]
        service = ProjectService(root)
        for fixture in ("python_application", "javascript_application", "typescript_cli_application"):
            with self.subTest(fixture=fixture):
                app = root / "samples/multilang" / fixture
                contract = app / "app-contract.json"
                cases = json.loads(contract.read_text(encoding="utf-8"))["cases"]
                plan = service.plan(app / "project.json")
                self.assertEqual(plan["status"], "planned", plan["blockers"])
                build = service.build(plan["plan_id"], plan["fingerprint"])
                self.assertEqual(build["status"], "artifact_created_unvalidated", build.get("error"))
                result = service.integrate(plan["plan_id"], app / "integration.json", contract)
                self.assertEqual(result["status"], "script_application_samples_passed", result.get("error"))
                evidence = result["engine_evidence"]
                self.assertTrue(result["source_and_tools_unchanged"])
                self.assertEqual(len(evidence["raw_cases"]), len(cases))
                for case in evidence["raw_cases"]:
                    self.assertEqual(set(case["arms"]), {"original", "protected", "deployment"})
                self.assertNotEqual(evidence["missing_module_control"]["returncode"], 0)
