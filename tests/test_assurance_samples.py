"""Functional receipts are read as data, including the optional local porting index."""
import json
import os
from pathlib import Path
import tempfile
import unittest

from antirea import assurance_samples as samples
from antirea.protectors import _hash, _json, _read


INDEX = Path(__file__).resolve().parents[1] / ".runs/mac-parity/verified.json"


class SampleReceipts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def pin(self, name, value):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        path.write_bytes(data)
        return {"path": name, "sha256": _hash(data)}

    def test_log_digest_path_and_skip_counts(self):
        data = b"Ran 4 tests in 1.003s\n\nOK (skipped=1)\n"
        pin = self.pin(".runs/tests.log", data)
        pin["summary"] = data.decode().splitlines()
        self.assertEqual(samples._regression(self.root, pin), {"run": 4, "skipped": 1})
        self.pin("outside.log", data)
        for path in [".runs/../outside.log", "outside.log", str(self.root / "outside.log"),
                     ".runs/..\\outside.log", ".runs/tests.log:stream"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                samples._pinned(self.root, dict(pin, path=path))
        self.pin(".runs/tests.log", data + b"FAILED")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            samples._regression(self.root, pin)

    @unittest.skipUnless(os.name == "posix", "Unix link fixture")
    def test_links_cannot_substitute_for_a_receipt(self):
        pin = self.pin("outside.log", b"summary")
        (self.root / ".runs").mkdir()
        link = self.root / ".runs/log"
        for create in (link.symlink_to, link.hardlink_to):
            create(self.root / pin["path"])
            with self.assertRaises(ValueError):
                samples._pinned(self.root, dict(pin, path=".runs/log"))
            link.unlink()

    def test_source_counts_and_language_bound_to_build(self):
        artifacts = {name: {"sha256": _hash(name.encode())} for name in ("baseline", "protected")}
        build = {"status": "artifact_created_unvalidated", "artifacts": artifacts,
                 "project": {"language": "c", "target": samples.MAC_TARGET}}
        producer = self.pin(".runs/id/build/report.json", build)
        report = {"build_report_sha256": producer["sha256"], "status": "functional_samples_passed",
                  "behavior_repeats": 2, "inputs_unchanged": True, "cases_per_function": {"f": 1},
                  "functions": {"f": dict(cases=1, sampled_output_match=True, deterministic=True,
                                            original_reference_match=True)},
                  "artifacts": artifacts, "original_reference_provenance": {"target": samples.MAC_TARGET}}
        pin = self.pin(".runs/id/validation/validation.json", report)
        pin.update(samples=1, repeats=2, functions={"f": 1})
        self.assertEqual(samples._source(self.root, "c", pin), report)
        with self.assertRaises(ValueError):
            samples._source(self.root, "cpp", pin)
        for counts in (True, 2):
            with self.assertRaises(ValueError):
                samples._source(self.root, "c", dict(pin, samples=counts))
        self.pin(producer["path"], dict(build, status="failed"))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            samples._source(self.root, "c", pin)

    def test_script_comparison_detects_conflicting_deployment_output(self):
        arms = {name: {"stdout": "a", "returncode": 0} for name in ("deployment", "protected", "original")}
        result = {"status": "script_application_samples_passed", "language": "python",
                  "source_and_tools_unchanged": True,
                  "engine_evidence": {"raw_cases": [{"arms": arms}], "dependency_presence_verified": True,
                                      "missing_module_control": {"returncode": 1}}}
        pin = dict(self.pin(".runs/cases.json", result), matched=1, relocated=1)
        self.assertEqual(samples._application(self.root, "python", pin), 1)
        arms["deployment"]["stdout"] = "b"
        pin.update(self.pin(pin["path"], result))
        with self.assertRaises(ValueError):
            samples._application(self.root, "python", pin)

    @unittest.skipUnless(INDEX.is_file(), "local Mac sample receipts unavailable")
    def test_local_index_is_consistent(self):
        index = _json(_read(INDEX))
        root = INDEX.parents[2]
        result = samples.collect_samples(root, index)
        self.assertEqual(sum(result["sources"].values()), index["samples_per_run"])
        self.assertEqual(sum(result["applications"].values()), index["app_samples"])
        self.assertEqual(result["package"]["sha256"], index["disk_image"]["sha256"])
        self.assertEqual(result["bindings"].keys(), result["sources"].keys())
        for row, key in [(index["application_cases"]["go"], "matched"),
                         (index["bindings"]["languages"]["c"], "total"),
                         (index["disk_image"]["guest"], "matched")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                row[key] += 1
                samples.collect_samples(root, index)
            row[key] -= 1
