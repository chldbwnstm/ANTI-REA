"""End-to-end release ledger checks using synthetic files and disposable signing keys."""
from contextlib import chdir, redirect_stdout
from datetime import datetime, timedelta, timezone
from importlib.util import find_spec
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from antirea import assurance
from antirea.protectors import _encoded, _hash


class ReleaseFixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(chdir(self.root))
        self.base = ["snapshot", "--release", "v1", "--scope", "<sample>"]
        self.both = list(self.base)
        for name, target in assurance.TARGETS.items():
            data = name.encode()
            Path(name).write_bytes(data)
            row = dict(schema_version=1, release_id="v1", target=target, suite="unit <test>",
                       artifact_sha256=_hash(data), total=7, passed=7)
            Path(name + ".json").write_bytes(_encoded(row))
            self.both += ["--" + name, name, "--" + name + "-qa", name + ".json"]

    def cli(self, *args, code=0):
        with redirect_stdout(StringIO()) as stream:
            result = assurance.main(args)
        self.assertEqual(result, code, stream.getvalue())
        return json.loads(stream.getvalue())


class ReleaseTests(ReleaseFixture):
    def test_functional_gate_never_confers_equivalence(self):
        single = self.cli(*self.base, "--macos", "macos", "--require", "functional", code=2)
        self.assertIn("windows_missing", single["blockers"])
        self.assertIn("macos_qa_not_evaluated", single["blockers"])
        both = self.cli(*self.both, "--require", "functional")
        self.assertEqual(both["gates"], dict(functional="passed", equivalence="not_evaluated",
                                             noninferiority="not_evaluated"))
        self.assertEqual(self.cli(*self.both), both)
        self.cli("verify", both["directory"], "--require", "equivalence", code=2)
        html = (Path(both["directory"]) / "report.html").read_text(encoding="utf-8")
        self.assertIn("&lt;sample&gt;", html)
        self.assertIn("&lt;test&gt;", html)

    def test_failed_and_invalid_receipts(self):
        path = Path("macos.json")
        original = json.loads(path.read_bytes())
        path.write_bytes(_encoded(dict(original, passed=6)))
        self.assertEqual(self.cli(*self.both)["gates"]["functional"], "failed")
        for field, value in (("passed", 8), ("total", True), ("release_id", "other"),
                             ("artifact_sha256", "0" * 64), ("target", "unknown"), ("suite", " ")):
            with self.subTest(field=field):
                path.write_bytes(_encoded(dict(original, **{field: value})))
                self.cli(*self.both, code=1)
        path.write_text('{"total":1,"total":2}', encoding="utf-8")
        self.assertIn("duplicate JSON", self.cli(*self.both, code=1)["error"])

    def test_reject_unbound_and_invalid_inputs(self):
        self.cli(*self.base, "--macos-qa", "macos.json", code=1)
        self.cli(*self.base, "--macos", "macos", "--windows", "macos", code=1)
        self.cli(*self.base, "--macos", "../macos", code=1)
        self.cli(*self.base, "--macos", str(self.root / "macos"), code=1)
        self.cli(*self.base, "--release", "../v1", "--windows", "windows", code=1)
        self.cli(*self.both, "--policy", "macos.json", code=1)
        self.assertFalse(Path(".runs").exists())

    def test_verify_replays_sources_and_detects_modified_or_missing_files(self):
        folder = Path(self.cli(*self.both)["directory"])
        self.cli("verify", folder.as_posix())
        for path in (Path("macos"), Path("windows.json"), folder / "report.json", folder / "report.html"):
            data = path.read_bytes()
            with self.subTest(path=path):
                path.write_bytes(data + b" ")
                self.cli("verify", folder.as_posix(), code=1)
                path.write_bytes(data)
        (folder / "report.html").unlink()
        self.cli(*self.both, code=1)
        self.assertFalse((folder / "report.html").exists())


@unittest.skipUnless(find_spec("cryptography"), "install the assurance extra for signature tests")
class SignedTests(ReleaseFixture):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        super().setUp()
        self.private = Ed25519PrivateKey.generate()
        self.key = self.private.public_key().public_bytes_raw().hex()
        self.today = datetime.now(timezone.utc).date()
        day = (self.today - timedelta(days=1)).isoformat()
        rule = dict(label="<rating>", unit="pts", minimum=80, margin=3, rationale="fixture")
        policy = dict(schema_version=1, locked_on=day, confidence_pct=95, criteria={"main": rule})
        Path("policy.json").write_bytes(_encoded(policy))
        snapshot = self.cli(*self.both, "--policy", "policy.json")
        self.args = ["review", snapshot["directory"] + "/manifest.json", "--review", "review.json",
                     "--signature", "review.sig", "--trusted-key", self.key]
        self.row = dict(windows=[80, 87], macos=[82, 88], difference=[-1, 2])
        self.review = dict(schema_version=1, manifest_sha256=snapshot["manifest_sha256"],
                           issuer="test", report_id="synthetic", method="fixture", confidence_pct=95,
                           reviewed_from=day, issued_on=day, valid_until=self.today.isoformat(),
                           results={"main": self.row}, checks=dict(independent=True, predeclared=True,
                           comparable=True, sensitive=True, representative=True, dependence_accounted=True,
                           multiplicity_addressed=True))

    def sign(self):
        raw = _encoded(self.review)
        Path("review.json").write_bytes(raw)
        Path("review.sig").write_bytes(self.private.sign(raw))

    def test_signed_review_and_expiry(self):
        self.sign()
        saved = self.cli(*self.args, "--require", "equivalence")
        self.assertEqual(set(saved["gates"].values()), {"passed"})
        self.cli("verify", saved["directory"], "--trusted-key", self.key, "--require", "equivalence")
        self.cli("verify", saved["directory"], code=1)
        with self.assertRaisesRegex(ValueError, "expired"):
            assurance.verify(self.root, self.root / saved["directory"],
                             today=self.today + timedelta(days=1), trusted_key=self.key)
        self.review["valid_until"] = self.review["issued_on"]
        self.sign()
        expired = self.cli(*self.args, "--require", "equivalence", code=2)
        self.assertIn("expired", expired["blockers"])
        self.cli("verify", expired["directory"], "--trusted-key", self.key, "--require", "equivalence", code=2)

    def test_signed_inputs_bound_to_review_key_and_manifest(self):
        self.sign()
        self.cli(*self.args[:-1], "a" * 64, code=1)
        Path("review.json").write_bytes(_encoded(self.review) + b" ")
        self.assertIn("signature invalid", self.cli(*self.args, code=1)["error"])
        self.review["manifest_sha256"] = "0" * 64
        self.sign()
        self.assertIn("exact manifest", self.cli(*self.args, code=1)["error"])

    def test_absolute_floor_missing_data_and_relative_gates(self):
        self.row.update(windows=[50, 54], macos=[50, 54])
        self.sign()
        low = self.cli(*self.args, "--require", "equivalence", code=2)
        self.assertEqual(low["gates"]["equivalence"], "failed")
        report = json.loads((Path(low["directory"]) / "report.json").read_bytes())
        self.assertEqual(report["assessment"]["equivalence"], "passed")
        self.row.update(windows=[82, 85], macos=[85, 91], difference=[1, 5])
        self.sign()
        high = self.cli(*self.args, "--require", "noninferiority")
        self.assertEqual(high["gates"]["equivalence"], "inconclusive")
        self.row.update(difference=None)
        self.sign()
        self.assertIn("incomplete_review", self.cli(*self.args)["blockers"])
