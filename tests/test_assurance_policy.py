"""Synthetic interval and data-quality checks. No claims about a real release."""
from datetime import date
import unittest

from antirea.assurance_policy import evaluate


class AssurancePolicyTests(unittest.TestCase):
    def setUp(self):
        self.rule = dict(label="Rating", unit="points", minimum=80, margin=3, rationale="Example")
        self.policy = dict(schema_version=1, locked_on="2026-01-01", confidence_pct=95,
                           criteria={"main": self.rule})
        self.row = dict(windows=[80, 87], macos=[82, 88], difference=[-1, 2])
        self.review = dict(schema_version=1, manifest_sha256="a" * 64, issuer="Test", report_id="demo",
                           reviewed_from="2026-02-01", issued_on="2026-03-01", valid_until="2026-03-31",
                           confidence_pct=95, method="Synthetic intervals", results={"main": self.row},
                           checks=dict(independent=True, predeclared=True, comparable=True, sensitive=True,
                                       representative=True, dependence_accounted=True, multiplicity_addressed=True))
        self.args = dict(as_of=date(2026, 3, 31), targets={"windows", "macos"})

    def score(self):
        return evaluate(self.policy, self.review, **self.args)

    def test_independent_absolute_and_relative_findings(self):
        self.assertEqual(set(self.score()["criteria"]["main"].values()), {"passed"})
        self.row.update(windows=[53, 55], macos=[52, 55])
        result = self.score()
        self.assertEqual(result["windows"], "failed")
        self.assertEqual(result["macos"], "failed")
        self.assertEqual(result["equivalence"], "passed")
        self.row.update(windows=[80, 82], macos=[79, 81])
        self.assertEqual(self.score()["macos"], "inconclusive")
        self.assertEqual(self.score()["windows"], "passed")

    def test_relative_bounds_are_strict(self):
        for interval, equivalent, noninferior in (
                ([-2.99, 2.99], "passed", "passed"),
                ([-3, 0], "inconclusive", "inconclusive"),
                ([0, 3], "inconclusive", "passed"),
                ([-5, -3], "failed", "failed"),
                ([3, 6], "failed", "passed"),
                ([-5, 6], "inconclusive", "inconclusive")):
            with self.subTest(interval=interval):
                self.row["difference"] = interval
                result = self.score()
                self.assertEqual((result["equivalence"], result["noninferiority"]),
                                 (equivalent, noninferior))

    def test_missing_scopes_stay_visible_and_failures_never_average_out(self):
        self.policy["criteria"]["other"] = self.rule
        self.assertEqual(self.score()["equivalence"], "not_evaluated")
        self.assertEqual(self.score()["criteria"]["other"]["windows"], "not_evaluated")
        self.review["results"]["other"] = {**self.row, "difference": [-5, -4]}
        self.assertEqual(self.score()["equivalence"], "failed")
        result = evaluate(self.policy, None, **self.args)
        for row in result["criteria"].values():
            self.assertEqual(set(row.values()), {"not_evaluated"})

    def test_one_platform_only(self):
        self.args["targets"] = {"macos"}
        with self.assertRaises(ValueError):
            self.score()
        self.row.update(windows=None, difference=None)
        self.assertEqual(self.score()["criteria"]["main"],
                         {"windows": "not_evaluated", "macos": "passed",
                          "equivalence": "not_evaluated", "noninferiority": "not_evaluated"})

    def test_quality_gates_prevent_pass(self):
        self.args["as_of"] = date(2026, 4, 1)
        self.review["confidence_pct"] = 90
        self.review["checks"]["sensitive"] = False
        result = self.score()
        self.assertEqual(result["blockers"], ["expired", "confidence_below_policy", "sensitive"])
        self.assertEqual(set(result["criteria"]["main"].values()), {"inconclusive"})

    def test_impossible_or_empty_intervals(self):
        for changes in (dict(windows=None), dict(difference=[9, 10]), dict(difference=[-10, -9]),
                        dict(difference=[1, 0]), dict(macos=[0]), dict(windows=[0, 1, 2]),
                        dict(windows=None, macos=None, difference=None), dict(windows=[False, 5]),
                        dict(difference=[0, float("inf")]), dict(macos=["1", "2"])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.review["results"]["main"] = {**self.row, **changes}
                self.score()
        self.review["results"]["main"] = dict(windows=[0.1, 0.1], macos=[0.3, 0.3], difference=[0.2, 0.2])
        self.assertEqual(self.score()["equivalence"], "passed")

    def test_strict_policy(self):
        for changes in (dict(schema_version=True), dict(confidence_pct=False), dict(unexpected=1),
                        dict(locked_on="20260101"), dict(locked_on="2026-03-01"),
                        dict(locked_on="2026-04-01"), dict(criteria={}), dict(criteria={"!": self.rule})):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                evaluate({**self.policy, **changes}, self.review, **self.args)
        for changes in (dict(margin=0), dict(minimum=True), dict(margin=float("nan")), dict(label=" ")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.policy["criteria"]["main"] = {**self.rule, **changes}
                self.score()

    def test_strict_review(self):
        for changes in (dict(issued_on="2026-04-01"), dict(valid_until="2026-02-01"),
                        dict(reviewed_from="2026-02-30"), dict(reviewed_from="2026-03-02"),
                        dict(schema_version=True), dict(results={}), dict(results={"unknown": self.row}),
                        dict(checks={**self.review["checks"], "independent": 1}), dict(checks={}),
                        dict(manifest_sha256="untrusted"), dict(issuer=""), dict(confidence_pct=100)):
            with self.subTest(changes=changes), self.assertRaises(ValueError) as caught:
                evaluate(self.policy, {**self.review, **changes}, **self.args)
            self.assertNotIn("untrusted", str(caught.exception))
