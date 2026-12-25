"""Adjudicate supplied, higher-is-better intervals for a release review."""
from datetime import date
from fractions import Fraction
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError


def _iso_date(value):
    parsed = date.fromisoformat(value) if isinstance(value, str) else None
    if parsed is None or parsed.isoformat() != value:
        raise ValueError("expected YYYY-MM-DD")
    return parsed


Day = Annotated[date, BeforeValidator(_iso_date)]
Text = Annotated[str, Field(min_length=1, max_length=2048, pattern=r"\S")]
Slug = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
Interval = Annotated[list[int | float], Field(min_length=2, max_length=2)]


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class _Document(_Strict):
    schema_version: int = Field(ge=1, le=1)
    confidence_pct: int = Field(ge=1, le=99)


class _Criterion(_Strict):
    label: Text
    unit: Text
    minimum: int | float
    margin: int | float = Field(gt=0)
    rationale: Text


class Policy(_Document):
    locked_on: Day
    criteria: dict[Slug, _Criterion] = Field(min_length=1, max_length=50)


class _Checks(_Strict):
    independent: bool
    predeclared: bool
    comparable: bool
    sensitive: bool
    representative: bool
    dependence_accounted: bool
    multiplicity_addressed: bool


class _Result(_Strict):
    windows: Interval | None
    macos: Interval | None
    difference: Interval | None

    def check(self, targets):
        for target in ("windows", "macos"):
            if target not in targets and getattr(self, target) is not None:
                raise ValueError("measurement for an absent platform")
        if self.windows is None and self.macos is None:
            raise ValueError("empty criterion result")
        for interval in (self.windows, self.macos, self.difference):
            if interval and interval[0] > interval[1]:
                raise ValueError("reversed interval")
        if self.difference is not None:
            if self.windows is None or self.macos is None:
                raise ValueError("a difference requires both platform intervals")
            # Check for disjoint ranges using decimal values, including 0.3 − 0.1.
            w, m, d = ([Fraction(str(value)) for value in pair]
                       for pair in (self.windows, self.macos, self.difference))
            if d[1] < m[0] - w[1] or d[0] > m[1] - w[0]:
                raise ValueError("difference inconsistent with platform intervals")


class Review(_Document):
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    issuer: Text
    report_id: Text
    reviewed_from: Day
    issued_on: Day
    valid_until: Day
    method: Text
    checks: _Checks
    results: dict[Slug, _Result] = Field(min_length=1, max_length=50)


def _decide(interval, metric, criterion, blockers):
    if interval is None:
        return "not_evaluated"
    if blockers:
        return "inconclusive"
    low, high = interval
    if metric in ("windows", "macos"):
        if low >= criterion.minimum:
            return "passed"
        return "failed" if high < criterion.minimum else "inconclusive"
    margin = criterion.margin
    if high <= -margin or (metric == "equivalence" and low >= margin):
        return "failed"
    if low > -margin and (metric == "noninferiority" or high < margin):
        return "passed"
    return "inconclusive"


def aggregate(statuses):
    priority = ("failed", "inconclusive", "not_evaluated", "passed")
    return min(statuses, key=priority.index)


def evaluate(policy: dict, review: dict | None, *, as_of: date, targets: set[str]) -> dict:
    """The caller authenticates the review and checks its manifest binding."""
    if type(as_of) is not date or not isinstance(targets, set) or not targets <= {"windows", "macos"}:
        raise ValueError("invalid evaluation date or targets")
    try:
        rules = Policy.model_validate(policy)
        report = Review.model_validate(review) if review is not None else None
    except ValidationError:
        raise ValueError("invalid policy or review schema") from None
    if rules.locked_on > as_of:
        raise ValueError("future policy date")
    blockers = []
    if report:
        if not (rules.locked_on <= report.reviewed_from <= report.issued_on <= as_of
                and report.issued_on <= report.valid_until):
            raise ValueError("invalid review dates")
        if report.results.keys() - rules.criteria.keys():
            raise ValueError("unexpected criterion")
        if report.valid_until < as_of:
            blockers.append("expired")
        if report.confidence_pct < rules.confidence_pct:
            blockers.append("confidence_below_policy")
        blockers.extend(name for name, ok in report.checks.model_dump().items() if not ok)

    metrics = {"windows": "windows", "macos": "macos",
               "equivalence": "difference", "noninferiority": "difference"}
    rows = {}
    for name, criterion in rules.criteria.items():
        result = report.results.get(name) if report else None
        if result:
            result.check(targets)
        rows[name] = {metric: _decide(getattr(result, source, None), metric, criterion, blockers)
                      for metric, source in metrics.items()}
    overall = {metric: aggregate(row[metric] for row in rows.values()) for metric in metrics}
    return {**overall, "blockers": blockers, "criteria": rows}
