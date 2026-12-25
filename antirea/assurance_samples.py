"""Read the Mac port's pinned functional sample index without executing its artifacts."""
from pathlib import Path
import re

from .languages import LANGUAGE_IDS
from .native_build import MAC_TARGET
from .protectors import _absolute, _encoded, _hash, _json, _read


_SCRIPT_TARGETS = {"python": "python-int-bool", "javascript": "node-commonjs-scalar",
                   "typescript": "node-commonjs-scalar"}
_LOWERED = {"java", "kotlin", "go", "csharp"}
_LOGS = ("combined-final", "docker-final", "portable-mac", "impact-tests")


def _require(ok, label):
    if not ok:
        raise ValueError(f"Inconsistent Mac sample evidence ({label})")


def _count(n):
    _require(type(n) is int and n > 0, "case count")
    return n


def _pinned(root, ref, limit=8 << 20):
    path = ref["path"]
    _require(isinstance(path, str) and path.startswith(".runs/") and "\\" not in path
             and all(part and not part.endswith((" ", ".")) for part in path.split("/")), "relative path")
    data = _read(_absolute(root / path), limit)
    _require(_hash(data) == ref["sha256"], "file SHA-256")
    return data


def _source(root, lang, pin):
    v = _json(_pinned(root, pin))
    # The pinned validation digest also binds the language and target in the build report.
    path = Path(pin["path"])
    _require(len(path.parts) >= 4 and path.name == "validation.json", lang)
    build_path = path.parents[1] / "build/report.json"
    build = _json(_pinned(root, {"path": build_path.as_posix(), "sha256": v["build_report_sha256"]}))
    counts = v["cases_per_function"]
    _require(build["status"] == "artifact_created_unvalidated" and build["project"]["language"] == lang
             and build["project"]["target"] == _SCRIPT_TARGETS.get(lang, MAC_TARGET)
             and v["status"] == "functional_samples_passed" and v["inputs_unchanged"] is True
             and v["behavior_repeats"] == pin["repeats"] == 2
             and _encoded(counts) == _encoded(pin["functions"])
             and set(counts) == set(v["functions"])
             and sum(map(_count, counts.values())) == _count(pin["samples"]), lang)
    for name, result in v["functions"].items():
        _require(result["sampled_output_match"] is True and result["deterministic"] is True
                 and _count(result["cases"]) == counts[name], lang)
        if lang not in _LOWERED and lang not in _SCRIPT_TARGETS:
            _require(result["original_reference_match"] is True
                     and v["original_reference_provenance"]["target"] == MAC_TARGET, lang)
    for arm in ("baseline", "protected"):
        _require(v["artifacts"][arm] == build["artifacts"][arm], lang)
    if lang in _LOWERED:
        ref = v["source_reference"]
        methods = ref["methods"]
        _require(ref["status"] == "passed" and ref["build_report_sha256"] == v["build_report_sha256"]
                 and len(methods) == len(counts) and {m["export"] for m in methods} == set(counts)
                 and sum(_count(m["total"]) for m in methods) == _count(pin["separate_original_runtime_samples"]), lang)
        for method in methods:
            for arm in ("baseline", "protected"):
                row = method["comparisons"][arm]
                _require(row["status"] == "passed" and _count(row["matched"]) == _count(row["total"]) == method["total"]
                         and row["library_sha256"] == v["artifacts"][arm]["sha256"], lang)
    return v


def _application(root, lang, pin):
    report = _json(_pinned(root, pin))
    n = _count(pin["matched"])
    if lang in _SCRIPT_TARGETS:
        evidence = report["engine_evidence"]
        cases = evidence["raw_cases"]
        _require(report["status"] == "script_application_samples_passed" and report["language"] == lang
                 and report["source_and_tools_unchanged"] is True and len(cases) == n
                 and evidence["dependency_presence_verified"] is True and evidence["missing_module_control"]["returncode"] != 0
                 and _count(pin["relocated"]) == n, lang)
        for case in cases:
            arms = case["arms"]
            _require(set(arms) == {"original", "protected", "deployment"}
                     and len({(r["returncode"], r["stdout"]) for r in arms.values()}) == 1, lang)
    elif lang in ("java", "kotlin"):
        row = report["languages"][lang]
        _require(report["target"] == MAC_TARGET and row["status"] == "jvm_application_samples_passed"
                 and _count(row["matched"]) == _count(row["total"]) == _count(row["relocated_matched"])
                 == _count(pin["relocated"]) == n, lang)
    else:
        status = "native_application_samples_passed" if lang == "go" else "csharp_application_samples_passed"
        _require(report["status"] == status and report["original_inputs_unchanged"] is True
                 and report["child_evidence_verification"]["authentic"] is True
                 and report["comparison_summary"]["all_match"] is True
                 and _count(report["total_cases"]) == _count(report["comparison_summary"]["total_cases"]) == n, lang)
    return n


def _bindings(root, pin, source):
    report = _json(_pinned(root, pin))
    cross = report["protected_integration"]
    swift = report["swift_protected_integration"]
    hashes = {arm: source["artifacts"][arm]["sha256"] for arm in ("baseline", "protected")}
    _require(cross["status"] == "passed" and cross["hashes_before"] == cross["hashes_after"] == hashes
             and _encoded(cross["languages"]) == _encoded(pin["languages"])
             and set(cross["languages"]) == set(LANGUAGE_IDS), "bindings")
    for row in cross["languages"].values():
        _require(row["status"] == "passed" and _count(row["matched"]) == _count(row["total"])
                 == _count(cross["cases"]), "binding calls")
    _require(swift["status"] == "passed" and swift["build_report_sha256"] == source["build_report_sha256"]
             and swift["protected_sha256"] == hashes["protected"] and swift["baseline_sha256"] == hashes["baseline"]
             and swift["hashes_unchanged"] is True and _count(swift["matched"]) == _count(swift["total"])
             == _count(pin["swift_consumer_calls"]), "Swift calls")
    return {lang: row["matched"] for lang, row in cross["languages"].items()}


def _package(root, pin, source):
    _pinned(root, pin, 512 << 20)
    host = _json(_pinned(root, pin["host_receipt"]))
    guest = _json(_pinned(root, pin["guest_receipt"]))
    _require(host["status"] == "packaged" and host["language"] == "c"
             and host["input_library_sha256"] == source["artifacts"]["protected"]["sha256"]
             and _encoded(host["function"]) == _encoded(source["functions"]["native_transform"])
             and host["dmg_sha256"] == pin["sha256"] == guest["dmg_sha256"]
             and _encoded(host["host"]) == _encoded(pin["host"]) and _encoded(guest) == _encoded(pin["guest"])
             and guest["status"] == "sample_verified" and guest["architecture"] == "arm64"
             and host["signing"] == guest["signing"] == "ad_hoc" and host["notarized"] is False
             and guest["launch_services"] == "running_after_3s"
             and re.fullmatch(r"\d+(?:\.\d+){1,2}", guest["macos"]), "image and receipts")
    return {"sha256": pin["sha256"], "matched": _count(host["host"]["matched"]),
            "invalid_rejected": _count(host["host"]["invalid_rejected"]),
            "guest_matched": _count(guest["matched"]), "guest_invalid_rejected": _count(guest["invalid_rejected"]),
            "macos": guest["macos"], "launch_services": guest["launch_services"],
            "signing": host["signing"], "notarized": host["notarized"]}


def _regression(root, pin):
    lines = _pinned(root, pin).decode("utf-8").splitlines()[-3:]
    match = re.fullmatch(r"Ran (\d+) tests in \d+(?:\.\d+)?s\n\nOK \(skipped=(\d+)\)", "\n".join(lines))
    _require(match and lines == pin["summary"], "regression log")
    run, skipped = map(int, match.groups())
    _require(skipped < run, "regression totals")
    return {"run": run, "skipped": skipped}


def collect_samples(root: Path, index: dict) -> dict:
    """Reconcile an already pinned mac-parity/verified.json with its local receipts."""
    try:
        root = _absolute(root)
        _require(index["target"] == MAC_TARGET and index["windows_host_retested"] is False
                 and index["external_attack_evaluation"] == "not_evaluated"
                 and index["scope"] == "owned arithmetic samples, separate fixed source snapshots during porting"
                 and set(index["sources"]) == set(LANGUAGE_IDS)
                 and set(index["application_cases"]) == _LOWERED | set(_SCRIPT_TARGETS), "scope")
        reports = {lang: _source(root, lang, pin) for lang, pin in index["sources"].items()}
        sources = {lang: pin["samples"] for lang, pin in index["sources"].items()}
        original = {lang: index["sources"][lang]["separate_original_runtime_samples"] for lang in sorted(_LOWERED)}
        apps = {lang: _application(root, lang, pin) for lang, pin in index["application_cases"].items()}
        _require(sum(sources.values()) == _count(index["samples_per_run"])
                 and sum(apps.values()) == _count(index["app_samples"]), "sample totals")
        return {"target": MAC_TARGET, "scope": index["scope"], "sources": sources, "original_runtime": original,
                "applications": apps, "bindings": _bindings(root, index["bindings"], reports["c"]),
                "swift_consumer_calls": index["bindings"]["swift_consumer_calls"],
                "package": _package(root, index["disk_image"], reports["c"]),
                "regressions": {name: _regression(root, index[name]) for name in _LOGS}}
    except (KeyError, AttributeError, IndexError, OSError, TypeError, RecursionError) as exc:
        raise ValueError(f"Invalid or missing Mac sample evidence: {exc}") from exc
