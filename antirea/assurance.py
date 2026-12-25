"""Offline, release-scoped evidence ledger. Never loads an artifact as code."""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import tempfile

from pydantic import BaseModel, ConfigDict, Field

from .assurance_html import render
from .assurance_policy import aggregate, evaluate
from .assurance_samples import collect_samples
from .native_build import MAC_TARGET, TARGET
from .protectors import MAX_FILE, SHA, _absolute, _encoded, _hash, _json, _no_links, _read

TARGETS = {"macos": MAC_TARGET, "windows": TARGET}
JSON_LIMIT = 1 << 20


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Pin(Record):
    path: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class Platform(Record):
    target: str
    artifact: Pin
    qa: Pin | None = None


class Manifest(Record):
    schema_version: int = Field(ge=1, le=1)
    release_id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
    scope: str = Field(min_length=1, max_length=300)
    platforms: dict[str, Platform]
    policy: dict | None = None
    sample_index: Pin | None = None


class FunctionalReceipt(Record):
    schema_version: int = Field(ge=1, le=1)
    release_id: str
    target: str
    artifact_sha256: str
    suite: str = Field(min_length=1, max_length=120)
    total: int = Field(gt=0, le=10**9)
    passed: int = Field(ge=0)


def _file(root, name, limit=JSON_LIMIT):
    if (not name or "\\" in name or ":" in name or any(not s or s.endswith((" ", ".")) for s in name.split("/"))
            or Path(name).is_absolute() or Path(name).drive):
        raise ValueError("Expected a workspace-relative slash path")
    return _read(_absolute(root / name), limit)


def _pin(root, path, limit=JSON_LIMIT):
    if path is None:
        return None
    name = Path(path).as_posix()
    return Pin(path=name, sha256=_hash(_file(root, name, limit)))


def _evidence(root, pin, limit=JSON_LIMIT):
    data = _file(root, pin.path, limit)
    if _hash(data) != pin.sha256:
        raise ValueError("Evidence SHA-256 mismatch: " + pin.path)
    return data


def _platform(root, manifest, name):
    entry = manifest.platforms.get(name)
    row = {"target": TARGETS[name], "functional": "not_evaluated", "artifact_sha256": None}
    if entry is None:
        return row
    if entry.target != row["target"]:
        raise ValueError("Platform target mismatch")
    row.update(artifact_sha256=entry.artifact.sha256, size_bytes=len(_evidence(root, entry.artifact, MAX_FILE)))
    if entry.qa:
        qa = FunctionalReceipt.model_validate(_json(_evidence(root, entry.qa)))
        if (qa.release_id != manifest.release_id or qa.target != entry.target
                or qa.artifact_sha256 != entry.artifact.sha256 or qa.passed > qa.total or not qa.suite.strip()):
            raise ValueError("Functional receipt does not match the release, target, or file")
        row.update(qa=qa.model_dump(), functional="passed" if qa.passed == qa.total else "failed")
    return row


def _authenticate(raw, signature, trusted_key):
    """The trust anchor is always supplied outside the evidence directory."""
    if not isinstance(trusted_key, str) or not SHA.fullmatch(trusted_key) or len(signature) != 64:
        raise ValueError("Require an externally trusted Ed25519 public key (lowercase hex) and raw signature")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError("Install the assurance extra to verify signed reviews") from exc
    key = bytes.fromhex(trusted_key)
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, raw)
    except InvalidSignature as exc:
        raise ValueError("Independent review signature invalid") from exc
    return {"key_sha256": _hash(key), "review_sha256": _hash(raw), "signature_sha256": _hash(signature)}


def assess(root, manifest_bytes, *, as_of, review_bytes=None, signature=None, trusted_key=None):
    if len(manifest_bytes) > JSON_LIMIT:
        raise ValueError("Manifest exceeds 1 MiB")
    manifest = Manifest.model_validate(_json(manifest_bytes))
    targets = set(manifest.platforms)
    if not manifest.scope.strip() or not targets or not targets <= TARGETS.keys():
        raise ValueError("Require a specific scope and at least one known platform")
    platforms = {k: _platform(root, manifest, k) for k in TARGETS}
    if len({p.artifact.sha256 for p in manifest.platforms.values()}) != len(targets):
        raise ValueError("The Mac and Windows releases must be distinct artifacts")
    samples = None
    if manifest.sample_index:
        samples = collect_samples(root, _json(_evidence(root, manifest.sample_index)))
        if platforms["macos"]["artifact_sha256"] != samples["package"]["sha256"]:
            raise ValueError("Mac sample package differs from this release")

    review = authentication = None
    digest = _hash(manifest_bytes)
    if any(v is not None for v in (review_bytes, signature, trusted_key)):
        if not review_bytes or not signature or not trusted_key or not manifest.policy:
            raise ValueError("Require a policy, signed review, signature and trusted key together")
        authentication = _authenticate(review_bytes, signature, trusted_key)
        review = _json(review_bytes)
        if not isinstance(review, dict) or review.get("manifest_sha256") != digest:
            raise ValueError("Signed review does not cover this exact manifest")
    if manifest.policy is None:
        results = {k: "not_evaluated" for k in (*TARGETS, "equivalence", "noninferiority")}
        results.update(criteria={}, blockers=["no_policy"])
    else:
        results = evaluate(manifest.policy, review, as_of=as_of, targets=targets)
    if review is None:
        results["blockers"].append("no_review")
    elif any("not_evaluated" in row.values() for row in results["criteria"].values()):
        results["blockers"].append("incomplete_review")
    for name, row in platforms.items():
        row["absolute"] = results[name]
        if not row["artifact_sha256"]:
            results["blockers"].append(name + "_missing")
        elif row["functional"] != "passed":
            results["blockers"].append(name + "_qa_" + row["functional"])
    gates = {"functional": aggregate(p["functional"] for p in platforms.values())}
    for claim in ("noninferiority", "equivalence"):
        gates[claim] = aggregate([gates["functional"], results["macos"], results["windows"], results[claim]])
    return {"schema_version": 1, "assessed_on": as_of.isoformat(), "release_id": manifest.release_id,
            "scope": manifest.scope, "manifest_sha256": digest, "platforms": platforms, "samples": samples,
            "policy": manifest.policy, "review": review, "authentication": authentication,
            "assessment": results, "gates": gates}


def _bundle(root, manifest_bytes, *, as_of, review_bytes=None, signature=None, trusted_key=None):
    report = assess(root, manifest_bytes, as_of=as_of, review_bytes=review_bytes,
                    signature=signature, trusted_key=trusted_key)
    encoded = _encoded(report)
    files = {"manifest.json": manifest_bytes, "report.json": encoded,
             "report.html": render(report).encode("utf-8")}
    if review_bytes is not None:
        files.update({"review.json": review_bytes, "review.sig": signature})
    # A digest identifies the exact snapshot, including its presentation.
    identity = _hash(_encoded({k: _hash(v) for k, v in files.items()}))
    folder = root / ".runs/assurance" / ("r-" + report["release_id"]) / (as_of.isoformat() + "-" + identity[:24])
    return folder, files, report


def _check(folder, files):
    _no_links(folder)
    if {f.name for f in folder.iterdir()} != set(files):
        raise ValueError("Unexpected snapshot contents")
    for name, data in files.items():
        if _read(folder / name, 10 << 20) != data:
            raise ValueError("Snapshot changed: " + name)


def publish(root, manifest_bytes, **options):
    folder, files, report = _bundle(root, manifest_bytes, **options)
    _no_links(folder)
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not folder.exists():
        with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
            for name, data in files.items():
                with (Path(tmp) / name).open("xb") as stream:
                    stream.write(data)
            Path(tmp).rename(folder)
    _check(folder, files)
    return folder, report


def verify(root, folder, *, today, trusted_key=None):
    folder = _absolute(folder)
    if folder.parent.parent != root / ".runs/assurance":
        raise ValueError("Expected an assurance snapshot directory")
    _no_links(folder)
    dated = date.fromisoformat(folder.name[:10])
    if dated > today:
        raise ValueError("Future snapshot date")
    signed = (folder / "review.json").exists()
    expected, files, report = _bundle(
        root, _read(folder / "manifest.json", JSON_LIMIT), as_of=dated, trusted_key=trusted_key,
        review_bytes=_read(folder / "review.json", JSON_LIMIT) if signed else None,
        signature=_read(folder / "review.sig", 64) if signed else None)
    if expected != folder:
        raise ValueError("Snapshot identity changed")
    _check(folder, files)
    if signed and dated <= date.fromisoformat(report["review"]["valid_until"]) < today:
        raise ValueError("Review expired. Create a new report before relying on it")
    return folder, report


def _prepare(root, args):
    entries = {}
    for key, target in TARGETS.items():
        artifact = _pin(root, getattr(args, key), MAX_FILE)
        qa = _pin(root, getattr(args, key + "_qa"))
        if artifact:
            entries[key] = Platform(target=target, artifact=artifact, qa=qa)
        elif qa:
            raise ValueError("Cannot bind a QA receipt without its artifact")
    policy = _json(_file(root, Path(args.policy).as_posix())) if args.policy else None
    if args.policy and not isinstance(policy, dict):
        raise ValueError("Policy must be an object")
    manifest = Manifest(schema_version=1, release_id=args.release, scope=args.scope, platforms=entries,
                        policy=policy, sample_index=_pin(root, args.sample_index))
    return _encoded(manifest.model_dump())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("snapshot", help="Pin release inputs and produce a local report")
    create.add_argument("--release", required=True)
    create.add_argument("--scope", required=True)
    for key in TARGETS:
        create.add_argument("--" + key)
        create.add_argument("--" + key + "-qa")
    create.add_argument("--sample-index")
    create.add_argument("--policy")
    attach = commands.add_parser("review", help="Check a signed assessment against an existing manifest")
    attach.add_argument("manifest", type=Path)
    attach.add_argument("--review", type=Path, required=True)
    attach.add_argument("--signature", type=Path, required=True)
    attach.add_argument("--trusted-key", required=True, help="Trusted Ed25519 public key, 64 lowercase hex digits")
    check = commands.add_parser("verify", help="Replay pinned evidence and compare the entire saved snapshot")
    check.add_argument("directory", type=Path)
    check.add_argument("--trusted-key")
    for command in (create, attach, check):
        command.add_argument("--require", choices=("functional", "noninferiority", "equivalence"))
    args = parser.parse_args(argv)
    root = Path.cwd()
    today = datetime.now(timezone.utc).date()
    try:
        if args.command == "verify":
            folder, report = verify(root, args.directory.absolute(), today=today, trusted_key=args.trusted_key)
        elif args.command == "review":
            folder, report = publish(root, _file(root, args.manifest.as_posix()), as_of=today,
                                     review_bytes=_file(root, args.review.as_posix()),
                                     signature=_file(root, args.signature.as_posix(), 64),
                                     trusted_key=args.trusted_key)
        else:
            folder, report = publish(root, _prepare(root, args), as_of=today)
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"status": "invalid", "error": str(exc)[:500]}, ensure_ascii=False))
        return 1
    print(json.dumps({"status": "verified" if args.command == "verify" else "recorded",
                      "directory": folder.relative_to(root).as_posix(), "manifest_sha256": report["manifest_sha256"],
                      "gates": report["gates"], "blockers": report["assessment"]["blockers"]}, ensure_ascii=False))
    return 2 if args.require and report["gates"][args.require] != "passed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
