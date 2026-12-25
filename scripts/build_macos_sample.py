"""Build and test the repository's arithmetic AppKit demo. Run as a module from the checkout."""
import argparse
from itertools import product
import json
from pathlib import Path
import subprocess
import tempfile

from antirea.macos import package_app
from antirea.native_macos import _STATIC
from antirea.projects import ProjectService
from antirea.protectors import _hash, _json, _read, _write
from samples.multilang.native.check_fixture import expected


def check_image(image, package):
    if _hash(_read(image)) != package["dmg_sha256"]:
        raise ValueError("Sample image changed after packaging")
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", image], check=True, timeout=30)
    with tempfile.TemporaryDirectory() as temporary:
        # Resolve macOS's /var alias before attaching, never follow links inside the image.
        mount = Path(temporary).resolve(strict=True)
        subprocess.run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-quiet", "-mountpoint", mount, image], check=True, timeout=90)
        try:
            app = mount / "Sample.app"
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", app], check=True, timeout=30)
            executable = app / "Contents/MacOS/Sample"
            if _hash(_read(executable)) != package["executable_sha256"]:
                raise ValueError("Mounted executable differs from the signed sample")
            frameworks = app / "Contents/Frameworks"
            if package["library_sha256"] is not None:
                if _hash(_read(frameworks / "libprotected.dylib")) != package["library_sha256"]:
                    raise ValueError("Mounted library differs from the signed sample")
            elif frameworks.exists():
                raise ValueError("Unexpected frameworks in static sample")
            edge = [0, 1, 0x7fffffff, 0x80000000, 0xffffffff]
            for x, y in product(edge, repeat=2):
                result = subprocess.check_output([executable, str(x), str(y)], timeout=10)
                if result != f"{expected(x, y)}\n".encode():
                    raise ValueError(f"Incorrect sample result for {x}, {y}")
            invalid = [("1",), ("", "0"), ("-1", "2"), ("3", "1.2"), ("4294967296", "0")]
            for args in invalid:
                result = subprocess.run([executable, *args], capture_output=True, timeout=10)
                if result.returncode != 64 or result.stdout:
                    raise ValueError(f"Expected usage error for {args}")
        finally:
            subprocess.run(["/usr/bin/hdiutil", "detach", "-quiet", mount], check=True, timeout=60)
    return {"matched": len(edge) ** 2, "invalid_rejected": len(invalid)}


def _static_inputs(directory, hashes):
    data = _read(directory / "rust-multilang-report.json", 1 << 20)
    if _hash(data) != hashes["rust-multilang-report.json"]:
        raise ValueError("Static runtime report changed after validation")
    runtime = _json(data)
    if runtime["staticlib_path"] != str(directory / _STATIC):
        raise ValueError("Unexpected static library path")
    expected = {"protected.o": hashes["protected.o"], _STATIC: runtime["staticlib_sha256"]}
    for name, digest in expected.items():
        if _hash(_read(directory / name)) != digest:
            raise ValueError("Static link input changed after validation: " + name)
    return expected


def build(language, *, link_mode="static", developer_id=None):
    root = Path(__file__).resolve().parents[1]
    samples = root / "samples/multilang"
    service = ProjectService(root)
    plan = service.plan(samples / "native" / language / "project-macos.json")
    if plan["status"] != "planned":
        raise RuntimeError(plan["blockers"])
    build = service.build(plan["plan_id"], plan["fingerprint"])
    if build["status"] != "artifact_created_unvalidated":
        raise RuntimeError(build.get("error", build["status"]))
    validation = service.validate(plan["plan_id"], samples / "native/contract.json")
    if validation["status"] != "functional_samples_passed":
        raise RuntimeError(validation.get("error", validation["status"]))
    if validation["build_report_sha256"] != build["build_report_sha256"]:
        raise ValueError("Validation does not cover this build")
    directory = Path(plan["output_dir"])
    work = directory.parent
    binary = work / "Sample"
    if link_mode == "static":
        library = None
        inputs = _static_inputs(directory, build["artifact_hashes"])
        link = [directory / name for name in inputs]
    elif link_mode == "dynamic":
        library = Path(build["artifacts"]["protected"]["path"])
        inputs = {library.name: build["artifacts"]["protected"]["sha256"]}
        link = [library, "-Wl,-rpath,@executable_path/../Frameworks"]
    else:
        raise ValueError("Unsupported link mode")
    subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-framework", "AppKit", samples / "macos/Sample.m",
                    *link, "-o", binary], check=True, timeout=120)
    if link_mode == "static":
        _static_inputs(directory, build["artifact_hashes"])
    pkg = package_app(binary, work / "package", name="Sample", identifier="local.antirea.sample",
                      library=library, developer_id=developer_id)
    if library and pkg["input_library_sha256"] != inputs[library.name]:
        raise ValueError("Packaged library differs from the validated build")
    receipt = {**pkg, "plan_id": plan["plan_id"], "validation_id": validation["validation_id"],
               "link_mode": link_mode, "link_inputs_sha256": inputs, "build_report_sha256": build["build_report_sha256"],
               "language": language, "function": validation["functions"]["native_transform"],
               "host": check_image(Path(pkg["dmg"]), pkg)}
    _write(work / "sample.json", receipt)
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp", "rust"), default="c")
    parser.add_argument("--link-mode", choices=("static", "dynamic"), default="static")
    parser.add_argument("--developer-id", help="Developer ID Application certificate fingerprint (40 hex digits)")
    print(json.dumps(build(**vars(parser.parse_args())), indent=2))
