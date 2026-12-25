"""Package a trusted, prelinked arm64 executable for macOS.

Only system dependencies and an optional @rpath/libprotected.dylib are supported.
The inputs are never modified or launched. Default signing is ad hoc for local use.
Developer ID signing is opt-in and does not submit software for notarization.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys

from .protectors import _absolute, _hash, _no_links, _read, _write


def _inspect(path: Path, kind: str) -> list[str]:
    if subprocess.check_output(["/usr/bin/lipo", "-archs", path], text=True, timeout=30).split() != ["arm64"]:
        raise ValueError("Expected a single arm64 slice")

    def otool(flag):
        return subprocess.check_output(
            ["/usr/bin/otool", "-arch", "arm64", flag, path], text=True, timeout=30
        ).splitlines()[1:]

    if not any(line.startswith("MH_MAGIC_64") and "ARM64" in line.split()
               and kind in line.split() for line in otool("-hv")):
        raise ValueError(f"Expected arm64 Mach-O {kind} in {path.name}")
    return [line.strip().split(" (compatibility version")[0] for line in otool("-L")]


def _sign(path, developer_id, *, runtime=False, image_id=None):
    sign = ["/usr/bin/codesign", "--force", "--sign", developer_id or "-"]
    verify = ["/usr/bin/codesign", "--verify", "--strict"]
    if developer_id:
        sign.append("--timestamp")
        # Apple TN3127. Require the selected Developer ID Application certificate on every layer.
        verify.append("-R=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
                      "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "
                      f'and certificate leaf = H"{developer_id}"')
    if runtime:
        sign.extend(["--options", "runtime"])
    if image_id:
        sign.extend(["--identifier", image_id])
    if path.suffix == ".app":
        verify.append("--deep")
    subprocess.run([*sign, path], check=True, timeout=120)
    subprocess.run([*verify, path], check=True, timeout=30)
    details = subprocess.check_output(["/usr/bin/codesign", "--display", "--verbose=4", path],
                                      stderr=subprocess.STDOUT, text=True, timeout=30).splitlines()
    if developer_id:
        if not any(line.startswith("Timestamp=") for line in details):
            raise ValueError("Missing secure timestamp")
    elif "Signature=adhoc" not in details:
        raise ValueError("Expected ad hoc signing")
    if runtime != any(line.startswith("CodeDirectory ") and "runtime" in line for line in details):
        raise ValueError("Hardened Runtime flag does not match the signing policy")
    if runtime and subprocess.check_output(["/usr/bin/codesign", "--display", "--entitlements", "-", path],
                                           stderr=subprocess.DEVNULL, timeout=30):
        raise ValueError("Unexpected entitlements in the signed code")


def package_app(binary: Path, output: Path, *, name: str, identifier: str,
                library: Path | None = None, version: str = "1.0.0", developer_id: str | None = None) -> dict:
    """Create a fresh folder containing a signed .app, signed .dmg and receipt."""
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise RuntimeError("Local packaging requires Apple Silicon macOS")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,62}", name):
        raise ValueError("Invalid app name")
    if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", identifier):
        raise ValueError("Invalid bundle identifier")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a three-part numeric version")
    if developer_id is not None:
        if not re.fullmatch(r"[0-9A-Fa-f]{40}", developer_id):
            raise ValueError("Expected a Developer ID Application certificate fingerprint (40 hex digits)")
        developer_id = developer_id.upper()
    output = _absolute(output.absolute())
    _no_links(output)
    executable_data = _read(_absolute(binary.absolute()))
    library_data = _read(_absolute(library.absolute())) if library is not None else None
    output.mkdir(mode=0o700)
    volume = output / "volume"
    app = volume / f"{name}.app"
    contents = app / "Contents"
    executable = contents / "MacOS" / name
    executable.parent.mkdir(parents=True)
    _write(executable, executable_data)
    executable.chmod(0o755)
    dependencies = _inspect(executable, "EXECUTE")
    core = "@rpath/libprotected.dylib"
    if (core in dependencies) != (library_data is not None):
        raise ValueError("The executable and supplied libprotected.dylib must agree")
    # An ad hoc dylib has no Team ID. Retain local dynamic testing without granting exceptions.
    runtime = library_data is None or developer_id is not None
    if library_data is not None:
        dylib = contents / "Frameworks" / "libprotected.dylib"
        dylib.parent.mkdir()
        _write(dylib, library_data)
        linked = _inspect(dylib, "DYLIB")
        if not linked or linked[0] != core:
            raise ValueError("Expected @rpath/libprotected.dylib install name")
        dependencies.extend(linked[1:])
    load_commands = subprocess.check_output(
        ["/usr/bin/otool", "-arch", "arm64", "-l", executable], text=True, timeout=30)
    paths = re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset ", load_commands)
    if paths != (["@executable_path/../Frameworks"] if library_data else []):
        raise ValueError("Unexpected runpath for the selected library layout")
    for dep in dependencies:
        if dep != core and (".." in Path(dep).parts or not dep.startswith(("/usr/lib/", "/System/Library/"))):
            raise ValueError(f"Unbundled dependency: {dep}")
    info = {"CFBundleName": name, "CFBundleExecutable": name, "CFBundleIdentifier": identifier,
            "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version,
            "CFBundleVersion": version, "NSHighResolutionCapable": True}
    _write(contents / "Info.plist", plistlib.dumps(info))
    if library_data is not None:
        _sign(dylib, developer_id, runtime=runtime)
    _sign(app, developer_id, runtime=runtime)
    image = output / f"{name}.dmg"
    subprocess.run(["/usr/bin/hdiutil", "create", "-quiet", "-format", "UDZO", "-fs", "HFS+",
                    "-volname", name, "-srcfolder", volume, image], check=True, timeout=180)
    _sign(image, developer_id, image_id=identifier + ".dmg")
    subprocess.run(["/usr/bin/hdiutil", "verify", "-quiet", image], check=True, timeout=120)
    result = {"schema_version": 1, "status": "packaged", "app": str(app), "dmg": str(image),
              "signing": "developer_id" if developer_id else "ad_hoc", "developer_id": developer_id,
              "hardened_runtime": runtime, "dmg_signed": True, "notarized": False,
              "dmg_sha256": _hash(_read(image)), "library_sha256": _hash(_read(dylib)) if library_data else None,
              "input_sha256": _hash(executable_data), "executable_sha256": _hash(_read(executable)),
              "input_library_sha256": _hash(library_data) if library_data else None}
    _write(output / "package.json", result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--name", required=True)
    parser.add_argument("--identifier", required=True)
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--developer-id", help="Developer ID Application certificate fingerprint (40 hex digits)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    print(json.dumps(package_app(**vars(args)), indent=2))


if __name__ == "__main__":
    main()
