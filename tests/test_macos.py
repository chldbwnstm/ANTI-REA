"""Local packaging tests using only the repository arithmetic sample."""
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from antirea.macos import _sign, package_app
from antirea.protectors import ProtectorError
from scripts import build_macos_sample as sample_builder
from scripts import check_macos_tart as tart

ROOT = Path(__file__).resolve().parents[1]


class SigningPolicyTests(unittest.TestCase):
    def test_developer_id_requires_pinned_certificate_runtime_and_timestamp(self):
        identity = "A" * 40
        flags = "CodeDirectory v=20500 flags=0x10000(runtime)\n"
        with patch.object(subprocess, "run") as run, patch.object(subprocess, "check_output") as show:
            show.side_effect = [flags + "Timestamp=Example\n", b""]
            _sign(Path("Sample.app"), identity, runtime=True)
            sign, verify = (call.args[0] for call in run.call_args_list)
            self.assertIn(identity, sign)
            self.assertIn("--timestamp", sign)
            self.assertNotIn("--deep", sign)
            self.assertIn("--deep", verify)
            self.assertTrue(any(identity in arg and "anchor apple generic" in arg for arg in verify))
            show.side_effect = [flags, "Timestamp=Example\n", flags + "Timestamp=Example\n", b"unexpected"]
            for error in ("timestamp", "Runtime", "entitlements"):
                with self.assertRaisesRegex(ValueError, error):
                    _sign(Path("Sample.app"), identity, runtime=True)

    def test_signing_failure_never_retries_ad_hoc(self):
        with patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(1, "codesign")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                _sign(Path("Sample.dmg"), "A" * 40, image_id="local.antirea.sample.dmg")
            run.assert_called_once()

    def test_static_inputs_are_bound_to_validated_build(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td).resolve()
            archive = directory / sample_builder._STATIC
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"archive")
            obj = directory / "protected.o"
            obj.write_bytes(b"wrapper")
            report = directory / "rust-multilang-report.json"
            report.write_text(json.dumps({"staticlib_path": str(archive),
                                          "staticlib_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}))
            pins = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (obj, report)}
            self.assertEqual(len(sample_builder._static_inputs(directory, pins)), 2)
            for path in (archive, obj, report):
                data = path.read_bytes()
                path.write_bytes(data + b" ")
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "changed"):
                    sample_builder._static_inputs(directory, pins)
                path.write_bytes(data)


class TartSampleGuard(unittest.TestCase):
    def test_isolation_failure_never_transfers_image_and_deletes_only_clone(self):
        with tempfile.TemporaryDirectory() as td, patch.object(subprocess, "run") as run, \
                patch.object(subprocess, "Popen") as popen, patch.object(tart.threading, "Thread"):
            work = Path(td).resolve()
            (work / "package").mkdir()
            image = work / "package/Sample.dmg"
            image.write_bytes(b"sample")
            sample = work / "sample.json"
            sample.write_text(json.dumps({"status": "packaged", "host": {"matched": 25, "invalid_rejected": 5},
                                          "dmg_sha256": hashlib.sha256(image.read_bytes()).hexdigest()}))
            ok = subprocess.CompletedProcess([], 0, stdout=b"")
            arm = subprocess.CompletedProcess([], 0, stdout=b"arm64\n")
            run.side_effect = [ok, ok, arm, subprocess.CalledProcessError(31, "route"), ok, ok]
            popen.return_value.poll.side_effect = [None, None, 0]
            with self.assertRaises(subprocess.CalledProcessError):
                tart.verify("tart", sample)
            commands = [c.args[0] for c in run.call_args_list]
            self.assertEqual([c[1] for c in commands], ["clone", "set", "exec", "exec", "stop", "delete"])
            self.assertTrue(commands[0][-1].startswith("antirea-test-"))
            self.assertEqual(commands[-1][-1], commands[0][-1])
            self.assertTrue(all(c.kwargs["input"] is None for c in run.call_args_list))
            image.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "host-verified"):
                tart.verify("tart", sample)
            self.assertEqual(run.call_count, len(commands))


@unittest.skipUnless(sys.platform == "darwin" and platform.machine() == "arm64", "Apple Silicon only")
class MacPackaging(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.work = Path(d.name).resolve()
        self.exe = self.work / "local"
        self.lib = self.work / "libprotected.dylib"

    def package(self, **options):
        return package_app(self.exe, self.work / "package", identifier="local.antirea.sample",
                           **{"name": "Sample", **options})

    def test_refuses_invalid_name_and_linked_inputs_and_existing_output(self):
        real = self.work / "original"
        real.write_bytes(b"untouched")
        self.exe.symlink_to(real)
        with self.assertRaisesRegex(ValueError, "Developer ID"):
            self.package(developer_id="-")
        with self.assertRaisesRegex(ValueError, "name"):
            self.package(name="../Sample")
        with self.assertRaises(ProtectorError):
            self.package()
        self.exe.unlink()
        self.exe.write_bytes(real.read_bytes())
        (self.work / "package").mkdir()
        with self.assertRaises(FileExistsError):
            self.package()
        self.assertEqual(real.read_bytes(), b"untouched")

    def compile(self, rpath):
        subprocess.run(["/usr/bin/clang", "-dynamiclib", ROOT / "samples/multilang/native/c/core.c",
                        "-Wl,-install_name,@rpath/libprotected.dylib", "-o", self.lib], check=True)
        subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-framework", "AppKit",
                        ROOT / "samples/multilang/macos/Sample.m", self.lib, "-o", self.exe,
                        "-Wl,-rpath," + rpath], check=True)

    def test_unbundled_runpath_is_rejected(self):
        self.compile("/tmp")
        with self.assertRaisesRegex(ValueError, "runpath"):
            self.package(library=self.lib)

    def test_signed_bundle_and_image_leave_inputs_unchanged(self):
        self.compile("@executable_path/../Frameworks")
        result = self.package(library=self.lib)
        self.assertEqual(result["signing"], "ad_hoc")
        self.assertFalse(result["notarized"])
        self.assertFalse(result["hardened_runtime"])
        self.assertTrue(result["dmg_signed"])
        for path, key in ((self.exe, "input_sha256"), (self.lib, "input_library_sha256"),
                          (Path(result["dmg"]), "dmg_sha256")):
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), result[key])
        self.assertEqual(json.loads((self.work / "package/package.json").read_text()), result)
        contents = Path(result["app"]) / "Contents"
        self.assertEqual(hashlib.sha256((contents / "Frameworks/libprotected.dylib").read_bytes()).hexdigest(),
                         result["library_sha256"])
        self.assertEqual(plistlib.loads((contents / "Info.plist").read_bytes())["CFBundleExecutable"], "Sample")
        self.assertEqual(subprocess.check_output([contents / "MacOS/Sample", "123", "456"],
                                                 timeout=10).strip(), b"16315265233017066046")

    def test_static_app_runtime_and_mounted_image(self):
        subprocess.run(["/usr/bin/clang", "-fobjc-arc", "-framework", "AppKit",
                        ROOT / "samples/multilang/macos/Sample.m", ROOT / "samples/multilang/native/c/core.c",
                        "-o", self.exe], check=True)
        result = self.package()
        self.assertTrue(result["hardened_runtime"])
        self.assertIsNone(result["library_sha256"])
        self.assertFalse((Path(result["app"]) / "Contents/Frameworks").exists())
        image = Path(result["dmg"])
        self.assertEqual(sample_builder.check_image(image, result), {"matched": 25, "invalid_rejected": 5})
        with self.assertRaisesRegex(ValueError, "Mounted executable"):
            sample_builder.check_image(image, dict(result, executable_sha256="a" * 64))
