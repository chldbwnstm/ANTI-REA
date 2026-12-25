"""Apple Silicon target checks and opt-in owned arithmetic integrations."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from antirea import native_build, native_macos, native_validate
from antirea.projects import ProjectService


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples/multilang/native"
SWIFT = ROOT / "samples/multilang/swift"
MAC_ARM = sys.platform == "darwin" and os.uname().machine == "arm64"
SCALAR = "define i64 @wide(i32 %a) {\n  %x = zext i32 %a to i64\n  ret i64 %x\n}\n"


class MacNativeTests(unittest.TestCase):
    def test_runtime_report_binds_the_exact_generated_library(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            library = root / native_macos._STATIC
            library.parent.mkdir(parents=True)
            library.write_bytes(b"owned fixture")
            report = {"status": "passed", "target": native_build.MAC_TARGET, "seed_leakage_hits": 0,
                      "blob_count": 1, "dispatcher_symbols": ["antirea_dispatch_0"],
                      "staticlib_path": str(library), "staticlib_sha256": native_build._hash(library)}
            path = root / "rust-multilang-report.json"
            path.write_text(json.dumps(report))
            abi = native_macos._interface(SCALAR, ["wide"])
            self.assertEqual(native_macos._coverage(root, abi, ["wide"])["selected_functions"], ["wide"])
            for change in ({"seed_leakage_hits": 1}, {"blob_count": True},
                           {"dispatcher_symbols": []}, {"staticlib_sha256": "0" * 64}):
                path.write_text(json.dumps({**report, **change}))
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "runtime report"):
                    native_macos._coverage(root, abi, ["wide"])

    def test_private_files_keep_single_link_policy_with_apple_launchers(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / "clang"
            path.write_text("tool")
            os.link(path, path.with_name("clang++"))
            sha = native_build._hash(path)
            pins = {str(path): sha}
            self.assertFalse(native_validate._boundary_inputs_unchanged(pins))
            tool = {"path": str(path), "hardlink_count": 2, "sha256": sha}
            native_validate._watch_macos_compilers(pins, {"toolchain": {"tools": {"clang": tool}}})
            self.assertTrue(native_validate._boundary_inputs_unchanged(pins))
            path.with_name("clang++").unlink()
            self.assertFalse(native_validate._boundary_inputs_unchanged(pins))
            os.link(path, path.with_name("clang++"))
            path.write_text("changed")
            self.assertFalse(native_validate._boundary_inputs_unchanged(pins))

    def test_mac_compile_database_rejects_before_windows_tool_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            path = root / "project.json"
            path.write_text(json.dumps({"schema_version": 1, "name": "owned", "language": "c",
                                        "compile_commands": {}, "functions": ["wide"],
                                        "target": native_build.MAC_TARGET}))
            with patch.object(native_build, "_toolchain") as select:
                with self.assertRaisesRegex(ValueError, "macOS compile_commands is unsupported"):
                    native_build.inspect_project(path, workspace_root=root)
                select.assert_not_called()

    def test_mac_swift_is_single_export_and_rejects_non_leaf_code(self):
        inspection = native_build.inspect_project(SWIFT / "project-macos.json")
        self.assertEqual(inspection["backend"], "macos_native")
        self.assertEqual(inspection["functions"], ["swift_invoice"])
        paired = SCALAR + SCALAR.replace("define i64 @wide", 'define swiftcc i64 @"$s4wide"')
        abi = native_macos._interface(native_macos._swift_leaf(paired, "wide"), ["wide"])
        self.assertEqual(abi["wide"]["return_bits"], 64)
        for ir in (SCALAR + "@value = global i32 2\n", SCALAR + 'module asm "nop"\n',
                   SCALAR.replace("zext i32 %a to i64", "call i64 @helper(i32 %a)"),
                   SCALAR.replace("zext i32 %a to i64", "load i64, ptr %p"),
                   SCALAR + SCALAR.replace("wide", "extra")):
            with self.subTest(ir=ir), self.assertRaises(ValueError):
                native_macos._swift_leaf(ir, "wide")

    def test_mac_generated_stage_requires_nested_report(self):
        for backend in ("dotnet_il_native", "jvm_bytecode_native", "go_typed_native"):
            report = {"backend": backend, "project": {"target": native_build.MAC_TARGET}}
            with self.subTest(backend=backend), self.assertRaisesRegex(ValueError, "native report"):
                native_validate._verify_boundary_transit(report, {}, ROOT, ROOT, None, {})

    def test_generated_stage_is_private_and_bound_to_the_owner(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "owned"
            source.mkdir()
            owner = source / "project.json"
            owner.write_text("{}")
            (source / "Leaf.java").write_text("class Leaf {}")
            inspection = {"language": "java", "target": native_build.MAC_TARGET, "name": "leaf",
                          "project_path": str(owner), "functions": ["wide"],
                          "input_hashes": native_build._snapshot([source], [owner])}
            service = ProjectService(root)
            output = service._new_job()[1] / "build"
            generated = output / "frontend/generated"
            generated.mkdir(parents=True)
            native_build.write_generated_project(generated, inspection, {})
            (generated / "core.c").write_text("int wide(int i) { return i; }")
            reviewed = native_macos.inspect_generated(inspection, output, root)
            with self.assertRaisesRegex(ValueError, "service output"):
                service.plan(generated / "project.json")
            with self.assertRaisesRegex(ValueError, "manifest differs"):
                native_macos.inspect_generated({**inspection, "functions": ["changed"]}, output, root)
            native = output / "native"
            native.mkdir()
            signature = native / "module.before.ll"
            signature.write_text(SCALAR)
            digest = native_build._hash(signature)
            nested = native / "report.json"
            nested.write_text(json.dumps({"backend": "macos_native", "project": reviewed,
                                         "status": "artifact_created_unvalidated", "artifacts": {}, "coverage": {},
                                         "artifact_hashes": {"module.before.ll": digest}}))
            report = {"backend": "jvm_bytecode_native", "project": inspection, "artifacts": {},
                      "signature_ir": {"sha256": digest}, "native_report": str(nested),
                      "native_report_sha256": native_build._hash(nested)}
            (generated / "core.c").write_text("int wide(int i) { return 0; }")
            self.assertNotEqual(native_macos.inspect_generated(inspection, output, root), reviewed)
            with self.assertRaisesRegex(ValueError, "generated project differs"):
                native_validate._verify_boundary_transit(report, {}, root, output, signature, {})
            (generated / "extra.c").write_text("")
            with self.assertRaisesRegex(ValueError, "Unexpected input"):
                native_macos.inspect_generated(inspection, output, root)
            (source / "Leaf.java").write_text("class Other {}")
            with self.assertRaisesRegex(ValueError, "owner"):
                native_macos.inspect_generated(inspection, output, root)

    def test_mac_default_is_target_specific_and_explicit_seed_is_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            service = ProjectService(Path(temp).resolve())
            project = service.root / "owned"
            project.mkdir()
            (project / "core.c").write_text("int f(int x) { return x; }")
            manifest = project / "project.json"
            with patch.object(service, "_toolchain", return_value={"status": "present"}):
                for target, default in ((native_build.MAC_TARGET, native_build.MAC_DEFAULT_SEED),
                                        (native_build.TARGET, 1729)):
                    manifest.write_text(json.dumps({"schema_version": 1, "name": "owned", "language": "c",
                        "sources": ["core.c"], "functions": ["f"], "target": target}))
                    self.assertEqual(service.plan(manifest)["seed"], default)
                    self.assertEqual(service.plan(manifest, seed=1729)["seed"], 1729)

    def test_target_is_explicit_and_host_bound(self):
        for language in ("c", "cpp", "rust"):
            project = native_build.inspect_project(SAMPLES / language / "project-macos.json")
            self.assertEqual(project["backend"], "macos_native")
            self.assertEqual(project["target"], native_build.MAC_TARGET)
            self.assertEqual(project["route_status"], "available" if MAC_ARM else "unsupported")
            self.assertEqual(native_build.inspect_project(SAMPLES / language / "project.json")["target"],
                             native_build.TARGET)

    def test_scope_expansion_and_extra_sources_block_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for name in ("a.c", "b.c"):
                (root / name).write_text("void f(void) {}")
            (root / "scope.json").write_text("{}")
            source = root / "project.json"
            for option in ({"sources": ["a.c", "b.c"]}, {"scope_policy": "scope.json"}):
                source.write_text(json.dumps({"schema_version": 1, "name": "core", "language": "c",
                    "sources": ["a.c"], "functions": ["f"], "target": native_build.MAC_TARGET, **option}))
                with patch.object(native_build, "run_logged") as run:
                    with self.assertRaisesRegex(ValueError, "one_explicit_translation_unit"):
                        native_build.build_project(source, root / ".runs/build", workspace_root=root)
                    run.assert_not_called()

    def test_dispatch_order_follows_definitions_not_manifest(self):
        abi = native_macos._interface(SCALAR + "define i32 @second() {\n  ret i32 5\n}\n", ["second", "wide"])
        self.assertEqual(list(abi), ["wide", "second"])
        self.assertEqual(abi["wide"]["parameter_bits"], [32])
        text = native_macos._wrapper(abi)
        self.assertIn("uint64_t wide(uint32_t p0)", text)
        self.assertIn("uint32_t second(void)", text)
        self.assertIn("return antirea_dispatch_1(0, 0, args, 0,", text)

    def test_reject_mismatched_selection_unusual_abi_data_or_assembly(self):
        for ir in (SCALAR.replace("@wide", "@other"), SCALAR.replace("i32 %a", "ptr %a"),
                   SCALAR.replace("define i64", "define fastcc i64"), SCALAR + SCALAR,
                   SCALAR + 'module asm "nop"\n', SCALAR + '  call void asm sideeffect "nop", ""()\n',
                   SCALAR + "@value = global i32 2\n", SCALAR + "define i32 @extra() {\n  ret i32 5\n}\n"):
            with self.subTest(ir=ir), self.assertRaises(ValueError):
                native_macos._interface(ir, ["wide"])


@unittest.skipUnless(MAC_ARM and os.environ.get("ANTIREA_RUN_SOURCE_E2E") == "1",
                     "explicit owned-source compiler/execution opt-in on Apple Silicon required")
class MacNativeIntegration(unittest.TestCase):
    def test_swift_direct_reference_checks_compiler_signature(self):
        service = ProjectService(ROOT)
        plan = service.plan(SWIFT / "project-macos.json")
        self.assertEqual(plan["status"], "planned", plan["blockers"])
        build = service.build(plan["plan_id"], plan["fingerprint"])
        self.assertEqual(build["status"], "artifact_created_unvalidated", build.get("error"))
        contract = SWIFT / "contract-macos.json"
        result = service.validate(plan["plan_id"], contract)
        self.assertEqual(result["status"], "functional_samples_passed", result.get("error"))
        self.assertTrue(result["functions"]["swift_invoice"]["original_reference_match"])
        with tempfile.TemporaryDirectory(dir=ROOT / ".runs") as temporary:
            changed = Path(temporary) / "contract.json"
            data = json.loads(contract.read_text())
            data["functions"][0]["return_type"] = "i64"
            changed.write_text(json.dumps(data))
            with patch.object(native_validate, "run_logged") as run:
                with self.assertRaisesRegex(ValueError, "Swift validation contract"):
                    service.validate(plan["plan_id"], changed)
                run.assert_not_called()

    def test_cpp_and_rust_three_arm_dylibs(self):
        service = ProjectService(ROOT)
        for language in ("cpp", "rust"):
            with self.subTest(language=language):
                plan = service.plan(SAMPLES / language / "project-macos.json")
                self.assertEqual(plan["status"], "planned", plan["blockers"])
                build = service.build(plan["plan_id"], plan["fingerprint"])
                self.assertEqual(build["status"], "artifact_created_unvalidated", build.get("error"))
                result = service.validate(plan["plan_id"], SAMPLES / "contract.json", random_cases=256)
                self.assertEqual(result["status"], "functional_samples_passed", result.get("error"))
                self.assertEqual(result["required_arms"], ["original_reference", "baseline", "protected"])
                self.assertTrue(result["functions"]["native_transform"]["original_reference_match"])
                for field, value in (("returncode", 1), ("argv", []), ("cleanup", {})):
                    forged = copy.deepcopy(build)
                    forged["commands"][0][field] = value
                    with self.assertRaisesRegex(ValueError, "fixed recipe"):
                        native_macos.verify_reference(forged, ROOT, Path(plan["output_dir"]),
                                                      {"native_transform"}, build["artifacts"], {})
