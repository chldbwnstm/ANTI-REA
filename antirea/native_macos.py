"""Apple Silicon source builds for owned, self-contained integer C ABI cores.

The Rust CLI consumes a single module in definition order. No project hooks,
Cargo manifests, application startup or implicit application validation.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil

from . import native_abi, native_build as nb
from .process import posix_receipt_clean
from .projects import ProjectService
from .protectors import _json, _read


_ARMS = ("original_reference", "baseline", "protected")
_STATIC = "rust-multilang-runtime/target/" + nb.MAC_TARGET + "/release/libantirea_multilang_runtime.a"


def tool_paths():
    # The compiler CLI belongs to this engine checkout, never to the project input.
    paths = {"antirea_cli": str(Path(__file__).absolute().parents[1] / "rust/target/release/antirea-cli"),
             "engine_native_macos": str(Path(__file__).absolute()),
             "clang": "/usr/bin/clang", "clangxx": "/usr/bin/clang++", "ld": "/usr/bin/ld"}
    for name in ("cargo", "rustc"):
        binary = shutil.which(name)
        if binary and Path(binary).is_absolute():
            paths[name] = binary
    return paths


def inspect_generated(inspection, output, root):
    """Only accept an engine-generated, fixed-file C stage for an owned source plan."""
    service = ProjectService(root)
    owner = service._owned(inspection["project_path"])
    if (inspection.get("language") not in {"csharp", "java", "kotlin", "go"}
            or inspection.get("target") != nb.MAC_TARGET or inspection.get("blockers")
            or inspection["input_hashes"] != nb._snapshot([owner.parent], [owner])
            or not output.is_relative_to(service.root / ".runs") or output.is_relative_to(owner.parent)):
        raise nb.NativeBuildError("Invalid macOS generated C owner or output")
    generated = output / "frontend/generated"
    manifest = generated / "project.json"
    expected = {"schema_version": 1, "name": inspection["name"], "language": "c",
                "target": nb.MAC_TARGET, "sources": ["core.c"], "functions": inspection["functions"]}
    if _json(_read(manifest, 256 << 10)) != expected:
        raise nb.NativeBuildError("macOS generated C manifest differs from the selected frontend exports")
    project = nb.inspect_project(manifest, workspace_root=root)
    if (set(project["input_hashes"]) != {str(manifest), str(generated / "core.c")}
            or any(p.stat().st_nlink != 1 for p in (manifest, generated / "core.c"))):
        raise nb.NativeBuildError("Unexpected input in macOS generated C stage")
    return project


def _recipe(root, directory, project, tools, seed):
    source = Path(project["sources"][0])
    module = directory / "module.before.ll"
    target = "--target=" + nb.MAC_TARGET

    def link(arm, *inputs):
        name = f"lib{arm}.dylib"
        return [tools["clangxx"]["path"], target, "-dynamiclib", *map(str, inputs),
                "-Xlinker", "-exported_symbols_list", "-Xlinker", str(directory / "exports.txt"),
                "-install_name", "@rpath/" + name, "-o", str(directory / name)]

    if project["language"] == "swift":
        swiftc = tools["swiftc"]["path"]
        base = [swiftc, "-parse-as-library", "-module-name", "AntireaOwned", "-language-mode", "6", "-O"]
        signature = [*base, "-emit-ir", str(source), "-o", str(directory / "original.ll")]
        optimized = [*base, "-enable-library-evolution", "-emit-ir", "-emit-module-interface-path",
                     str(directory / "AntireaOwned.swiftinterface"), str(source), "-o", str(directory / "swift.raw.ll")]
        reference = [*base, "-emit-object", str(source), "-o", str(directory / "original.o")]
        reference_link = [swiftc, "-emit-library", str(directory / "original.o"), "-Xlinker", "-install_name",
                          "-Xlinker", "@rpath/liboriginal_reference.dylib", "-o", str(directory / "liboriginal_reference.dylib")]
    else:
        compiler = "rustc" if project["language"] == "rust" else "clang" if source.suffix.lower() == ".c" else "clangxx"
        options = dict(include_dirs=project["include_dirs"], defines=project["defines"], target=nb.MAC_TARGET)
        reference, signature = nb._direct_reference_commands(
            project["language"], source, tools[compiler]["path"], directory / "original.o",
            directory / "original.ll", **options)
        _, optimized = nb._direct_reference_commands(
            project["language"], source, tools[compiler]["path"], directory / "baseline.o", module,
            optimization=3, **options)
        reference_link = link("original_reference", directory / "original.o")

    dispatchers = [f"antirea_dispatch_{i}" for i in range(len(project["functions"]))]
    return [signature, optimized, reference, reference_link,
            link("baseline", module),
            [tools["antirea_cli"]["path"], "compile-multilang", "--target", nb.MAC_TARGET,
             "--workspace", str(root), "--input-ir", str(module), "--output-dir", str(directory),
             "--dispatchers", ",".join(dispatchers), "--seed", str(seed)],
            [tools["clang"]["path"], target, "-std=c11", "-O2", "-c", str(directory / "wrapper.c"),
             "-o", str(directory / "protected.o")],
            link("protected", directory / "protected.o", directory / _STATIC)]


def _interface(ir, selected):
    # Reject any canonical inline assembly token in compiler-emitted IR before
    # either direct object generation or link. Reject data and pre-lowered VM IR.
    if re.search(r"(?m)(?:^|\s)asm\b|^\s*@|_vm_bc_", ir):
        raise nb.NativeBuildError("macOS cores cannot contain assembly, globals or pre-lowered inputs")
    names = re.findall(r"^define [^\n]*?@(\w+)\(", ir, re.M)
    if (len(names) != len(re.findall(r"^define ", ir, re.M))
            or len(names) != len(selected) or set(names) != set(selected)):
        raise nb.NativeBuildError("macOS requires exactly the selected C ABI function definitions")
    functions = []
    for name in names:
        prefix, arguments = native_abi._definition(ir, name)
        result = re.search(r"\bi(32|64)\s*$", prefix)
        widths = [re.match(r"\s*i(32|64)\b", p) for p in native_abi._parameters(arguments, name)]
        if not result or not all(widths):
            raise nb.NativeBuildError("macOS supports only i32/i64 parameters and results")
        functions.append({"name": name, "return_type": "u" + result[1],
                          "parameters": [{"name": f"p{i}", "type": "u" + w[1]} for i, w in enumerate(widths)]})
    return native_abi.verify_integer_abi(ir, {"schema_version": 1, "library_name": "protected",
                                             "functions": functions})


def _wrapper(abi):
    # Mirror the existing Rust runtime's C ABI. LLVM widths carry the bit pattern,
    # while the signed interpretation is supplied by the validation contract.
    source = ["#include <stdint.h>"]
    for index, (name, info) in enumerate(abi.items()):
        dispatcher = f"antirea_dispatch_{index}"
        widths = info["parameter_bits"]
        params = ", ".join(f"uint{bits}_t p{i}" for i, bits in enumerate(widths)) or "void"
        values = ", ".join(f"p{i}" for i in range(len(widths))) or "0"
        source += [f"extern uint64_t {dispatcher}(const uint8_t*, uint32_t, const uint64_t*, uint32_t, "
                   "const uintptr_t*, uint32_t, uint64_t);",
                   f"uint{info['return_bits']}_t {name}({params}) {{",
                   f"  const uint64_t args[] = {{{values}}};",
                   f"  return {dispatcher}(0, 0, args, {len(widths)}, 0, 0, 0);", "}"]
    return "\n".join(source) + "\n"


def _swift_leaf(ir, name):
    # Only the self-contained C ABI definition is an input to the Rust CLI.
    # A thunk calling a Swift companion must fail before object code generation.
    if re.search(r'(?m)(?:^|\s)asm\b|^@(?!__swift_reflection_version = |llvm.used = )', ir):
        raise nb.NativeBuildError("macOS Swift assembly and data are unsupported")
    headers = re.findall(r"^define [^\n]+", ir, re.M)
    if (len(headers) > 2 or any(f"@{name}(" not in line and 'swiftcc ' not in line for line in headers)):
        raise nb.NativeBuildError("macOS Swift requires one exported integer leaf")
    prefix, params = native_abi._definition(ir, name)
    body = nb._body(ir, name)
    for line in body.splitlines():
        op = line.strip()
        if op == "entry:" or not op:
            continue
        if ("@" in op or "!" in op or not re.match(
                r"(?:ret i(?:32|64) |%[\w.]+ = (?:zext|sext|trunc|add|sub|mul|xor|and|or|shl|lshr|ashr|select|icmp) )", op)):
            raise nb.NativeBuildError("macOS Swift requires straight-line arithmetic without calls or globals")
    return f"define {prefix}@{name}({params}) {{\n{body}\n}}\n"


def _swift_contract(directory, selected):
    from .swift_frontend import parse_public_interface
    text = _read(directory / "AntireaOwned.swiftinterface", 1 << 20).decode()
    functions = parse_public_interface(text, selected)
    for function in functions:
        del function["swift_name"]
    return {"schema_version": 1, "library_name": "protected", "functions": functions}


def _inputs(directory, project):
    selected = project["functions"]
    original = _read(directory / "original.ll", 16 << 20).decode()
    generated = {}
    if project["language"] == "swift":
        contract = _swift_contract(directory, selected)
        raw = _read(directory / "swift.raw.ll", 16 << 20).decode()
        reference = native_abi.verify_integer_abi(_swift_leaf(original, selected[0]), contract)
        module = generated["module.before.ll"] = _swift_leaf(raw, selected[0])
    else:
        reference = _interface(original, selected)
        module = _read(directory / "module.before.ll", 16 << 20).decode()
    abi = _interface(module, selected)
    if reference != abi:
        raise nb.NativeBuildError("macOS reference and optimized IR signatures disagree")
    return abi, {**generated, "wrapper.c": _wrapper(abi), "exports.txt": "".join(f"_{name}\n" for name in selected)}


def _coverage(directory, abi, selected):
    runtime = _json(_read(directory / "rust-multilang-report.json", 1 << 20))
    dispatchers = [f"antirea_dispatch_{i}" for i in range(len(abi))]
    library = nb._no_links(directory / _STATIC)
    if (not isinstance(runtime, dict) or runtime.get("status") != "passed" or runtime.get("target") != nb.MAC_TARGET
            or type(runtime.get("seed_leakage_hits")) is not int or runtime["seed_leakage_hits"] != 0
            or type(runtime.get("blob_count")) is not int or runtime["blob_count"] != len(abi)
            or runtime.get("dispatcher_symbols") != dispatchers
            or runtime.get("staticlib_path") != str(library) or runtime.get("staticlib_sha256") != nb._hash(library)):
        raise nb.NativeBuildError("Rust runtime report does not bind the expected macOS library and exports")
    return {"schema_version": 1, "selected_functions": list(abi), "exported_functions": selected,
            "functions": {name: {"virtualized": True, "dispatcher": dispatcher}
                          for name, dispatcher in zip(abi, dispatchers)}}


def _artifact(path):
    return {"path": str(path), "sha256": nb._hash(nb._no_links(path)), "bytes": path.stat().st_size}


def build(project, root, output, seed, *, generated):
    service = ProjectService(root)
    if not generated:
        service._owned(project["project_path"])
    toolchain = service._toolchain(project)
    if toolchain["status"] != "present":
        raise nb.NativeBuildError("Build the Rust CLI and configure the Apple and Rust toolchains first")
    tools = toolchain["tools"]
    stop = root / ".runs/defense-loop/STOP"
    if stop.exists():
        raise nb.NativeBuildError("Defense STOP marker exists")
    output.mkdir(mode=0o700, parents=True)
    report = {"schema_version": 1, "status": "building", "backend": "macos_native", "project": project,
              "output_dir": str(output), "seed": seed, "toolchain": toolchain, "commands": [],
              "functional_evaluation": "not_performed", "external_attack_evaluation": "not_evaluated",
              "limitations": project["limitations"]}
    env = {"PATH": str(Path(tools["cargo"]["path"]).parent) + ":/usr/bin:/bin",
           "RUSTC": tools["rustc"]["path"], "CARGO_NET_OFFLINE": "true",
           "RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": "",
           "HOME": str(output), "CARGO_HOME": str(output / "cargo-home"), "TMPDIR": str(output)}
    try:
        for i, command in enumerate(_recipe(root, output, project, tools, seed)):
            if i == 2:
                abi, interface = _inputs(output, project)
                for name, text in interface.items():
                    with (output / name).open("x", encoding="utf-8") as file:
                        file.write(text)
            nb._run_build_command(command[0], command[1:], output=output, records=report["commands"],
                                  stop=stop, environment=env, posix=True)
        coverage = _coverage(output, abi, project["functions"])
        nb._write(output / "coverage.json", coverage)
        artifacts = {arm: _artifact(output / f"lib{arm}.dylib") for arm in _ARMS}
        if (service._toolchain(project) != toolchain
                or nb.inspect_project(Path(project["project_path"]), workspace_root=root) != project):
            raise nb.NativeBuildError("Original inputs or pinned tools changed during build")
        if stop.exists():
            raise nb.NativeBuildError("Build cancelled by defense STOP marker")
        report.update(status="artifact_created_unvalidated", artifacts=artifacts, coverage=coverage,
                      baseline=artifacts["baseline"]["path"], protected=artifacts["protected"]["path"],
                      original_reference_signature_ir=_artifact(output / "original.ll"),
                      artifact_hashes={p.name: nb._hash(nb._no_links(p)) for p in output.iterdir() if p.is_file()})
    except Exception as exc:
        report.update(status="cancelled" if stop.exists() else "failed", error=f"{type(exc).__name__}: {exc}")
    nb._write(output / "report.json", report)
    return report


def verify_reference(report, root, directory, exports, artifacts, watched):
    """Replay fixed build recipes and pin the complete three-arm input inventory."""
    project = report["project"]  # Already re-inspected by native_validate.
    toolchain = ProjectService(root)._toolchain(project)
    if (project["blockers"] or report.get("backend") != "macos_native" or toolchain["status"] != "present"
            or type(report.get("seed")) is not int or not 1 <= report["seed"] <= 2147483647
            or not isinstance(report.get("commands"), list) or not isinstance(report.get("artifact_hashes"), dict)
            or toolchain != report.get("toolchain") or set(project["functions"]) != exports
            or "signature_ir" in report):
        raise ValueError("macOS project, toolchain or exports differ from the reviewed build")
    recipe = _recipe(root, directory, project, toolchain["tools"], report["seed"])
    commands = report["commands"]
    if len(commands) != len(recipe) or any(
            not isinstance(c, dict) or not posix_receipt_clean(c) or c["returncode"] != 0
            or c.get("argv") != argv or c.get("cwd") != str(directory)
            for c, argv in zip(commands, recipe)):
        raise ValueError("macOS build command or cleanup differs from the fixed recipe")
    abi, generated = _inputs(directory, project)
    for name, text in generated.items():
        if _read(directory / name, 1 << 20) != text.encode():
            raise ValueError("macOS generated interface changed")
    if (report.get("original_reference_signature_ir") != _artifact(directory / "original.ll")
            or artifacts != {arm: _artifact(directory / f"lib{arm}.dylib") for arm in _ARMS}
            or report.get("coverage") != _coverage(directory, abi, project["functions"])
            or report["coverage"] != _json(_read(directory / "coverage.json", 1 << 20))):
        raise ValueError("macOS artifact bindings changed")
    swift = ("swift.raw.ll", "AntireaOwned.swiftinterface") if project["language"] == "swift" else ()
    for name in (*swift, "original.ll", "original.o", "module.before.ll", "protected.o", "coverage.json",
                 "rust-multilang-report.json", *generated, *(f"lib{arm}.dylib" for arm in _ARMS)):
        path = nb._no_links(directory / name)
        digest = nb._hash(path)
        if report["artifact_hashes"].get(name) != digest:
            raise ValueError("macOS artifact hash changed: " + name)
        watched[str(path)] = digest
    watched[str(directory / _STATIC)] = nb._hash(directory / _STATIC)
    watched.update({s["path"]: s["sha256"] for s in toolchain["tools"].values() if "sha256" in s})
    return {"method": "direct_source_compile", "target": nb.MAC_TARGET,
            "link_verification": {"status": "fixed_recipe_and_trusted_tools_verified",
                                  "route": "macos_native", "complete_application_link": False}}
