# Apple Silicon source samples

The `project-macos.json` manifests select the `aarch64-apple-darwin` target.
The existing `project.json` manifests keep the Windows target. Each Mac sample
builds one owned translation unit and explicitly selects every defined C ABI
function. The compiler accepts a subset of 32-bit and 64-bit integer operations.
Compilation databases, expanded scope, Cargo projects and arbitrary build hooks
are outside this route.

## Prepare the checkout

Run from the repository root on an arm64 Mac with Apple developer tools,
Python 3.11 or later and a native Rust toolchain. Use a Python executable
without symlinks, for example a virtual environment created with
`python3.12 -m venv --copies`. With rustup, put the actual compiler binaries
first on PATH. The build creates an isolated HOME and uses Cargo offline.

```sh
export PATH="$(dirname "$(rustup which rustc)"):$PATH"
cargo build --locked --release --manifest-path rust/Cargo.toml \
  --target-dir rust/target --bin antirea-cli
```

## Build and compare

For C++ or Rust, replace `c` with `cpp` or `rust` in the project path.
Use the plan's `plan_id` and `fingerprint` for the build. Leave the seed
unspecified to use the Mac default. Repeat planning if any pinned input changes.

```sh
python -m antirea.defense_mcp source-plan \
  --project samples/multilang/native/c/project-macos.json
python -m antirea.defense_mcp source-build \
  --plan-id "$PLAN_ID" --fingerprint "$FINGERPRINT"
python -m antirea.defense_mcp source-validate \
  --plan-id "$PLAN_ID" --contract samples/multilang/native/contract.json
```

The build writes `liboriginal_reference.dylib`, `libbaseline.dylib` and
`libprotected.dylib` under `.runs/source-protection/<plan_id>/build/`.
Validation explicitly executes the three libraries in child processes.
Use trusted source only. Read `validation-*/validation.json` in the plan
directory for actual results. These comparisons cover the selected functions
and sampled inputs. Application launch and distribution require separate checks.
