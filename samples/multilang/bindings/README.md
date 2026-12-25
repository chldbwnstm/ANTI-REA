# Public native-core FFI fixture

`fixture.c` is a public, non-security ABI test. It joins two `uint32_t` values
into one `uint64_t` and exposes signed/unsigned identity functions plus a void
function. It is not the ledger algorithm, a secret-bearing sample, or proof of
protection strength.

`contract.json` is a schema-1 example accepted by
`antirea.bindings.generate_bindings(contract, new_output_directory)`. The bundle
contains separate C, C++, Rust, Swift, Go, C#, Java, Kotlin, Python, JavaScript
and TypeScript bindings. JavaScript/TypeScript use a dependency-free Node-API
addon; Java/Kotlin use a JNI adapter. Both adapters call the same native ABI.

Normal unit tests generate source only. To additionally compile and execute this
owned fixture with installed toolchains (no installations or network packages):

```powershell
$env:ANTIREA_BINDINGS_REAL = '1'
$env:ANTIREA_BINDINGS_EVIDENCE = 'C:/absolute/private/bindings-validation.json'
python -m unittest discover -s tests -p test_bindings.py -v
```

Unavailable compilers/development headers are recorded as unavailable and
skipped, never treated as successful validation. The Windows test uses the
existing `.tools/kagura-toolchain.json` developer environment. Windows requires
Node-API headers and `node.lib` in the local node-gyp cache. On macOS, the test
uses `include/node` from the selected Node installation and `include/darwin` from
the JDK. C# restore uses an empty package-source configuration.

The additional protected integration test accepts explicitly supplied trusted
local artifacts with ABI `uint64_t native_transform(uint32_t, uint32_t)`:

```powershell
$env:ANTIREA_BINDINGS_BASELINE = 'C:/absolute/private/baseline.dll'
$env:ANTIREA_BINDINGS_PROTECTED = 'C:/absolute/private/protected.dll'
```

On Apple Silicon, use a local build of the public `native_transform` sample.
Run in the same checkout and toolchain environment that produced that build.
Set `PLAN_ID` to its source plan ID. The Swift report check also runs a fresh
native validation and compares the Swift caller's output to the sample formula.

```sh
build="$PWD/.runs/source-protection/${PLAN_ID:?set PLAN_ID}/build"
ANTIREA_BINDINGS_REAL=1 \
ANTIREA_BINDINGS_EVIDENCE="$build/../bindings-validation.json" \
ANTIREA_BINDINGS_BASELINE="$build/libbaseline.dylib" \
ANTIREA_BINDINGS_PROTECTED="$build/libprotected.dylib" \
ANTIREA_BINDINGS_SWIFT_REPORT="$build/report.json" \
python -m unittest tests.test_bindings -v
```

The cross-language check compares eight calls per available language to the
baseline and records hashes before and after execution. It covers Python,
JavaScript, TypeScript, Java, Kotlin and C#, plus C, C++, Rust, Go and Swift on
macOS. For the full suite, install all compilers, .NET 10 and TypeScript, and
configure `.tools/kotlin-toolchain.json`. Inspect the recorded language results
for skips. These checks measure binding behavior only. Never point the tests at
incoming reports or downloaded executable code.

Generated FFI wrappers do not transform or protect original-language application
source. The sensitive implementation must actually live in the separately built
and protected native library. The remaining application and FFI interface stay
visible. Initialization is single-threaded and one-time per bridge/contract;
the library remains loaded until process exit.
