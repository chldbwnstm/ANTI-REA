# Apple Silicon에서 ANTI-REA 사용하기

macOS arm64에서 프로젝트의 선택한 정수 함수를 빌드하고 원본과 실행 결과를 비교한다. 네이티브 샘플은 `project-macos.json`에서 `"target": "aarch64-apple-darwin"`을 지정한다. 기존 Windows 매니페스트와 명시한 시드는 그대로 사용한다. Python·JavaScript·TypeScript는 공통 `project.json`을 사용한다.

## 로컬 앱과 DMG 만들기

저장소 루트에서 Apple 개발자 도구, Python 3.11 이상, arm64 Rust 툴체인을 사용한다. 아래 예시는 Python 3.12와 rustup을 사용한다. 엔진이 컴파일러와 입력 경로를 고정하므로 실제 실행 파일 경로를 지정한다. 여기서 빌드와 검증은 신뢰한 로컬 샘플만 대상으로 한다.

```sh
"$(python3.12 -c 'import os,sys; print(os.path.realpath(sys.executable))')" -m venv --copies .venv
source .venv/bin/activate
python -m pip install -e .
export TMPDIR="$(cd "${TMPDIR:-/tmp}" && pwd -P)"
export PATH="$(dirname "$(rustup which rustc)"):$PATH"
cargo build --locked --release --manifest-path rust/Cargo.toml --target-dir rust/target --bin antirea-cli
python -m scripts.build_macos_sample --language c
```

C++과 Rust는 마지막 인수를 `cpp` 또는 `rust`로 바꾼다. 출력 JSON의 `app`과 `dmg`에 결과 경로가 있다. 같은 실행의 `.runs/source-protection/<plan_id>/sample.json`에 원본 대조 결과와 파일 해시를 저장한다. 도구나 소스가 바뀌면 새 계획으로 다시 시작한다.

기본 예제는 선택한 계산 함수의 원본·기준·보호 라이브러리를 대조한다. 검증된 빌드의 `protected.o`와 정적 런타임 아카이브를 AppKit 실행 파일에 직접 연결하고 링크 전후에 두 입력의 해시를 확인한다. 앱에는 별도 라이브러리나 검색 경로가 없다. Hardened Runtime을 적용하고 예외 권한이 없는지 확인한다. DMG는 이 앱을 담는 디스크 이미지다. 기존 DMG, UI, 리소스에는 함수 보호가 자동 적용되지 않는다.

기존 동적 연결은 `python -m scripts.build_macos_sample --language c --link-mode dynamic`으로 선택한다. 임시 서명에는 Team ID가 없어 이 조합에서 Hardened Runtime을 켜면 [Apple의 라이브러리 검증](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation)이 로드를 거부한다. 이 경우에는 기존 로컬 실행 설정을 사용하며 라이브러리 검증을 끄는 권한을 추가하지 않는다.

이미 연결한 신뢰할 수 있는 실행 파일을 패키징할 때는 아래 명령을 사용한다. 새 출력 폴더의 상위 디렉터리가 존재해야 한다. 입력은 수정하지 않는다.

```sh
python -m antirea.macos --binary ./MyApp --name MyApp --identifier local.example.myapp \
  --library ./libprotected.dylib --output ./MyApp-package
```

지원 범위는 arm64 단일 실행 파일, 시스템 의존성, 선택적 라이브러리 한 개다. 라이브러리를 사용할 때 설치 이름은 `@rpath/libprotected.dylib`, 실행 파일의 유일한 검색 경로는 `@executable_path/../Frameworks`여야 한다. 시스템 의존성만 있으면 `--library`를 생략하고 별도 `LC_RPATH`가 없는 실행 파일을 사용한다. 이 경로는 별도 권한이나 플러그인이 필요한 앱을 지원하지 않는다.

### 서명과 배포 범위

| 서명 | 앱 연결 | 앱의 Hardened Runtime | DMG 서명 |
|---|---|---|---|
| 로컬 임시 서명, 기본값 | 정적 | 적용 | 임시 서명 |
| 로컬 임시 서명 | 동적 | 미적용 | 임시 서명 |
| Developer ID Application 지정 | 정적 또는 동적 | 적용 | Developer ID 및 보안 타임스탬프 |

패키징은 동봉 라이브러리, 앱, DMG 순서로 복사본에 서명한다. 각 서명을 검증하고 서명한 DMG에 대해 `hdiutil verify`를 실행한 뒤 최종 해시를 저장한다. 로컬 임시 서명은 배포자 신원을 증명하지 않는다. 로컬 기록과 원본 파일은 신뢰할 수 있는 위치에 보관한다.

키체인에 유효한 Developer ID Application 인증서가 있으면 위 두 명령 모두 `--developer-id`에 해당 서명 ID의 40자리 인증서 지문을 받을 수 있다. 이 모드에서는 Apple 타임스탬프 서비스에 연결해야 한다. [Apple의 코드 서명 요구 사항](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)에 따라 각 서명의 인증서 종류와 지문을 대조한다. 서명이나 검증에 실패하면 중단한다.

이 도구는 외부에 파일을 제출하지 않으며 `notarized`는 `false`다. 외부 배포에는 Apple의 [배포 패키징](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)과 [공증 절차](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)를 따른다. 공증 티켓을 붙이면 변경된 배포 파일을 기준으로 해시 및 QA 기록을 갱신해야 한다. 로컬 기동만으로 다운로드한 파일의 Gatekeeper 승인이나 역공학 저항성을 입증할 수 없다.

## 언어별 지원 범위

| 경로 | Apple Silicon에서 확인할 수 있는 범위 | 추가 준비 |
|---|---|---|
| [C·C++·Rust](../samples/multilang/native/README.md) | 소스 한 단위에서 선택한 고정 폭 정수 함수, 독립 원본·기준·보호 라이브러리 비교 | Apple Clang과 Rust |
| [Swift](../samples/multilang/swift/README.md) | 외부 함수 호출이 없는 단일 `@_cdecl` 정수 함수, 컴파일러가 만든 인터페이스 대조 | Swift 6 |
| Java·Kotlin | 정적 int/long 메서드와 지원되는 내부 호출, 원본 JVM과 비교, 별도 코어를 쓰는 CLI 앱 | JDK 21, Kotlin 컴파일러 |
| C# | 지원되는 정적 정수 메서드와 원본 CLR 비교, 명시한 CLI 앱 사례 | .NET SDK |
| [Go](../samples/multilang/go_application/README.md) | 고정 폭 정수 함수와 내부 호출, 원본 Go 비교, 분리된 package main 앱 | 저장소 아래의 Go SDK와 Apple Clang |
| Python·JavaScript·TypeScript | 지원되는 스칼라 모듈과 명시적으로 선택한 CLI 앱 파일, 원본·보호본·복사본 비교 | Python, Node.js, TypeScript 5.9.3 |
| [11개 언어 바인딩](../samples/multilang/bindings/README.md) | 이미 빌드한 네이티브 라이브러리를 각 언어에서 호출 | 해당 언어의 컴파일러 또는 런타임 |

실측에 사용한 추가 도구는 JDK 21, Kotlin 2.5.0, Go 1.27.5, .NET SDK 10.0.405, Node.js 22.23.3이다. 필요한 SDK만 준비한다. `java`, `javac`, `dotnet`, `node`가 필요하면 각 배포판의 실제 실행 파일 디렉터리를 PATH 앞에 둔다. TypeScript는 `npm install --prefix "$PWD/.tools" --ignore-scripts --no-save typescript@5.9.3`으로 준비할 수 있다.

Go 또는 Kotlin 배포판은 저장소의 `.tools/` 아래에 둔다. 각 JSON의 예시 절대 경로와 버전을 설치 위치에 맞춘다.

`.tools/go-toolchain-macos.json`

```json
{"schema_version":1,"go_root":"/absolute/repo/.tools/mac-arm64/go","go":"/absolute/repo/.tools/mac-arm64/go/bin/go","version":"1.27.5"}
```

`.tools/kotlin-toolchain.json`

```json
{"schema_version":1,"kotlin_home":"/absolute/repo/.tools/mac-arm64/kotlinc","version":"2.5.0"}
```

[네이티브 예제](../samples/multilang/native/README.md)의 `source-plan`, `source-build`, `source-validate` 순서로 실행한다. 일반 앱을 비교할 때는 해당 언어의 `*_application` 폴더에서 계획을 만들고 빌드한 다음 같은 폴더의 통합 명세와 앱 계약을 지정한다. 예를 들어 Go 앱에는 아래 명령을 쓴다.

```sh
python -m antirea.defense_mcp source-integrate --plan-id "$PLAN_ID" \
  --integration-spec samples/multilang/go_application/integration.json \
  --contract samples/multilang/go_application/application-contract.json
```

## 회귀 검사

- `python -m unittest tests.test_macos tests.test_native_macos tests.test_tart_receipt`로 패키징과 입력 거부 검사를 실행한다.
- `ANTIREA_RUN_SOURCE_E2E=1 python -m unittest tests.test_source_workflow tests.test_native_macos`로 C·C++·Rust·Swift 샘플을 실제로 빌드하고 실행한다.
- `ANTIREA_RUN_LANGUAGE_E2E=1 ANTIREA_RUN_GO_SWIFT_E2E=1 python -m unittest tests.test_additional_source_workflow tests.test_script_source_workflow`로 추가 언어를 검사한다.
- `ANTIREA_RUN_EXTENDED_SOURCE_E2E=1 python -m unittest tests.test_extended_source_workflow`로 C#과 Python의 원본을 비교한다.
- `scripts/test_portable_docker.sh`는 선택한 소스와 테스트만 표준입력으로 보내고 네트워크와 호스트 디렉터리 마운트 없이 Linux에서 실행한다. 첫 실행에는 고정된 Python 이미지 다운로드가 필요할 수 있다. macOS 실행 파일이나 서명 동작은 여기서 검사할 수 없다.

Tart는 게스트 에이전트가 작동하고 GUI 세션이 준비된 로컬 `tahoe-base`를 사용한다. 직접 만든 산술 샘플의 `sample.json`만 사용한다. 입력 영수증은 외부 제작자의 신원을 보증하지 않는다.

```sh
python -m scripts.check_macos_tart ".runs/source-protection/$PLAN_ID/sample.json"
```

임시 복제본에 공유 폴더를 연결하지 않고 네트워크 프레임을 폐기한다. 기본 경로와 공유 폴더를 확인한 뒤 DMG만 전송한다. 전송 전후 해시, 이미지 무결성과 서명, 복사한 앱 서명, Hardened Runtime 설정, 실행 파일과 동봉 라이브러리의 서명 후 해시를 실행 전에 대조한다. 계산 결과와 잘못된 입력의 종료 코드를 검사하고 LaunchServices로 앱을 연 뒤 3초 후 같은 경로의 실행 파일이 떠 있는지 확인한다. 종료 시 이번 실행에서 만든 복제본을 삭제한다. 예전 미서명 DMG의 기록은 보존하되 새 Tart 검사를 하려면 다시 빌드한다.

## 2026년 12월 24일 검증 결과

macOS 26.6.2 arm64에서 개발 중 고정해 둔 여러 소스 사본을 사용했다. 표의 함수 입력 수는 함수별 사례를 합한 값이다. 각 입력을 두 번씩 실행했고 두 번째 실행은 합계에 넣지 않았다. JVM·CLR·Go 원본 대조는 생성한 C 코드와 원 언어의 의미 차이를 확인하기 위해 따로 실행했다. 빈 칸은 해당 비교를 별도로 집계하지 않은 경우다.

| 언어 | 함수 입력 | 별도 원 언어 대조 | CLI 앱 사례 |
|---|---:|---:|---:|
| C | 8,200 | | |
| C++ | 8,200 | | |
| Rust | 8,200 | | |
| Swift | 8,200 | | |
| C# | 24,610 | 25,548 | 10 |
| Java | 24,615 | 25,548 | 11 |
| Kotlin | 24,615 | 25,548 | 11 |
| Go | 32,809 | 34,064 | 17 |
| Python | 8,207 | | 4 |
| JavaScript | 24,651 | | 15 |
| TypeScript | 16,406 | | 13 |
| **합계** | **188,713** | **110,708** | **81** |

표의 모든 비교가 통과했다. 빌드 시 시드를 생략한 Apple Silicon 네이티브 프로젝트에는 `20261031`을 사용했다. Windows 기본값 `1729`를 명시한 Mac 샘플은 기존 빌드 검사를 통과하지 못했다. 명시적으로 지정한 시드와 검증 조건은 변경하지 않는다.

최초 이식 검증에서 C 샘플을 다시 빌드했다. 서명 전 보호 라이브러리를 11개 언어에서 각각 8회 호출해 88건을 확인했다. Swift 호출자는 추가로 332건을 비교했다. 호스트의 읽기 전용 DMG에서는 계산 25건과 잘못된 입력 거부 5건이 통과했다. Tart 복제본에서는 계산 3건, 잘못된 입력 거부 1건, LaunchServices 기동이 통과했다. 창의 버튼과 입력창은 조작하지 않았다.

공통 회귀 검사는 macOS와 Linux Docker에서 각각 202건 중 184건이 통과하고 18건을 건너뛰었다. Mac 통합 관련 단위 검사 360건 중 342건이 통과하고 18건을 건너뛰었다. 이 검사 집합들에는 중복되는 항목이 있다.

같은 DMG의 호스트 기능 검사 30건을 다시 실행해 [릴리스별 보증 보고서](assurance.md)에 연결했다. 이전 이식 기록은 별도 표에만 집계한다. 같은 릴리스의 Windows 배포 파일과 사전 기준, 독립 평가 보고서가 없어 방어 강도 동등성과 Mac 비열등성은 미판정이다.

### 서명 및 실행 설정 변경 후 재검증

별도 빌드 네 개로 서명한 DMG를 새로 만들었다. 모두 원본·기준·보호 라이브러리에서 같은 산술 입력 8,200건을 비교한 뒤 앱을 만들었다. 아래 수치는 각 DMG에서 실제 실행한 사례 수다.

| 빌드 | Hardened Runtime | 호스트 | 오프라인 Tart 26.6.2 | LaunchServices |
|---|---|---|---|---|
| C 정적 | 적용 | 30/30 | 4/4 | 기동 확인 |
| C++ 정적 | 적용 | 30/30 | 4/4 | 기동 확인 |
| Rust 정적 | 적용 | 30/30 | 4/4 | 기동 확인 |
| C 동적 | 미적용 | 30/30 | 4/4 | 기동 확인 |

네 빌드 모두 앱과 이미지에 로컬 임시 서명을 사용했다. C 정적 예제의 로컬 기록 ID는 `1.1.0-mac-static-20261224`다. 이 Mac에 유효한 Developer ID Application 인증서가 없어 해당 경로는 모의 검증만 했고 Apple 공증, 다운로드 후 Gatekeeper 확인, 역공학 저항성 평가는 진행하지 않았다.

## Windows와 남은 차이

- 이 경로는 Apple Silicon 전용이다. Intel Mac과 Universal 2, Windows 전용 PE 어댑터, MSVC 컴파일 데이터베이스, 임의의 Xcode·SwiftPM·Cargo 프로젝트 전체는 포함하지 않는다.
- Swift의 일반 앱 자동 통합과 복잡한 런타임 타입에는 별도 작업이 필요하다. 앱마다 실제 계약과 독립적인 검증이 필요하다.
- 프로세스 그룹 종료 기록으로 실행 종료를 확인한다. 호스트 자체가 신뢰하지 않는 코드를 실행할 수 있는 샌드박스가 되지는 않는다.
- 샘플의 함수 결과와 실행 가능성을 확인했다. Windows와 동일한 성능이나 역공학 저항성, 모든 입력에서의 동등성은 이 검사로 판단할 수 없다.
