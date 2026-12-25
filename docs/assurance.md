# macOS와 Windows 릴리스 검증

`anti-rea-assurance`는 특정 배포 파일에 적용되는 근거를 읽어 한국어 HTML과 기계 판독용 JSON을 만든다. 파일을 실행하거나 외부로 전송하지 않는다. 이 명령으로 독립 평가를 수행하거나 방어 강도를 추정할 수는 없다.

## 현재 Mac 샘플

2026-12-24에 `1.1.0-mac-sample-20261224`라는 로컬 식별자를 붙였다. 대상은 Apple Silicon용 산술 예제 `Sample.dmg` 하나다. 읽기 전용으로 열어 앱 서명을 확인하고 계산 25건과 잘못된 입력 거부 5건을 다시 검사해 **30건 모두 통과**했다. 앱은 로컬 임시 서명 상태이며 Apple 공증은 받지 않았다. 같은 이미지의 기존 Tart 기록은 계산 3건, 입력 거부 1건, 기동 후 3초 확인까지 포함한다.

이전 [11개 언어 이식 기록](macos.md)은 여러 시점의 산술 예제다. 함수 입력 188,713건, 별도 원 언어 대조 110,708건, CLI 앱 81건, 바인딩 호출 88건은 범위가 겹친다. 이 수치를 합산하거나 독립적인 방어 강도 표본으로 사용하지 않는다. 동일 릴리스 Windows 파일과 QA 기록, 승인된 사전 기준, 서명된 독립 평가가 없어 두 플랫폼 비교는 **미판정**이다.

저장소 루트에서 Python 3.11 이상으로 실행한다. 기본 설치로 미서명 기록을 만들 수 있다. 서명을 확인하려면 `assurance` 추가 의존성이 필요하다. `python -m antirea.assurance`로도 같은 명령을 실행할 수 있다.

```sh
python -m pip install -e '.[assurance]'
anti-rea-assurance snapshot \
  --release 1.1.0-mac-sample-20261224 \
  --scope 'Apple Silicon 산술 예제 DMG · Windows x64 대응 빌드 미등록' \
  --macos .runs/mac-parity/Sample.dmg \
  --macos-qa .runs/assurance-inputs/mac-sample-qa.json \
  --sample-index .runs/mac-parity/verified.json
```

위 예시는 원본 기록이 남아 있는 이 작업 공간에서 재현할 수 있다. `.runs`는 Git에 포함되지 않는다. `--sample-index`는 이식 당시의 인덱스와 그 안에 지정된 빌드·검증 기록, DMG, 호스트·Tart 결과, 회귀 로그를 다시 읽는다. 다른 릴리스에서는 이 옵션을 생략한다.

## 새 릴리스 등록

1. 같은 제품 버전의 macOS arm64와 Windows x64 배포 파일을 하나씩 선정한다. 대상 기능, 버전과 빌드 옵션을 대조하고 실제로 비교할 수 있는 범위를 `--scope`에 적는다. 한쪽만 먼저 등록할 수도 있다.
2. 각 환경에서 실제 배포 파일을 기능 검사한 신뢰 가능한 QA 시스템이 아래 형식의 JSON을 남긴다. 실패 사례도 `total`에 포함한다. 실행이 누락됐거나 시험이 완료되지 않았으면 통과 기록을 만들지 않는다.
3. 결과를 보기 전에 제품 책임자와 독립 평가자가 필수 범주별 단위, 최소치, 무시할 수 있는 최대 차이, 그 근거와 신뢰수준을 확정한다. 승인한 기준과 명세 해시를 별도 변경 관리 시스템에 보관한다. `locked_on`은 선언일이며 도구가 시점을 공증하지 않는다.
4. 다음 명령으로 파일과 QA 기록의 SHA-256, 정책, 범위를 `manifest.json`에 고정한다. `directory`와 `manifest_sha256`을 보관한다. 실행한 QA가 서로 다른 기능을 다룬다면 그 차이를 명세와 독립 검토에 반영한다.

```sh
anti-rea-assurance snapshot --release 2.0.0 --scope '동일 제품의 승인된 공통 기능 범위' \
  --macos inputs/Product.dmg --macos-qa inputs/mac-qa.json \
  --windows inputs/Product.exe --windows-qa inputs/win-qa.json \
  --policy inputs/policy.json --require functional
```

경로는 현재 작업 공간 안의 상대 경로다. 링크, 상위 경로, 빈 파일, 중복 JSON 키는 거부한다. 배포 파일은 각각 최대 512 MiB, 일반 입력 JSON과 명세는 각각 1 MiB다. 도구는 지정된 파일과 QA의 해시·릴리스·대상·건수를 확인한다. 파일의 실제 CPU 아키텍처, QA 작성자의 신원과 시험 범위는 빌드 및 QA 시스템에서 확인해야 한다.

아래 데이터는 모두 **형식 설명용 가상 값**이다. 실제 제품 기준으로 채택하지 않는다. QA의 `target`에는 Mac은 `aarch64-apple-darwin`, Windows는 `x86_64-pc-windows-msvc`를 쓴다. `artifact_sha256`은 각 파일의 실제 SHA-256 소문자 64자리로 바꾼다.

```json
{
  "schema_version": 1, "release_id": "2.0.0",
  "target": "aarch64-apple-darwin",
  "artifact_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "suite": "공통 기능 검사 v1", "total": 10, "passed": 10
}
```

`policy.json`은 값이 클수록 우수한 척도를 사용한다. 중요 범주마다 서로 다른 ID를 부여한다. 전체 평균 하나로 필수 범주를 대체하지 않는다. `minimum`은 두 플랫폼에 각각 적용하며 `margin`은 같은 단위의 양수다. 허용폭을 정당화할 수 없다면 정책을 비워 두고 기능 기록만 만든다.

```json
{
  "schema_version": 1, "locked_on": "2026-01-01", "confidence_pct": 95,
  "criteria": {
    "example": {
      "label": "가상 범주", "unit": "점", "minimum": 80, "margin": 3,
      "rationale": "형식 설명용 임의 값. 실제 사용 시 기준 선정 근거와 승인 문서 ID를 기재한다."
    }
  }
}
```

## 독립 평가 연결

평가자는 확정된 명세 전체의 SHA-256을 `review.json`에 기재한다. 평가 결과의 구간은 모두 `[하한, 상한]`이다. `difference`에는 **macOS − Windows** 차이에 대한 별도 구간을 제공한다. 두 플랫폼의 구간을 단순히 빼서 생성하지 않는다. 미측정 구간은 `null`로 둔다. 결과가 없는 범주의 ID는 생략할 수 있으며 그 범주는 미판정으로 남는다.

```json
{
  "schema_version": 1,
  "manifest_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "issuer": "가상 평가자", "report_id": "EXAMPLE-01",
  "reviewed_from": "2026-01-02", "issued_on": "2026-01-10", "valid_until": "2026-03-31",
  "confidence_pct": 95, "method": "가상 예시. 실제 분석 방법과 원 보고서의 문서 번호를 기재한다.",
  "checks": {
    "independent": true, "predeclared": true, "comparable": true, "sensitive": true,
    "representative": true, "dependence_accounted": true, "multiplicity_addressed": true
  },
  "results": {
    "example": {"windows": [80, 87], "macos": [82, 88], "difference": [-1, 2]}
  }
}
```

평가자는 독립성, 사전 확정, 플랫폼 간 척도 비교 가능성, 지표 민감도, 표본 대표성, 반복·종속 관측 처리, 다중 비교 처리를 원 보고서로 뒷받침해야 한다. 같은 라이브러리의 반복 호출은 독립 표본으로 세지 않는다. 이 도구는 해당 진술의 사실 여부나 통계 계산을 감사하지 않는다.

평가자가 **최종 JSON 파일 바이트 전체**에 남긴 Ed25519 분리 서명 64바이트를 `review.sig`로 받는다. 줄바꿈 변경도 다른 파일로 취급한다. 공개키는 평가 기관과 별도로 확인한 원시 32바이트 키의 소문자 16진수 64자다. CI에서 신뢰하는 설정으로 고정하고 보고서와 함께 온 임의의 키는 사용하지 않는다. [cryptography의 Ed25519 검증 API](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/)로 서명을 검증한다.

아래에서 `SNAPSHOT`은 최초 `snapshot`의 출력 디렉터리, `REVIEWED`는 `review`가 새로 기록한 디렉터리다. `TRUSTED_KEY`에는 확인한 공개키를 넣는다. 개인키는 이 도구에 전달하지 않는다.

```sh
anti-rea-assurance review "$SNAPSHOT/manifest.json" \
  --review inputs/review.json --signature inputs/review.sig --trusted-key "$TRUSTED_KEY"
anti-rea-assurance verify "$REVIEWED" --trusted-key "$TRUSTED_KEY" --require equivalence
```

## 판정과 배포 전 확인

| 항목 | 모든 필수 범주에서 충족할 조건 |
|---|---|
| 기능 검사 | 각 플랫폼의 해당 파일에 연결된 QA가 한 건 이상이고 전부 통과 |
| 각 플랫폼의 절대 기준 | 해당 플랫폼 구간의 하한 ≥ 최소치 |
| 방어 강도 동등성 | 차이 구간의 하한 > −허용폭, 상한 < +허용폭 |
| Mac 비열등성 | 차이 구간의 하한 > −허용폭 |

예시에서 차이 구간이 `[1, 5]`면 허용폭 3에서 Mac 비열등성은 통과하고 동등성은 판단 유보다. `[-1, 2]`라도 양쪽 절대 기준이 미달이면 동등성을 인정하지 않는다. 구간이 합격 경계에 걸치면 판단을 유보하고 허용 범위 밖에 전부 놓이면 미달이다. 기한 만료, 신뢰수준 부족 또는 하나라도 확인되지 않은 검토 전제는 측정값의 판정을 유보시킨다.

`report.json`의 `assessment.criteria`에는 범주별 측정 판정이 있다. `gates`는 최종 인정 요건이다. `functional`은 두 플랫폼에서 각각 기능 검사를 통과해야 한다. `equivalence`와 `noninferiority`는 기능과 두 절대 기준 및 해당 차이 조건을 모두 요구한다. 하나라도 미달이면 종합 미달이며 그 다음 우선순위는 판단 유보, 미판정, 통과 순이다. 허용 범위 안에서 얻은 결론은 해당 명세와 기간에만 적용한다.

- 명령의 종료 코드 `0`은 기록 또는 검증 성공이다. 배포 절차에서는 반드시 필요한 `--require` 항목을 지정하고 명세 해시도 승인본과 대조한다. 지정한 요건이 통과하지 못하면 `2`, 자료나 서명이 잘못됐으면 `1`을 반환한다. 명령행 문법 오류도 `2`다.
- `.runs/assurance/r-<릴리스>/<UTC 날짜>-<내용 식별값>/`에 명세와 HTML, JSON을 저장한다. 서명된 경우 보고서 원문과 서명도 보관한다. 동일한 입력과 날짜에 기존 파일이 다르면 덮어쓰지 않는다. 로컬 폴더의 이름이나 해시만으로 출처를 인증할 수 없다.
- `verify`는 같은 버전의 보고 도구로 연결된 원본을 다시 읽고 결과 파일 전체를 재생성해 비교한다. 기록 후 유효 기한이 지난 평가는 거부한다. 처음부터 만료 상태로 기록한 진단용 보고서는 재확인할 수 있으나 동등성이나 비열등성은 통과하지 못한다. 미서명 기록에는 `--trusted-key`를 생략한다.
- 파일, QA, 범위 또는 평가 기준이 바뀌면 새 명세가 필요하다. 서명은 이전 명세에서 재사용할 수 없다. 원본 증빙과 승인한 명세 해시, 도구 버전을 별도로 보관한다.
