"""Standalone Korean release report. All external text is escaped."""
from html import escape

LABELS = {"passed": "통과", "failed": "미달", "inconclusive": "판단 유보", "not_evaluated": "미판정"}
PLATFORMS = {"macos": "macOS", "windows": "Windows"}
LANG = {"c": "C", "cpp": "C++", "rust": "Rust", "swift": "Swift", "csharp": "C#", "java": "Java",
        "kotlin": "Kotlin", "go": "Go", "python": "Python", "javascript": "JavaScript", "typescript": "TypeScript"}
REASONS = {
    "no_policy": "절대 기준, 허용 차이와 그 근거를 담은 사전 평가 기준이 없습니다.",
    "no_review": "이 릴리스에 연결된 독립 평가 보고서가 없습니다.",
    "incomplete_review": "일부 필수 항목의 플랫폼 구간 또는 차이 구간이 없습니다.",
    "expired": "독립 평가 보고서가 만료됐습니다.",
    "confidence_below_policy": "제출한 신뢰수준이 사전 기준보다 낮습니다.",
    "independent": "평가자의 독립성이 확인되지 않았습니다.",
    "predeclared": "평가 기준을 미리 확정했다는 근거가 부족합니다.",
    "comparable": "두 플랫폼의 척도를 직접 비교하기 어렵습니다.",
    "sensitive": "지표가 두 플랫폼의 차이를 충분히 구분하는지 확인되지 않았습니다.",
    "representative": "표본의 대표성이 확인되지 않았습니다.",
    "dependence_accounted": "반복·종속 관측 처리 근거가 부족합니다.",
    "multiplicity_addressed": "여러 항목을 비교할 때의 통계적 보정 근거가 부족합니다.",
}
for key, name in PLATFORMS.items():
    REASONS[key + "_missing"] = name + " 배포 파일이 등록되지 않았습니다."
    REASONS[key + "_qa_not_evaluated"] = name + " 배포 파일에 연결된 릴리스 기능 검사 기록이 없습니다."
    REASONS[key + "_qa_failed"] = name + " 릴리스 기능 검사에 실패한 사례가 있습니다."


def _badge(status):
    return f'<span class="tag {status}">{LABELS[status]}</span>'


def _platform(name, row):
    digest = row["artifact_sha256"]
    artifact = f'<code title="{digest}">{digest[:12]}…{digest[-6:]}</code>' if digest else "미등록"
    qa = row.get("qa")
    info = f'<small>{escape(qa["suite"])} · {qa["passed"]:,}/{qa["total"]:,}</small>' if qa else ""
    return (f'<tr><th>{name}<small>{row["target"]}</small></th><td data-label="SHA-256">{artifact}</td>'
            f'<td data-label="릴리스 기능">{_badge(row["functional"])}{info}</td>'
            f'<td data-label="방어 강도 절대 기준">{_badge(row["absolute"])}</td></tr>')


def _criteria(report):
    policy, review = report["policy"], report["review"]
    if not policy:
        return ""
    rows = []
    for key, rule in policy["criteria"].items():
        status = report["assessment"]["criteria"][key]
        data = review["results"].get(key, {}) if review else {}
        cells = []
        for metric in ("macos", "windows", "difference"):
            bounds = data.get(metric)
            cells.append(f'<td>{bounds[0]} ~ {bounds[1]}</td>' if bounds else "<td>—</td>")
        rows.append(f'<tr><th>{escape(rule["label"])}<small>{escape(key)} · {escape(rule["unit"])}</small></th>'
                    f'<td>≥ {rule["minimum"]}<small>허용폭 ±{rule["margin"]}</small></td>'
                    + "".join(cells) + f'<td>{_badge(status["equivalence"])}</td>'
                    + f'<td>{_badge(status["noninferiority"])}</td></tr>'
                    + f'<tr><td colspan="7" class="note">근거 · {escape(rule["rationale"])}　'
                    + f'절대 기준　macOS {_badge(status["macos"])}　Windows {_badge(status["windows"])}</td></tr>')
    details = ""
    if review:
        details = (f'<p>{escape(review["issuer"])} · {escape(review["report_id"])} · 발행 {review["issued_on"]} · '
                   f'유효 기한 {review["valid_until"]} · 신뢰수준 {review["confidence_pct"]}%</p>'
                   f'<p>평가 방법　{escape(review["method"])}</p>')
    return f'''<section><h2>세부 평가 기준</h2><p>기준일 {policy["locked_on"]} · 요구 신뢰수준 {policy["confidence_pct"]}%
    · 모든 척도는 높을수록 우수합니다. 차이는 macOS에서 Windows 값을 뺀 결과입니다.</p>{details}
    <div class="scroll"><table><thead><tr><th>항목</th><th>기준</th><th>macOS 구간</th>
    <th>Windows 구간</th><th>차이 구간</th><th>동등성</th><th>비열등성</th></tr></thead>
    <tbody>{"".join(rows)}</tbody></table></div></section>'''


def _samples(samples):
    if not samples:
        return ""
    src, apps, ffi = (samples[k] for k in ("sources", "applications", "bindings"))
    original, pkg = samples["original_runtime"], samples["package"]
    totals = [(sum(src.values()), "함수 입력"), (sum(original.values()), "별도 원 언어 대조"),
              (sum(apps.values()), "CLI 앱 사례"), (sum(ffi.values()), "C 라이브러리 호출")]
    stats = "".join(f"<div><strong>{n:,}</strong>{label}</div>" for n, label in totals)
    def cell(values, lang):
        return f"{values[lang]:,}" if lang in values else "—"
    rows = "".join(f'<tr><th>{name}</th><td><i style="width:{src[k]*100/max(src.values()):.1f}%"></i></td>'
                   f'<td>{src[k]:,}</td><td>{cell(original,k)}</td><td>{cell(apps,k)}</td><td>{ffi[k]:,}</td></tr>'
                   for k, name in LANG.items())
    names = {"combined-final": "macOS 통합", "docker-final": "Linux Docker", "portable-mac": "macOS 공통",
             "impact-tests": "연결 모듈"}
    logs = "".join(f'<tr><th>{names[k]}</th><td>{r["run"]}</td><td>{r["run"]-r["skipped"]}</td>'
                   f'<td>{r["skipped"]}</td></tr>' for k, r in samples["regressions"].items())
    return f'''<section id="samples"><div class="kicker">FUNCTIONAL EVIDENCE</div>
    <h2>Mac 이식 샘플 <span class="tag passed">기록 대조 완료</span></h2>
    <p>개발 중 여러 소스 사본에서 얻은 산술 예제입니다. 릴리스 전체의 기능 판정과 방어 강도 계산에서 제외했습니다.</p>
    <div class="stats">{stats}</div>
    <div class="scroll"><table class="numbers"><thead><tr><th colspan="2">언어별 함수 입력 수</th>
    <th>입력</th><th>원 언어 대조</th><th>앱</th><th>호출</th></tr></thead><tbody>{rows}</tbody></table></div>
    <p>함수 입력은 두 차례 실행한 값을 한 번만 집계했습니다. — 표시는 별도 집계가 없는 항목입니다.
    Swift 호출자 추가 비교 {samples["swift_consumer_calls"]:,}건은 호출 합계에서 제외했습니다.</p>
    <div class="split"><div><h3>DMG 실행 확인</h3>
    <p>호스트에서 계산 {pkg["matched"]}건과 잘못된 입력 거부 {pkg["invalid_rejected"]}건을 확인했습니다.
    Tart의 macOS {escape(pkg["macos"])}에서 계산 {pkg["guest_matched"]}건, 거부 {pkg["guest_invalid_rejected"]}건이 일치했습니다.</p>
    <p>앱을 연 뒤 3초간 기동을 확인했습니다. 화면 조작은 미확인입니다. 로컬 임시 서명이며 Apple 공증은 받지 않았습니다.</p></div>
    <div><h3>회귀 검사</h3><table class="numbers"><thead><tr><th>환경</th><th>전체</th><th>통과</th><th>제외</th></tr></thead>
    <tbody>{logs}</tbody></table><p>검사 집합에 중복된 항목이 있습니다.</p></div></div></section>'''


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f4f5f6;color:#17253d;font:15px/1.65 -apple-system,BlinkMacSystemFont,'Malgun Gothic',sans-serif;word-break:keep-all;overflow-wrap:anywhere}
main,header>div{max-width:1120px;margin:auto;padding:0 36px}header{background:#11233b;color:white}
header>div, .line{display:flex;align-items:center;justify-content:space-between;gap:15px;flex-wrap:wrap}header>div{min-height:64px}
header b{font-size:18px;letter-spacing:.05em}header b:before{content:"";display:inline-block;margin-right:10px;width:13px;height:13px;border:3px solid #74ded3;transform:rotate(45deg)}
header a{color:#e6f4ff;margin-left:18px;font-size:14px;text-decoration:none}header a:hover{text-decoration:underline}
main{padding-bottom:60px}.intro{padding:34px 0 20px}.kicker,code,small{font:12px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace}
.kicker{color:#166b68;font-weight:700;letter-spacing:.09em}h1,h2,h3,p{margin:0}
h1{margin:8px 0 4px;font-size:clamp(28px,4vw,39px);letter-spacing:-.045em;line-height:1.25}
h2{font-size:22px;letter-spacing:-.035em;margin-bottom:8px}h3{font-size:17px;margin-bottom:10px}
p,small,.note{color:#536276}p{margin:6px 0 12px}small{display:block;margin-top:4px}
section,.decisions{background:white;border:1px solid #dce1e7;border-radius:14px;margin:0 0 20px;padding:26px 30px}
.decisions,.stats,.split{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
.decisions{background:#192f49;color:white;border:0}.decisions>div+div,.stats>div+div{border-left:1px solid #ffffff30;padding-left:24px}
.decisions .tag{margin-top:5px}.decisions p{color:#d2dfeb;font-size:14px;margin:12px 0 0}
.tag{white-space:nowrap;font:600 13px/1.5 -apple-system,BlinkMacSystemFont,'Malgun Gothic',sans-serif;display:inline-block;vertical-align:middle;padding:4px 10px;border-radius:7px;letter-spacing:0}
.tag:before{content:"";display:inline-block;width:6px;height:6px;margin-right:7px;background:currentColor;border-radius:50%;vertical-align:2px}
.not_evaluated{background:#e9edf5;color:#455873}.inconclusive{color:#864e03;background:#fff0c9}.passed{background:#d7f6ef;color:#076656}.failed{background:#ffebe6;color:#a7362d}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;font-variant-numeric:tabular-nums}td,th{padding:13px 9px;border-bottom:1px solid #e6eaf0;font-size:14px}
.scroll table:not(.numbers){min-width:670px}.numbers tr>*{white-space:nowrap}
thead th,.note{font-weight:500;color:#536276;background:#f5f7f9;font-size:13px}thead th{white-space:nowrap}
.numbers td,.numbers th{text-align:right;padding-block:8px}.numbers th:first-child{text-align:left}
.numbers td:has(i){width:25%}i{display:block;background:#29998c;height:7px;border-radius:8px}
ul{padding-left:20px;margin:0}li{padding:3px 0}li::marker{color:#ba7619}
.stats{grid-template-columns:repeat(4,1fr);margin:22px 0;background:#eff7f6;padding:18px;border-radius:9px;color:#345a60;font-size:14px}
.stats>div+div{border-color:#cce1df}strong{display:block;font-size:27px;color:#105e5a;font-variant-numeric:tabular-nums}
.split{grid-template-columns:1fr 1fr;gap:36px;margin-top:28px}.note{white-space:normal}code{word-break:break-all}
dt{margin-top:10px;font-weight:600}dd{margin:0;color:#445369}section p:last-child{margin-bottom:0}
@media screen and (max-width:800px){main,header>div{padding-inline:16px}header>div{gap:6px}header a{margin-left:9px}section,.decisions{padding:20px 16px}
.decisions,.split{grid-template-columns:1fr;gap:12px}.stats{grid-template-columns:1fr 1fr;gap:14px}
.decisions>div+div,.stats>div+div{padding-left:0;border:0}.decisions>div{display:grid;grid-template-columns:1fr auto;align-items:center}
.decisions .tag,.decisions h3{margin:0}.decisions p{margin-top:5px;grid-column:1/-1}
#platforms table{min-width:0}#platforms thead{position:absolute;clip-path:inset(100%)}
#platforms th,#platforms td{display:block;padding:7px 6px}#platforms th{background:#f5f7f9}
#platforms td{text-align:right;border:0}#platforms td:before{content:attr(data-label);float:left;color:#536276;font-size:13px}
#platforms td small{clear:both;text-align:left}#platforms tr{display:block;padding-bottom:10px}
.split>*{min-width:0}td,th{padding-inline:5px}.numbers td:has(i){width:8%}.intro{padding-top:22px}.line{gap:6px}}
@media print{header nav{display:none}*{print-color-adjust:exact}body{background:white}main{padding:0}.scroll{overflow:visible}
section,.decisions{padding:14px}td,th{font-size:11px;padding:6px}tr,.split,.decisions,h2{break-inside:avoid}#samples{break-before:page}}
"""


def render(report):
    r, a = report, report["assessment"]
    summaries = {"functional": ("양쪽 기능 검사", "두 배포 파일의 기능 검사 통과 여부"),
                 "equivalence": ("동등성 인정 요건", "방어 강도 차이가 양쪽 허용 한계 안에 있는지"),
                 "noninferiority": ("Mac 비열등성 인정 요건", "Mac의 방어 강도 저하가 허용폭보다 작은지")}
    cards = "".join(f'<div><h3>{label}</h3>{_badge(r["gates"][k])}<p>{hint}</p></div>'
                    for k, (label, hint) in summaries.items())
    platforms = "".join(_platform(name, r["platforms"][k]) for k, name in PLATFORMS.items())
    reasons = "".join(f"<li>{REASONS[code]}</li>" for code in a["blockers"])
    if reasons:
        reasons = f'<section><h2>확인이 필요한 항목</h2><ul>{reasons}</ul></section>'
    digests = {"릴리스 명세": r["manifest_sha256"]}
    for k, name in PLATFORMS.items():
        if r["platforms"][k]["artifact_sha256"]:
            digests[name] = r["platforms"][k]["artifact_sha256"]
    if r["authentication"]:
        digests.update({"독립 보고서": r["authentication"]["review_sha256"],
                        "검증 공개키": r["authentication"]["key_sha256"]})
    hashes = "".join(f'<dt>{k}</dt><dd><code>{v}</code></dd>' for k, v in digests.items())
    link = '<a href="#samples">기능 샘플</a>' if r["samples"] else ""
    return f'''<!doctype html><html lang="ko"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
    <title>ANTI-REA · {escape(r["release_id"])} 검증 보고서</title><style>{STYLE}</style></head>
    <body><header><div><b>ANTI-REA</b><nav><a href="#platforms">플랫폼</a>{link}<a href="#records">기록</a></nav></div></header>
    <main><div class="intro"><div class="line"><div class="kicker">RELEASE / {escape(r["release_id"])}</div>
    <small>{r["assessed_on"]} · UTC</small></div><h1>플랫폼 보증 보고서</h1><p>{escape(r["scope"])}</p></div>
    <div class="decisions">{cards}</div><section id="platforms"><h2>플랫폼별 근거</h2>
    <div class="scroll"><table><thead><tr><th>대상</th><th>배포 파일 SHA-256</th><th>릴리스 기능</th>
    <th>방어 강도 절대 기준</th></tr></thead><tbody>{platforms}</tbody></table></div>
    <p>동등성과 비열등성을 인정하려면 두 플랫폼이 각각 기능 검사와 방어 강도 절대 기준을 통과해야 합니다.
    미판정은 판단할 자료가 부족하다는 뜻입니다.</p></section>
    {reasons}{_criteria(r)}{_samples(r["samples"])}
    <section id="records"><h2>검증 기록</h2><p>파일 식별값은 SHA-256으로 계산했습니다.
    이 보고서는 작성일 기준입니다. 배포 전에는 원본 자료와 유효 기한을 다시 확인하세요.</p>
    <dl>{hashes}</dl></section></main></body></html>'''
