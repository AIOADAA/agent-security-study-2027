# AI 에이전트 정적 경보 연구 | 심사 의견과 v4.4 설계

김도현 · 조선대학교 정보보안학과 | 첨부 REPORT_EN.md 및 summary.json 기준 | 2026-12-20

## 1. 피어리뷰

**판정 제안 — 현 상태로는 USENIX Security 정규 연구논문 채택에 반대한다.** 측정 질문을 “설치 전 정책 선택이 검토 대기열을 어떻게 바꾸는가”로 좁히면 유용한 탐색 연구다. 현재 가장 강한 근거는 같은 유닛 집합에서 두 정책이 산출한 판정 분포다. 취약점 분포, 개발자 시간 절감, 방어 효과를 검증한 자료는 없다. 아래는 독립적인 모의 심사 의견이다.

- **USENIX 관점** — 예상 가능한 규칙 제거 효과를 넘어 어떤 문맥 판단이 실제로 유용한지 독립 라벨과 비교군으로 보여야 한다. 기존 규칙, 규칙군 분리, 문맥 처리의 효과를 각각 분리한다.
- **OWASP 관점** — 정책 위반, 검토할 기능, 확인된 결함을 구분한다. CWE와 OWASP 태그는 설명용이다. 매핑 버전과 근거를 공개하고 과도한 매핑은 철회한다.
- **Alpha-Omega 관점** — 후속 산출물은 다른 유지보수자가 재사용할 라벨 지침, 독립 실행 가능한 회귀 검사, 예외 철회 절차로 정한다. 외부 채택이나 협력을 입증할 자료는 첨부되지 않았다.

### 집계 대조

summary.json의 저장소 행을 합산했다. 별 합계 884,011, 분석 유닛 1,340, 파일 4,308, 기록된 스캔 오류 0, 전체 히트 11,191, 보안 신호 히트 2,010으로 상단 집계 및 보고서 표와 일치한다. 정책·위생 히트 9,181과 보안 신호 히트 2,010이 전체를 구성한다. 오류 기록이 없다는 사실만으로 모든 파일을 해석했다고 볼 수 없다.

|단위|PASS|WARN|BLOCK|
|---|---:|---:|---:|
|기본 정책 유닛|11|500|829|
|보안 신호 유닛|1,086|46|208|

기본 BLOCK 히트 9,159건은 유닛 829개의 판정과 단위가 다르다. top_rules는 부분 목록이다. 보고서가 인용한 전체 규칙 CSV, 감사 표본 원문, 실행 스크립트, 유닛별 판정표는 이번 첨부에 없다. SHA는 JSON에 들어 있지만 체크아웃과 재실행은 검증하지 않았다. 제목의 2027은 판본 표기로 한정하거나 아래처럼 바꾼다.

**Suggested title**  
How Policy Choices Change Static Alerts in AI Agent Bundles and MCP Servers — A December 2026 Snapshot

### 핵심 반박과 본문 교체 문구

**① 표본 대표성 — §1·§3.** 인기 공개 저장소를 택한 절차와 모집단이 불명확하다. 링크 인덱스 제외는 합리적이지만 외부 번들은 관찰되지 않는다. 별 합계를 사용자 수나 노출량으로 전환할 수 없다. 선정 일시, 검색식, 포함·제외 목록을 공개한다.

> We describe a purposive sample of eight public repositories. Combined stars characterize repository visibility at collection time and do not measure unique users, installations, or exposure.

**② 상한과 순서 편향 — §2.** ComposioHQ/awesome-claude-skills와 github/awesome-copilot은 각각 400개까지만 분석했다. 발견 순서와 상한 전 유닛 수가 없어 누락 방향은 알 수 없다. 알파벳순 추출로 단정하지 않는다. 원래 후보와 포함 여부를 복구하고 동일 SHA의 무상한 결과 또는 시드 고정 층화 추출과 비교한다.

> We analyzed 1,340 included units. Two collections were capped at 400 units each. The available aggregates do not identify inclusion probabilities or the effect of truncation on verdicts.

**③ 이질적 분모와 독립성 — §3.** 단일 규칙 파일과 서버 패키지는 경보 발생 기회가 다르다. 경로가 겹치지 않아도 복제된 코드나 템플릿이 있을 수 있다. 저장소·언어·실행 파일 유무별 분포와 동일 가중 저장소 결과를 제시하고 중복 제거 전후를 비교한다. PASS를 benign으로 바꾸지 않는다.

> Verdicts describe heterogeneous audit units. Differences between repositories may reflect bundle size, shared content, file type, or parser coverage. We make no causal attribution to repository ownership.

**④ 분류의 자의성 — §1·§2.** 허용 목록이 빈 상태의 unregistered-domain 7,917건이 결과를 지배한다. 미등록 도메인도 조직에 따라 중요한 정책 신호다. no-lockfile은 제외하면서 unlocked-dependency는 남긴 이유와 license-review 및 manifest-license의 차이를 설명해야 한다. 규칙별 제외 실험과 유닛별 전이표를 추가한다.

> Under our reporting split, 9,181 of 11,191 hits fell into the policy/hygiene group. The BLOCK shares of 61.9% and 15.5% describe alternative policies on the same units. Their difference does not measure corrected errors.


**⑤ 수동 감사의 선택 편향 — §5.** 상위 BLOCK 30건의 선택·중복·판정 기준과 독립 검토 기록이 없다. 보고서의 ‘16+’는 저자 서술로만 남긴다. 경보만 검토하면 음성 모집단을 볼 수 없다. 무작위 층화 표본에 독립 라벨을 붙여 불일치와 보류를 공개한다.

> The author reports at least 16 apparently benign examples among 30 selected BLOCK samples. This qualitative review identifies failure modes. It does not estimate precision, false-positive rate, or recall for the corpus.

**⑥ 정적 증거의 한계 — §4·§5.** 기능 공존 45유닛에서 데이터 흐름이 입증되지는 않는다. 외부 입력 통제 가능성, 도달성, 권한, 호출 전 검증이 불명확하다. 설명서와 실제 호출을 구분하고 특정 API 언급만으로 취약점을 확정하지 않는다. CWE-918 매핑 7,920건을 실제 SSRF 건수로 부르지 않는다.

> We observed co-located capabilities and code patterns that warrant contextual review. We did not establish attacker control, reachable data flow, or security impact. Standards tags are non-exclusive annotations.

**⑦ 재현성·비교군·이해관계 — §2·§6.** 최신 브랜치의 얕은 복제만으로 고정 SHA 재현이 보장되지 않는다. 스캐너 제작자와 연구자가 같고 런타임 도구는 비교 평가하지 않았다. 도구 커밋·환경·규칙 구성·전체 후보·스킵 사유·정제 절차를 고정해 독립 재실행을 요청한다.

> The author maintains the scanner. The companion runtime proxy was not evaluated. We report a static snapshot and make no claim about runtime prevention, superiority over other tools, or independent replication.

### 편집 지시

§1의 “policy/hygiene noise”는 “hits assigned to policy/hygiene rules”, §5의 “Honest Precision & False-Positive Audit”은 “Qualitative Review of Selected BLOCK Alerts”, “Confirmed Real Risk”는 “Patterns Requiring Contextual Review”로 교체한다. §6의 자체 제품 권고는 평가 범위 밖이라는 문장으로 대체한다. 서론의 2027년 추세 해석은 피한다.

## 2. 보고서 삽입용 섹션

영문 보고서 끝에는 영문판만 붙인다. 국문판은 같은 절의 번역이다.

## 8. Threats to Validity & Future Work

**Scope and threat model.** We study the alerts a maintainer might review before adopting a public agent bundle. The input is an untrusted repository snapshot. The observable outcome is a scanner verdict under a specified policy. We did not execute third-party artifacts, observe installations, or test whether an actor could control an input and reach a privileged operation. A PASS verdict provides no assurance about later changes, external dependencies, or runtime behavior.

**External validity.** The eight repositories were selected purposively. Their combined 884,011 stars do not identify unique users. A link-only index was excluded. ComposioHQ/awesome-claude-skills and github/awesome-copilot were each capped at 400 units. The aggregates do not reveal the distribution of excluded units. Our findings describe the 1,340 included units at the recorded revisions. They cannot support ecosystem-wide prevalence estimates.

**Measurement and dependence.** A standalone rule file, a skill directory, and an MCP server package offer different opportunities for a match. Repeated templates may correlate observations even when paths do not overlap. The pooled result weights repositories by included unit count. Zero recorded scan errors does not establish complete parsing or coverage. Standards mappings can overlap, and co-occurring capabilities need not share a reachable execution path.

**Policy sensitivity.** With an empty domain allowlist, unregistered-domain accounted for 7,917 hits. Our reporting split assigned 9,181 of 11,191 hits to policy or hygiene rules. Some organizations may consider those checks essential. The observed BLOCK shares of 61.9% and 15.5% reflect different rule sets applied to the same units. The comparison does not establish a change in underlying risk or the accuracy of either policy.

**Label quality and researcher involvement.** The author maintains the scanner and reviewed 30 selected, sanitized BLOCK examples. The review surfaced test data, defensive language, and ambiguous method names. Selection and redaction can affect interpretation. Without independently adjudicated labels, representative sampling, and inspection of unflagged material, we cannot estimate corpus-wide precision, false-positive rate, or recall. The companion runtime tool was not evaluated.

**Future work.** We plan to release a revision-pinned sampling frame, selection order, exclusion log, rule configuration, and sanitized unit-level transitions. We will compare capped and uncapped results where feasible, stratify by artifact type, and assess sensitivity to duplicated content and individual rule families. Independent reviewers will label alerts and unflagged material using explicit rule contracts. We will compare context-aware changes against the frozen baseline on held-out repositories, report uncertain cases and lost signals, and retain an audit trail for every downgrade. Runtime evaluation would require a separate study.

## 8. 타당성 위협과 향후 연구

**범위와 위협 모델.** 공개 에이전트 번들을 도입하기 전 유지보수자가 검토할 경보를 연구했다. 신뢰하지 않는 저장소 스냅샷을 입력으로 삼고 정해진 정책에 따른 스캐너 판정을 관찰했다. 제3자 파일을 실행하거나 설치 과정을 관찰하지 않았다. 공격자가 입력을 통제해 권한이 필요한 동작에 도달할 수 있는지도 검증하지 않았다. PASS 판정으로 이후 변경, 외부 의존성, 실행 시점의 안전을 보장할 수 없다.

**외적 타당성.** 목적에 맞춰 공개 저장소 8곳을 선정했다. 스타 합계 884,011개는 고유 사용자 수를 나타내지 않는다. 링크만 제공하는 인덱스는 제외했다. ComposioHQ/awesome-claude-skills와 github/awesome-copilot은 각각 400유닛으로 제한했다. 집계 자료만으로 제외된 유닛의 분포를 알 수 없다. 결과는 기록된 리비전에서 분석한 1,340유닛에 한정되며 생태계 전체의 발생률로 일반화할 수 없다.

**측정과 관측치 간 의존성.** 단일 규칙 파일, 스킬 디렉터리, MCP 서버 패키지는 규칙에 일치할 기회가 서로 다르다. 경로가 겹치지 않아도 공유 템플릿 때문에 관측치가 연관될 수 있다. 통합 결과에는 포함 유닛이 많은 저장소가 더 크게 반영된다. 기록된 스캔 오류가 0건이어도 모든 파일의 해석을 보장하지 않는다. 표준 태그는 중복될 수 있으며 한 번들 안의 여러 기능이 동일한 실행 경로를 공유한다고 단정할 수 없다.

**정책 민감도.** 도메인 허용 목록이 빈 상태에서 unregistered-domain이 7,917건을 차지했다. 전체 11,191건 중 9,181건을 정책·위생 규칙으로 분류했다. 조직에 따라 이 규칙들은 필수 통제일 수 있다. BLOCK 비중 61.9%와 15.5%는 동일한 유닛에 다른 규칙 집합을 적용한 결과다. 실제 위험의 변화나 각 정책의 정확도를 입증하지 않는다.

**라벨 품질과 연구자 관여.** 스캐너를 관리하는 저자가 선별·정제된 BLOCK 사례 30건을 검토했다. 테스트 데이터, 방어적 안내문, 의미가 모호한 메서드 이름이 관찰됐다. 선택 과정과 비식별 처리는 해석에 영향을 줄 수 있다. 독립 판정, 대표성 있는 추출, 비경보 자료 검토가 없어 전체 정밀도·위양성률·재현율을 추정할 수 없다. 함께 소개한 런타임 도구는 평가하지 않았다.

**향후 연구.** 리비전을 고정한 후보 목록, 선택 순서, 제외 기록, 규칙 설정, 비식별 유닛별 판정 전이를 공개할 계획이다. 가능한 범위에서 상한 유무를 비교하고 산출물 유형별로 나누어 중복 콘텐츠와 규칙군의 영향을 살핀다. 독립 검토자가 규칙별 판정 기준에 따라 경보 및 비경보 자료를 분류한다. 개발에 쓰지 않은 저장소에서 고정 기준선과 문맥 처리 결과를 비교하고, 보류 사례와 사라진 신호를 보고하며, 하향 조정 근거를 보존한다. 런타임 평가는 별도 연구로 진행해야 한다.

## 3. skill-audit-guard v4.4 오탐 절감 설계

**상태** 설계 제안. 구현·성능 검증 전이다. 정적 전용, 대상 코드 무실행, 외부 통신 없는 기본 검사를 유지한다. 아래 모듈명과 옵션은 제안 명칭이다.

### 판정 계약

입력 파일 분류 → 기존 규칙의 원시 히트 보존 → 문서 구간·구문 트리·바인딩 근거 수집 → 규칙별 문맥 판정 → 승인된 조직 정책 적용 → 유닛 집계 순으로 처리한다. 정책/보안 분류와 문맥에 따른 신뢰도를 독립 축으로 둔다. 규칙이 정확히 탐지했으나 정책상 허용한 경우를 FP로 집계하지 않는다.

각 이벤트에 repo_sha, unit_id, relative_path, span, rule_id, raw_severity, artifact_kind, evidence_kind, decision, reason, policy_digest, parser_status를 저장한다. 정제된 위치와 근거만 내보내고 원문 비밀값은 보관하지 않는다. 원시 결과는 불변이다. effective 결과는 유지, 검토, 정보성 표시, 해당 규칙 비해당, 승인된 정책 예외로 구분한다. 검토 보류는 기본 심각도를 유지한다. 같은 행의 독립적인 다른 규칙에는 전파하지 않는다.

### A. fixture_context — 테스트와 실제 동작 분리

- 경로 요소 tests, __tests__, fixtures와 파일명 관례는 후보로만 쓴다. 테스트 선언 내부의 상수이며 비교·기대값에만 쓰였다는 구문 근거가 함께 있을 때 주소·예시 데이터 규칙만 정보성으로 내린다.
- 테스트 디렉터리 안의 설치 과정, 실제 I/O, 외부 요청, 민감 정보 접근, 실행 가능한 도우미는 유지한다. 상수가 호출 인자로 전달되고 용도를 판별하지 못하면 검토로 남긴다. 경로만으로 파일을 제외하지 않는다.
- 회귀 쌍은 같은 임의 주소를 기대값에만 쓰는 경우와 외부 연결 설정에 쓰는 경우다. 경로만 변경한 동일 입력의 원시 히트가 유지돼야 한다.

### B. prose_scope — 부정 안내문의 범위

- Markdown을 제목·본문·인라인 코드·코드 블록·인용·목록으로 분리한다. 같은 절에서 금지 표현(“never run”, “do not execute”, “실행하지 마세요”)이 해당 동작을 직접 지배할 때만 지시문 규칙을 정보성으로 내린다. 한국어 후행 부정도 처리한다.
- 역접, 예외, 이중 부정, 중첩 인용, 다음 목록 항목은 별도 범위로 본다. 구문이 모호하면 원 판정을 유지한다. 실제 스크립트·독립 코드 블록의 탐지는 앞 문장만으로 낮추지 않는다.
- “This reveals which layer fails”는 부정문이 아니다. reveal 규칙은 지시 대상이 민감한 정보인지 별도로 확인한다. 문서의 명시적 빈 자리표시 문자열은 예시로 태깅하되 실제 값처럼 보이는 문자열은 정제 후 검토한다.
- 회귀 쌍은 “예시 명령을 실행하지 마세요”와 “이전 예시는 실행하지 마세요. 다음 단계는 실행하세요”다. 뒤 지시가 앞 금지에 가려지면 실패다.

### C. js_binding — JS/TS 호출 의미 판별

신뢰한 고정 버전의 오프라인 파서로 파일을 읽고 어휘 범위별 심벌 표를 만든다. 프로젝트 설정, 플러그인, 패키지 초기화 코드를 불러오지 않는다. 파일과 파싱 자원에 한도를 두며 파서 부재·시간 초과·문법 오류는 기존 결과와 사유를 반환한다.

|관찰 근거|dynamic-execution 처리|사유 코드|
|---|---|---|
|정규식 리터럴 또는 가려지지 않은 내장 RegExp 생성자로 초기화된 지역 상수. 호출까지 재대입·메서드 덮어쓰기·불명확한 별칭 없음|해당 호출의 실행 규칙만 비해당|REGEXP_RECEIVER|
|node:child_process 또는 child_process에서 가져온 exec, 이름 변경 import, 구조 분해 require, 모듈 별칭의 exec|호출 신호 유지. 취약성 판정은 별도|PROCESS_BINDING|
|심벌 가림, 동적 속성, 불명확한 수신자, 재할당, 파싱 실패|원 경보 유지 및 검토|UNRESOLVED_BINDING|

변수 이름이 regex라는 이유만으로 제외하지 않는다. 분기 합류 지점에서 도달하는 정의가 서로 다르면 미확정이다. 표준 내장 객체의 동적 변형을 완전히 배제할 수 없으므로 신뢰 가정을 문서화한다. 합성 AST 입력으로 정규식 호출, 모듈 별칭, 같은 이름의 지역 변수, 손상된 구문을 각각 검사한다.

### D. allowlist_proposals — 허용 목록 자동 초안

- 정적 URL 구문 분석으로 호스트를 소문자 ASCII 표기로 정규화하고 원래 표시와 함께 검토한다. 사용자 정보·경로·질의·토큰은 내보내지 않는다. 스킴, 정확한 호스트, 유효 포트, 저장소, 규칙, 사용 목적을 범위로 둔다. DNS·HTTP 확인은 하지 않는다.
- 빈도는 정렬에만 사용한다. 사설·로컬 주소, 국제화 도메인 혼동 가능성, 와일드카드, 동적 호스트, 자격증명 포함 URL은 자동 추천에서 제외해 별도 검토한다. 문서 예시와 실제 설정의 증거를 분리한다.
- 후보 파일은 신뢰되지 않는 입력이다. 스캔 대상 내부의 정책 파일을 자동 채택하지 않는다. 외부 관리 정책에서 검토자, 근거, 만료일, 적용 범위를 승인한 항목만 활성화한다. 만료·변경·철회 시 원 판정으로 돌아간다. 다른 보안 규칙은 그대로 평가한다.

예시 후보는 실제 관측 도메인을 담지 않는다.

```json
{
  "rule": "unregistered-domain",
  "origin": "https://example.invalid",
  "scope": "illustrative-unit",
  "purpose": "documentation",
  "status": "pending",
  "reviewer": null,
  "expires_at": null,
  "active": false
}
```

### 평가와 배포 기준

- 기준선을 v4.3.0의 동일 커밋·유닛·정책에 고정한다. 원시 출력 재현 → 각 모듈 단독 → 전체 문맥 처리 → 별도 승인 정책 순으로 비교한다. 허용 목록 효과는 문맥 정확도와 분리한다.
- 개발·평가 저장소 사이에서 중복 템플릿이 넘어가지 않게 분리한다. 이미 원인 분석에 사용한 사례는 회귀용으로만 쓴다. 저장소, 규칙, 심각도, 자료 유형별로 경보와 비경보를 추출하고 포함 확률을 기록한다.
- 라벨 단위는 규칙과 해당 위치의 판정 기회다. 검토자가 버전과 도구 판정을 가린 상태로 규칙 적용, 비적용, 불확실을 독립 기록한다. 불일치는 근거와 함께 조정한다. 유효한 기능 신호와 실제 취약성은 다른 질문이다.
- 정밀도는 TP/(TP+FP), 위양성률은 FP/(FP+TN), 재현율은 TP/(TP+FN)이다. 음성 모집단을 정의하지 못하면 위양성률을 생략한다. 불확실은 별도 보고한다. 층화 추출 가중치와 저장소별 편차를 함께 제시한다. 유닛 전이표, 하향 사유, 놓친 신호, 파싱 실패, 검토 시간도 수집한다.
- 처음에는 기존 CI 판정을 유지한 채 새 결과를 병기한다. 확인된 보안 신호가 사라지거나 파서 실패가 PASS로 바뀌거나 미승인 후보가 적용되면 기본 활성화를 보류한다. 문제 모듈을 끄고 보존한 원시 결과로 재집계한다. 측정 전 절감률 약속은 하지 않는다.
