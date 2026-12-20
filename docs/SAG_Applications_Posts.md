# skill-audit-guard | 지원서와 공개 글

작성 기준은 2026년 12월 20일 첨부 자료다. 영문과 국문은 같은 신청서의 언어별 대안이다. 지원 및 게시 전 실제 공개 저장소의 버전, 보고서 경로, 공동 작업자, 신청 자격을 대조한다. 공개 글에 비공개 자료나 확인되지 않은 취약점 주장을 덧붙이지 않는다.

## 1. OpenAI Codex Open Source Fund

[공식 신청서](https://openai.com/form/codex-open-source-fund/) · Project — skill-audit-guard · GitHub — https://github.com/AIOADAA/skill-audit-guard

### Brief description of the project

I maintain skill-audit-guard, an open-source scanner for reviewing AI agent skills and plugins before installation. It inspects files without running the code under review. In a study of 1,340 units across eight public repositories, 9,181 of 11,191 matches came from rules I grouped as policy and hygiene checks. Reviewing selected alerts also exposed problems in my own rules. A regular-expression method could look like process execution, and a warning could look like an instruction. I want maintainers to see why a rule fired and which evidence supports the verdict.

### How would you use API credits for your project?

I would use Codex CLI to draft parser tests and review small changes against a frozen baseline. I would use OpenAI models to generate paired, synthetic examples in Korean and English that vary one detail at a time, such as whether a sentence recommends or prohibits an action. I would send only synthetic or reviewed, sanitized material. Human reviewers would label held-out examples independently of model suggestions. I would publish the fixtures, evaluation scripts, and a record of both corrected alerts and missed signals. The released scanner would continue to work offline without an API key.

### 프로젝트 소개

설치 전에 AI 에이전트 스킬과 플러그인을 살펴보는 오픈소스 검사기 skill-audit-guard를 관리하고 있습니다. 검사 대상 코드는 실행하지 않습니다. 공개 저장소 8곳의 1,340유닛을 분석했을 때 전체 11,191건 중 9,181건이 제가 정책·위생 항목으로 분류한 규칙에서 나왔습니다. 직접 사례를 읽어 보니 제 검사기가 정규식 메서드를 프로세스 실행으로, 금지 안내문을 실행 지시로 해석하는 문제도 있었습니다. 유지보수자가 경보의 근거를 직접 판단할 수 있게 개선하려 합니다.

### API 크레딧 활용 계획

Codex CLI로 파서 테스트 초안을 만들고 작은 변경마다 기준 버전과 비교하겠습니다. OpenAI 모델로 실행을 권하는 문장과 금지하는 문장처럼 한 가지 조건만 다른 한국어·영어 합성 예시를 만들겠습니다. 입력은 합성 자료와 검토를 마친 비식별 자료로 제한합니다. 평가용 사례는 모델 제안을 보지 않은 검토자가 판정하도록 설계하겠습니다. 테스트 자료와 평가 스크립트, 바로잡은 경보와 놓친 신호를 함께 공개하겠습니다. 배포하는 검사기는 API 키 없이 오프라인에서 작동하도록 유지하겠습니다.

공동 작업자란에는 실제 참여자와 역할만 기재한다. 독립 검토자는 향후 모집 계획이며 현재 참여자로 기재하지 않는다.

## 2. Alpha-Omega Alpha Grant | Q1 2027

[신청 안내](https://alpha-omega.dev/grants/how-to-apply/) · [분기별 일정](https://alpha-omega.dev/blog/announcing-the-new-alpha-omega-seasonal-grant-program/) · 1월 1–31일 초기 접수. 아래 문안은 공동 설계에 앞서 제안할 범위다.

### A reusable test suite for context-sensitive agent security checks

I am seeking support to make pre-installation checks easier for open-source maintainers to verify. In a static study of eight public repositories, the default policy of my scanner marked 829 of 1,340 units as BLOCK. A separate view retaining security-signal rules marked 208. These counts describe the effect of policy choices. A review of 30 selected examples revealed a more specific maintenance problem. Rules could confuse test data with operational settings or interpret defensive prose as an instruction.

I propose to publish a reusable corpus of sanitized contrast cases, a labeling guide, and a regression runner that other scanner authors can use independently. The work would cover fixture context, negation, JavaScript method resolution, and reviewable domain exceptions. Each change would preserve the original alert and explain any downgrade.

I would welcome co-design on sampling, independent review, and release criteria. The proposed acceptance test is a reproducible comparison on held-out repositories, including a review of lost signals and unresolved cases. Grant support would fund implementation, reviewer time, and documentation. I would maintain the tests alongside the rules and document how downstream projects can challenge a label or revoke an exception.

### 에이전트 보안 검사 도구가 함께 쓸 수 있는 문맥 판정 테스트

오픈소스 유지보수자가 설치 전 검사 결과를 직접 검증할 수 있도록 지원을 요청합니다. 공개 저장소 8곳을 검사했을 때 제가 관리하는 도구의 기본 정책은 1,340유닛 중 829개를 차단 대상으로 표시했습니다. 보안 신호 규칙만 남긴 화면에서는 208개였습니다. 이 차이는 정책 선택의 영향을 보여 줍니다. 선별 사례 30건을 읽으면서 테스트 데이터를 실제 설정으로 보거나 보안 안내문을 실행 지시로 해석하는 문제도 발견했습니다.

다른 검사기 개발자도 독립적으로 사용할 수 있도록 비식별 대조 사례, 판정 지침, 회귀 테스트 실행기를 공개하려 합니다. 테스트 데이터의 용도, 부정문 범위, 자바스크립트 메서드의 실제 의미, 도메인 예외 승인 절차를 다룹니다. 경보를 낮출 때마다 원래 판정과 변경 근거를 보존하겠습니다.

표본 선정과 독립 검토, 배포 기준을 Alpha-Omega와 함께 설계하고 싶습니다. 개발에 쓰지 않은 저장소에서 결과를 재현하고, 놓친 신호와 판정을 보류한 사례까지 검토하는 것을 완료 기준으로 제안합니다. 지원금은 구현, 검토 인력, 문서화에 사용하겠습니다. 테스트를 규칙과 함께 관리하고 외부 프로젝트가 라벨에 이의를 제기하거나 예외를 철회하는 방법도 기록하겠습니다.

## 3. 국내 대학생 정보보호 학술대회 | 국문과 영문 독립 원고

학회가 특정되지 않아 일반 초록 형식으로 작성했다. 익명 심사에서는 이름과 소속을 제거한다. 인쇄용 파일은 언어별 한 면으로 구성했다.

AI 에이전트 번들의 정적 경보에 정책 규칙이 미치는 영향
김도현 · 조선대학교 정보보안학과

연구 배경
AI 에이전트용 스킬과 플러그인에는 자연어 지시문과 실행 가능한 도우미가 함께 들어 있다. 설치 전에 두 자료를 같은 규칙으로 검사하면 보안상 주의할 동작을 설명하는 문장도 차단 사유가 될 수 있다. 본 연구는 정책 점검과 보안 신호를 구분할 때 검토 대상이 어떻게 달라지는지 조사했다.

연구 방법
공개 스킬, 플러그인, Cursor 규칙, MCP 서버 저장소 8곳에서 1,340유닛과 4,308파일을 분석했다. 대규모 저장소 두 곳에는 각각 400유닛 상한을 적용했다. skill-audit-guard v4.3.0으로 대상 코드를 실행하지 않고 검사했다. 도메인 허용 목록을 비운 기본 판정과 미등록 도메인, 라이선스 검토 등 정책·위생 규칙을 제외한 판정을 같은 유닛에서 비교했다. 규칙 일치 건수와 유닛별 최종 판정을 구별했다.

결과
전체 11,191건 중 정책·위생 규칙은 9,181건(82.0%)이었고, 그중 미등록 도메인이 7,917건이었다. 보안 신호로 분류한 규칙은 2,010건이었다. 기본 정책에서 BLOCK 판정을 받은 유닛은 829개(61.9%)였고, 보안 신호만 반영한 경우는 208개(15.5%)였다. 선별한 BLOCK 사례 30건을 검토한 결과 테스트용 주소, 실행 금지 안내문, 자바스크립트 정규식 메서드가 경보를 유발하는 사례를 확인했다.

논의와 한계
동일한 자료에서도 정책 설정에 따라 검토 대상의 규모가 크게 달랐다. 미등록 도메인을 엄격히 관리하는 조직이라면 해당 경보를 별도로 보존할 이유가 있다. 따라서 정책 근거와 코드 문맥을 함께 제공하는 방식이 적절하다. 이번 표본은 공개 저장소 일부에 한정되고 수동 검토도 무작위로 이뤄지지 않았다. 관찰된 차이로 전체 오탐률이나 실제 취약점 비율을 추정할 수 없다. 향후 독립 라벨과 비경보 표본을 확보해 문맥 처리 과정에서 놓치는 신호까지 평가할 계획이다.

주제어 · AI 에이전트, 정적 분석, 소프트웨어 공급망, 오탐, MCP

---

How Policy Rules Shape Static Alerts in AI Agent Bundles
Dohyeon Kim · Department of Information Security, Chosun University

Background
Agent bundles combine natural-language instructions with executable helpers. A warning against a dangerous operation can contain the same terms as an instruction to perform it. We examined how the choice of reporting policy changes the set of units referred for review.

Methods
We used skill-audit-guard v4.3.0 to inspect 1,340 units and 4,308 files from eight public repositories covering skills, plugins, Cursor rules, and MCP servers. Two collections were capped at 400 units each. No third-party code was executed. We compared the default policy with an empty domain allowlist against a view excluding policy and hygiene rules, including unregistered domains and license review. We counted individual rule matches separately from unit verdicts.

Results
Of 11,191 matches, 9,181 (82.0%) fell into the policy and hygiene group, including 7,917 unregistered-domain matches. The remaining rules produced 2,010 matches. The default policy assigned BLOCK to 829 units (61.9%). The security-signal view assigned BLOCK to 208 units (15.5%). A qualitative review of 30 selected BLOCK examples identified matches involving test addresses, defensive prose, and JavaScript regular-expression methods.

Discussion and limitations
The choice of policy substantially changed the review queue for identical inputs. Organizations with strict domain controls may still need the excluded checks. Reporting the policy rationale alongside source context would help maintainers interpret these decisions. Purposive repository selection, collection caps, and nonrandom manual review limit inference. The comparison cannot establish vulnerability prevalence or a corpus-wide false-positive rate. Future evaluation will use independent labels and unflagged samples to measure signals lost through contextual filtering.

Keywords · AI agents, static analysis, software supply chain, false positives, MCP

## 4. 공개 게시물

공개용 원문이 저장소에서 실제로 열리는지 확인한 뒤 게시한다. Reddit 링크 게시 방식은 해당 커뮤니티의 현행 규칙에 맞춘다. 아래는 각각 독립된 초안이다.

### GeekNews

**AI 스킬 검사기에서 ‘실행하지 마세요’도 경보가 됐습니다**

제가 만든 오픈소스 정적 검사기 skill-audit-guard로 공개 저장소 8곳의 스킬과 플러그인, Cursor 규칙, MCP 서버를 살펴봤습니다. 대상 코드는 실행하지 않았습니다.

전체 경보 11,191건 중 7,917건은 허용 목록에 없는 도메인이었습니다. 처음부터 허용 목록이 비어 있었으니 결과를 해석할 때 가장 먼저 밝혔어야 할 설정이었습니다.

1,340유닛 중 기본 정책으로 BLOCK이 뜬 건 829개였습니다. 정책·위생 규칙을 따로 분리하니 208개였습니다. 이 차이를 오탐이 해결된 수치로 해석할 수는 없습니다.

더 흥미로운 건 제 검사기가 틀린 이유였습니다. 실행을 말리는 안내문과 정규식의 exec 메서드도 잡았습니다. 직접 읽은 건 선별한 BLOCK 30건이라 전체 오탐률은 모릅니다. 큰 저장소 두 곳에는 각각 400유닛 상한도 있었습니다.

다음 버전에서는 원래 경보와 판정을 바꾼 이유를 함께 남기려 합니다. 팀에서 정책 위반과 코드 검토가 필요한 경보를 어떻게 구분하시는지 궁금합니다.

https://github.com/AIOADAA/skill-audit-guard

### Reddit · r/netsec

**Title — Static triage of 1,340 agent units: how an empty domain allowlist shaped BLOCK verdicts**

**Link —** https://github.com/AIOADAA/skill-audit-guard

**Author comment**

I maintain the scanner used in this study. I inspected 4,308 files in eight public repositories without executing third-party artifacts. Two collections were capped at 400 units each.

With an empty domain allowlist, unregistered-domain accounted for 7,917 of 11,191 matches. At the unit level, 829 of 1,340 received BLOCK under the default policy. A view excluding policy and hygiene checks returned 208 BLOCK verdicts. Neither count establishes exploitability.

I reviewed 30 selected BLOCK examples. Test literals, negated instructions, and RegExp.exec calls were among the misleading matches. The selection was nonrandom, and I have no labeled negative population from which to estimate a false-positive rate.

For the next evaluation I plan to separate rule applicability from security impact, preserve raw verdicts, and review lost signals on held-out repositories. I would especially value feedback on defining comparable negative examples across prose and source code.

### Reddit · r/ClaudeAI

**Title — My skill scanner flagged a warning telling readers not to run a command**

I built an offline scanner to review agent skills before installation. While reading its alerts, I found a case where the most important word in the sentence was “never.” My rule picked up the command and missed what the author was telling readers to do.

This came up during a static review of eight public repositories covering several agent ecosystems. I manually reviewed 30 selected BLOCK examples. That sample also included test data and a JavaScript regex method. I can’t say how common these errors are across Claude skills.

I’m considering a review screen that shows the matching sentence, the original verdict, and the reason for any downgrade. I’d keep executable code visible even when the surrounding paragraph is a warning.

When you review a skill, what context would you want to see before deciding whether to install it?

Disclosure — I maintain skill-audit-guard. https://github.com/AIOADAA/skill-audit-guard

### GitHub Discussions / README

**December 2026 study — Reading static alerts in context**

I used skill-audit-guard v4.3.0 to examine public agent artifacts without running them. The study covers eight repositories, 1,340 included units, and 4,308 files. Two collections were capped at 400 units each.

|Reporting policy|PASS|WARN|BLOCK|
|---|---:|---:|---:|
|Default, empty domain allowlist|11|500|829|
|Security-signal rules only|1,086|46|208|

The rows describe the same units. Of 11,191 individual matches, 9,181 were assigned to policy and hygiene checks. Organizations may still want to enforce those checks.

I reviewed 30 selected BLOCK examples and found cases where my rules missed context. A test literal could resemble a live setting. A prohibition could resemble an instruction. A regular expression and a process API could share a method name. These examples do not establish an overall error rate.

For v4.4 I plan to keep the raw evidence, explain contextual decisions, and test whether useful signals disappear. Contributions are welcome in the form of minimal synthetic examples with an expected rule decision and a short rationale. Please leave out credentials, private code, and live targets.

Study files — REPORT_EN.md and summary.json. The latter includes repository revisions and aggregate results. No runtime defense was evaluated.
