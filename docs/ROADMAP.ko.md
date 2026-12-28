# 로드맵

<p align="right">
  <a href="./ROADMAP.md">English</a> | <strong>한국어</strong>
</p>

TrustDex는 초기 단계입니다. 이 로드맵은 방향을 공유하며 릴리스를 약속하지 않습니다.

## 진행 상황

- TrustDex 0.6.0은 Claude Code와 Codex 권한의 안전한 실패 검사를 추가했습니다.
- TrustDex 0.7.0은 값이 제거되고 자체 일관성을 검증하는 권한 상태 스냅샷,
  자율성 확대 검토 게이트, 버전 지정 JSON 스키마 및 공개 적대적 권한 픽스처를
  추가합니다.
- TrustDex 0.8.0은 문서화된 Claude Code 및 Codex 우선순위를 위한 명시적 병합 소스
  검사, 스키마 v2 소스 구성 증거 및 안전하게 실패하는 스택 테스트를 추가합니다.
- TrustDex 0.9.0은 MCP 정책/출처 결과와 자동 도구 권한 사이의 값 없는 Claude/Codex
  연결, 버전 지정 스키마, 드리프트 검토 및 비활성 픽스처를 추가합니다.
- TrustDex 0.10.0은 명시적인 값 없는 런타임 인벤토리 계약, 실제 경계 대조,
  노출 드리프트 검토, 버전 지정 스키마 및 픽스처를 추가합니다.
- TrustDex 0.11.0은 정확한 런타임 인벤토리의 Ed25519 생성자 인증, 제한된 만료/캡처
  나이, 스키마 v2 인증 상태와 재사용·다른 키·미래 시각·변조·미인증 증거를
  안전하게 실패시키는 테스트를 추가합니다.
- TrustDex 0.12.0은 VS Code·Cursor용 IDE 확장 게이트(정확한 버전 고정, 설치 파일
  다이제스트, 서명된 재확인), 에이전트를 위한 버전 있는 실패 시 차단 `--decisions` 계약,
  엄격한 정책 검증, 서명된 Codex 설정 검토, Codex 설정용 TOML 렉서, 러너별 패키지 신원
  검사, 교체·폐기를 지원하는 `--keyset` 검증 키 허용 목록, 출력 카나리 점검을 추가합니다.
- TrustDex 0.13.0은 원자적이고 심볼릭 링크에 안전한 CLI 출력, 시간 제한이 있는 출처 조회,
  npm 게시 취소·무결성 메타데이터의 실패 시 차단, 크로스 플랫폼 경로 인식을 추가하고,
  0.13.1은 IDE 확장 트리에 자원 한도를 적용합니다.
- TrustDex 0.14.0은 `check-install`(npm, pnpm, yarn, bun, npx, pip, uv, uvx, pipx, poetry,
  pdm 설치 명령의 오프라인 분석과 레지스트리 메타데이터 검사)과, 위험한 설치·설정 변조·
  자격 증명 읽기·권한 우회·자동 실행 항목을 막는 `claude-hook` `PreToolUse` 가드를 추가합니다.
- TrustDex 0.15.0은 SSH로 보내는 명령을 검사하고, 0.15.1은 로컬 스크립트의 1회 승인을
  스크립트 SHA-256에 묶습니다.
- TrustDex 0.16.0은 멈춘 행동을 소유자만 Slack으로 승인하는 `slack-approver`를 추가하고,
  0.16.1은 입력 리디렉션으로 넘긴 자격 증명 파일을 비밀 접근으로 판단합니다.
- TrustDex 0.17.0은 Claude Code 훅을 한 번에 설정하는 `trustdex init`을 추가하고,
  0.17.1은 내장 권고로 알려진 악성 PyPI 릴리스를 차단합니다.
- TrustDex 0.17.2는 무결성 단계를 시작합니다. `provenance-dropped`는 이전 버전에 있던
  provenance가 없는 최근 npm 릴리스를 표시하고, 내장 권고는 탈취된 npm 릴리스를 차단합니다.
  릴리스에는 체크섬, SBOM, GitHub 증명이 함께 게시됩니다.
- TrustDex 0.17.3은 소스를 신뢰 등록할 때(`provenance npm`, `trust-source npm`) npm 빌드
  provenance를 패키지가 선언한 저장소와 비교하고, 소유권 이전·삭제된 릴리스·yank된
  릴리스용 레지스트리 드리프트 픽스처를 추가합니다.
- TrustDex 0.18.0은 소스를 신뢰 등록할 때 npm 빌드 provenance의 Sigstore 번들을 고정된
  신뢰 루트로 오프라인 검증하고, 스킬·플러그인·MCP JSON 적대적 픽스처와 그 과정에서
  드러난 파서 수정을 추가하며, 캡처한 Claude Code `system/init` 이벤트를 런타임 인벤토리로
  바꾸는 `inventory-claude-init`을 추가합니다. 테스트로 확인하는
  [호환성 매트릭스](COMPATIBILITY.ko.md), [스키마 안정성 규칙](SCHEMAS.ko.md),
  [설계 노트](DESIGN_NOTES.ko.md)도 함께 게시합니다.
- 0.18.0 이후: 캡처한 Codex `mcpServerStatus/list` 요청·응답용
  `inventory-codex-mcp-status`, [Devin CLI](DEVIN.ko.md)와 [Gemini CLI](GEMINI.ko.md)용
  MCP 설정 어댑터.
- 미출시: 출력 카나리 검사가 `provenance`, `trust-source`, `check-install`,
  `claude-hook`, `slack-approver`, `init`, 런타임 증거 명령을 포함한 모든 CLI 명령을
  실행하며, 검사에서 빠진 명령이 있으면 실패합니다.
- 미출시: `test/fixtures/adversarial-parsers`에 MCP JSON, Codex TOML, `SKILL.md`,
  플러그인 매니페스트용 적대적 파서 시험 자료(중복·이스케이프 키, `__proto__`, 깊은 중첩,
  잘못된 UTF-8, UTF-16, 너무 큰 파일, YAML 이스케이프·별칭)를 더했고, 지원하지 않는 경우는
  모두 실패로 닫힙니다.
- 미출시: 에이전트 가드의 경로 검사가 윈도우 드라이브 문자, `\\?\`·UNC 표기, 대소문자,
  `..`, 심볼릭 링크, 커널·펌링크 별칭, 홈 디렉터리 표기를 같은 대상으로 보며, 플랫폼별
  표기마다 시험이 있습니다.
- TrustDex 0.21.2는 내장 npm 악성 패키지 권고에 영향을 받는
  `obfuscation-detector` 릴리스와 `youseethemoney@1.0.1`, `zod-msg-tools@0.1.4`를 추가합니다.
- TrustDex 0.22.0은 윈도우 Claude Code의 `PowerShell` 도구와 Git Bash식 경로를 검사하고,
  `init`이 Git Bash를 통해 윈도우를 설정합니다.
- TrustDex 0.22.1은 내장 PyPI 악성 패키지 권고에 영향을 받는
  `graphflux` 릴리스를 추가합니다.
- TrustDex 0.22.2는 에이전트가 `trustdex init`으로 훅을 교체하거나 제거하지 못하게
  막고(`--uninstall`도 확인 절차 적용), 내장 악성 권고 목록을 검증된
  `src/malicious-advisories.jsonl` 데이터 파일로 분리합니다.
- TrustDex 0.22.3은 CLI 진입점을 `src/cli/` 아래 명령별 모듈로 분리합니다.
  동작은 바뀌지 않습니다.
- TrustDex 0.22.4는 에이전트 가드를 `src/guard/` 아래 규칙 모듈로 분리합니다.
  동작은 바뀌지 않습니다.
- TrustDex 0.22.5는 `trust-source --artifact`로 일반 파일을 나누어 읽어 메모리 사용량을
  제한하면서 npm 및 MCP Registry 아티팩트의 해시를 검증합니다.
- TrustDex 0.22.6은 내장 npm 악성 패키지 권고에 Baileys WhatsApp 라이브러리 포크
  10개의 해당 릴리스를 추가합니다.
- TrustDex 0.22.7은 내장 악성 패키지 권고에 npm Baileys WhatsApp 라이브러리 포크
  3개와 "Hades" 단계에서 탈취된 PyPI 패키지 5개의 해당 릴리스를 추가합니다.
- TrustDex 0.22.8은 내장 npm 악성 패키지 권고에 `grammy-tools@1.36.3`, `lilys-builder@1.0.0`과
  `kiki-agent`, `kiki-agent-lite`, `agentbootup`, `zwplayer-vue2x`,
  `oddsockets-react-native`의 탈취된 릴리스를 추가합니다.
- TrustDex 0.22.9는 Claude Code 훅으로 Grok Build 세션도 검사하고, Grok Build의
  설정, 훅, 폴더 신뢰 파일을 에이전트가 고치지 못하게 보호합니다.
- TrustDex 0.22.10은 npm 패키지 설명과 키워드에 Grok Build를 넣습니다.
- TrustDex 0.22.11은 가드 빈틈을 막습니다: 터미널을 흉내 낸 스스로 승인, 표준 입력으로 넘긴 스크립트, 자격 증명 저장소를 감싼 폴더와 글롭, 에이전트 설정 폴더 옮기기, MCP로 다는 슬랙 반응.
- TrustDex 0.22.12는 `~`, `/`, `..`가 든 평범한 코드를 막던 0.22.11의 오탐을 고칩니다.
- TrustDex 0.23.0은 슬랙 승인기가 한 번 쓰는 폰 인증번호(TOTP)를 받게 해, 터미널에서만 되던 변경도 컴퓨터 밖에서 허용할 수 있습니다.
- TrustDex 0.23.1은 설정할 때 폰 인증 키를 QR 코드로 보여 줍니다.
- TrustDex 0.23.2는 승인 화면을 한글로 보여 주고, 윈도우에서 쓴 설치 정책도 읽습니다.
- TrustDex 0.23.3은 슬랙 DM에 바로 보낸 인증번호도 받습니다.
- TrustDex 0.24.0은 내 무료 Cloudflare Worker에 배포한 페이지로 슬랙 승인을 Face ID(패스키)로 할 수 있게 합니다. 인증번호는 예비로 남습니다.
- TrustDex 0.24.1은 터미널 승인에도 인증번호를 묻고, 모든 MCP 도구를 검사하며, 파이프·다운로드한 코드를 읽고, 보호 폴더로의 복사를 검사합니다.
- TrustDex 0.25.0은 슬랙 승인기가 검증된 TrustDex 업데이트를 제안하고, 폰 인증번호나 Face ID로 승인하면 설치합니다. 새 버전마다 터미널에서 `trustdex init`을 칠 필요가 없습니다.
- TrustDex 0.25.1은 git 커밋·태그 메시지를 파일 경로로 읽지 않습니다. 메시지에 "~"나 " / "가 있는 평범한 커밋이 더 이상 막히지 않습니다.
- TrustDex 0.26.0은 Gemini CLI와 Codex 세션도 보호합니다. `trustdex init --agent gemini`, `--agent codex`, `--agent all`(찾은 에이전트 전부, yes 한 번)이 Claude Code 훅과 같은 검사를 하는 훅을 추가합니다. 에이전트가 SSH 로그인 파일이나 프로그램을 실행하는 git 설정을 바꾸기 전에 묻고, 에이전트 플러그인 설치와 12월 악성 릴리스를 더 막고, 모든 파일을 허용하는 규칙을 넓은 허용으로 판정합니다. Devin CLI와 Cursor는 아직 지원하지 않습니다. Devin CLI는 훅 도구 이름만 문서화하고 입력과 거부 출력 형식은 문서화하지 않았고, Cursor 훅 문서는 확인하지 못했습니다.
- TrustDex 0.27.0은 윈도우에서도 Gemini CLI·Codex 훅을 설정하고, 각 에이전트가 실제로 보호되는지 보여 주는 `trustdex doctor`, 저장소를 열기 전에 열 때 실행되는 파일을 검사하는 `trustdex scan-repo`, 터미널 없이 보호를 확인하고 설정하는 로컬 화면 `trustdex gui`를 더합니다.
- TrustDex 0.27.1은 GUI와 차단 안내를 쉬운 한국어나 영어로 보여 주고, GUI에 "모든 에이전트 보호하기" 버튼을 더하며, 띄어쓰기나 한글이 들어간 윈도우 사용자 폴더에서도 Gemini CLI·Codex 훅을 설정합니다(그런 폴더에 덜 된 복사본을 남기던 문제도 고쳤습니다).
- TrustDex 0.27.2는 0.27.1에 보안 점검에서 찾은 수정을 더한 것입니다. 훅이 자기가 실행하는 node 프로그램을 보호하고, 읽을 수 없거나 너무 큰 스크립트도 검사 대상으로 잡으며, 에이전트의 제한 시간 전에 거부로 답하고, 에이전트가 고른 글자가 승인 화면을 흐트러뜨리지 못하게 합니다. GUI 시작 주소는 한 번만 쓸 수 있고, 윈도우 실행 파일은 시작에 실패하면 모두 거부합니다. 0.27.1은 npm에 올리지 않았습니다.
- TrustDex 0.27.3은 윈도우에서 저절로 실행되는 곳(COM 등록, 파일 처리기 등, Git Bash에서도)을 더 검사하고, Node.js 26 JSON 버그(GHSA-x786-6gw9-p85p)를 doctor가 알려 주게 합니다. 0.27.2는 npm에 올리지 않았습니다.
- TrustDex 0.27.4는 너무 깊게 겹친 JSON을 읽기 전에 거절하고, 윈도우 자동 실행을 더하는 방법을 더 막으며, doctor 자체 시험을 셸 없이 init이 설치한 사본에만 돌리고, node를 보호하기 전에 설정한 훅을 알려 줍니다.
- TrustDex 0.27.5는 더 많은 비밀 저장 파일(에이전트 로그인, 클라우드·패키지 저장소 토큰, 윈도우 자격 증명 보관함 읽기)을 보호하고, 더 많은 패키지 설치 명령 형태(corepack, create/init, python -m 도구, 명령 감싸기, 다른 저장소 주소)를 검사하거나 알립니다. 0.27.4는 npm에 올리지 않았습니다.
- TrustDex 0.27.6은 2026년 말에 보고된 악성·탈취 npm 릴리스, 더 많은 윈도우·리눅스 자동 실행 경로(WMI 구독, 변수에 담은 레지스트리 키, systemd 유닛·타이머, at 작업), 그리고 올라가는 파일에 개인 정보가 들어가지 않게 하는 시험을 더합니다. 0.27.5는 npm에 올리지 않았습니다.
- TrustDex 0.27.7은 LeaderboardCoup 공격 뒤에 만든 악성 에이전트 스킬 감지(`trustdex scan-skills`, doctor·GUI의 설치된 스킬 검사, `skills add` 설치 검사, 악성 스킬 스크립트 실행을 막는 훅 검사)와 Cursor 지원을 더합니다. 0.27.6은 npm에 올리지 않았습니다.
- TrustDex 0.27.13은 확인 창(`trustdex approval-setup`)의 패스키 등록 요청(`POST /api/register/start`)에 JSON 본문을 보내 등록이 거절되던 버그를 고칩니다.
- TrustDex 0.27.12는 관리자 작업 메모를 npm 패키지에서 빼고, 출시마다 패키지 내용을 검사합니다.
- TrustDex 0.27.11은 막힌 동작을 폰 패스키로 허용할 수 있습니다(기본은 꺼짐, `trustdex remote-setup`).
- TrustDex 0.27.10은 오탐을 줄입니다. 에이전트 CLI에 넘긴 프롬프트를 데이터로 보고, 막을 때 무엇이 걸렸는지 보여 주며, 설정 폴더를 언급만 한 코드는 삭제로 보지 않습니다. 0.27.9는 npm에 올리지 않았습니다.
- TrustDex 0.27.8은 확인 창을 더합니다. 훅이 작업을 멈추면 로컬 창이 쉬운 말로 알려 주고, 본인의 지문·얼굴·PIN(`trustdex approval-setup`으로 등록한 패스키)으로 한 번 허용할 수 있습니다. 0.27.7은 npm에 올리지 않았습니다.

## 현재: 기본값만으로 모두를 보호

AI 에이전트가 넘쳐나고 있고, 에이전트를 쓰는 사람 대부분은 보안 전문가가 아닙니다. TrustDex는 기본값만으로 모두가 위험한 행동에 닿지 않게 지키고, 터미널에 익숙하지 않아도 쉽게 설정하고 확인할 수 있어야 합니다.

- 컴퓨터의 모든 에이전트를 macOS, 리눅스, 윈도우에서 한 번에 설정(`trustdex init --agent all`. Claude Code, Codex, Gemini CLI 완료)
- `trustdex doctor`: 각 에이전트가 실제로 보호되는지 쉬운 말로 보여 주고, 고치는 명령과 안전한 자체 시험 제공
- `trustdex scan-repo`: 받은 저장소를 에이전트나 편집기로 열기 전에, 열 때 코드를 실행하는 파일(에이전트 훅, 폴더를 열 때 실행되는 작업, 자동 적용 규칙)을 검사
- `trustdex gui`: 브라우저의 로컬 화면에서 보호 확인, 에이전트 설정, 허용 대기 작업 보기, 프로젝트 검사(이후 터미널 필요 없음)
- Devin CLI와 Cursor 훅(공식 문서가 도구 입력과 거부 답을 정하면)
- 더 빠른 악성 권고 갱신: 서명되고 오프라인으로 검증되는 권고 파일을 릴리스 사이에도 갱신하되, 검사 시점에는 네트워크를 믿지 않기
- 멈출 때마다 무엇을 왜 멈췄고 무엇을 하면 되는지 쉬운 한국어·영어로 안내

## 현재: 경계 강화

- MCP JSON, Codex TOML, 스킬 및 플러그인 매니페스트의 적대적 픽스처를 계속 확장
- Claude Code와 Codex 모두의 적대적 권한 픽스처를 계속 확장
- 사람이 읽을 수 있는 모든 출력에 비밀 값이 계속 포함되지 않는지 검증
- 크로스 플랫폼 소스 및 경로 정규화 개선
- 형식이 바뀔 때 [스키마 안정성 규칙](SCHEMAS.ko.md)을 최신으로 유지
- CI, CodeQL 및 릴리스 자동화를 재현 가능하고 검토 가능한 상태로 유지

## 다음: 실제 런타임 증거 강화

- 런타임이 권한 있는 안정적 인터페이스를 제공할 때만 구체적인 옵트인 어댑터 게시 (Claude Code와 Codex 변환기가 있음. Gemini CLI와 Devin은 기계 판독형 세션 인벤토리를 문서화하지 않음, [런타임 증거](RUNTIME_EVIDENCE.ko.md) 참고)
- 메시지 수준 생성자 서명 주변의 전송 보호 문서화
- 값 없는 보고서를 유지하면서 MCP 표시 범위 밖으로 실제 증거 확장
- 어댑터가 출시되면 [호환성 매트릭스](COMPATIBILITY.ko.md)를 어댑터/런타임 버전까지 확장 ([설계 노트](DESIGN_NOTES.ko.md))

## 그다음: 무결성 증명

- 레지스트리가 암호학적 해시를 제공할 때 변경 불가능한 패키지 아티팩트 검증
- npm이 사용하기 시작하면 npm 빌드 provenance의 Rekor v2 로그와 RFC 3161 타임스탬프 지원 (서명·인증서 체인·SCT·로그 항목·머클 포함 증명은 오프라인으로 검증하며, 고정된 신뢰 루트에는 [갱신 절차](TRUST_ROOT.ko.md)가 있음)
- 레지스트리 관찰을 정확한 패키지 버전 및 저장소 신원과 연결
- TrustDex 릴리스용 체크섬 또는 더 강력한 출처 게시
- 소유권 이전, 삭제된 릴리스, 게시 취소된 패키지 및 레지스트리 드리프트용 픽스처 추가

## 향후: 상호 운용성 확장

- 추가 에이전트 런타임 및 레지스트리용 어댑터 추가 (Devin CLI와 Gemini CLI의 MCP 설정과 권한 설정은 지원함. 다른 레지스트리는 아직 아님)
- 테스트 기반 호환성 매트릭스를 새 런타임과 레지스트리로 확장
- 조직 관리형 신뢰 저장소 및 검토 키 교체 탐색

## 도입 목표

프로젝트는 거짓 양성, 거짓 음성, 설정 형식 및 유지관리자 워크플로에 대해 민감하지 않은 피드백을 공유할 파일럿 사용자를 찾고 있습니다. 사용 관련 주장은 검증할 수 있을 때만 문서화합니다. 스타 수, 브랜딩 및 패키지 이름은 절대 보안 증거로 취급하지 않습니다.

## 참여 방법

실제 설정에서 TrustDex를 실행했다면 **Pilot feedback** 이슈 양식이 결과를 보고하는 가장 빠른 방법입니다. 그렇지 않으면 사용 사례와 민감 정보를 제거한 설정 형태를 설명하는 범위가 명확한 이슈를 여세요. 보안에 민감한 제안에는 예상 신뢰 경계와 우회 사례를 포함하세요.
