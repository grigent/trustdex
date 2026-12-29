# 유지보수 인계

<p align="right">
  <a href="./HANDOFF.md">English</a> | <strong>한국어</strong>
</p>

이 문서는 다른 코딩 에이전트(예: Codex)가 TrustDex 유지보수를 직전 작업에 이어서 할 수 있게 정리한 것입니다. 먼저 [AGENTS.md](../AGENTS.ko.md)를 읽으세요. 그 개발 규칙, 리뷰 기준, "자동화된 유지보수자" 규칙이 그대로 적용되며 이 문서보다 우선합니다.

2026-12-20, 0.27.5 릴리스 시점의 상태입니다(`main`은 `release: publish TrustDex v0.27.5` 커밋). 0.25.0부터 0.27.x까지의 내역은 CHANGELOG와 로드맵 진행 줄에 있고, 이 페이지에는 이어서 작업하는 데 필요한 것만 적습니다.

## TrustDex가 하는 일

로컬에서 동작하는 Node.js CLI(Node 20 이상, 런타임 의존성 없음)입니다.

- MCP 서버, 스킬, 플러그인, IDE 확장, 에이전트 권한 설정을 검사하고 통과시킬지 정합니다(`inspect`, `gate`, `approve`/`recheck`, 권한 상태와 런타임 증거).
- 패키지 설치를 실행 전에 검사합니다(`check-install`).
- Claude Code와 Grok Build의 PreToolUse 훅(`claude-hook`, `init`으로 설치)으로 위험한 명령, 비밀 읽기, 에이전트 설정 변조, 시작 항목, TrustDex 자체 변경을 멈춥니다.
- 멈춘 작업을 소유자가 한 번만 승인할 수 있습니다(터미널의 `allow-once`, 또는 선택 사항인 `slack-approver`에서 ✅ 반응, 휴대폰 인증번호(TOTP), 패스키/Face ID).

## 코드 구성

| 경로 | 내용 |
| --- | --- |
| `bin/trustdex.mjs` | CLI 진입점, `src/cli/*`로 넘김 |
| `src/cli/` | 명령 처리(`inspect`, `gate`, `hook`, `init`, `snapshot`, `runtime`, 사용법, 메시지) |
| `src/guard/` | 영역별 훅 규칙: 명령, 경로, 비밀, 원격 코드, 에이전트 우회, 설정과 시작 항목, MCP 도구 인자, 자기 보호(`trustdex-self.mjs`) |
| `src/agent-guard.mjs`, `src/powershell-guard.mjs` | 가드용 명령 해석(POSIX 셸, PowerShell) |
| `src/claude-hook.mjs`, `src/init.mjs` | 훅 프로토콜과 설치(버전별 복사본과 훅 항목 작성) |
| `src/install-check.mjs`, `src/install-command.mjs`, `src/malicious-advisories.*` | npm·PyPI 설치 검사 |
| `src/approvals.mjs` | 정확한 도구 호출에 묶인 1회 승인(`allow-once`) |
| `src/slack-approver.mjs` | 슬랙 DM 승인: 반응, 인증번호, 패스키, 업데이트 제안 |
| `src/passkey.mjs` | 패스키 승인의 로컬 WebAuthn 검증 |
| `src/self-update.mjs` | 슬랙 승인기가 쓰는 검증된 업데이트 경로 |
| `src/qr.mjs` | 설정 화면용 내장 QR 인코더 |
| `src/provenance*.mjs`, `src/sigstore*.mjs` | npm 빌드 출처(provenance)와 오프라인 Sigstore 검증 |
| `src/*-config.mjs`, `src/*-settings.mjs` | Claude, Codex, Gemini, Devin 설정 어댑터 |
| `examples/passkey-worker/` | 사용자마다 직접 배포하는 패스키 페이지용 Cloudflare Worker(무료 플랜) |
| `test/` | `node --test` 테스트, 우회 보강과 비밀 카나리 검사 포함 |
| `docs/` | 사용자·설계 문서, 모든 문서는 영어와 한국어(`.ko.md`) 두 벌 |

## 테스트와 CI

```bash
npm test          # node --test, 전체
npm run check     # 모든 소스 파일에 node --check
```

- `src/`에 새 파일을 만들면 `package.json`의 `check` 스크립트에도 추가해야 합니다(코드 소유자 파일, 아래 참고).
- `main` 필수 검사: Ubuntu(Node 20, 22, 24), Windows와 macOS(Node 22), 컴포지트 Action 스모크 테스트, CodeQL(`Analyze JavaScript`), `Commit identity`. 머지 전에 브랜치가 `main` 최신이어야 합니다.
- `Commit identity`는 작성자, 커미터, `*-by` 트레일러에 GitHub noreply 주소만 허용합니다.
- Windows가 중요합니다. 드라이브 문자와 역슬래시 경로, PowerShell 명령, BOM 때문에 회귀가 여러 번 있었습니다. 경로를 다루는 테스트는 두 구분자를 모두 생각하세요.
- `.github/`, `scripts/`, `package.json`, `AGENTS*.md` 변경은 코드 소유자 리뷰가 필요합니다(`.github/CODEOWNERS`).

## 릴리스 절차

릴리스는 유지보수자만 시작합니다. 유지보수자가 요청하지 않으면 에이전트는 버전을 올리지 않습니다.

1. `release: publish TrustDex vX.Y.Z` 제목의 PR을 엽니다. `package.json` 버전, `CHANGELOG.md`·`CHANGELOG.ko.md`의 `Unreleased`를 버전 섹션으로 이동, 두 언어 로드맵 진행 줄 추가, README와 `examples/github-actions/trustdex.yml`의 버전 표기를 고칩니다. 릴리스 PR마다 새 브랜치를 씁니다.
2. 스쿼시 머지합니다(커밋 메시지가 `release: publish TrustDex v`로 시작). 그러면 `release.yml`이 테스트 후 태그와 GitHub 릴리스(tarball, SBOM, 체크섬, 증명)를 만들고 `publish.yml`을 실행합니다.
3. `publish.yml`은 유지보수자가 `npm` 환경을 승인할 때까지 기다립니다(Actions 실행 페이지 → Review deployments → `npm` → Approve). 승인 후 그 태그를 npm 신뢰 게시(OIDC)와 provenance로 게시합니다.
4. npm에서 정확한 버전을 확인합니다. 게시가 실패하면 같은 태그로 `publish.yml`을 다시 실행하고, 이미 있는 릴리스를 다시 만들지 않습니다.

자세한 내용: [RELEASING.ko.md](RELEASING.ko.md).

## 최근 작업(0.24.0 ~ 0.25.0)

- **패스키/Face ID 승인**(0.24.0): 인증번호가 필요한 메시지에 사용자 자신의 Worker 페이지 링크가 붙습니다. 휴대폰이 그 메시지의 챌린지에 서명하고, 컴퓨터가 `--setup-passkey`로 등록한 패스키로 서명을 확인합니다. 인증번호는 예비 수단으로 남습니다. [SLACK_APPROVER.ko.md](SLACK_APPROVER.ko.md#face-id--패스키-선택) 참고.
- **가드 보강**(0.24.1): 인증번호를 설정하면 터미널 `allow-once`도 인증번호를 묻습니다. 슬랙뿐 아니라 모든 MCP 도구 인자를 검사합니다. 파이프·디코딩·다운로드한 코드를 읽거나 검토 대기로 둡니다. 보호 폴더로의 복사와 압축 해제를 쓰기와 같게 검사합니다.
- **슬랙에서 업데이트**(0.25.0): npm 빌드 출처가 이 저장소와 `publish.yml`일 때만 새 TrustDex를 제안하고, 인증번호나 패스키로만(반응으로는 불가) 설치합니다. 레지스트리 해시를 확인하고, 그 버전의 `init --yes`를 실행한 뒤 새 복사본에 넘깁니다. `"updates": "off"`로 끕니다.

## 이어서 작업할 때의 보안 원칙

- 보호된 컴퓨터에서 TrustDex 자체(훅, 설치된 복사본, 정책, 승인기 설정, 인증번호 키, 패스키 파일)를 바꾸려 하면 훅이 멈추고 소유자의 인증번호나 패스키가 필요합니다. 피해 가려 하지 말고 소유자에게 요청하세요.
- 에이전트는 키, 토큰, 인증번호 비밀, 패스키 자료, 승인기 설정 값을 보거나, 요청하거나, 출력하거나, 저장하지 않습니다. 소유자가 자기 터미널에서 직접 입력합니다.
- 공개 저장소입니다. 회사·매장 이름, 서버나 Worker 주소, 도메인, 슬랙 ID나 앱 이름, 컴퓨터 경로, 비공개 도구 링크 같은 개인 정보를 코드, 커밋 메시지, PR, 이슈에 절대 쓰지 마세요. `example.com`, `/home/user` 같은 자리표시자를 씁니다.
- 가드를 실제로 우회하는 방법을 공개 이슈, 커밋 메시지, PR에 쓰지 마세요. 테스트와 함께 고치고 수정 내용은 일반적인 말로 설명합니다. 필요하면 [SECURITY.ko.md](../SECURITY.ko.md)로 신고합니다.
- 무료 도구와 플랜만 씁니다. 유료 서비스나 새 런타임 의존성을 넣지 않습니다.
- 사용자용 문서를 바꾸면 영어와 한국어를 모두 고칩니다.

## 인계 시점의 남은 일

- **릴리스.** 0.27.13이 npm에 있습니다(2026-12-28; 0.27.12는 2026-12-24, 0.27.10과 0.27.11은 npm에서 내림). 0.27.14는 검색 패턴 오탐 수정, 슬랙 알림(프로그램·걸린 보호 항목·만료 시각) 개선, 로컬 확인 창·슬랙 승인기의 "이 명령만 오늘 허용"을 담아 유지보수자 승인을 기다립니다. 저장소는 2026-12-24에 커밋 기록을 살린 채 옮겼고 커밋 번호가 바뀌었습니다. 0.27.11까지의 git 태그와 GitHub 릴리스는 아직 이 저장소에 없고, 옛 메모의 PR 번호는 예전 저장소 기준입니다. 0.27.10은 #260(에이전트 CLI 프롬프트는 데이터, 더 쉬운 막힘 안내), #261(설정 폴더 언급만 한 코드는 삭제가 아님), #263(#261이 놓친 폴더 삭제를 다시 막음)을 묶었습니다. 0.25.2, 0.27.0, 0.27.1, 0.27.2, 0.27.4, 0.27.5, 0.27.6, 0.27.7, 0.27.9는 GitHub 릴리스로만 있습니다(npm 게시를 일부러 취소하거나 건너뛰었고 다음 버전이 대신합니다). 0.27.10 뒤에는 CHANGELOG의 `미출시`에서 나중에 병합된 수정을 확인하세요. npm 게시는 유지보수자의 `npm` 환경 승인을 기다립니다. 에이전트는 그 승인을 누르거나 규칙을 바꾸지 않습니다.
- **0.27.5 뒤에 병합했고 아직 내지 않은 것:** #243(다른 프로그램 인자 속 보관함 명령 이름), #244(변수에 담은 .NET 레지스트리 키), #246(올라가는 파일에 개인 정보가 없는지 시험), #248(WMI 이벤트 구독), #249(리눅스 systemd 유닛·타이머, at 작업, linger, X 세션 파일), 그리고 HANDOFF 메모 #245, #247. 유지보수자가 요청하면 다음 릴리스(0.27.6)에 들어갑니다.
- **0.27.7에 들어간 것:** #254(Cursor 훅)와 #255 악성 스킬 감지(`src/skill-scan.mjs`, `src/skill-iocs.mjs`, `src/guard/skill-run.mjs`; `trustdex scan-skills`, doctor, GUI, scan-repo, `skills add` 검사). 새 스킬 공격이 알려지면 연구자가 직접 낸 보고서에서만 지표를 `src/skill-iocs.mjs`에 넣고, 무해한 예시로 시험을 붙이세요. 캠페인 파일은 절대 내려받거나 실행하지 않습니다.
- **0.27.8에 들어간 것: 확인 창** (`src/approval-window.mjs`, `src/approval-window-page.mjs`, `src/cli/approval-window.mjs`). 훅이 허용 코드를 기록하면 `trustdex approval-window`를 뒤에서 띄웁니다(한 번에 하나, 상태 폴더의 잠금 파일, 기다리는 작업이 없거나 30분이 지나면 닫힘). 허용하려면 `trustdex approval-setup`(본인 터미널에서만, 훅이 에이전트 실행을 막음)으로 등록한 패스키의 사용자 확인 서명이 필요하고, 가드가 보호하는 상태 폴더의 `approval-passkeys.json`과 `verifyAssertion`으로 대조합니다. WebAuthn은 IP 주소에서 안 돼서 페이지는 `http://localhost:<포트>`에서 엽니다. 알려진 한계(풀지 않고 적어 둠): 훅 검사를 거치지 않고 같은 사용자로 도는 프로그램은 예전처럼 TrustDex 파일을 건드릴 수 있음, 등록은 `allow-once`처럼 본인 터미널을 믿음, 비밀번호 관리자 패스키도 사용자 확인 서명을 하면 인정됨. 시험은 `TRUSTDEX_NO_WINDOW=1`이나 `CI`로 창을 띄우지 않습니다. 실제 Windows Hello·Touch ID 기기에서는 아직 확인하지 않았습니다.
- **0.27.10에 들어간 것: 에이전트 CLI 프롬프트와 더 쉬운 막힘 안내.** `src/guard/command-words.mjs`의 `agentPromptIndexes`가 알려진 에이전트 CLI의 공백 있는 인자(프롬프트)를 git 커밋 메시지처럼 건너뜁니다. 따로 준 경로, 리다이렉트, 명령 치환, 이어 붙인 명령은 계속 검사합니다. 실제 윈도우 컴퓨터에서 Claude Code가 Codex·Gemini를 일꾼으로 부리다 막힌 일로 찾았습니다. 막힌 항목에 `detail: {program, match}`(match는 `protectedEntry`로 고른 TrustDex 목록 항목, 명령 원문 아님), 대기 항목에 `context: {agent}`가 붙고(폴더는 뺌: secret-canary 시험이 cwd에 값을 심음), 화면은 신호마다 쉬운 제목을 씁니다. 아직 못 본 것: 헤드리스 일꾼 실행에서 Codex·Gemini 훅이 잘 도는지(CI에 실제 CLI가 없음).
- **보호하는 에이전트:** Claude Code와 Grok Build(`claude-hook`), Gemini CLI(`gemini-hook`), Codex(`codex-hook`). macOS, Linux, Windows에서 `trustdex init --agent claude|gemini|codex|all`로 설정합니다(윈도우의 Gemini CLI·Codex는 `.cmd` 실행 파일을 거치고, 띄어쓰기나 한글이 든 사용자 폴더도 됩니다). 상태는 `trustdex doctor [--test]`와 `trustdex gui`(이 컴퓨터에서만, 한 번 쓰는 시작 주소, 보호를 느슨하게 하는 경로 없음)로 봅니다.
- **아직 안 한 것:** Devin CLI 훅(문서에 거부 출력과 실패 동작이 없음), 다른 명령에서 만들거나 파일에서 읽은 PowerShell .NET 레지스트리 키 이름, 릴리스 사이의 서명된 공지 업데이트. wrangler·Vercel·Netlify 자격 증명의 윈도우 폴더는 알고 있는 내용으로 넣었고 최신 문서로 확인하지는 않았습니다.
- **Cursor 훅(완료, `cursor-hook`; 참고용 메모)**(cursor.com/docs/hooks가 가리키는 공개 문서 docs.grok.com/build/agents-window/hooks.md, 2026-12-20 확인): 설정은 `~/.cursor/hooks.json`과 `<프로젝트>/.cursor/hooks.json`, 형태는 `"version": 1`과 `"hooks": { "<이벤트>": [{ "command": "..." }] }`. 이벤트는 `beforeShellExecution`(`command`, `cwd`), `beforeReadFile`(`file_path`), `beforeMCPExecution`(`tool_name`, JSON 문자열인 `tool_input`, `mcp_server_name`), `preToolUse`(`Shell`, `Read`, `Write`, `Delete`, `MCP:<도구>` 같은 `tool_name`과 객체 `tool_input`) 등입니다. 거부는 `{"permission":"deny","user_message":"...","agent_message":"..."}`를 출력하거나 종료 코드 2로 합니다. 멈춤, 시간 초과, 그 밖의 0이 아닌 종료는 항목에 `"failClosed": true`가 없으면 행동을 통과시키므로 TrustDex 항목은 반드시 이를 넣어야 합니다. 권한 훅의 잘못된 출력은 막습니다. 윈도우 데스크톱 앱은 명령을 PowerShell로 실행합니다. `cursor-hook` 어댑터는 `src/gemini-hook.mjs`, `src/codex-hook.mjs`를 따라 만들 수 있습니다.
- **Devin CLI 훅 메모**(docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks.md, 2026-12-20 확인): 훅 파일은 이벤트를 `{"matcher", "hooks": [{"type": "command", "command", "timeout"}]}`에 연결합니다. PreToolUse 입력은 `tool_name`, `tool_input`(그리고 `session_id`, `prompt_id`)입니다. 도구 이름은 `exec`(`command`, `shell_id`), `read`, `write`, `edit`, `apply_patch`, `notebook_read`, `notebook_edit`, `mcp__<서버>__<도구>`입니다. 문서는 종료 코드 2로 `exec`를 막는 예만 보여 주고, PreToolUse 거부 JSON, 멈춤·시간 초과 때의 동작, 파일 위치, 파일 도구의 입력 필드 이름은 적지 않았습니다. 어댑터를 믿고 쓰기 전에 훅 개요 페이지를 확인하고 실패 동작을 시험하세요.
- **열린 PR:** #90(Sponsors 버튼), #195(이전 세션의 README 재구성), #198(codeql-action 올림). 모두 유지보수자 판단 대기입니다.
- **릴리스 전마다** npm에 올라가는 파일에 실제 이메일 주소, IP 주소, 사용자 폴더 이름, 토큰처럼 보이는 값이 있으면 `test/package-contents.test.mjs`가 실패합니다. 허용 목록을 넓히지 말고 통과하게 유지하세요.
- **직전 유지보수자의 작업 방식:** PR 하나에 범위를 정한 변경 하나와 테스트, Linux·macOS·Windows CI가 모두 통과한 뒤 병합, 묶음마다 보안 점검, 릴리스 전마다 패키지 파일에 개인·내부 정보가 없는지 확인, 사용자용 문서는 영어와 한국어 모두.
