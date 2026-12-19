# Claude에서 TrustDex 사용하기

<p align="right">
  <a href="./CLAUDE.md">English</a> | <strong>한국어</strong>
</p>

TrustDex는 Claude Code 또는 Claude Desktop이 MCP JSON을 받기 전에 이를 검사할 수 있습니다. 설정 증거를 로컬에서 평가하고, MCP 서버를 시작하지 않으며, 설정을 업로드하지 않습니다. ALLOW 결정은 증거가 정책과 일치한다는 뜻이며 서버 코드가 안전하다는 것을 증명하지 않습니다.

Claude 전용 명령은 TrustDex 0.5.0 이상에서 사용할 수 있습니다. 게시된 CLI를 실행하려면 아래 예제의 `node ./bin/trustdex.mjs` 대신 `npx trustdex@0.12.0`을 사용하거나, 소스 체크아웃에서 명령을 직접 사용하세요.

## 지원되는 설정

최상위 `mcpServers` 객체가 있는 전용 JSON 파일을 사용하세요.

```json
{
  "mcpServers": {
    "reviewed-tools": {
      "type": "http",
      "url": "https://your-reviewed-server.example/mcp"
    }
  }
}
```

위 URL은 설명용입니다. 직접 검토한 서버와 신뢰 정책을 설정하세요.

지원되는 서버 필드:

| 전송 방식 | 필드 |
| --- | --- |
| `stdio`(`type`을 생략한 경우의 기본값이기도 함) | `type`, `command`, `args`, `env` |
| `http` 또는 `sse` | `type`, `url`, `headers`, `headersHelper` |

원격 항목에는 명시적인 `type`이 필요합니다. 명령 인수와 환경/헤더 값은 문자열이어야 합니다. 알 수 없는 루트/서버 필드, 다른 전송 방식, 잘못된 항목, 해석되지 않은 명령/인수/엔드포인트 변수, 자격 증명·쿼리 매개변수·프래그먼트가 포함된 URL은 안전하게 실패합니다. 이는 명시적인 검사 구현이 마련될 때까지 사용자 지정 `oauth`, `alwaysLoad`, WebSocket 설정 및 향후 제어 기능을 의도적으로 제외합니다. 일반적인 서버 관리형 OAuth에는 `oauth` 필드가 필요 없으며 Claude가 계속 책임집니다.

인증 헤더는 `static-http-headers` 및/또는 `env-http-headers` 신호를 추가합니다. 기본 제공 팩에서는 이에 대한 검토를 요구합니다. `headersHelper`는 `header-helper-command`를 추가하며, Claude가 셸에서 실행하므로 기본 제공 팩에서는 이를 차단합니다. TrustDex는 도우미를 절대 실행하지 않습니다.

지문에는 전송 방식, 헤더 이름, 참조된 환경 변수 이름 및 도우미 존재 여부가 포함됩니다. 헤더/변수 값, 기본값 및 도우미 명령 텍스트는 제외됩니다. 자격 증명 값만 교체해도 검토는 무효화되지 않지만 헤더 이름이나 환경 변수 참조를 변경하면 무효화됩니다. 자격 증명을 명령 인수나 URL 경로에 넣지 마세요. 게이트된 파일은 허용된 원본 항목을 보존하며 입력에 제공된 자격 증명을 포함할 수 있습니다. 로컬에 보관하고 버전 관리에서 제외하세요.

## Claude Code

Claude Code는 `.mcp.json`에서 프로젝트 MCP 설정을 읽습니다. Claude 어댑터로 검사한 뒤 해당 세션에는 생성된 설정만 제공하세요.

소스 체크아웃의 PowerShell에서:

```powershell
node ./bin/trustdex.mjs inspect-claude ./.mcp.json --pack strict --policy ./trustdex.policy.json

node ./bin/trustdex.mjs gate-claude ./.mcp.json --pack strict --policy ./trustdex.policy.json --out ./.trustdex/claude-mcp.json
if ($LASTEXITCODE -ne 0) { throw "Resolve the gate error or pending reviews before starting Claude." }

claude --strict-mcp-config --mcp-config ./.trustdex/claude-mcp.json
```

정책 파일은 공급업체 이름에서 추론한 목록이 아니라 사용자의 명시적인 신뢰 정책입니다. 엄격한 기본값을 사용하려면 `--policy`를 생략하세요. 엄격한 기본값은 알 수 없는 소스를 차단하고 로컬 프로그램에 대해 묻습니다. 기본적으로 게이트에는 ALLOW 항목만 포함됩니다. ASK와 BLOCK 항목은 제외됩니다. 게이트 종료 코드 `1`은 처리되지 않은 ASK 결정, `2`는 실패를 나타냅니다. 게이트가 실패한 뒤 이전 출력 파일로 실행하지 마세요.

`--strict-mcp-config` 플래그가 중요합니다. `--mcp-config`만 사용하면 다른 MCP 소스와 함께 설정이 추가됩니다. 관리형 MCP 설정을 사용하는 조직은 관리 정책의 실제 서버도 확인해야 합니다. 이 워크플로는 Claude의 기본 제공 도구를 게이트하거나 모든 스킬/플러그인을 자동으로 검사하지 않습니다.

생성된 Claude Code 세션 안에서 `/mcp`를 사용해 실제로 로드된 서버를 확인하세요. 설정/단위 테스트가 이 런타임 확인을 대신할 수는 없습니다.

공식 참고 자료: [Claude Code MCP](https://code.claude.com/docs/en/mcp) 및 [CLI 플래그](https://code.claude.com/docs/en/cli-reference).

## Claude Code 권한 설정

Claude Code가 패키지를 설치하기 전에 검사하려면(권한 확인을 건너뛰는 모드 포함) `claude-hook` 명령을 `PreToolUse` 훅으로 쓰세요. [Claude Code 훅](CLAUDE_HOOK.ko.md)을 참고하세요.


MCP 게이트는 노출되는 외부 서버를 제어합니다. Claude Code 자체 권한 규칙은 별도 확인 없이 실행되는 에이전트 작업을 따로 제어합니다. 사용자, 프로젝트, 로컬 또는 관리형 설정 파일을 별도 단계로 검사하세요.

```bash
node ./bin/trustdex.mjs inspect-claude-settings \
  ./.claude/settings.json \
  --pack strict \
  --json
```

어댑터는 문서화된 `permissions` 필드인 `allow`, `ask`, `deny`, `defaultMode`, `additionalDirectories`, `disableBypassPermissionsMode`, `disableAutoMode`, `blockReadsOutsideWorkingDirectories`, `blockWritesOutsideWorkingDirectories`, `denyInsteadOfPrompting`을 검증합니다. 알 수 없는 권한 필드, 잘못된 규칙 배열, 빈 규칙, 지원하지 않는 모드, 고정되지 않은 와일드카드 허용 규칙 및 괄호가 있는 MCP 규칙은 안전하게 실패합니다.

자동 권한은 값을 그대로 출력하는 대신 기능 종류에 따라 분류합니다.

| 관찰된 설정 | 엄격한 정책 결과 |
| --- | --- |
| 좁은 셸 자동 승인 | `BLOCK` |
| 광범위한 셸, 파일 시스템, 네트워크 또는 서브에이전트 자동 승인 | `BLOCK` |
| 파일 시스템, 네트워크, MCP 또는 서브에이전트 자동 승인 | 최소 `ASK` |
| `bypassPermissions` 기본 모드 | `BLOCK` |
| `auto` 또는 `acceptEdits` 기본 모드 | 최소 `ASK` |
| 추가 디렉터리 또는 명시적으로 허용된 작업 디렉터리 외부 읽기 | 최소 `ASK` |
| 훅, 실행형 설정(상태 표시줄이나 인증 도우미 등), 또는 보호 훅을 끌 수 있는 설정 | `BLOCK` |
| 환경, 샌드박스, 플러그인 또는 검사하지 않은 루트 설정 | 최소 `ASK` |

파일 도구 규칙(`Read`, `Edit`, `Write`, `Glob`, `Grep`, `NotebookEdit`)은 경로가 없거나, 경로가 기준 위치 전체를 가리키면 광범위한 자동 승인으로 봅니다. 기준 위치는 파일 시스템 루트(`//**`, `//`), 홈 폴더(`~/**`, `~/`, `~`), 프로젝트 루트(`/**`, `/`), 작업 디렉터리(`**`, `./**`)이며, `**` 뒤에 `/`나 `/*`가 붙은 형태도 같습니다. Claude Code는 이 경로를 gitignore 패턴처럼 읽으므로, 이런 규칙은 그 위치에서 경로 없는 규칙이 닿는 모든 파일(에이전트 자신의 설정과 훅 포함)에 닿습니다. `src/**`, `~/projects/**`, `**/*.md`처럼 더 좁은 경로는 파일 시스템 자동 승인으로 남습니다.

`ask`와 `deny` 규칙은 제한적이므로 그 자체로 위험 신호를 추가하지 않습니다. 보고서에는 규칙 개수와 기능 범주가 포함되지만 명령 패턴, 경로, 도메인, 훅 본문, 도우미 명령, 디렉터리 값, 환경 값, 플러그인 식별자, 검사하지 않은 설정 이름은 포함되지 않습니다. 같은 이유로 이 어댑터는 설정 파일용 콘텐츠 지문이나 서명된 검토 기록을 만들지 않습니다.

여러 활성 소스를 검토할 때는 스택 명령을 사용하세요.

```bash
node ./bin/trustdex.mjs inspect-claude-settings-stack \
  --user ./review/user.settings.json \
  --project ./.claude/settings.json \
  --local ./.claude/settings.local.json \
  --session ./review/session.settings.json \
  --managed ./review/managed-settings.json \
  --pack strict --json
```

TrustDex는 사용자, 공유 프로젝트, 프로젝트 로컬, 세션, 관리형 순으로 우선순위를 적용합니다. 권한 목록은 합치되, 관리형 소스에서 `allowManagedPermissionRulesOnly`를 켜면 해당 소스의 `allow`, `ask`, `deny` 목록만 사용합니다. 정책 도우미가 관리형 정책을 대체할 수 있으면 이 예외를 적용하지 않습니다.

작업 디렉터리 밖 읽기·쓰기 제한은 어느 소스에서든 `true`면 유지합니다. `denyInsteadOfPrompting`은 사용자, 세션, 관리형 소스의 `true`만 반영합니다. 환경 변수 이름은 여러 소스에서 합칩니다. 현재 Claude Code 동작에 맞춰 프로젝트나 로컬의 `auto`와 `bypassPermissions` 기본 모드는 무시합니다. 단, v2.1.257 이전에는 프로젝트나 로컬의 `bypassPermissions`가 적용될 수 있었으므로, 버전에 관계없이 선언을 확인하려면 단일 파일 검사를 사용하세요. 스택 보고서에는 소스 경로나 민감한 값이 포함되지 않습니다.

소스는 명시적으로 전달해야 합니다. TrustDex는 설정, 셸 환경 변수 재정의, 임베딩 호스트 정책 또는 서버 전달 관리형 설정을 자동으로 찾지 않습니다. `/status`로 로드된 소스를 확인하고 강제 적용에는 운영체제 수준 샌드박싱을 사용하세요. 공식 참고 자료: [설정 파일 및 우선순위](https://code.claude.com/docs/en/settings), [설정 레퍼런스](https://code.claude.com/docs/en/settings-reference), [권한](https://code.claude.com/docs/en/permissions), [보안](https://code.claude.com/docs/en/security).

설정 파일이나 스택은 정책과 관계없이 ALLOW가 되지 않습니다. `localAction: "allow"`인
정책에서도 ASK입니다.

### 권한 상태 드리프트

검토 후 기준 상태를 만들고 나중의 설정 상태와 비교하세요.

```bash
node ./bin/trustdex.mjs snapshot-claude-settings \
  ./.claude/settings.json \
  --pack strict \
  --out .trustdex/claude-posture.json

node ./bin/trustdex.mjs snapshot-claude-settings-stack \
  --user ./review/user.settings.json \
  --project ./.claude/settings.json \
  --managed ./review/managed-settings.json \
  --pack strict \
  --out .trustdex/claude-stack-posture.json

node ./bin/trustdex.mjs diff-permissions \
  .trustdex/approved-claude-posture.json \
  .trustdex/current-claude-posture.json
```

새 자동 도구 범주, 추가 규칙이나 디렉터리, 완화된 보호 스위치, 더 위험한 기본
모드, 새 위험 신호 또는 정책 의미 변경은 `NEEDS_REVIEW`와 종료 코드 `1`을
반환합니다. 제한적으로만 변한 경우 `RESTRICTED`와 종료 코드 `0`을 반환합니다.
스냅샷은 소스 경로와 모든 권한, 훅, 디렉터리, 도메인, 자격 증명 도우미,
플러그인 및 환경 값을 제외합니다. 제거된 규칙 내용을 의도적으로 지문화하지
않으므로 같은 기능 범주 안에서 규칙 개수는 같고 내용만 바뀌는 경우에는 소스
검토나 런타임 제어가 계속 필요합니다.
병합 소스 스냅샷은 스키마 v2를 사용하고 소스 범위 개수만 포함합니다. 최종 구조적
권한 상태가 같더라도 소스 추가, 제거 또는 범위 변경에는 재검토가 필요합니다.

### MCP 출처와 자동 권한 연결

각 `.mcp.json` 서버의 정책/출처 결과와 이를 호출할 수 있는 병합 Claude
`permissions.allow` 권한을 하나의 자체 검증 기록으로 연결합니다.

```bash
node ./bin/trustdex.mjs snapshot-claude-bindings ./.mcp.json \
  --user ./review/user.settings.json \
  --project ./.claude/settings.json \
  --managed ./review/managed-settings.json \
  --trust-store ./trust-store.json \
  --out .trustdex/claude-bindings.json
```

설정 파일 하나에는 `--settings <file>`을 사용합니다. 범위가 제한된 규칙은
`ALLOW` 소스에 연결할 수 있습니다. 와일드카드 권한, ASK/BLOCK 소스의 권한,
일치하지 않는 규칙 및 모호한 서버 이름 일치는 검토 또는 차단 대상으로 표시합니다.
스냅샷은 서버 이름과 권한 형태만 기록하며 권한 지정자와 도구 이름은 제외합니다.
따라서 범위가 제한된 도구가 같은 개수 안에서 바뀌는 경우에는 소스 검토가 필요합니다.
검토본과 현재 기록은 `diff-bindings`로 비교하며, 확대 또는 출처/정책 드리프트는
종료 코드 `1`을 반환합니다.

### 명시적 런타임 인벤토리 비교

권한이 있는 통합이 Claude 세션에 보이는 MCP 서버를 가져올 수 있다면 서버 이름과
도구 개수만 포함하는 `agent-runtime-tool-inventory` JSON을 생성하게 하세요. 그다음
`snapshot-runtime-tools <bindings> <inventory> --out <evidence>`를 실행합니다. 로드된
BLOCK 소스와 `.mcp.json`에 없는 서버는 결과를 차단하고, 검토가 필요한 연결이
로드되면 계속 검토가 필요합니다. `diff-runtime-tools`는 새로 보이는 서버와 도구
개수 증가를 감지합니다. TrustDex는 Claude를 호출하거나 세션 파일을 찾거나 어댑터를
자동으로 인증하거나 인벤토리의 완전성을 증명하지 않습니다. 운영 증거에는
[인증된 런타임 증거](RUNTIME_EVIDENCE.ko.md)에 나온 `sign-runtime-inventory`, 고정된
생성자 공개 키, 제한된 `--max-age-seconds` 및 `--require-authenticated`를 사용하세요.

## 서명된 검토 및 드리프트

검토 워크플로 전체에서 Claude 어댑터를 유지하세요. 일반 MCP 명령은 Claude 전용 제어를 검사하지 않습니다.

```bash
node ./bin/trustdex.mjs keygen --private .trustdex/private.pem --public .trustdex/public.pem
node ./bin/trustdex.mjs approve-claude ./.mcp.json --private .trustdex/private.pem --dir .trustdex/claude-review --pack strict --policy ./trustdex.policy.json
node ./bin/trustdex.mjs recheck-claude ./.mcp.json --review-dir .trustdex/claude-review --public .trustdex/public.pem
node ./bin/trustdex.mjs snapshot-claude ./.mcp.json --out .trustdex/claude-snapshot.json --pack strict --policy ./trustdex.policy.json
```

승인은 BLOCK 결정을 거부합니다. ASK 결정에는 명시적인 사람의 검토가 필요합니다. `approve-claude`를 실행하면 해당 검토가 기록되지만 게이트 정책이 자동으로 변경되지는 않습니다. 재검사는 APPROVED, NEEDS_REVIEW 또는 INVALID를 반환합니다. 기존 일반 검토는 지문이 다르므로 Claude 어댑터로 다시 검토해야 합니다. 비공개 키는 절대 커밋하면 안 됩니다.

## Claude Desktop

로컬 stdio MCP 설정에서는 `claude_desktop_config.json`의 `mcpServers` 객체만 전용 입력 파일로 내보내세요. 관련 없는 Desktop 환경설정을 MCP 어댑터에 입력하지 마세요. 해당 파일에 `inspect-claude`와 `gate-claude`를 사용하고 결과를 검토한 뒤, Desktop 설정의 `mcpServers` 섹션만 게이트된 섹션으로 교체하고 Claude Desktop을 다시 시작하세요. 원본 설정의 백업을 보관하세요.

TrustDex는 활성 Desktop 설정을 수정하거나 커넥터를 설치하지 않습니다. Desktop 확장과 계정 수준 원격 커넥터에는 별도 검토가 필요합니다. 이 JSON 게이트가 이를 자동으로 관리하지는 않습니다.

## 비활성 예제

`examples/claude.mcp.json`은 예약된 `.invalid` 도메인, 자리표시자 환경 변수 참조 및 비활성 도우미 문자열을 사용합니다. Claude에서 실행하지 마세요. 정적 검사 전용입니다.

```bash
node ./bin/trustdex.mjs inspect-claude ./examples/claude.mcp.json --pack strict --policy ./examples/claude.policy.json
node ./bin/trustdex.mjs gate-claude ./examples/claude.mcp.json --pack strict --policy ./examples/claude.policy.json --out .trustdex/example-claude.json
```

검사는 의도적으로 `2`로 종료됩니다. 예상 결정은 ALLOW 1개, ASK 1개, BLOCK 2개입니다. 게이트는 `reviewed`만 기록하고 검토가 남아 있으므로 `1`로 종료됩니다.
