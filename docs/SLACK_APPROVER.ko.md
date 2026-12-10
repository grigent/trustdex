# 슬랙으로 허용하기

<p align="right">
  <a href="./SLACK_APPROVER.md">English</a> | <strong>한국어</strong>
</p>

[Claude Code 훅](CLAUDE_HOOK.ko.md)이 행동을 멈추면 보통은 사람이 자기 터미널에서 `trustdex allow-once <코드>`로 허용합니다. `trustdex slack-approver`를 쓰면, 컴퓨터 앞에 없을 때도 같은 사람이 슬랙에서 허용할 수 있습니다.

## 동작 방식

1. 훅이 평소처럼 행동을 멈추고 코드와 함께 기록합니다.
2. 같은 컴퓨터에서 도는 `slack-approver`가 주인에게 DM을 보냅니다. 코드, 무엇을 왜 멈췄는지, 허용하면 얼마 동안 유효한지가 담깁니다. 누르기 쉽게 ✅와 ❌ 반응도 달아 둡니다.
3. 주인이 ✅를 누르면 `allow-once`와 똑같은 한 번짜리 승인을 기록하고, 메시지를 고쳐 허용됐다고 알립니다. ❌는 거절입니다. 그 뒤 에이전트가 똑같은 행동을 다시 실행합니다.

몇 초마다 슬랙 반응을 확인합니다. 스스로 무언가를 실행하지는 않습니다.

## 폰 인증번호 (선택)

반응은 나로서 동작하는 것이면 무엇이든 달 수 있습니다. 슬랙 커넥터, 에이전트가 조작하는 브라우저, 데스크톱 조작이 그렇습니다. 폰 인증앱(Google Authenticator, 1Password 등 표준 TOTP 키를 받는 앱)의 6자리 숫자는 에이전트가 폰을 볼 수 없으니 넣을 수 없습니다. `approveWith`로 허용 방식을 고릅니다.

| `approveWith` | 평소 작업 | 에이전트 설정·TrustDex 자체 변경(`guard-tamper`) |
| --- | --- | --- |
| `reaction` (기본) | ✅ | 터미널에서만 |
| `reaction+code` | ✅ | 슬랙에 폰 인증번호 |
| `code` | 슬랙에 폰 인증번호 | 슬랙에 폰 인증번호 |

인증번호가 필요하면 6자리 숫자(`123456` 또는 `123 456`)를 **DM에 그냥** 보내면 됩니다. 인증번호를 기다리는 요청이 하나면 그 요청에 적용되고, 여러 개면 허용할 메시지의 스레드에 답글로 보내 달라고 안내합니다. ❌는 여전히 거절이고, ✅로는 허용되지 않습니다.

- 주인이 쓴, 고치지 않은, 2분 안의 답글만 셉니다. 한 번호는 한 번만 받습니다. 모든 스레드의 답글을 오래된 순서로 확인하므로, 다른 스레드에 베껴 넣은 번호는 거절됩니다.
- 한 작업에 세 번 틀리면 그 작업은 거절되고, 한 시간에 열 번 틀리면 그 한 시간 동안 인증번호 허용을 멈춥니다.
- 내 터미널의 `allow-once`도 그대로 쓸 수 있습니다.

설정:

1. 슬랙 앱에 스레드 답글을 읽는 `im:history` 권한을 더하고 다시 설치합니다.
2. `slack-approver.json`에 `"codeFile"`과 `"approveWith"`를 넣습니다. `codeFile`은 같은 폴더의 `slack-approver-code`여야 합니다. 훅이 이 경로를 에이전트의 읽기·쓰기에서 보호합니다.
3. 에이전트의 셸이 아닌 내 터미널 앱에서 `trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-code`를 실행하고, 화면에 나온 QR 코드를 폰 인증앱으로 찍습니다(또는 아래 적힌 키를 직접 입력합니다). 그 뒤 터미널 화면을 지우고 `slack-approver`를 다시 켭니다. `--replace`는 새 키를 만들고, 그러면 폰에 있던 예전 항목은 더 이상 맞지 않습니다. 에이전트가 `--setup-code`를 실행하면 훅이 멈춥니다.

폰 인증번호를 쓰면, 숫자 6자리만 보내는 슬랙 MCP 도구도 훅이 멈춥니다(`guard-tamper`). 나로서 동작하는 슬랙 연결을 가진 에이전트가 읽은 번호를 대신 쳐 넣을 수 없습니다.

## Face ID / 패스키 (선택)

폰 인증번호를 켜면, 인증번호가 필요한 메시지에 링크도 함께 넣을 수 있습니다. 폰에서 링크를 누르고 Face ID(또는 Touch ID, 기기 암호)로 확인하면 허용됩니다. 숫자를 칠 필요가 없습니다. 폰 인증번호는 예비로 그대로 쓸 수 있습니다.

안전한 이유:

- 링크는 **내가 직접 배포한** 무료 Cloudflare Worker의 작은 페이지를 엽니다([`examples/passkey-worker`](../examples/passkey-worker)). 남의 것을 쓰지 마세요.
- 페이지는 폰에게 그 메시지 하나에만 쓰이는 무작위 값에 서명해 달라고 합니다. Worker는 서명을 전달만 하고, **검사는 내 컴퓨터가** 그 컴퓨터에 등록한 패스키(`slack-approver-passkeys.json`)로 합니다. Worker가 거짓말을 해도 답을 잃어버리게 할 수는 있지만, 검사를 통과하는 답을 만들 수는 없습니다.
- 서명은 이 메시지의 값에 대한 것이고, 이 페이지·사이트에서 왔고, 등록된 패스키로 했고, 사람이 Face ID·Touch ID·암호로 확인했다고(눌렀다는 것만이 아니라) 적혀 있을 때만 인정됩니다. 링크 하나는 한 번만 답할 수 있습니다. 검사를 통과하지 못한 답이 오면 그 링크는 끝나고, 인증번호나 터미널로 허용하면 됩니다.
- 링크의 `#` 뒷부분(무작위 값, 패스키 ID, 작업 코드)은 폰 브라우저 안에만 있고, Worker는 무엇이 멈췄는지 볼 수 없습니다. 답은 15분만 보관하고, 주소별·전체 요청 수를 제한합니다.
- 에이전트가 `--setup-passkey`를 실행하거나 패스키 파일을 바꾸면 훅이 멈춥니다. 인증 키 파일과 같습니다.

설정(한 번):

1. 무료 Cloudflare 계정을 만듭니다. TrustDex의 `examples/passkey-worker` 폴더에서, 내 터미널로 `npx wrangler login`, 이어서 `npx wrangler deploy`를 실행합니다. `https://trustdex-passkey.<내-서브도메인>.workers.dev` 같은 페이지 주소가 나옵니다. 무료 플랜만 씁니다(Worker와 SQLite Durable Object).
   터미널 대신 Cloudflare에서 저장소를 연결해(Workers Builds) 배포한다면, Worker의 **Settings > Build**에서 **Root directory**를 `examples/passkey-worker`로, **Build watch paths**(include)를 `examples/passkey-worker/*`로 지정합니다. 빌드 명령은 비워 두고 배포 명령은 `npx wrangler deploy` 그대로 둡니다. Root directory가 없으면 저장소 맨 위에서 빌드해 Wrangler 설정을 찾지 못하고 실패하며, watch paths가 없으면 TrustDex 커밋마다 빌드가 돕니다. 빌드가 "Initializing build environment" 직후 빌드 토큰이 삭제되었거나 교체되었다며 멈추면, **Settings > Build > API token**에서 쓸 수 있는 토큰을 고른 뒤 빌드를 다시 시도합니다.
2. `slack-approver.json`에 두 줄을 넣습니다(`approveWith`는 `reaction+code`나 `code`). `passkeyFile`은 같은 폴더의 `slack-approver-passkeys.json`이어야 합니다.

```json
  "passkeyOrigin": "https://trustdex-passkey.example.workers.dev",
  "passkeyFile": "/Users/you/.config/trustdex/slack-approver-passkeys.json"
```

3. 내 터미널 앱에서 `trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-passkey --name Mac`을 실행합니다. 폰 카메라로 QR 코드를 찍고, 버튼을 누르고 Face ID로 확인합니다. 터미널에 저장했다고 나오면 `slack-approver`를 다시 켭니다.
4. 컴퓨터마다 3번을 합니다. 컴퓨터마다 자기 패스키 목록을 따로 두고, 링크에는 그 컴퓨터의 패스키만 들어갑니다.

한계:

- iCloud 키체인(또는 다른 비밀번호 관리자)으로 동기화된 패스키는 내 다른 기기에도 있습니다. 거기 브라우저로도 쓸 수 있지만, Face ID·Touch ID·기기 암호를 거쳐야 합니다. 내 패스키를 열 수 있는 기기에서 에이전트가 브라우저를 조작하게 두지 마세요.
- Worker가 멈췄거나 무료 하루 사용량을 넘으면 링크가 동작하지 않습니다. 인증번호를 쓰세요.
- 직접 시킨 일만 허용하세요. 페이지에는 작업 코드가, 슬랙 메시지에는 무엇이 멈췄는지가 나옵니다.

## 슬랙으로 업데이트

폰 인증번호를 켜면, 승인기가 TrustDex 자체도 최신으로 맞춥니다. 새 버전마다 터미널에서 `trustdex init`을 칠 필요가 없습니다.

1. 약 6시간마다 npm에서 최신 TrustDex를 확인합니다. 지금 실행 중인 것보다 새롭고, npm의 서명된 빌드 출처 증명(고정된 Sigstore 신뢰 루트로 확인)이 이 패키지 자신의 GitHub 저장소·배포 워크플로에서 만들었다고 할 때만 제안합니다.
2. DM에 새 버전과 바뀐 내용 링크가 옵니다. 설치하려면 폰 인증번호를 보내거나 Face ID 링크를 누릅니다. ✅는 아무것도 하지 않고, ❌는 그 버전을 건너뜁니다.
3. 정확히 그 버전을 `registry.npmjs.org`에서 내려받아 레지스트리의 다이제스트와 맞춰 보고, 일반 파일만 풀어서, 그 버전 자신의 `init --yes`를 실행합니다. `npx trustdex@<버전> init`과 같습니다(`--strict`를 썼다면 유지). 그 버전 폴더가 이미 있는데 패키지와 다르면 멈춥니다.
4. 새 복사본으로 넘겨주고 계속 돕니다. 새로 여는 Claude Code 세션부터 새 훅을 씁니다.

훅이 실행 중인 버전과 달라졌을 때(예: 예전 matcher)도 알아채고, 같은 방법으로 다시 맞추자고 제안합니다.

하지 않는 일: 슬랙에서 버전·주소·명령을 받지 않습니다. 더 오래된 버전은 설치하지 않습니다. 폰 인증번호가 없으면 제안하지 않습니다. `"updates": "off"`로 끌 수 있습니다. 승인기는 `trustdex` 명령(`~/.local/bin/trustdex slack-approver …`)이나 설치된 복사본으로 실행하세요. 다시 켜질 때 훅이 쓰는 복사본을 따라갑니다.

이 기능이 들어간 첫 버전은 전처럼 터미널에서 한 번 설치해야 합니다.

## 하지 않는 일

- 폰 인증번호를 켜지 않았다면(위 참고) 다음은 허용하지 않습니다. 메시지에 터미널에서만 허용할 수 있다고 적어 줍니다.
  - 에이전트 설정, MCP 설정, TrustDex 자체 변경(`guard-tamper`)
  - 보호 파일 근처에서 해석하지 못한 명령
- 설정한 주인이 아닌 사람의 반응은 받지 않습니다. 슬랙 사용자 ID로 확인하며, 자기 봇의 반응도 받지 않습니다.
- 한 시간에 `maxMessagesPerHour`(기본 20)개보다 많이 보내지 않습니다. 넘으면 경고를 한 번만 보냅니다.

어떤 메시지가 어떤 코드인지 기록한 파일은 승인 상태 폴더에 있습니다. 이 폴더는 훅이 에이전트의 쓰기를 막으므로, 에이전트가 주인이 예전에 허용한 메시지를 가리키게 바꿀 수 없습니다.

## 설정

1. 봇 토큰(`xoxb-…`)이 있는 슬랙 앱을 만들고 `chat:write`, `im:write`, `reactions:read`, `reactions:write` 권한을 줘서 워크스페이스에 설치합니다.
2. 토큰을 나만 읽을 수 있는 파일(`chmod 600`)에 저장합니다. 그 경로를 설치 정책의 `secretPaths`에 넣어 에이전트가 읽지 못하게 합니다.
3. `slack-approver.json`을 **설치 정책 파일과 같은 폴더**(예: `~/.config/trustdex/slack-approver.json`)에 씁니다. 훅이 이 파일을 자동으로 보호합니다.

```json
{
  "tokenFile": "/Users/you/.config/trustdex/slack-bot-token",
  "teamId": "T0123456789",
  "botUserId": "U0BOT000001",
  "ownerUserId": "U0YOU000001",
  "language": "ko",
  "codeFile": "/Users/you/.config/trustdex/slack-approver-code",
  "approveWith": "reaction+code"
}
```

4. 런치 에이전트 등으로 실행합니다.

```bash
node /opt/trustdex/bin/trustdex.mjs slack-approver --config ~/.config/trustdex/slack-approver.json
```

`--once`를 주면 한 번만 확인하고 끝나므로 시험할 때 편합니다.

## 한계

- 폰 인증번호 없이는 슬랙에서 나로서 반응할 수 있는 누구나 허용할 수 있습니다. 슬랙에 2단계 인증을 걸고 휴대폰을 잠가 두세요. 에이전트에게 나로서 동작하는 슬랙 연결(사용자 토큰, 내 계정으로 로그인한 커넥터)을 주지 마세요. 승인기는 내가 누른 것과 그런 연결이 누른 것을 구별하지 못합니다. Claude Code 훅의 matcher에 `mcp__.*`가 있으면(이제 `trustdex init`이 넣습니다) 반응을 다는 슬랙 MCP 도구를 멈춥니다(`guard-tamper`). 손으로 설치한 훅에는 직접 넣으세요. 사용자 토큰을 쓰는 스크립트처럼 훅이 보지 못하는 연결은 막지 못합니다.
- 메시지에는 `allow-once`와 같은 요약(항목 이름, 위험 종류, 이유)만 담기고 명령 원문은 담기지 않습니다. 그것만으로 판단이 안 되면 거절하고 컴퓨터에서 확인하세요.
- 누르기는 코드 입력보다 쉽습니다. 내가 직접 시킨 일만 허용하세요.
- 폰 인증번호는 30초 구간에 묶이고, 특정 작업 하나에 묶이지는 않습니다. 내 슬랙을 읽고 내 답글을 지울 수도 있는 무언가가 있다면, 2분 안에 같은 숫자를 다른 대기 스레드에 올릴 수 있습니다. 나로서 동작하는 슬랙 연결과 내 슬랙에 로그인된 브라우저를 에이전트에게 주지 마세요.
- 인증 키 파일을 가진 쪽은 무엇이든 허용할 수 있습니다. 다른 비밀값처럼 보호되며 이 컴퓨터에만 둡니다. 두 번째 컴퓨터에는 키를 따로 만드세요.
