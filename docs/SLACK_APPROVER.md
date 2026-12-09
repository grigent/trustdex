# Approving from Slack

<p align="right">
  <strong>English</strong> | <a href="./SLACK_APPROVER.ko.md">한국어</a>
</p>

When the [Claude Code hook](CLAUDE_HOOK.md) stops an action, a person normally allows it with `trustdex allow-once <code>` in their own terminal. `trustdex slack-approver` lets the same person do that from Slack when they are away from the computer.

## How it works

1. The hook stops an action and records it with a code, as usual.
2. `slack-approver`, running on the same computer, sends the owner a direct message: the code, what was stopped and why, and how long an approval would last. It adds ✅ and ❌ reactions to tap.
3. When the owner reacts with ✅, it records the same one-time approval `allow-once` would, and edits the message to say so. ❌ refuses. The agent then runs the identical action again.

It checks the Slack reactions every few seconds. It never runs anything itself.

## Phone codes (optional)

A reaction can be added by anything that acts as you: a Slack connector, a browser an agent drives, or desktop control. A 6-digit code from an authenticator app on your phone (Google Authenticator, 1Password, any app that takes a standard TOTP key) cannot, because the agent cannot see your phone. `approveWith` picks how you approve:

| `approveWith` | Everyday actions | Agent settings or TrustDex itself (`guard-tamper`) |
| --- | --- | --- |
| `reaction` (default) | ✅ | terminal only |
| `reaction+code` | ✅ | phone code in Slack |
| `code` | phone code in Slack | phone code in Slack |

With a code, send the 6 digits (`123456` or `123 456`) **in the DM**. When only one request is waiting for a code, a code sent straight to the DM answers it; when several are waiting, reply in the thread of the one you mean (the approver asks). ❌ still refuses, and ✅ approves nothing.

- Only replies from the owner, not edited, and at most 2 minutes old count. Each code is accepted once: replies are checked oldest first across all threads, so a code copied into another thread is refused.
- Three wrong codes refuse that action; ten in an hour stop all code approvals for the hour.
- `allow-once` in your own terminal keeps working.

Setup:

1. Give the Slack app the extra scope `im:history` (to read thread replies) and reinstall it.
2. Add `"codeFile"` and `"approveWith"` to `slack-approver.json`. `codeFile` must be `slack-approver-code` in the same folder; the hook protects that path from agent reads and writes.
3. In your own terminal app (not in an agent's shell), run `trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-code` and scan the QR code it shows with your authenticator app (or type the key printed under it). Then clear the terminal and restart `slack-approver`. `--replace` makes a new key; the old phone entry then stops working. The hook stops agents from running `--setup-code`.

With phone codes on, the hook also stops Slack MCP tools that post a message that is only 6 digits (`guard-tamper`), so an agent with a Slack connection acting as you cannot type a code it read.

## What it will not do

- Approve changes to agent settings, MCP configuration or TrustDex itself (`guard-tamper`), or unparsed commands near protected files, unless phone codes are on (see above). Otherwise the message says these can only be allowed in the terminal.
- Accept a reaction from anyone but the configured owner, by Slack user id. That includes its own bot.
- Send more than `maxMessagesPerHour` messages an hour (20 by default). Beyond that, it sends a single warning.

Its record of which message belongs to which code lives in the approval state directory, which the hook protects from agent writes. An agent therefore cannot point it at an older message the owner already approved.

## Setup

1. Create a Slack app with a bot token (`xoxb-…`) and the scopes `chat:write`, `im:write`, `reactions:read` and `reactions:write`. Install it to your workspace.
2. Save the token to a file only you can read (`chmod 600`). Add that path to `secretPaths` in the install policy, so agents cannot read it.
3. Write `slack-approver.json` **next to your install policy** (for example `~/.config/trustdex/slack-approver.json`). The hook protects that file automatically:

```json
{
  "tokenFile": "/Users/you/.config/trustdex/slack-bot-token",
  "teamId": "T0123456789",
  "botUserId": "U0BOT000001",
  "ownerUserId": "U0YOU000001",
  "language": "en",
  "codeFile": "/Users/you/.config/trustdex/slack-approver-code",
  "approveWith": "reaction+code"
}
```

4. Run it, for example as a launch agent:

```bash
node /opt/trustdex/bin/trustdex.mjs slack-approver --config ~/.config/trustdex/slack-approver.json
```

`--once` checks one time and exits, which is useful for testing.

## Limits

- Without phone codes, anyone who can react as you in Slack can approve. Keep Slack behind two-factor sign-in, lock your phone, and do not give agents a Slack connection that acts as you (a user token or a connector signed in as you). The approver cannot tell your tap from such a connection. The Claude Code hook stops Slack MCP tools that add a reaction (`guard-tamper`) when its matcher includes `mcp__.*[Ss]lack.*`, as `trustdex init` now writes; add it to a hook you installed by hand. A connection the hook does not see, such as a script with a user token, is not covered.
- The message shows the same summary as `allow-once`: item names, the kind of risk and the reason, never the command text. If that is not enough to decide, refuse and check on the computer.
- A tap is easier than typing a code. Approve only what you asked for yourself.
- A phone code is tied to a 30-second window, not to one action. Something that can both read your Slack and delete your reply could, within the 2 minutes, post the same digits in another waiting thread. Keep agents away from Slack connections that act as you, and from a browser signed in to your Slack.
- Whoever has the code key file can approve anything. It is protected like the other secrets, and only on this computer; on a second computer, set up a separate key.
