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

## Face ID / passkey (optional)

With phone codes on, the approver can also put a link in each message that needs a code. Tap it on your phone, look at it for Face ID (or Touch ID, or the device passcode), and the action is approved: no digits to type. The phone code keeps working as the backup.

How it stays safe:

- The link opens a small page **you deploy yourself** on a free Cloudflare Worker ([`examples/passkey-worker`](../examples/passkey-worker)). Do not use someone else's copy.
- The page asks your phone to sign a random challenge that belongs to that one message. The Worker only passes the signature along; **your computer checks it** against the passkeys registered on that computer (`slack-approver-passkeys.json`). A Worker that lies can lose an answer, but cannot make one that verifies.
- A signature counts only if it is for this message's challenge, from this page and site, by a registered passkey, and says the person was verified (Face ID, Touch ID or passcode), not only present. Each link is answered once: an answer that does not verify spends the link, and the code or the terminal remain.
- The part of the link after `#` (challenge, passkey id, action code) stays in the phone's browser; the Worker never sees what was stopped. It keeps answers for 15 minutes and limits requests per address and in total.
- The hook stops agents from running `--setup-passkey` and from changing the passkey file, like the code key.

Setup (once):

1. Make a free Cloudflare account. In the `examples/passkey-worker` folder of TrustDex, in your own terminal, run `npx wrangler login` and then `npx wrangler deploy`. It prints the page address, such as `https://trustdex-passkey.<your-subdomain>.workers.dev`. This uses only the free plan (a Worker and a SQLite Durable Object).
   If you instead connect the repository in Cloudflare (Workers Builds), open the Worker's **Settings > Build** and set **Root directory** to `examples/passkey-worker` and **Build watch paths** (include) to `examples/passkey-worker/*`. Leave the build command empty and the deploy command as `npx wrangler deploy`. Without the root directory the build runs at the repository top, finds no Wrangler configuration and fails; without the watch paths every TrustDex commit starts a build. If a build stops right after "Initializing build environment" saying the build token was deleted or rolled, choose a working token under **Settings > Build > API token** and retry the build.
2. Add two keys to `slack-approver.json` (with `approveWith` `reaction+code` or `code`). `passkeyFile` must be `slack-approver-passkeys.json` in the same folder:

```json
  "passkeyOrigin": "https://trustdex-passkey.example.workers.dev",
  "passkeyFile": "/Users/you/.config/trustdex/slack-approver-passkeys.json"
```

3. In your own terminal app, run `trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-passkey --name Mac`. Scan the QR code with the phone camera, tap the button and use Face ID. The terminal says when the passkey is saved. Restart `slack-approver`.
4. Repeat step 3 on each computer: each computer keeps its own list of passkeys, and each link names only that computer's passkeys.

Limits:

- A passkey synced through iCloud Keychain (or another password manager) also exists on your other devices. A browser there can use it, but only after Face ID, Touch ID or the device password. Do not let agents drive a browser on a device that can unlock your passkeys without you.
- If the Worker is down or over the free daily allowance, the link does not work; use the code.
- Approve only what you asked for yourself. The page shows the action code; the Slack message shows what was stopped.

## Updates from Slack

With phone codes on, the approver also keeps TrustDex itself up to date, so you do not have to run `trustdex init` in a terminal for each new version.

1. About every six hours it asks npm for the latest TrustDex. It offers a version only when it is newer than the one running and npm's signed build provenance (checked against the pinned Sigstore trust root) says it was built from this package's own GitHub repository by its publish workflow.
2. The DM names the new version and links the release notes. Send the phone code, or use the Face ID link, to install it. ✅ does nothing; ❌ skips that version.
3. It downloads exactly that version from `registry.npmjs.org`, checks it against the registry's digest, unpacks only plain files, and runs that version's own `init --yes`, the same as `npx trustdex@<version> init` (keeping `--strict` if you used it). If a folder for that version already exists and differs from the package, it stops.
4. It hands over to the new copy and keeps running. New Claude Code sessions use the new hook.

It also notices when the TrustDex hook no longer matches the running version (for example an older matcher) and offers to set it up again the same way.

What it will not do: take a version, address, or command from Slack; install anything older; offer anything without phone codes. Turn offers off with `"updates": "off"`. Run the approver through the `trustdex` command (`~/.local/bin/trustdex slack-approver …`) or from an installed copy, so that after a restart it follows the copy the hook uses.

The first version with this feature has to be installed once from a terminal as before.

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

- Without phone codes, anyone who can react as you in Slack can approve. Keep Slack behind two-factor sign-in, lock your phone, and do not give agents a Slack connection that acts as you (a user token or a connector signed in as you). The approver cannot tell your tap from such a connection. The Claude Code hook stops Slack MCP tools that add a reaction (`guard-tamper`) when its matcher includes `mcp__.*`, as `trustdex init` now writes; add it to a hook you installed by hand. A connection the hook does not see, such as a script with a user token, is not covered.
- The message shows the same summary as `allow-once`: item names, the kind of risk and the reason, never the command text. If that is not enough to decide, refuse and check on the computer.
- A tap is easier than typing a code. Approve only what you asked for yourself.
- A phone code is tied to a 30-second window, not to one action. Something that can both read your Slack and delete your reply could, within the 2 minutes, post the same digits in another waiting thread. Keep agents away from Slack connections that act as you, and from a browser signed in to your Slack.
- Whoever has the code key file can approve anything. It is protected like the other secrets, and only on this computer; on a second computer, set up a separate key.
