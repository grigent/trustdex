# Handoff: feat/remote-approver (PR #259)

2026-12-24: rewritten to the approval server mailbox contract v2.2. Not merged; the maintainer decides when to turn it on.
Not released. Nothing is turned on anywhere until a person runs `trustdex remote-setup`.

## What it does
- `src/remote-approver.mjs`: contract v2 canonical JSON and challenge (`canonical`, `challengeFor`,
  `allowFields`, `setupFields`), link builder (`contractLink`, key order `v kind r n m a p u f t x k`),
  four safe fields from the pending entry (`safeFields`: agent name, `detail.program`, plain Korean title,
  `detail.match`), `remoteServer` for `/trustdex/c/{keys,setup,notify,r/<r>}` on the person's computer URL,
  `requestRemoteApproval` (notify first, poll every 5 s until x, verify with saved keys, single use,
  `denied` = stays stopped), `setupRemoteApproval` (keys from `/c/keys`, fingerprint shown, setup link,
  verify answer before saving token, keys and config).
- `src/cli/remote-approver.mjs`: `remote-setup --server <computer url> --site <approval site> [--name]`,
  TTY and agent-shell checks; `remote-approval` started by the hook.
- Hook protects `remote-approver.json`, `remote-approver-passkeys.json`; the token is a secret path.
- Tests `test/remote-approver.test.mjs` include a fixed challenge vector computed with the server's `canonical()`.

## Turning it on (person's decision)
`trustdex remote-setup --server <computer-side https URL> --site <approval site>` in a real console on the
computer, then one passkey tap on the link. The addresses for the maintainer's own server are kept in the
project's private notes, not in this public repo. The server side must be deployed first.

## Not checked
Against the real server and a real phone. Run once end to end before calling it done.
