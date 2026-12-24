# Approve from your phone

<p align="right">
  <strong>English</strong> | <a href="./REMOTE_APPROVAL.ko.md">한국어</a>
</p>

When TrustDex stops an action and you are away from the computer, your approval server can send you a link. You open it on your phone, see what was stopped, confirm with the phone's passkey (Face ID, Touch ID or the phone's PIN), and the action is allowed once. It is off until you turn it on.

## How it stays safe

- **Your computer checks every answer.** The server is only a mailbox and a messenger. For each stopped action your computer makes a random challenge from what the phone will show (agent, program, rule, protected item, this computer's name, the approval code and an expiry) and accepts only a passkey signature over exactly that challenge, from a passkey saved at setup. Change one word on the page and the signature no longer passes. A server that lies or is broken into can delay or drop an answer, but cannot make one that passes.
- **Fails closed.** No answer, no network, a wrong signature, "keep it stopped" or an expired request: the action stays stopped.
- **One action, once.** An answer allows only the action it was made for, within the hour its approval code lasts, and only once, through the same store as `trustdex allow-once`.
- **The agent cannot approve itself.** Turning this on is done with `trustdex remote-setup` in your own terminal; the command refuses a shell an AI agent started, and the hook stops agents from running it. The settings and saved passkeys sit next to the install policy, which the hook protects; the notify token is treated as a secret.
- **Only four plain facts leave the computer:** the agent's name, the program's name (such as `cat` or `git`), the rule in plain words, and the protected item from TrustDex's own list (such as `~/.ssh/id_*`). Never the command, its arguments, file contents or values.

## What the server must offer

TrustDex speaks the "mailbox" contract v2.2 described here; any server that follows it works. The computer side, on an https address you choose (it may have a port, for example a private network address):

- `GET /trustdex/c/keys` → `{ rp_id, origin, approve_url, keys: [{ id, alg: -7, cose, spki }] }`: the approval site's passkey public keys;
- `POST /trustdex/c/setup` and `POST /trustdex/c/notify` (bearer token): send you the link;
- `GET /trustdex/c/r/<r>`: the phone's answer once, 404 while empty.

The approval page, on the approval site (https, no port), reads the values after `#`, shows them, computes the same challenge and asks the phone's passkey to sign it with user verification.

## Set up

In your own terminal on the computer:

```bash
trustdex remote-setup --server https://your-server.example:8443 --site https://your-approval-site.example
```

TrustDex shows the fingerprints of the server's passkeys (compare them with your server's security page), and the server sends you a setup link. Confirm on your phone. After that, every stopped action sends you a link. Set `TRUSTDEX_NO_REMOTE=1` to pause it, or delete `remote-approver.json` next to your install policy to turn it off.

## Limits

- At setup the passkey keys come from the server. If the server were broken into at that moment, it could hand over a key of its own; after setup the saved keys protect you. Compare the fingerprints.
- Turning this on decides which server carries approvals, so it needs one step in a real terminal on the computer. Software that controls your desktop (not an agent's shell) could do that step; this is the same trust TrustDex places in `allow-once` today.
- A passkey that syncs (iCloud Keychain, Google Password Manager) works on every device it syncs to.
