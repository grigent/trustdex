# TrustDex screen (`trustdex gui`)

<p align="right">
  <strong>English</strong> | <a href="./GUI.ko.md">한국어</a>
</p>

`trustdex gui` opens a simple screen in your browser so you can use TrustDex without the terminal, on macOS, Windows and Linux. Run it once in your own terminal; everything else is buttons:

- **Protection status**: what `trustdex doctor` shows for each agent (OK, MISSING, BROKEN, OUTDATED), and a button that also runs `doctor --test`.
- **Set up protection**: for an agent that is not protected, the screen shows the same plan as `trustdex init --agent <agent>` and changes nothing until you press **Confirm and set up**. For Claude Code you can choose to stop risky actions instead of asking (`--strict`); a setup that is already strict stays strict.
- **Protect all agents**: when one or more agents are not protected, this button shows the setup plan for each of them together, asks for one confirmation (**Confirm and set up all**) and then sets them up one by one, with a result line for each (an agent that cannot be set up, for example because a newer copy is installed, is reported and the others go on). It uses the default for each agent (ask about risky actions); a setup that is already strict stays strict.
- **Actions waiting for your approval**: what `trustdex allow-once --list` shows (code, what was stopped and why). The screen cannot approve them: type `trustdex allow-once <code>` in your own terminal, or approve in Slack if you set that up.
- **Check a downloaded project**: type a folder path and it runs `trustdex scan-repo` on it (read-only).
- **한국어 / English** switches the language for that tab (nothing is saved); the first one follows your browser's language. **Quit** stops the screen.
- In Korean, each problem the status check finds is shown as a plain Korean sentence, and each finding of a project check says which file it is in Korean (the finding itself stays in English).

`--no-open` prints the address without opening a browser.

## Design decision

The screen is a local web page served by the `trustdex` command itself with Node's built-in `http` module. There is no Electron, no new dependency and no remote asset (no CDN fonts or scripts), so the screen adds no supply-chain risk and works offline. The page is opened in the default browser with `open` (macOS), `xdg-open` (Linux) or `cmd /c start "" <url>` (Windows), each given the address as a separate argument.

## Security

- The server listens on `127.0.0.1` only, on a random free port, and stops after 30 minutes without use, with **Quit**, or with Ctrl+C.
- Each run makes a random 32-byte key. The address is `http://127.0.0.1:<port>/#<key>`; the key stays in the address fragment (never sent to the server as part of a URL, never in a Referer) and the page sends it in a header with every request. The server compares it in constant time.
- Requests whose `Host` is not exactly `127.0.0.1:<port>` are refused (DNS rebinding). Actions must be `POST` with a small JSON body from exactly `http://127.0.0.1:<port>`; other origins and cross-site requests are refused. There are no CORS headers.
- A strict Content-Security-Policy (only the page's own files; no inline script or style), `X-Frame-Options: DENY`, and every value is put on the page as text, not HTML.
- The screen can only check and add protection. It has no way to remove a hook, approve a stopped action, loosen the policy or switch a hook off, and it refuses to set up an older copy than the newest one installed.
- Agents cannot use it: the hook stops an agent's `trustdex gui` like `trustdex init` (guard-tamper), and the command refuses to start in a shell an AI agent started.
