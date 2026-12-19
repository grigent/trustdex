# TrustDex screen (`trustdex gui`)

<p align="right">
  <strong>English</strong> | <a href="./GUI.ko.md">한국어</a>
</p>

`trustdex gui` opens a simple screen in your browser so you can use TrustDex without the terminal, on macOS, Windows and Linux. Run it once in your own terminal; everything else is buttons:

- **Protection status**: what `trustdex doctor` shows for each agent (OK, MISSING, BROKEN, OUTDATED), and a button that also runs `doctor --test`.
- **Set up protection**: for an agent that is not protected, the screen shows the same plan as `trustdex init --agent <agent>` and changes nothing until you press **Confirm and set up**. For Claude Code you can choose to stop risky actions instead of asking (`--strict`); a setup that is already strict stays strict.
- **Protect all agents**: when one or more agents are not protected, this button shows the setup plan for each of them together, asks for one confirmation (**Confirm and set up all**) and then sets them up one by one, with a result line for each (an agent that cannot be set up, for example because a newer copy is installed, is reported and the others go on). It uses the default for each agent (ask about risky actions); a setup that is already strict stays strict.
- **Actions waiting for your approval**: what `trustdex allow-once --list` shows (code, what was stopped and why). The screen cannot approve them: type `trustdex allow-once <code>` in your own terminal, or approve in Slack if you set that up.
- **Check a downloaded project**: type a folder path inside your home folder and it runs `trustdex scan-repo` on it (read-only).
- **한국어 / English** switches the language for that tab (nothing is saved); the first one follows your browser's language. **Quit** stops the screen.
- In Korean, each problem the status check finds is shown as a plain Korean sentence, and each finding of a project check says which file it is in Korean (the finding itself stays in English).

The address the command prints or opens works once, within 1 minute. To open the screen again (for example after reloading the page), run `trustdex gui` again. `--no-open` prints the address without opening a browser.

## Design decision

The screen is a local web page served by the `trustdex` command itself with Node's built-in `http` module. There is no Electron, no new dependency and no remote asset (no CDN fonts or scripts), so the screen adds no supply-chain risk and works offline. The page is opened in the default browser with `open` (macOS), `xdg-open` (Linux) or `cmd /c start "" <url>` (Windows), each given the address as a separate argument.

## Security

- The server listens on `127.0.0.1` only, on a random free port, and stops after 30 minutes without use (only requests that carry the key count as use), with **Quit**, or with Ctrl+C.
- Each run makes a random 32-byte key, which never appears in an address. The address is `http://127.0.0.1:<port>/#<code>` with a separate random launch code that works once, within 1 minute: the page sends the code once to get the key, keeps the key in memory only, and removes the code from the address bar. The page sends the key in a header with every request, and the server compares it in constant time.
- A setup plan is checked again right before it is applied (a newer copy installed meanwhile, or a Claude Code hook made strict meanwhile, stops it), and only the 10 newest plans are kept.
- The project check reads only folders inside your home folder (after following links).
- Requests whose `Host` is not exactly `127.0.0.1:<port>` are refused (DNS rebinding). Actions must be `POST` with a small JSON body from exactly `http://127.0.0.1:<port>`; other origins and cross-site requests are refused. There are no CORS headers.
- A strict Content-Security-Policy (only the page's own files; no inline script or style), `X-Frame-Options: DENY`, and every value is put on the page as text, not HTML.
- The screen can only check and add protection. It has no way to remove a hook, approve a stopped action, loosen the policy or switch a hook off, and it refuses to set up an older copy than the newest one installed.
- Agents cannot use it: the hook stops an agent's `trustdex gui` like `trustdex init` (guard-tamper), and the command refuses to start in a shell an AI agent started.
