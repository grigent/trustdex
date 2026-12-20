# Claude Code hook

<p align="right">
  <strong>English</strong> | <a href="./CLAUDE_HOOK.ko.md">한국어</a>
</p>

`trustdex claude-hook` checks each Claude Code tool call before it runs. It never approves anything itself. When it finds nothing risky it stays silent and Claude Code's normal permission flow continues.

## Why a dialog is not enough

A permission dialog is one click away from "allow". People click it without reading, especially people who do not read code. Many also turn prompts off entirely (`bypassPermissions`) because the dialogs are tiring.

Recent incidents show what an unread approval can cost:
- npm releases hijacked through a phished maintainer (`chalk`/`debug`, September 2025)
- self-spreading install-script worms that steal tokens (Shai-Hulud, 2025)
- malware that ran local AI coding CLIs with their safety flags off to search the disk for secrets (Nx "s1ngularity", August 2025)
- packages registered under names that models invent ("slopsquatting")

So by default the hook does not turn a risky action into a dialog. It denies the action and explains why in plain words. A person can then allow that exact action once, deliberately, in their own terminal.

## What it stops

| Signal | Level | Examples |
|---|---|---|
| `guard-tamper` | BLOCK | changing `~/.claude/settings.json`, project `.claude/settings*.json`, `.mcp.json`, `~/.claude.json`, Codex/Gemini/Cursor agent config (including a project's `.gemini/settings.json`), installed Claude Code plugins and Gemini CLI extensions (`~/.claude/plugins/`, `.gemini/extensions/`), Codex and Devin CLI hook files (`~/.codex/hooks.json`, `.codex/hooks.json`, `.devin/hooks.v1.json`, `.devin/config*.json`, `~/.config/devin/config.json`), and the commands that install or turn them on (`claude plugin install`, `claude plugin marketplace add`, `gemini extensions install`), the TrustDex installation, its policy or approval state; agent commands that mention `trustdex allow-once` or run `trustdex init` (installing, replacing, or `--uninstall`-ing the hook; `--dry-run` without `--uninstall` stays allowed) |
| `secret-access` | BLOCK | reading or copying SSH private keys, cloud/registry/GitHub tokens (`~/.aws`, `~/.npmrc`, `~/.config/gh/hosts.yml`, `~/.docker/config.json`, `~/.kube/config`, Terraform, Cargo, RubyGems, wrangler, Vercel and Netlify logins, ...), agent login files (Claude Code, Codex, Gemini CLI, GitHub Copilot), keychains (`security find-generic-password -w`, `dump-keychain`), browser cookies and saved logins (also in Chrome, Edge, Brave, and Firefox profiles under Windows `AppData`), Windows Credential Manager and Vault files (and `vaultcmd /listcreds`, `PasswordVault`, `Get-StoredCredential`), `gh auth token`, plus any paths in `secretPaths` |
| `agent-permission-bypass` | BLOCK | `claude --dangerously-skip-permissions`, `--permission-mode bypassPermissions`, `codex --dangerously-bypass-approvals-and-sandbox` / `--yolo` / `-s danger-full-access` / `approval_policy=never`, `gemini --yolo` / `-y`, `cursor-agent --force`, `aider --yes-always`, `q chat --trust-all-tools`, `amp --dangerously-allow-all` |
| package install signals | BLOCK / ASK | see [Pre-install package checks](INSTALL_CHECK.md) |
| `persistence-change` | ASK | launch agents and daemons, `launchctl load/bootstrap`, `crontab`, login items, shell startup files such as `~/.zshrc`, git hooks (`.git/hooks/*`, `git config core.hooksPath`), git settings that make git run a program (global or repository git config files; `git config` of `init.templateDir`, `core.fsmonitor`, `core.sshCommand`, filters, or `!` aliases and credential helpers), SSH login files (`~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.ssh/config`), VS Code workspace tasks (`.vscode/tasks.json` and `*.code-workspace` files, which can run when the folder opens); on Windows, `Run`/`RunOnce` registry keys, scheduled tasks (`schtasks /create`, `Register-ScheduledTask`), new services, the Startup folder, and PowerShell profiles (`$PROFILE`) |
| `unreviewed-script` | ASK | a script the same command creates and runs when the command does not show its content (`curl -o x.sh ... && bash x.sh`, `gen > x.sh; sh x.sh`) |
| `obfuscated-execution` | BLOCK | decoding hidden content and running it: `base64 -d \| sh`, `xxd -r \| python3`, `gunzip \| sh`, `eval "$(... base64 -d)"` |
| `remote-secret-access` | ASK | over SSH: reading files that usually hold secrets (`.env`, `*.env`, `*.pem`, `*.key`, `id_*`, `credentials`, `*token*`, `*secret*`, `*password*`, `*api_key*`), printing environment variables (`env`, `docker exec ... printenv`), `kubectl get secret`, or copying such files off a server with `scp`/`rsync` |
| `remote-config-change` | ASK | over SSH: changing or overwriting those files, server settings under `/etc`, `~/.ssh/authorized_keys`, shell startup files, or scheduled jobs (`crontab`) |

Some cases deserve a note:
- `secret-access` also covers sending environment dumps (`env`, `printenv`) or `.env` files over the network with `curl`, `nc`, `scp` and similar tools.
- `guard-tamper` also covers `claude mcp add`, `codex mcp add`, and similar commands that register MCP servers.
- Paths written inside one-line code (`python3 -c`, `node -e`) are checked.
- Relative paths after a `cd` within the same command resolve against the new directory.
- Stopping a job (`launchctl unload`, `bootout`, `disable`, `remove`) is not a startup-item change.
- Commands run on another computer (`ssh host 'cmd'`, `ssh host <<EOF`, `scp`/`rsync host:path`) are checked by generic file names, because this computer's paths mean nothing there. Everyday server work (`uptime`, `docker ps`, logs, `systemctl restart`, reading `/etc/nginx/nginx.conf`, `ls`/`chmod` on a `.env`) stays quiet. `ssh` to this same computer (`localhost`, its own host name) is checked like a local command.

The following stay allowed:
- reading settings (`cat`, `jq`, `grep`, `Read`, and one-line Python or Node code that only reads, such as `python3 -c "print(json.load(open(p)))"`; code that may write, run another program, or hide what it calls is still treated as a change)
- listing waiting approvals (`trustdex allow-once --list`)
- checking that a key exists (`ls ~/.ssh`, `test -f`)
- SSH tools that use a key without revealing it (`ssh -i`, `scp -i`)
- ordinary project edits

The hook covers `Bash`, `PowerShell`, `Read`, `Grep`, `Glob`, `Write`, `Edit`, `MultiEdit`, and `NotebookEdit`, plus every MCP tool (`mcp__.*`). A Slack tool that adds a reaction, or posts a 6-digit number, is `guard-tamper`, because a ✅ or a phone code from your account approves a stopped action in the [Slack approver](SLACK_APPROVER.md). For any MCP tool, a field named like a command (`command`, `cmd`, `script`, ...) is checked like a Bash command, and a string that looks like a local path is checked like a file-tool path: a tool whose name only reads (`read_file`, `list_directory`, `search`, ...) may read agent settings, while any other tool is treated as one that may write. MCP tool names, field names, and values are not reported. Installs from before this change only check Slack MCP tools; run `trustdex init` again to update the matcher.

Folders and globs count like the files in them: copying, archiving, syncing, or recursively searching a folder that holds a credential store (`cp -r ~/.ssh`, `tar ~/.aws`, `grep -r ~/.ssh`, `cat ~/.ssh/*`, the `Grep` tool on such a folder or on the home folder) is `secret-access`, and moving or deleting a folder that holds agent settings or TrustDex (`mv ~/.claude ...`, `rm -rf .claude`) is `guard-tamper`. A credential file given to `scp` or `sftp` to copy is `secret-access`; only `-i` keys are exempt.

On Windows, Claude Code can run commands with its `PowerShell` tool instead of Bash. The hook reads those commands too:
- Cmdlets and their aliases (`Get-Content`/`gc`/`cat`, `Copy-Item`, `Set-Content`, `Out-File`, redirection, `[IO.File]::ReadAllText` and similar .NET calls) and paths built from `$HOME`, `$env:USERPROFILE`, `$env:APPDATA`, `$env:LOCALAPPDATA`, `Join-Path`, or a variable assigned earlier in the same command are checked like the Bash equivalents. Checking that a path exists (`Test-Path`, `Get-Item`) stays quiet.
- Downloading code and running it (`iwr ... | iex`, `Invoke-Expression (... DownloadString(...))`, `[scriptblock]::Create`) is `pipe-to-shell`, and decoding hidden content to run it (`-EncodedCommand`, `FromBase64String` with `iex`) is `obfuscated-execution`.
- Programs the command starts (`git`, `npm`, `node -e`, `cmd /c`, `claude ...`) are checked the same way as in Bash, including package installs.
- A command it cannot parse is denied when it mentions a protected path, a package tool, or a startup or download keyword.

Git Bash spellings of Windows paths (`/c/Users/...`, `/cygdrive/c/...`) are treated as the same path as `C:\Users\...`.

For Bash commands, the hook also looks inside some content that is not written on the command line itself:
- Nested `sh -c '...'`, `eval`, and `$(...)` are followed.
- Here-documents are treated as data when they go to programs such as `git` or `cat`, and checked when a shell or interpreter runs them.
- Local script files run directly (`bash x.sh`, `python3 x.py`, `source x`, `./x.sh`) are read, up to 1 MiB and two levels of nesting, and checked the same way.
- So are scripts given to a shell or interpreter on standard input (`sh < x.sh`, `cat x.sh | sh`, `python3 < x.py`), through substitution (`sh -c "$(cat x.sh)"`, `eval "$(cat x.sh)"`), or loaded by one-line code (`exec(open('x.py').read())`, `runpy.run_path`, `require('./x.js')`).
- A script the same command creates and then runs is checked by the content the command gives it (a here-document or `printf ... >`) or by the file it is copied from. When the command does not show the content (for example it is downloaded or produced by another program), the action is `unreviewed-script` (ASK): write the script in one step and run it in the next.

## Allowing a stopped action once

When the hook stops something, the reason it gives to the agent ends like this:

```text
If the user understands it and still wants it, they type this in their own terminal app (not in this chat): trustdex allow-once K7M2QX9P
```

Running `trustdex allow-once K7M2QX9P` works like this:

1. It shows what was stopped and why.
2. It asks the person to type `yes`, or, once [phone codes](SLACK_APPROVER.md) are set up (`~/.config/trustdex/slack-approver-code` exists), the current 6-digit code from their authenticator app. A code is accepted once, in a terminal or in Slack, and five wrong codes in an hour lock terminal approvals for the rest of that hour.
3. It records a one-time approval.

The approval is bound to the SHA-256 digest of that exact tool call: for Bash, the directory the command effectively starts in plus the command after any leading `cd` (Claude Code may drop a leading `cd` to the current directory), plus a SHA-256 of every local script file the command runs that the hook reads (`bash x.sh`, `python3 x.py`, `source x`, `./x.sh`, of any size), so changing the script after approval makes it a different action; for file tools, the same file and content. It expires after an hour and is used up by the first matching call. Codes also expire after an hour.

An agent cannot approve its own action: the hook stops any agent command that mentions `allow-once` (other than `trustdex allow-once --list`), also when it is wrapped in a terminal emulator, quoted, or written into a script, and `allow-once` itself refuses to run in a shell started by an AI agent (it checks `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX`, and `GEMINI_CLI`). Both are static checks that make self-approval hard, not impossible. The phone code is what an agent cannot produce, so set it up even if you do not use Slack. Code the agent runs still runs as you and could read the key file, so run agents with least privilege (and Claude Code's sandbox) as well.

`allow-once` and `slack-approver --setup-code` print in Korean when `TRUSTDEX_LANG=ko` is set or the system locale is Korean (`TRUSTDEX_LANG=en` forces English).

When the hook stops or pauses an action, its message starts with one plain sentence for the person: what was stopped and what they can do. It is in Korean when `TRUSTDEX_LANG` starts with `ko`, or else when `LC_ALL`, `LC_MESSAGES`, `LANG` or the system locale is Korean; `TRUSTDEX_LANG=en` forces English. The lines after it (signal names, the code, the `allow-once` steps) stay in English for the agent. The sentence is fixed text and never includes the command, a path, file contents or a tool name.

Package findings work differently, to keep everyday work smooth.
- Covered findings: a release that is too recent, install scripts, a new package, a deprecated or yanked version, a first-time publisher, or a look-alike name.
- Safer alternative first: a too-recent release names the newest older version that is outside the waiting window (for example `Use wrangler@4.160.1 instead`). The agent is told to use such an alternative, or `--ignore-scripts`, without asking you.
- Approval by version: if you approve, the approval covers those exact package versions and findings for 24 hours, in any command. Deploys and migrations that call the same tool do not need a new code each time.
- Limits: a package approval never covers BLOCK findings or anything outside those packages.
- Startup items: approving a `persistence-change` finding covers startup-item and scheduled-job changes for 1 hour in any command, so one maintenance session needs one approval. It never covers other findings.
- Servers: approving a `remote-secret-access` or `remote-config-change` finding covers that kind of work on that host for 1 hour. Another host, the other kind, and local findings still stop.
- Installed tools pass: tools already installed in the project's `node_modules/.bin` are used as installed, also after a `cd` inside the command and from parent folders. They do not trigger a registry check. `trustdex allow-once --list` shows what is waiting.

Away from the computer, the same person can approve from Slack instead: see [Approving from Slack](SLACK_APPROVER.md). Changes to agent settings or TrustDex itself stay terminal-only.

The agent cannot approve its own action in three ways:

- `allow-once` refuses to run without an interactive terminal, and agent shells are not interactive terminals.
- The hook blocks agent commands that mention `trustdex allow-once`.
- The hook blocks writes to the approval state directory (`~/.config/trustdex/state`, mode 700).

## Ask mode

`--on-risk ask` keeps Claude Code's own dialog for ASK-level findings (for example a package with install scripts, a startup item, or reading a secret file on a server) for people who prefer it, for example when working from a phone. BLOCK-level findings are still denied and never become a dialog: changing agent settings or TrustDex itself, reading local credentials, starting an agent without its guardrails, and running decoded content.

The trade-off: a dialog is one tap, and dialogs that appear often get tapped out of habit. Typing a code in a terminal is a deliberate second step. Use ask mode if the friction would otherwise make you switch the hook off, and keep the default where you can.

## Setup

On macOS, Linux, and Windows, `npx trustdex@<version> init` does the steps below for you: it copies that version to `~/.local/share/trustdex/<version>`, adds the wrapper, creates a policy if none exists, and registers the fail-closed hook after backing up your settings. It shows the plan and asks for `yes` first. To set it up by hand:

1. Put a reviewed copy of TrustDex somewhere stable. Do not use `npx trustdex`, which would download the gate itself at run time.
2. Optionally add a small `trustdex` wrapper on your `PATH` so that `trustdex allow-once` is easy to type.
3. Register the hook for every tool it guards:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "node /opt/trustdex/bin/trustdex.mjs claude-hook --install-policy ~/.config/trustdex/install-policy.json --protect ~/.local/bin/trustdex || { echo 'TrustDex could not run, so this action was stopped.' >&2; exit 2; }",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

Keep the `|| { ...; exit 2; }` part. Claude Code treats a hook that exits with any code other than 0 or 2 as a non-blocking error and runs the tool anyway. Without it, a missing `node`, a moved TrustDex copy, or a crash at start-up would let every action through silently. With it, those cases stop the action (exit 2) and tell the agent why. TrustDex itself always exits 0 and reports its decision as JSON, including when it cannot read its input or policy.

The running TrustDex copy, the policy file, and the state directory are protected automatically. `--protect` adds more files, such as the wrapper. The install policy also accepts:

- `secretPaths`: absolute or `~/` paths of extra credential files to protect.
- `allowStartupItems`: launchd labels of your own jobs that agents may start without approval, such as `"com.example.backup"` or `"com.example.*"`. It covers `launchctl enable gui/<uid>/<label>` and `launchctl load|bootstrap` of plists in `~/Library/LaunchAgents` whose file name is an allowed label. Writing or copying a plist into `~/Library/LaunchAgents` still needs approval, so an agent cannot plant a new job under an allowed name. A wildcard needs at least two segments before it (`com.*` and `*` are rejected).

```json
{
  "version": 1,
  "allowStartupItems": ["com.example.*"]
}
```

If the hook cannot read its input or configuration, it denies file tools and Bash or PowerShell commands that could be risky rather than failing open. Unrelated tools keep working.

### Windows

Claude Code on Windows runs hook commands through Git Bash, so `init` needs [Git for Windows](https://git-scm.com/downloads/win). It looks for `bash.exe` in `CLAUDE_CODE_GIT_BASH_PATH` and the usual Git install folders, and stops without changing anything when it finds none. On Windows it:

- installs into `%USERPROFILE%\.local\share\trustdex\<version>` and writes two wrappers, `%USERPROFILE%\.local\bin\trustdex` (for Git Bash) and `trustdex.cmd` (for PowerShell and Command Prompt), and protects both;
- writes the hook with forward-slash paths and `"shell": "bash"`, so the fail-closed `|| { ...; exit 2; }` part runs in Git Bash;
- adds `PowerShell` to the matcher.

To type `trustdex allow-once` from PowerShell, add the wrapper folder to your user `PATH` once; `init` prints the command for it. A hand-written Windows hook looks like this:

```json
{
  "matcher": "Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
  "hooks": [
    {
      "type": "command",
      "shell": "bash",
      "command": "'C:/Program Files/nodejs/node.exe' 'C:/Users/you/.local/share/trustdex/<version>/bin/trustdex.mjs' claude-hook --install-policy 'C:/Users/you/.config/trustdex/install-policy.json' --protect 'C:/Users/you/.local/bin/trustdex' --protect 'C:/Users/you/.local/bin/trustdex.cmd' || { echo 'TrustDex could not run, so this action was stopped.' >&2; exit 2; }",
      "timeout": 60
    }
  ]
}
```

## Grok Build

Grok Build also runs the hooks in `~/.claude/settings.json` (its Claude Code compatibility, on by default), so the hook that `trustdex init` installs checks Grok Build sessions too. Grok Build sends its own tool and field names. TrustDex reads each tool as the Claude Code tool with the same effect and applies the same checks:

| Grok Build tool | Checked as |
| --- | --- |
| `run_terminal_command` | `Bash`; on Windows also `PowerShell`, because the command may run in Git Bash, PowerShell, or `cmd.exe` |
| `read_file`, `hashline_read` | `Read` |
| `write` | `Write` |
| `search_replace` | `Edit` |
| `hashline_edit` | `MultiEdit` |
| `grep`, `hashline_grep` | `Grep` |
| `list_dir` | `Glob` |

A Grok Build call that TrustDex cannot read is denied, without an approval code: a tool it does not know, a missing path or command, or input that Grok Build cut short before sending it. If a newer Grok Build release adds a tool under the same matcher, that tool stops until TrustDex learns it.

Good to know:

- Grok Build gives a hook 5 seconds unless the entry sets `timeout`, and a hook that times out or crashes does not block the call. Keep the `timeout` that `init` writes.
- `[compat.claude] hooks = false` in `~/.grok/config.toml` stops Grok Build from loading this hook. The hook stops agents from changing Grok Build's settings, hooks, folder trust, and policy files (`~/.grok/config.toml`, `~/.grok/hooks/`, `~/.grok/trusted_folders.toml`, `~/.grok/requirements.toml`, `~/.grok/managed_config.toml`, `/etc/grok/`), a project's `.grok/config.toml` and `.grok/hooks/`, and `~/.cursor/hooks.json`, which Grok Build also loads. Grok Build settings kept elsewhere through `GROK_HOME` are not covered; add them with `--protect`.
- A project's `.claude/settings.json` hooks run in Grok Build only after you trust the folder there.
- On Windows, `init` writes the hook for Git Bash (`"shell": "bash"`), a field Grok Build ignores. Open `/hooks` in Grok Build and check that the TrustDex hook loads and runs before you rely on it.
- These checks follow the hook input that Grok Build documents. They have not been run against every Grok Build release.

## Settings that switch hooks off

Any settings file, including a project's `.claude/settings.json` that arrives with a cloned repository, can contain `disableAllHooks`. When hooks are disabled, this hook does not run at all, so it cannot protect that session.

The hook stops agents from writing such a setting. A repository can still ship one, though. Before opening an untrusted repository, check it:

```bash
trustdex inspect-claude-settings path/to/repo/.claude/settings.json
```

The check reports `claude-hooks-disabled` as BLOCK. Organisations can also deliver the hook through Claude Code's managed settings, which project files cannot override.

## Check a repository before opening it

Some worms (AI-Hulud and Mini Shai-Hulud, late 2026) spread by planting files in repositories that make code run as soon as the project is opened in an AI agent or editor. Before you open a freshly cloned repository, or in CI before an agent works on it, run:

```bash
trustdex scan-repo path/to/repo
trustdex scan-repo path/to/repo --json
```

It reads the repository only (offline, nothing is run, symbolic links are reported and not followed, and file sizes and counts are capped) and prints one line per finding with the file, what it does, and a level:

- BLOCK: a hook that runs a command in `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.codex/config.toml` (`[hooks]`, `notify`), `.devin/hooks.v1.json` or `.devin/config*.json`; a Claude Code status line command or `disableAllHooks`; a Gemini CLI `tools.discoveryCommand`; a VS Code task with `"runOn": "folderOpen"` in `.vscode/tasks.json` or a `*.code-workspace` file; git hooks in `.githooks/` that an npm install script turns on with `core.hooksPath`.
- ASK: MCP servers (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and the agent settings above), hooks of other kinds, Claude Code credential helpers, plugins and MCP auto-enable settings, Cursor rules with `alwaysApply: true` (and `.cursorrules`) that tell the agent to run a command, `.githooks/` with instructions to set `core.hooksPath`, `task.allowAutomaticTasks: "on"`, and any of these files that cannot be parsed, is a symbolic link, or is too large.

Commands, arguments, URLs, server names and task labels are never printed, because they can hold secrets or a payload; only the file path, the kind of finding and well-known hook event names (such as `SessionStart`) are shown. The exit code is 0 when nothing is found, 1 for ASK and 2 for BLOCK. A finding means "read this file before you open the project", not that the repository is malicious.

## Limits

These are static checks of what a tool call says it will do:

- They do not follow code that builds paths or commands at run time, for example a Python script that decodes a hidden path or constructs `trustdex` and `init` dynamically. For inline interpreter code (`python3 -c`, `node -e`), the `trustdex init` guard checks conservatively for `trustdex` and `init` (or importing `trustdex.mjs`), and tracks `cp`/`ln` renames only within the same command; a binary copied or linked to an unrelated name in an earlier tool call is not recognised by name alone. They do not stop a program that the user has already allowed from misbehaving later.
- An agent with unrestricted shell access can, in principle, find a way around any check that runs in the same account.
- Programs that run other files the hook does not recognise as scripts (an executable without a script extension, `make`, `npm run`) are not read, and approvals are not bound to those files.
- PowerShell checks read the command text. Script files it runs (`& .\x.ps1`, `powershell -File x.ps1`), values computed at run time, and modules that read secrets by themselves are not followed.
- Server checks see only the command text sent over SSH. A script already on the server, a secret file with an unusual name, or a program that reads secrets by itself are not seen. Give agents server accounts with the least access they need.

Use the hook as one layer next to:
- an OS sandbox for the agent
- tokens with the least scope you can give
- `ignore-scripts` and lockfiles
- not running agents in bypass mode on machines that hold production credentials
