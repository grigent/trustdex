# Handoff: fix/package-privacy

Done: `package.json` `files` leaves out `docs/handoff` and `docs/HANDOFF*.md` (working notes stay in the
repository only). `test/package-privacy.test.mjs` runs `npm pack --dry-run` and fails on working notes,
non-public hosts, Tailscale names, private or server IP addresses and personal email. Extra words to refuse can
be passed at release time with `TRUSTDEX_PRIVATE_WORDS`; none are written in the repository.

Left: merge; release only when the maintainer says so.

Check: `node --test test/package-privacy.test.mjs`.
