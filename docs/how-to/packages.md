<!--
SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>

SPDX-License-Identifier: AGPL-3.0-only
-->

# Package manager cooldowns

A package manager that waits some days before installing a freshly published
version is the cheapest defence against a compromised release: most malicious
versions are found and pulled within days. systemlint reads each user’s
configuration and judges the wait, and whether npm may run install scripts
unreviewed.

## Collectors

| Collector | Reads | Op | Into |
| --- | --- | --- | --- |
| `npm-config` | every passwd home’s `~/.npmrc` | `ini` | `packages.config.npm` |
| `pnpm-config` | every passwd home’s `~/.config/pnpm/rc` | `ini` | `packages.config.pnpm` |
| `uv-config` | every passwd home’s `~/.config/uv/uv.toml` | `toml` | `packages.config.uv` |
| `uv-project` | every passwd home’s `~/pyproject.toml` | `toml` | `packages.project.uv` |

All four are `privileged`, since another user’s home may be 0700, and run in a
`--root` as well: they read files only. Facts are keyed by the config file’s
path, so each user’s file is judged on its own, never merged with another’s.

The `only` step keeps just the keys the rules judge, so a registry token in
`.npmrc` or an index password in `uv.toml` never reaches the facts document:

```yaml
id: npm-config
read:
  files-from: ['{accounts.passwd.*.home}/.npmrc']
parse:
  - {plugin: formats, op: ini}
  - {only: ['*.min-release-age', '*.ignore-scripts', '*.strict-allow-scripts', '*.dangerously-allow-all-scripts'], at: '*'}
into: packages.config.npm
privileged: true
```

`age` turns uv’s cutoff into the seconds it lies before the run’s clock, so a
duration (`"7 days"`, `"P7D"`) and a fixed timestamp (`"2026-12-10T00:00:00Z"`)
are judged alike. A bare date is read as the midnight after it, as uv reads it;
an offset is honoured, and a value that is neither a duration nor a date stays
as it is with a diagnostic.

## Rules

| Rule | Fact | Fails when |
| --- | --- | --- |
| `packages/npm-release-age` | `packages.config.npm.*` | `min-release-age` is missing or under 7 days |
| `packages/npm-scripts` | `packages.config.npm.*` | neither `ignore-scripts` nor `strict-allow-scripts` is true |
| `packages/pnpm-release-age` | `packages.config.pnpm.*` | `minimum-release-age` is missing or under 7 days |
| `packages/uv-release-age` | `packages.config.uv.*` | `exclude-newer` is missing or less than 7 days back |
| `packages/uv-project-release-age` | `packages.project.uv.*` | `tool.uv.exclude-newer` is under 7 days back |

The threshold is the `days` var, 7 by default: `--var days=14` (or
`lint.vars.days`) asks for a longer wait.

Units differ upstream and the rules read each as its manager does:

- npm’s `min-release-age` is days, and `ignore-scripts=true` runs no install
  script at all, while `strict-allow-scripts=true` fails on unreviewed ones.
- pnpm’s `minimum-release-age` is minutes, so 7 days is 10080. `pnpm` accepts
  both the kebab-case spelling of its `rc` and the camelCase one some versions
  write, and a value of 0 opts out.
- uv’s `exclude-newer` is a duration, an ISO 8601 duration or a timestamp, and
  `false` disables it.

A project file is judged only where it sets `tool.uv.exclude-newer`: a
`pyproject.toml` is also many projects that never use uv, and the rest of its
`[tool.uv]` table is not read, so an index password there stays out of the
facts.

Both uv files are read, never one instead of the other: uv merges project
configuration over the user’s, so a weak user-level cooldown still exposes
every project that does not override it.

## What is not read

- pip has no cooldown setting, so it has no rule until it gets one.
- pnpm 11.6 and newer write `~/.config/pnpm/config.yaml` instead of `rc`; the
  collector reads `rc` as the issue named it. A host with only the YAML file
  has no pnpm check yet.
- Project-level `.npmrc`, `pnpm-workspace.yaml` and `uv.toml` files live in
  every project, not in a home, so they are not read.
