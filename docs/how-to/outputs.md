<!--
SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>

SPDX-License-Identifier: AGPL-3.0-only
-->

# Outputs: SARIF and Prometheus metrics

`systemlint check` prints a human report by default. More formats feed
other tools, and `--output PATH` (`SYSTEMLINT_OUTPUT`, the flag winning)
writes any format to a file through a temporary sibling and a rename, so a
reader never sees half a report. `--output -` prints to stdout. A new file is
mode 0600 under the umask, since a report names the host’s weak spots, and a
textfile 0644, which node-exporter reads as its own user; a replaced file keeps
its mode, so a report made readable once stays readable. Where the report goes
never changes the exit code: the findings decide it, and 7 means the file could
not be written, with one line naming the directory and the fix.

`facts`, `plugin list` and `rules --format yaml` take the same `--output PATH`;
`rules --format markdown` writes one page per rule, so its `--output` names a
directory.

The human report prints its counts, each with its unit (`30,788 checks`,
`3 findings in 1 rule`), one row per standard after them, and a `{got}` its rule gives a `unit`,
as people read them: digits grouped as the locale groups them, the first of
`LC_ALL`, `LC_NUMERIC` and `LANG` that is set (`10,000` in English, `10.000`
in Spanish), and bytes in binary units to one decimal (`1.5 GiB`). The C and
POSIX locales, or one CLDR does not know, print plain digits. The other
formats keep every number as it is, for the tools that read them; JSON and
SARIF carry every control tag a rule has, the mapped frameworks included.

The human report and `--plain` list the findings worst first: highest level,
then highest score, then rule ID. `--sort KEY` picks another order, by
`severity`, `score`, `rule` or `subject` (the first failing subject), ties
settled by rule ID; `--rsort KEY` prints the same order reversed, so in a long
report the worst finding sits last, next to the prompt. The blocks for rules
not run, unknown, waived or in conflict keep their place before the findings,
and the `Final report` rows stay last. `check.sort` and `check.reverse: true`
set the default; either flag replaces both. JSON, SARIF and textfile keep
their fixed order for the tools that read them.

## JUnit

`--format junit` writes JUnit XML, which CI test tabs (GitHub Actions, GitLab,
Jenkins) read as one test per check.

```sh
systemlint check --format junit --output systemlint.xml
```

Each check is a `<testcase>`, its `classname` the rule and its `name` the last
subject key, or the fact path when the rule has no subject; checks are sorted by
rule, then subject. A failing check carries its message and fix in a
`<failure>`; a waived failure, an `unknown`, a `skip`, a `not-applicable`, a
`conflict` or a `manual` rule is a `<skipped>` with its reason; a pass is an
empty case. Each container gets its own `<testsuite>`, named by its key, under
one `<testsuites>` that sums them.

## TAP

`--format tap` writes TAP 14, which a CI test tab or `prove` reads as one test
per check, numbered and planned. A pass is `ok N - rule: subject`; a waived,
unknown, skipped, not-applicable, conflict or manual check is `ok` with a
`# SKIP` directive and its reason; a failure is `not ok`, followed by an
indented YAML block with its message, severity, score, fix and docs.

## Nagios

`--format nagios` writes one status line for a monitoring system, its counts as
perfdata after `|`:

```console
SYSTEMLINT WARNING - 1 failing of 515 checks | pass=0 fail=1 waived=0 unknown=365 …
```

The status and exit code are `OK` 0, `WARNING` 1, `CRITICAL` 2 or `UNKNOWN` 3
by the worst check: a failing error is `CRITICAL`, any other failure `WARNING`,
and with no failure an unknown check makes it `UNKNOWN`. This exit code
replaces check’s own (0 clean, 1 at `--fail-on`, 4 a refused plugin) when
`--format nagios` is chosen, so `--fail-on` does not change it; a run whose
plugins were refused is `UNKNOWN` instead of `OK`.

## JSON lines

`--format jsonl` writes one compact JSON object per check, sorted by rule then
subject, for a streaming reader. With containers, every line carries its
`target`, `host` for the host, so a reader can tell them apart.

## SARIF

`--format sarif` writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)
log, the format GitHub code scanning and most security dashboards read.

```sh
systemlint check --root rootfs --format sarif --output systemlint.sarif
```

| Check | SARIF result |
| --- | --- |
| `fail` | `kind: fail`, `level` from the severity: `error`, `warning`, `note` for info and advice |
| `fail` with an active waiver | the same, plus a `suppressions` entry with the reason and `until` |
| `unknown` | `kind: open`, `level: none`, the reason as message |
| `not-applicable` | `kind: notApplicable`, `level: none`, the reason as message |
| `manual` | `kind: review`, `level: none`, the title as message, no location |
| `pass`, `skip` | no result |

- Location: the last subject key that is an absolute path becomes a file
  under `uriBaseId: ROOT`, with a trailing `:line` as its region
  (`/etc/apt/sources.list:3`); the fact path and subject are always there as a
  logical location. `ROOT` is `file:///` for a live host and the root
  directory for `--root` when it is absolute.
- Rules: each rule judged gets a descriptor with its `title` as
  `shortDescription`, its `tags`, `docs` (else its first reference) as
  `helpUri`, its rationale and references as `help` text and Markdown, and its score as `security-severity`, which GitHub shows as
  critical, high, medium or low.
- A collector that failed is a tool notification at level `error`, so a run
  that could not read `/etc/shadow` says so beside its results.
- `partialFingerprints.systemlintSubject/v1` is the rule and subject, so an
  alert follows the same source across runs.
- The run’s `properties.rating` holds the [rating](rules.md#rating): `grade`
  and the `score` it rests on, or `null` when nothing was judged.

## Prometheus textfile

`--format textfile` writes metrics for node-exporter’s
[textfile collector](https://github.com/prometheus/node_exporter#textfile-collector).
Write into its directory with `--output`, so node-exporter never reads half a
file:

```sh
systemlint --quiet check --format textfile --fail-on never \
  --output /var/lib/node_exporter/textfile/systemlint.prom
```

| Metric | Labels | Value |
| --- | --- | --- |
| `systemlint_checks` | `outcome`: pass, fail, waived, unknown, skip, not-applicable, manual | checks in the run |
| `systemlint_rule_checks` | `rule`, `outcome` | checks of that rule; absent when zero |
| `systemlint_failures` | `severity`: error, warning, info, advice | failing checks, waived ones apart |
| `systemlint_rating` | `grade`: S, A, B, C, D, E or F | the share of judged checks kept after failure costs; absent when nothing was judged |
| `systemlint_collector_status` | `collector`, `status`: `ok`, `error`, `skipped` | 1 for the status it ended in, else 0 |
| `systemlint_privileged` | — | 1 when the facts were collected as root |

node-exporter already exports `node_textfile_mtime_seconds` for the file, so
alert on staleness from it rather than from a systemlint metric:

```yaml
- alert: SystemlintFailures
  expr: systemlint_failures{severity="error"} > 0
- alert: SystemlintStale
  expr: time() - node_textfile_mtime_seconds{file=~".*/systemlint.prom"} > 2 * 86400
- alert: SystemlintCollectorError
  expr: systemlint_collector_status{status="error"} == 1 and on(instance) systemlint_privileged == 1
```

`--fail-on never` keeps a timer unit green while findings exist; the metrics
carry them.
