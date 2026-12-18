// SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};
use systemlint::judge::{BaselineState, Check, Outcome, Waived, Waiver, compile, level_of, lint};
use systemlint::report::{
    Arrange, Colour, FailOn, Rating, Sort, colour, lint_human, lint_human_targets, lint_json,
    lint_jsonl, lint_jsonl_targets, lint_junit, lint_junit_targets, lint_nagios, lint_plain,
    lint_sarif, lint_tap, lint_tap_targets, lint_textfile, nagios, rate, weight,
};
use systemlint::rules::Library;

fn facts(name: &str) -> Value {
    systemlint::document::load(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../fixtures/lint/facts/{name}.yaml")),
    )
    .unwrap()
}

const HTTPS: &str = "fact: apt.sources.*.uri\nexpect: {pattern: '^https://'}\nmessage: '{subject} fetches over {got}'\nseverity: warning\ndocs: https://example.org/https\ntags: [apt, std:1.2]\n";

fn run(yaml: &str, document: &Value, waivers: &[Waiver]) -> Vec<Check> {
    lint(
        document,
        &[compile("apt/https", systemlint::yaml::from_str(yaml).unwrap()).unwrap()],
        waivers,
        "2026-11-11",
    )
}

fn sarif(document: &Value, checks: &[Check]) -> Value {
    serde_json::from_str(&lint_sarif(document, checks)).unwrap()
}

#[test]
fn sarif_reports_a_failure_at_its_file_under_the_root() {
    let document = facts("root");
    let log = sarif(&document, &run(HTTPS, &document, &[]));
    let run = &log["runs"][0];
    assert_eq!(log["version"], "2.1.0");
    assert_eq!(
        run["originalUriBaseIds"]["ROOT"]["uri"],
        "file:///srv/image/"
    );
    let results = run["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "the passing source gives no result: {results:?}"
    );
    assert_eq!(
        (&results[0]["kind"], &results[0]["level"]),
        (&json!("fail"), &json!("warning"))
    );
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"],
        json!({"uri": "etc/apt/sources.list.d/old.sources", "uriBaseId": "ROOT"})
    );
    assert_eq!(
        results[0]["message"]["text"],
        "/etc/apt/sources.list.d/old.sources fetches over “http://old.example/debian”"
    );
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_eq!(
        (
            &rule["id"],
            &rule["helpUri"],
            &rule["properties"]["security-severity"]
        ),
        (
            &json!("apt/https"),
            &json!("https://example.org/https"),
            &json!("5.0")
        )
    );
    assert_eq!(rule["properties"]["tags"], json!(["apt", "std:1.2"]));
}

#[test]
fn sarif_reads_a_line_only_from_a_positive_number_and_encodes_the_path() {
    let mut document = facts("root");
    document["apt"]["sources"] = json!({"/etc/apt/sources.list:1": {"uri": "http://a"}, "/etc/apt/a b.list:0": {"uri": "http://b"}, "/etc/apt/c.list:x": {"uri": "http://c"}});
    let log = sarif(&document, &run(HTTPS, &document, &[]));
    let found: Vec<(Value, Value)> = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].clone(),
                r["locations"][0]["physicalLocation"]["region"]["startLine"].clone(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (json!("etc/apt/a%20b.list:0"), Value::Null),
            (json!("etc/apt/c.list:x"), Value::Null),
            (json!("etc/apt/sources.list"), json!(1))
        ]
    );
}

#[test]
fn sarif_keeps_unknowns_open_waivers_suppressed_and_collector_errors_as_notifications() {
    let document = facts("unprivileged");
    let unknown = lint(
        &document,
        &[compile(
            "files/shadow",
            systemlint::yaml::from_str(
                "fact: files./etc/shadow.world-readable\nexpect: {const: false}\n",
            )
            .unwrap(),
        )
        .unwrap()],
        &[],
        "2026-11-11",
    );
    let mut failing = facts("root");
    failing["apt"]["sources"]["/etc/apt/sources.list.d/old.sources"]["enabled"] = json!(true);
    let waiver = Waiver {
        rule: "apt/*".into(),
        subject: None,
        target: None,
        reason: "mirror retired in December".into(),
        until: "2026-11-30".into(),
    };
    let waived = run(HTTPS, &failing, &[waiver]);
    let log = sarif(&document, &[unknown, waived].concat());
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        (&results[0]["kind"], &results[0]["level"]),
        (&json!("open"), &json!("none"))
    );
    assert!(
        results[0]["locations"][0].get("physicalLocation").is_none(),
        "a fact with no path subject has a logical location only"
    );
    assert_eq!(
        results[1]["suppressions"][0]["justification"],
        "mirror retired in December (until 2026-11-30)"
    );
    let notes = &log["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    assert_eq!(
        notes[0]["message"]["text"],
        "collector shadow: can’t stat /etc/shadow: Permission denied (os error 13)"
    );
}

#[test]
fn sarif_bases_a_host_at_slash_and_a_relative_root_on_no_uri() {
    let mut document = facts("root");
    document["meta"]["subject"] = json!({"kind": "host", "name": "kiota"});
    assert_eq!(
        sarif(&document, &[])["runs"][0]["originalUriBaseIds"]["ROOT"]["uri"],
        "file:///"
    );
    document["meta"]["subject"] = json!({"kind": "root", "path": "fixtures/ubuntu"});
    assert!(
        sarif(&document, &[])["runs"][0]["originalUriBaseIds"]["ROOT"]
            .get("uri")
            .is_none()
    );
}

#[test]
fn textfile_counts_outcomes_rules_and_collectors() {
    let mut document = facts("unprivileged");
    document["collectors"]["odd\"id\\\n"] = json!({"status": "skipped"});
    let text = lint_textfile(&document, &run(HTTPS, &document, &[]));
    for line in [
        "systemlint_checks{outcome=\"pass\"} 1",
        "systemlint_checks{outcome=\"fail\"} 0",
        "systemlint_rule_checks{rule=\"apt/https\",outcome=\"pass\"} 1",
        "systemlint_failures{severity=\"error\"} 0",
        "systemlint_failures{severity=\"advice\"} 0",
        "systemlint_collector_status{collector=\"shadow\",status=\"error\"} 1",
        "systemlint_collector_status{collector=\"shadow\",status=\"ok\"} 0",
        "systemlint_collector_status{collector=\"odd\\\"id\\\\\\n\",status=\"skipped\"} 1",
        "systemlint_privileged 0",
        "# TYPE systemlint_rule_checks gauge",
    ] {
        assert!(
            text.lines().any(|l| l == line),
            "missing {line:?} in:\n{text}"
        );
    }
}

#[test]
fn write_replaces_a_file_atomically_with_its_mode() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("report-write");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("systemlint.prom");
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    systemlint::document::write(&path, "new\n", 0o644).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o640,
        "a replaced file keeps its own mode"
    );
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "no temporary file is left"
    );
}

#[test]
fn write_to_a_dash_prints_and_creates_no_file() {
    systemlint::document::write(Path::new("-"), "", 0o644).unwrap();
    assert!(
        !Path::new("-").exists(),
        "- is stdout, never a file in the working directory"
    );
}

#[test]
fn check_output_uses_0600_for_reports_and_0644_for_textfile() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("report-check-modes");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let facts_path = dir.join("facts.json");
    systemlint::document::save(&facts("root"), &facts_path).unwrap();

    let json_out = dir.join("report.json");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_systemlint"))
        .args([
            "check",
            "--format",
            "json",
            "-o",
            json_out.to_str().unwrap(),
            facts_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)));
    assert_eq!(
        std::fs::metadata(&json_out).unwrap().permissions().mode() & 0o7777,
        0o600 & !umask()
    );

    let prom_out = dir.join("systemlint.prom");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_systemlint"))
        .args([
            "check",
            "--format",
            "textfile",
            "-o",
            prom_out.to_str().unwrap(),
            facts_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)));
    assert_eq!(
        std::fs::metadata(&prom_out).unwrap().permissions().mode() & 0o7777,
        0o644 & !umask()
    );
}

fn umask() -> u32 {
    let mask = rustix::process::umask(rustix::fs::Mode::empty());
    rustix::process::umask(mask);
    mask.bits()
}

#[test]
fn human_folds_unknowns_from_skipped_collectors_into_one_line_per_reason() {
    let mut document = facts("root");
    document["env"] = json!({"files": {"/etc/environment": {"vars": {}}}});
    let root = json!({"status": "skipped", "needs": "root", "reason": "needs root, and this run is unprivileged", "into": "env.processes"});
    document["collectors"]["env-processes"] = root.clone();
    document["collectors"]["env-defaults"] = json!({"status": "skipped", "needs": "root", "reason": root["reason"], "into": "env.defaults"});
    document["collectors"]["env-image"] = json!({"status": "error", "reason": "can’t read it\nat src/lib.rs:1:1", "into": "env.image"});
    let rules = ["a", "b"].map(|id| {
        compile(
            &format!("env/{id}"),
            systemlint::yaml::from_str("fact: env.*.*.vars\nexpect: {type: object}\n").unwrap(),
        )
        .unwrap()
    });
    let checks = lint(&document, &rules, &[], "2026-11-11");
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    let reasons = lint_human(
        &document,
        &checks,
        0,
        false,
        true,
        false,
        Arrange::default(),
    );
    assert!(reasons.contains("Not run (env-defaults, env-processes): needs root, and this run is unprivileged\n  env/a, env/b\n\n"), "{reasons}");
    assert_eq!(reasons.matches("Not run (").count(), 1, "{reasons}");
    assert!(
        !text.contains("Not run ("),
        "the reasons wait for -v: {text}"
    );
    assert!(
        text.contains("Unknown (env-image): can’t read it.\n  env/a, env/b\n\n"),
        "a collector error prints once, its rules under it, its later lines only with -v: {text}"
    );
    let loud = lint_human(
        &document,
        &checks,
        0,
        false,
        true,
        false,
        Arrange::default(),
    );
    assert!(loud.contains("can’t read it\nat src/lib.rs:1:1"), "{loud}");
    assert!(
        text.ends_with("Passed            2 checks\nUnknown           2 checks\nNot run           2 rules\n  2 rules need root:\n    env/a, env/b\n"),
        "{text}"
    );
    assert!(
        lint_textfile(&document, &checks).contains("outcome=\"unknown\""),
        "machine formats keep the unknown"
    );
}

#[test]
fn a_key_files_leave_unset_is_not_run_where_a_set_one_still_judges() {
    let mut document = facts("root");
    document["sysctl"] = json!({"settings": {"kernel": {"set": 1, "odd": "x"}}});
    document["collectors"]["sysctl"] =
        json!({"status": "ok", "into": "sysctl.settings", "unset": "read the files alone"});
    let rules = ["set", "unset", "odd"].map(|key| {
        let yaml = format!("fact: sysctl.settings.kernel.{key}\nexpect: {{x-cel: \"self > 0\"}}\n");
        compile(
            &format!("kernel/{key}"),
            systemlint::yaml::from_str(&yaml).unwrap(),
        )
        .unwrap()
    });
    let checks = lint(&document, &rules, &[], "2026-11-20");
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        lint_human(
            &document,
            &checks,
            0,
            false,
            true,
            false,
            Arrange::default()
        )
        .contains("Not run (sysctl): read the files alone\n  kernel/unset\n"),
        "{text}"
    );
    assert!(
        text.ends_with("Passed            1 check\nUnknown           1 check\nNot run           1 rule\n  1 rule needs a live run, not --root:\n    kernel/unset\n"),
        "a present value the rule can’t decide stays unknown: {text}"
    );
}

#[test]
fn an_opt_in_left_off_prints_no_block_and_still_counts() {
    let mut document = facts("root");
    document["collectors"]["env-image"] = json!({"status": "skipped", "opt-in": true, "needs": "opt-in", "reason": "reads an image config, and no --image-config was given", "into": "env.image"});
    document["collectors"]["env-processes"] = json!({"status": "skipped", "needs": "root", "reason": "can’t read /proc/1/environ without root", "into": "env.processes"});
    let rules = ["image", "processes"].map(|source| {
        let yaml = format!("fact: env.{source}.*.vars\nexpect: {{type: object}}\n");
        compile(
            &format!("env/{source}"),
            systemlint::yaml::from_str(&yaml).unwrap(),
        )
        .unwrap()
    });
    let checks = lint(&document, &rules, &[], "2026-11-14");
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(!text.contains("image-config"), "{text}");
    assert!(
        lint_human(
            &document,
            &checks,
            0,
            false,
            true,
            false,
            Arrange::default()
        )
        .contains("Not run (env-processes): can’t read /proc/1/environ without root\n"),
        "{text}"
    );
    assert!(
        text.ends_with("Not run           2 rules\n  1 rule needs root:\n    env/processes\n  1 rule needs an opt-in flag:\n    env/image\n"),
        "{text}"
    );
    let plain = lint_plain(&document, &checks, true, Arrange::default());
    assert!(
        !plain.contains("image-config") && plain.contains("without root"),
        "{plain}"
    );
}

#[test]
fn human_folds_an_unreadable_path_into_one_line_for_every_rule() {
    let document = json!({
        "env": {"defaults": {"/etc/default/locale": {"vars": {}}}},
        "collectors": {"env-defaults": {"status": "ok", "into": "env.defaults", "unreadable": {"/etc/default/cacerts": "permission denied"}}}
    });
    let rules = ["a", "b"].map(|id| {
        compile(
            &format!("env/{id}"),
            systemlint::yaml::from_str("fact: env.defaults.*.vars\nexpect: {type: object}\n")
                .unwrap(),
        )
        .unwrap()
    });
    let checks = lint(&document, &rules, &[], "2026-11-13");
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        text.starts_with(
            "Not read (env-defaults): /etc/default/cacerts, permission denied\n  env/a, env/b\n\n"
        ),
        "{text}"
    );
    assert!(!text.contains("Unknown: ["), "{text}");
    assert!(
        text.ends_with("Passed            2 checks\nUnknown           2 checks\n"),
        "the summary keeps them unknown: {text}"
    );
}

fn judged(outcome: Outcome, score: f64) -> Check {
    Check {
        rule: "r".into(),
        title: None,
        outcome,
        subject: vec![],
        fact: "f".into(),
        severity: Some(level_of(score)),
        score: Some(score),
        message: None,
        text: None,
        variables: BTreeMap::new(),
        unit: None,
        value: None,
        reason: None,
        collector: None,
        waiver: None,
        baseline: None,
        tags: vec![],
        fix: None,
        remedy: None,
        docs: None,
        rationale: None,
        references: vec![],
        standards: vec![],
    }
}

#[test]
fn not_applicable_names_only_a_ruleset_with_no_check_that_applies() {
    let check = |rule: &str, outcome| Check {
        rule: rule.into(),
        ..judged(outcome, 0.0)
    };
    let checks = [
        check("kernel/a", Outcome::NotApplicable),
        check("kernel/b", Outcome::NotApplicable),
        check("files/a", Outcome::NotApplicable),
        check("files/b", Outcome::Fail),
    ];
    let text = lint_human(
        &json!({"collectors": {}}),
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        text.ends_with("\nNot applicable to this host: kernel.\n"),
        "{text}"
    );
}

fn grade(failures: &[f64], passes: usize) -> Option<char> {
    let checks: Vec<Check> = failures
        .iter()
        .map(|s| judged(Outcome::Fail, *s))
        .chain((0..passes).map(|_| judged(Outcome::Pass, 0.0)))
        .collect();
    rate(&checks).map(|r| r.grade)
}

#[test]
fn rating_meets_every_floor_at_its_edge() {
    for (failed, expected) in [
        (1, 'A'),
        (2, 'B'),
        (3, 'B'),
        (4, 'C'),
        (5, 'D'),
        (6, 'D'),
        (7, 'E'),
        (8, 'E'),
        (9, 'F'),
    ] {
        assert_eq!(
            grade(&vec![5.0; failed], 10 - failed),
            Some(expected),
            "{failed} warnings of 10"
        );
    }
    assert_eq!(
        grade(&[5.1], 9),
        Some('B'),
        "a cost just over 1 drops below the A floor"
    );
    assert_eq!(grade(&[6.6], 99), Some('B'), "an error caps the grade at B");
    assert_eq!(grade(&[6.5], 99), Some('A'), "a warning does not");
    assert_eq!(grade(&[], 3), Some('S'));
    assert_eq!(
        grade(&[9.9; 3], 0),
        Some('F'),
        "a cost above the total floors at zero"
    );
    assert_eq!((weight(5.0), weight(10.0)), (1.0, 4.0));
}

#[test]
fn rating_leaves_out_waivers_unknowns_and_skips() {
    let mut waived = judged(Outcome::Fail, 9.0);
    waived.waiver = Some(Waived {
        reason: "r".into(),
        until: "2026-12-31".into(),
        active: true,
    });
    assert_eq!(
        rate(&[
            waived.clone(),
            judged(Outcome::Unknown, 0.0),
            judged(Outcome::Skip, 0.0)
        ]),
        None,
        "nothing judged gives no grade"
    );
    assert_eq!(
        rate(&[waived, judged(Outcome::Pass, 0.0)]),
        Some(Rating {
            grade: 'S',
            score: 1.0
        })
    );
}

#[test]
fn colour_follows_the_flag_then_the_environment_then_the_terminal() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    };
    assert!(colour(Colour::Always, env(&[("NO_COLOR", "1")]), false));
    assert!(!colour(Colour::Never, env(&[("FORCE_COLOR", "1")]), true));
    assert!(colour(Colour::Auto, env(&[]), true) && !colour(Colour::Auto, env(&[]), false));
    assert!(!colour(Colour::Auto, env(&[("NO_COLOR", "1")]), true));
    assert!(!colour(
        Colour::Auto,
        env(&[("SYSTEMLINT_NO_COLOR", "1")]),
        true
    ));
    assert!(
        colour(Colour::Auto, env(&[("NO_COLOR", "")]), true),
        "an empty NO_COLOR is unset"
    );
    assert!(
        !colour(
            Colour::Auto,
            env(&[("NO_COLOR", "1"), ("FORCE_COLOR", "1")]),
            true
        ),
        "NO_COLOR wins"
    );
    assert!(colour(Colour::Auto, env(&[("FORCE_COLOR", "1")]), false));
    assert!(!colour(Colour::Auto, env(&[("FORCE_COLOR", "0")]), true));
    assert!(!colour(Colour::Auto, env(&[("TERM", "dumb")]), true));
}

fn shipped(ids: &[&str]) -> Vec<systemlint::judge::Rule> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rulesets/apt.yaml");
    let library = Library::new(BTreeMap::from([(
        "apt".to_owned(),
        systemlint::yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap(),
    )]))
    .unwrap();
    library
        .select(&ids.iter().map(|i| (*i).to_owned()).collect::<Vec<_>>())
        .unwrap()
        .into_iter()
        .map(|(id, spec)| compile(&id, spec).unwrap())
        .collect()
}

fn sources() -> (Value, Vec<Check>) {
    let source = |overlaps: &[&str], stale: &[&str]| json!({"enabled": true, "overlaps": overlaps, "stale-suites": stale});
    let document = json!({"os": {"release": {"ID": "ubuntu"}}, "apt": {"sources": {"/a.list:1": source(&["/b.sources:1"], &["noble"]), "/b.sources:1": source(&["/a.list:1"], &[]), "/c.sources:1": source(&[], &["xenial"])}}});
    let checks = lint(
        &document,
        &shipped(&["apt/overlap", "apt/stale-suite"]),
        &[],
        "2026-11-11",
    );
    (document, checks)
}

#[test]
fn human_prints_one_block_per_rule_a_pair_once_and_the_worst_first() {
    let (document, checks) = sources();
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    let expected = "Error (7.5): [apt/stale-suite]\nA source fetches an older release’s suite\nTags: default, apt\n- /a.list:1: “noble”.\n- /c.sources:1: “xenial”.\nRationale: the host stops getting new package versions and security fixes from that source, and its old packages can clash with the rest of the system.\nFix: set the suite to the host’s VERSION_CODENAME, or waive it when the vendor publishes no newer suite.\n\n\
        Info (1.5): [apt/overlap]\nA repository is partly listed in two places\nTags: default, apt\n- /a.list:1.\n- /b.sources:1.\nRationale: two entries disagree about the same repository, so one edit changes what is fetched while the other keeps the old behaviour.\nFix:\n  1. List each suite and component in one entry only.\n  2. Then refresh the package lists:\n       sudo apt update\n\n\
        Final report\n\nRating            E\nErrors            2 findings in 1 rule\nWarnings          0 findings in 0 rules\nInfo              2 findings in 1 rule\nPassed            2 checks\n";
    assert_eq!(text, expected);
    let painted = lint_human(&document, &checks, 0, true, false, true, Arrange::default());
    assert!(
        painted.contains("\x1b[31mError\x1b[0m (7.5): \x1b[1m[apt/stale-suite]\x1b[0m")
            && painted.contains("\x1b[2mInfo\x1b[0m"),
        "{painted}"
    );
    assert!(!painted.contains("Rating"), "quiet drops the summary");
}

#[test]
fn human_prints_a_unit_rule_got_as_a_quantity_and_json_keeps_the_number() {
    let rule = |title: &str| {
        compile("x/big", systemlint::yaml::from_str(&format!("{title}fact: v.*.size\nexpect: {{maximum: 0}}\nunit: bytes\nmessage: '{{subject}} has {{field}} {{got}}'\n")).unwrap()).unwrap()
    };
    let document = json!({"v": {"a": {"size": 2_147_483_648_u64}}});
    let titled = lint(&document, &[rule("title: Big\n")], &[], "2026-11-11");
    systemlint::numbers::set(systemlint::numbers::locale(|v| {
        (v == "LANG").then(|| "en_US.UTF-8".into())
    }));
    let text = lint_human(
        &document,
        &titled,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(text.contains("- a: size 2 GiB.\n"), "{text}");
    let bare = lint(&document, &[rule("")], &[], "2026-11-11");
    let text = lint_human(&document, &bare, 0, false, false, false, Arrange::default());
    assert!(text.contains("a has size 2 GiB"), "{text}");
    let passes: Vec<Check> = (0..1000).map(|_| judged(Outcome::Pass, 0.0)).collect();
    let text = lint_human(
        &json!({}),
        &passes,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(text.contains("Passed            1,000 checks\n"), "{text}");
    systemlint::numbers::set(None);
    let raw: Value = serde_json::from_str(&lint_json(&document, &titled)).unwrap();
    assert!(raw.to_string().contains("2147483648"), "{raw}");
}

#[test]
fn human_puts_a_fix_under_each_location_when_the_fixes_differ() {
    let rule = compile("x/drop", systemlint::yaml::from_str("title: Dropped value\nfact: v.*\nexpect: {const: 0}\nmessage: '{subject} holds {got}'\nfix: drop {got}\n").unwrap()).unwrap();
    let document = json!({"v": {"a": 1, "b": 2}});
    let text = lint_human(
        &document,
        &lint(&document, &[rule], &[], "2026-11-11"),
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert_eq!(
        text,
        "Warning (5.0): [x/drop]\nDropped value\n- a: 1.\n  Fix: drop 1.\n- b: 2.\n  Fix: drop 2.\n\n"
    );
}

#[test]
fn human_prints_the_whole_message_of_a_subjectless_check_that_names_no_value() {
    let rule = compile("x/host", systemlint::yaml::from_str("title: Host lacks it\nfact: v\nexpect: {const: 0}\nmessage: Nothing provides it, so it never arrives\n").unwrap()).unwrap();
    let document = json!({"v": 1});
    let text = lint_human(
        &document,
        &lint(&document, &[rule], &[], "2026-11-11"),
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert_eq!(
        text,
        "Warning (5.0): [x/host]\nHost lacks it\n- Nothing provides it, so it never arrives.\n\n"
    );
}

#[test]
fn human_puts_each_remedy_command_under_its_location_unstopped_so_it_pastes_and_no_fix_repeats_it()
{
    let rule = compile(
        "x/mode",
        systemlint::yaml::from_str(
            "fact: files.*\nexpect: {const: 0}\nfix: clear it\nremedy: {chmod: o-w}\n",
        )
        .unwrap(),
    )
    .unwrap();
    let document = json!({"files": {"/etc/a": 1, "/etc/b b": 2, "/etc/c": 0}});
    let text = lint_human(
        &document,
        &lint(&document, &[rule], &[], "2026-11-11"),
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert_eq!(
        text,
        "Warning (5.0): [x/mode]\n- files./etc/a: 0 was expected.\n  Run: chmod o-w /etc/a\n- files./etc/b b: 0 was expected.\n  Run: chmod o-w '/etc/b b'\nOr make every change at once:\n  systemlint fix --tags x/mode\n\n"
    );
}

#[test]
fn human_folds_three_remedy_commands_into_one_fix_line_unless_verbose() {
    let rule = compile(
        "x/mode",
        systemlint::yaml::from_str("fact: files.*\nexpect: {const: 0}\nremedy: {chmod: o-w}\n")
            .unwrap(),
    )
    .unwrap();
    let document = json!({"files": {"/etc/a": 1, "/etc/b": 1, "/etc/c": 1}});
    let checks = lint(&document, &[rule], &[], "2026-11-11");
    let text = |verbose| {
        lint_human(
            &document,
            &checks,
            0,
            true,
            verbose,
            false,
            Arrange::default(),
        )
    };
    assert!(!text(false).contains("Run: "), "{}", text(false));
    assert!(
        text(false).ends_with("\nTo make every change, run:\n  systemlint fix --tags x/mode\n\n"),
        "{}",
        text(false)
    );
    assert_eq!(
        text(true).matches("  Run: chmod o-w ").count(),
        3,
        "{}",
        text(true)
    );
}

#[test]
fn human_folds_rotated_copies_under_their_log_unless_verbose() {
    let rule = compile(
        "x/mode",
        systemlint::yaml::from_str("fact: files.*\nexpect: {const: 0}\nfix: clear it\n").unwrap(),
    )
    .unwrap();
    let document = json!({"files": {
        "/l/a.log": 1, "/l/a.log.1": 1, "/l/a.log.2.gz": 1,
        "/l/b.log": 0, "/l/b.log-20261111.gz": 1, "/l/b.log-20261118": 1,
        "/l/c-2": 1,
    }});
    let checks = lint(&document, &[rule], &[], "2026-11-18");
    let text = |verbose| {
        lint_human(
            &document,
            &checks,
            0,
            true,
            verbose,
            false,
            Arrange::default(),
        )
    };
    let lines: Vec<String> = text(false)
        .lines()
        .filter(|l| l.starts_with("- "))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        [
            "- files./l/a.log: 0 was expected, and its 2 rotated copies.",
            "- files./l/b.log-20261111.gz: 0 was expected, and 1 more rotated copy.",
            "- files./l/c-2: 0 was expected."
        ],
        "{}",
        text(false)
    );
    assert_eq!(text(true).matches("\n- ").count(), 6, "{}", text(true));
}

#[test]
fn human_shows_a_drop_in_as_its_fix_steps_then_offers_systemlint_fix() {
    let yaml = "fact: v\nexpect: {const: 0}\nremedy: {drop-in: {into: modprobe, name: atm, lines: ['blacklist atm']}}\n";
    let rule = compile("x/drop", systemlint::yaml::from_str(yaml).unwrap()).unwrap();
    let document = json!({"v": 1});
    let text = lint_human(
        &document,
        &lint(&document, &[rule], &[], "2026-11-18"),
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert!(!text.contains("printf"), "{text}");
    assert!(
        text.contains("Fix:\n  1. Write this line to “/etc/modprobe.d/60-systemlint-atm.conf”:\n       blacklist atm\n"),
        "{text}"
    );
    assert!(
        text.ends_with("Or let systemlint make the change:\n  systemlint fix --tags x/drop\n\n"),
        "{text}"
    );
}

const EXPLAINED: &str = "title: Dropped value\nfact: v\nexpect: {const: 0}\nfix: drop it\nrationale: a value [here] leaks\nreferences: [{title: 'CIS 1.2', url: 'https://example.org/cis'}, {title: 'Man page', url: 'https://example.org/man'}]\n";

#[test]
fn rationale_and_references_reach_every_format_and_the_human_reference_urls_only_under_verbose() {
    let rule = compile("x/drop", systemlint::yaml::from_str(EXPLAINED).unwrap()).unwrap();
    let document = json!({"v": 1});
    let checks = lint(&document, &[rule], &[], "2026-11-11");
    assert_eq!(
        lint_human(
            &document,
            &checks,
            0,
            true,
            false,
            false,
            Arrange::default()
        ),
        "Warning (5.0): [x/drop]\nDropped value\n- v: 0 was expected.\nRationale: a value [here] leaks.\nFix: drop it.\nReferences: CIS 1.2, Man page\n\n"
    );
    assert_eq!(
        lint_human(&document, &checks, 0, true, true, false, Arrange::default()),
        "Warning (5.0): [x/drop]\nDropped value\n- v: 0 was expected.\nRationale: a value [here] leaks.\nFix: drop it.\nSee: CIS 1.2 <https://example.org/cis>\nSee: Man page <https://example.org/man>\n\n"
    );
    let tagged = format!("{EXPLAINED}tags: [lynis, 'cis-ubuntu-26.04:1.2']\n");
    let rule = compile("x/drop", systemlint::yaml::from_str(&tagged).unwrap()).unwrap();
    let checks = lint(&document, &[rule], &[], "2026-11-11");
    let text = lint_human(
        &document,
        &checks,
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert!(text.contains("Tags: lynis\n"), "{text}");
    assert!(
        text.contains("References: cis-ubuntu-26.04:1.2, CIS 1.2, Man page\n"),
        "{text}"
    );
    let text = lint_human(&document, &checks, 0, true, true, false, Arrange::default());
    assert!(
        text.contains("References: cis-ubuntu-26.04:1.2\nSee: CIS 1.2"),
        "{text}"
    );
    let report: Value = serde_json::from_str(&lint_json(&document, &checks)).unwrap();
    assert_eq!(
        (
            &report["checks"][0]["rationale"],
            &report["checks"][0]["references"][1]["url"]
        ),
        (
            &json!("a value [here] leaks"),
            &json!("https://example.org/man")
        )
    );
    let rule = &sarif(&document, &checks)["runs"][0]["tool"]["driver"]["rules"][0];
    assert_eq!(rule["shortDescription"]["text"], "Dropped value");
    assert_eq!(
        rule["helpUri"], "https://example.org/cis",
        "the first reference stands in for a missing docs link"
    );
    assert_eq!(
        rule["help"]["text"],
        "a value [here] leaks\nCIS 1.2: https://example.org/cis\nMan page: https://example.org/man"
    );
    assert_eq!(
        rule["help"]["markdown"],
        "a value [here] leaks\n\n- [CIS 1.2](https://example.org/cis)\n\n- [Man page](https://example.org/man)"
    );
    assert!(
        sarif(&document, &run(HTTPS, &facts("root"), &[]))["runs"][0]["tool"]["driver"]["rules"][0]
            .get("help")
            .is_none()
    );
}

#[test]
fn a_wrapped_line_that_fills_80_columns_before_its_comma_breaks_earlier() {
    let mut document = facts("root");
    document["collectors"]["env-processes"] =
        json!({"status": "skipped", "reason": "needs root", "into": "env.processes"});
    let ids = [
        format!("env/{}", "a".repeat(66)),
        "env/bb".to_owned(),
        "env/cc".to_owned(),
    ];
    let rules: Vec<_> = ids
        .iter()
        .map(|id| {
            compile(
                id,
                systemlint::yaml::from_str("fact: env.*.*.vars\nexpect: {type: object}\n").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let checks = lint(&document, &rules, &[], "2026-11-20");
    for verbose in [true, false] {
        let text = lint_human(
            &document,
            &checks,
            0,
            verbose,
            verbose,
            false,
            Arrange::default(),
        );
        assert!(text.lines().all(|l| l.chars().count() <= 80), "{text}");
        assert!(text.contains(&format!("{},\n", ids[0])), "{text}");
    }
}

#[test]
fn human_wraps_a_long_not_run_list_within_80_columns() {
    let mut document = facts("root");
    document["collectors"]["env-processes"] =
        json!({"status": "skipped", "reason": "needs root", "into": "env.processes"});
    let rules: Vec<_> = (0..12)
        .map(|i| {
            compile(
                &format!("env/rule-{i:02}"),
                systemlint::yaml::from_str("fact: env.*.*.vars\nexpect: {type: object}\n").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let text = lint_human(
        &document,
        &lint(&document, &rules, &[], "2026-11-11"),
        0,
        true,
        true,
        false,
        Arrange::default(),
    );
    assert!(text.lines().all(|l| l.chars().count() <= 80), "{text}");
    assert!(
        text.starts_with("Not run (env-processes): needs root\n  env/rule-00, ")
            && text.contains(",\n  env/rule-")
            && text.contains("env/rule-11\n\n"),
        "{text}"
    );
    let summary = lint_human(
        &document,
        &lint(&document, &rules, &[], "2026-11-11"),
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        summary.lines().all(|l| l.chars().count() <= 80),
        "{summary}"
    );
    assert!(
        summary.contains("Not run           12 rules\n  12 rules need a fact a skipped collector holds:\n    env/rule-00, "),
        "{summary}"
    );
}

#[test]
fn the_rationale_and_fix_labels_take_their_colours() {
    let rule = compile("x/drop", systemlint::yaml::from_str(EXPLAINED).unwrap()).unwrap();
    let document = json!({"v": 1});
    let text = lint_human(
        &document,
        &lint(&document, &[rule], &[], "2026-11-20"),
        0,
        true,
        false,
        true,
        Arrange::default(),
    );
    assert!(
        text.contains("\x1b[1;35mRationale:\x1b[0m a value [here] leaks."),
        "{text:?}"
    );
    assert!(text.contains("\x1b[1;32mFix:\x1b[0m drop it."), "{text:?}");
}

#[test]
fn plain_prints_a_rule_not_run_once_per_reason_whatever_its_subjects() {
    let mut document = facts("root");
    document["collectors"]["env-processes"] =
        json!({"status": "skipped", "reason": "needs root", "into": "env.processes"});
    document["collectors"]["env-defaults"] =
        json!({"status": "skipped", "reason": "needs root", "into": "env.defaults"});
    document["collectors"]["env-image"] =
        json!({"status": "skipped", "reason": "no image config", "into": "env.image"});
    document["env"] = json!({"files": {"/etc/environment": {"vars": {}}}});
    let rule = compile(
        "env/any",
        systemlint::yaml::from_str("fact: env.*.*.vars\nexpect: {type: object}\n").unwrap(),
    )
    .unwrap();
    let checks = lint(&document, &[rule], &[], "2026-11-11");
    assert!(
        checks.iter().filter(|c| c.collector.is_some()).count() >= 3,
        "{checks:?}"
    );
    let text = lint_plain(&document, &checks, true, Arrange::default());
    assert_eq!(
        text.lines()
            .filter(|l| l.starts_with("not-run\t"))
            .collect::<Vec<_>>(),
        [
            "not-run\t\tenv/any\t\tneeds root.\t",
            "not-run\t\tenv/any\t\tno image config.\t"
        ],
        "{text}"
    );
}

#[test]
fn plain_prints_one_tab_separated_line_per_finding() {
    let (document, checks) = sources();
    let text = lint_plain(&document, &checks, false, Arrange::default());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 5, "{text}");
    assert_eq!(
        lines[2],
        "info\t1.5\tapt/overlap\t/a.list:1\tlists some of the same suites and components as “/b.sources:1”.\t1. List each suite and component in one entry only. 2. Then refresh the package lists: “sudo apt update”."
    );
    assert!(
        lines[0].starts_with("error\t7.5\tapt/stale-suite\t/a.list:1\t"),
        "{text}"
    );
    assert_eq!(
        lines[4],
        "rating\tE\t\t\tErrors 2, Warnings 0, Info 2, Passed 2\t"
    );
    assert!(
        lines
            .iter()
            .all(|l| l.split('\t').count() == 6 && !l.contains('\x1b')),
        "{text}"
    );
}

// Four failing rules, t/a and t/b tied at warning 5.0, each failing one subject.
fn sortable() -> (Value, Vec<Check>) {
    let document = json!({"t": {"a": {"z": 1}, "b": {"m": 1}, "c": {"k": 1}, "d": {"a": 1}}});
    let rule = |id: &str, severity: &str, score: f64| {
        let yaml = format!(
            "fact: t.{}.*\nexpect: {{const: 0}}\nmessage: '{{subject}} is {{got}}'\nseverity: {severity}\nscore: {score}\n",
            &id[2..]
        );
        compile(id, systemlint::yaml::from_str(&yaml).unwrap()).unwrap()
    };
    let rules = [
        rule("t/b", "warning", 5.0),
        rule("t/d", "info", 2.0),
        rule("t/a", "warning", 5.0),
        rule("t/c", "error", 7.0),
    ];
    let checks = lint(&document, &rules, &[], "2026-11-11");
    (document, checks)
}

// The rule IDs of `text` in the order their first mention appears.
fn rule_order(text: &str) -> Vec<&'static str> {
    let at = |id: &str| {
        text.find(&format!("[{id}]"))
            .or_else(|| text.find(&format!("\t{id}\t")))
    };
    let mut seen: Vec<(usize, &str)> = ["t/a", "t/b", "t/c", "t/d"]
        .into_iter()
        .filter_map(|id| Some((at(id)?, id)))
        .collect();
    seen.sort();
    seen.into_iter().map(|(_, id)| id).collect()
}

#[test]
fn findings_follow_each_sort_key_and_rsort_is_its_exact_reverse_ties_by_rule() {
    let (document, checks) = sortable();
    let expected = [
        (Sort::Severity, ["t/c", "t/a", "t/b", "t/d"]),
        (Sort::Score, ["t/c", "t/a", "t/b", "t/d"]),
        (Sort::Rule, ["t/a", "t/b", "t/c", "t/d"]),
        (Sort::Subject, ["t/d", "t/c", "t/b", "t/a"]),
    ];
    for (key, order) in expected {
        let reversed: Vec<&str> = order.iter().rev().copied().collect();
        for (reverse, want) in [(false, order.to_vec()), (true, reversed)] {
            let arrange = Arrange { key, reverse };
            let human = lint_human(&document, &checks, 0, true, false, false, arrange);
            let plain = lint_plain(&document, &checks, true, arrange);
            let targets = lint_human_targets(
                &document,
                &checks,
                0,
                &[("ci/one", &document, &checks)],
                (true, false, false),
                arrange,
            );
            assert_eq!(
                rule_order(&human),
                want,
                "{key:?} reverse {reverse}: {human}"
            );
            assert_eq!(
                rule_order(&plain),
                want,
                "{key:?} reverse {reverse}: {plain}"
            );
            assert_eq!(
                rule_order(&targets),
                want,
                "{key:?} reverse {reverse}: {targets}"
            );
        }
    }
    assert_eq!(
        Arrange::default(),
        Arrange {
            key: Sort::Severity,
            reverse: false
        }
    );
}

#[test]
fn rsort_keeps_the_other_blocks_first_and_the_summary_last() {
    let (document, mut checks) = sortable();
    let tied = checks.iter_mut().find(|c| c.rule == "t/b").unwrap();
    tied.outcome = Outcome::Unknown;
    let arrange = Arrange {
        key: Sort::Severity,
        reverse: true,
    };
    let text = lint_human(&document, &checks, 0, false, false, false, arrange);
    let unknown = text.find("[t/b]").unwrap();
    let worst = text.find("[t/c]").unwrap();
    let summary = text.find("Final report").unwrap();
    assert!(unknown < worst && worst < summary, "{text}");
    assert!(
        text[worst..summary]
            .lines()
            .all(|l| !l.starts_with("Warning")),
        "the worst prints last: {text}"
    );
}

#[test]
fn machine_formats_carry_the_rating() {
    let document = facts("root");
    let checks = run(HTTPS, &document, &[]);
    let report: Value = serde_json::from_str(&lint_json(&document, &checks)).unwrap();
    assert_eq!(report["rating"], json!({"grade": "D", "score": 0.5}));
    assert_eq!(
        sarif(&document, &checks)["runs"][0]["properties"]["rating"]["grade"],
        "D"
    );
    assert!(
        lint_textfile(&document, &checks)
            .lines()
            .any(|l| l == "systemlint_rating{grade=\"D\"} 0.5")
    );
    assert!(
        !lint_textfile(&document, &[]).contains("systemlint_rating{"),
        "no grade, no sample"
    );
}

#[test]
fn a_subject_of_several_keys_shows_its_last_and_keeps_all_of_them_for_waivers() {
    let rule = compile("files/owner", systemlint::yaml::from_str("title: File not owned by root\nfact: files.*.*.uid\nexpect: {const: 0}\nmessage: '{subject} is owned by uid {got}'\n").unwrap()).unwrap();
    let document = json!({"files": {"path": {"/usr": {"uid": 1000}}}});
    let checks = lint(&document, std::slice::from_ref(&rule), &[], "2026-11-11");
    assert_eq!(
        (checks[0].subject_text(), checks[0].subject_label()),
        ("path, /usr".to_owned(), "/usr".to_owned())
    );
    assert_eq!(
        checks[0].message.as_deref(),
        Some("/usr is owned by uid 1000")
    );
    assert!(
        lint_human(
            &document,
            &checks,
            0,
            true,
            false,
            false,
            Arrange::default()
        )
        .contains("\n- /usr: 1000.\n")
    );
    assert!(
        lint_plain(&document, &checks, true, Arrange::default())
            .contains("\tfiles/owner\t/usr\tis owned by uid 1000.\t")
    );
    for (glob, waived) in [
        ("path, /usr", true),
        ("/usr", true),
        ("/us", false),
        ("path", false),
    ] {
        let waiver = Waiver {
            rule: "files/owner".into(),
            subject: Some(glob.into()),
            target: None,
            reason: "r".into(),
            until: "2026-12-31".into(),
        };
        assert_eq!(
            !lint(
                &document,
                std::slice::from_ref(&rule),
                &[waiver],
                "2026-11-11"
            )[0]
            .is_failing(),
            waived,
            "waiver subject {glob:?}"
        );
    }
}

#[test]
fn plain_drops_only_a_whole_leading_subject_from_the_message() {
    let rule = |message: &str| {
        compile(
            "x/drop",
            systemlint::yaml::from_str(&format!(
                "fact: v.*\nexpect: {{const: 0}}\nmessage: '{message}'\n"
            ))
            .unwrap(),
        )
        .unwrap()
    };
    let document = json!({"v": {"a": 1}});
    let message = |m: &str| {
        lint_plain(
            &document,
            &lint(&document, &[rule(m)], &[], "2026-11-11"),
            true,
            Arrange::default(),
        )
        .split('\t')
        .nth(4)
        .unwrap()
        .to_owned()
    };
    assert_eq!(message("{subject} holds {got}"), "holds 1.");
    assert_eq!(
        message("{subject}b holds {got}"),
        "ab holds 1.",
        "a subject that only starts a word stays"
    );
    assert_eq!(
        message("value {subject} holds {got}"),
        "value a holds 1.",
        "a subject inside the sentence stays"
    );
    let fix = |f: &str| {
        lint_plain(
            &document,
            &lint(
                &document,
                &[compile(
                    "x/fix",
                    systemlint::yaml::from_str(&format!(
                        "fact: v.*\nexpect: {{const: 0}}\nfix: '{f}'\n"
                    ))
                    .unwrap(),
                )
                .unwrap()],
                &[],
                "2026-11-11",
            ),
            true,
            Arrange::default(),
        )
        .trim_end()
        .split('\t')
        .nth(5)
        .unwrap()
        .to_owned()
    };
    assert_eq!(
        (fix("évite {got}"), fix("drop it.")),
        ("Évite 1.".to_owned(), "Drop it.".to_owned()),
        "a fix opens with a capital and ends once"
    );
    assert_eq!(
        (
            fix("修正する"),
            fix("ぁ"),
            fix("ヿ"),
            fix("ठीक करें"),
            fix("ॿ"),
            fix("ऀ")
        ),
        (
            "修正する。".to_owned(),
            "ぁ。".to_owned(),
            "ヿ。".to_owned(),
            "ठीक करें।".to_owned(),
            "ॿ।".to_owned(),
            "ऀ।".to_owned()
        ),
        "a fix ends with its script’s full stop"
    );
    assert_eq!(
        (
            fix("x\u{3040}"),
            fix("\u{30a0}y"),
            fix("\u{08ff}"),
            fix("\u{0980}")
        ),
        (
            "X\u{3040}。".to_owned(),
            "\u{30a0}y.".to_owned(),
            "\u{08ff}.".to_owned(),
            "\u{0980}.".to_owned()
        ),
        "the script ranges end where Unicode ends them"
    );
    for ended in ["holds 1.", "holds 1?", "holds 1…", "holds 1。", "holds 1؟"] {
        assert_eq!(
            message(&format!("{{subject}} {ended}")),
            ended,
            "a message ended as a sentence keeps its own stop"
        );
    }
}

// Two standards’ rules on one fact that contradict each other, as `selectors` pick them and `prefer` settles them.
fn contradicting(selectors: &[&str], prefer: &[&str]) -> Vec<Check> {
    let yaml = "tags: [default]\nrules:\n  pw/rotate: {fact: pw.max, expect: {maximum: 365}, severity: error, tags: ['cis:5.4.1.1'], conflicts: [pw/keep], rationale: a stolen password works forever}\n  pw/keep: {fact: pw.max, expect: {minimum: 99999}, severity: error, tags: ['nist:5.1.1.2'], conflicts: [pw/rotate], rationale: forced changes breed weak passwords}\n  pw/other: {fact: pw.max, expect: {const: 0}, severity: error}\n";
    let library = Library::new(BTreeMap::from([(
        "pw".to_owned(),
        systemlint::yaml::from_str(yaml).unwrap(),
    )]))
    .unwrap();
    let selectors: Vec<String> = selectors.iter().map(|s| (*s).to_owned()).collect();
    let mut picked = library.select(&selectors).unwrap();
    let prefer: Vec<String> = prefer.iter().map(|s| (*s).to_owned()).collect();
    systemlint::rules::prefer(&mut picked, &prefer);
    let rules: Vec<_> = picked
        .into_iter()
        .map(|(id, spec)| compile(&id, spec).unwrap())
        .collect();
    lint(&json!({"pw": {"max": 99999}}), &rules, &[], "2026-11-15")
}

#[test]
fn two_selected_rules_in_conflict_print_one_block_and_fail_nothing() {
    let checks = contradicting(&[], &[]);
    let outcome = |id: &str| checks.iter().find(|c| c.rule == id).map(|c| c.outcome);
    assert_eq!(
        (
            outcome("pw/rotate"),
            outcome("pw/keep"),
            outcome("pw/other")
        ),
        (
            Some(Outcome::Conflict),
            Some(Outcome::Conflict),
            Some(Outcome::Fail)
        )
    );
    let human = lint_human(
        &json!({}),
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    let line = "Conflict: pw/keep (nist:5.1.1.2) and pw/rotate (cis:5.4.1.1) contradict each other, so none of them counts; keep the standard you follow with --prefer nist or --prefer cis.\nRationale of pw/keep: forced changes breed weak passwords.\nRationale of pw/rotate: a stolen password works forever.\n";
    assert_eq!(human.matches("Conflict:").count(), 1, "{human}");
    assert!(human.contains(line), "{human}");
    assert!(
        human.contains("Errors            1 finding in 1 rule\n"),
        "only pw/other fails: {human}"
    );
    assert!(human.contains("Conflict          2 rules\n"), "{human}");
    let conflicted: Vec<Check> = checks
        .iter()
        .filter(|c| c.rule != "pw/other")
        .cloned()
        .collect();
    assert!(
        !systemlint::report::FailOn::Level(systemlint::rules::Severity::Error).reached(&conflicted)
    );
    let json: Value = serde_json::from_str(&lint_json(&json!({}), &checks)).unwrap();
    assert_eq!(json["summary"]["conflict"], 2, "{json}");
    assert_eq!(
        lint_plain(&json!({}), &checks, true, Arrange::default())
            .matches("conflict\t")
            .count(),
        2
    );
    assert!(
        lint_textfile(&json!({}), &checks).contains("systemlint_checks{outcome=\"conflict\"} 2")
    );
    assert_eq!(
        sarif(&json!({}), &checks)["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "review")
            .count(),
        2
    );
}

#[test]
fn leaving_one_side_out_judges_the_other_as_usual() {
    let checks = contradicting(&["!pw/keep"], &[]);
    let outcome = |id: &str| checks.iter().find(|c| c.rule == id).map(|c| c.outcome);
    assert_eq!(
        (outcome("pw/rotate"), outcome("pw/keep")),
        (Some(Outcome::Fail), None)
    );
    let checks = contradicting(&["!pw/rotate"], &[]);
    assert_eq!(
        checks
            .iter()
            .find(|c| c.rule == "pw/keep")
            .map(|c| c.outcome),
        Some(Outcome::Pass)
    );
}

#[test]
fn prefer_keeps_the_one_matching_side_and_a_tie_or_no_match_stays_a_conflict() {
    let outcomes = |prefer: &[&str]| {
        let checks = contradicting(&[], prefer);
        let outcome = |id: &str| checks.iter().find(|c| c.rule == id).map(|c| c.outcome);
        (outcome("pw/keep"), outcome("pw/rotate"))
    };
    assert_eq!(outcomes(&["nist:*"]), (Some(Outcome::Pass), None));
    assert_eq!(outcomes(&["cis:5.4.*"]), (None, Some(Outcome::Fail)));
    let conflict = (Some(Outcome::Conflict), Some(Outcome::Conflict));
    assert_eq!(outcomes(&["nist:*", "cis:*"]), conflict, "both sides match");
    assert_eq!(outcomes(&["stig:*"]), conflict, "no side matches");
}

#[test]
fn human_numbers_fix_steps_and_shows_each_command_and_file_line_alone_below_its_step() {
    let yaml = "fact: files.*\nexpect: {const: 0}\nfix:\n  - 'Add these lines to “{subject}”:'\n  - lines: ['one {subject}', two]\n  - Then run\n  - run: reload {subject}\n";
    let rule = compile("x/steps", systemlint::yaml::from_str(yaml).unwrap()).unwrap();
    let document = json!({"files": {"/etc/a": 1}});
    let checks = lint(&document, &[rule], &[], "2026-11-18");
    let text = lint_human(
        &document,
        &checks,
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        text.contains("Fix:\n  1. Add these lines to “/etc/a”:\n       one /etc/a\n       two\n  2. Then run.\n       reload /etc/a\n"),
        "{text}"
    );
    let json: Value = serde_json::from_str(&lint_json(&document, &checks)).unwrap();
    assert_eq!(
        json["checks"][0]["fix"],
        json!(["Add these lines to “/etc/a”:", {"lines": ["one /etc/a", "two"]}, "Then run", {"run": "reload /etc/a"}]),
        "JSON keeps the steps as written"
    );
    assert_eq!(
        checks[0]
            .fix
            .as_ref()
            .map(systemlint::rules::Fix::text)
            .as_deref(),
        Some("1. Add these lines to “/etc/a”: “one /etc/a”, “two”. 2. Then run: “reload /etc/a”."),
        "one-line formats quote what a step shows"
    );
    let bad = "fact: v\nexpect: {const: 0}\nfix: [{exec: x}]\n";
    assert!(
        systemlint::yaml::from_str::<systemlint::rules::Spec>(bad).is_err(),
        "a step is words, run or lines"
    );
}

#[test]
fn human_colours_quoted_values_and_paths_only_when_colour_is_on() {
    let yaml = "title: Open “thing”\nfact: files.*\nexpect: {const: 0}\nfix: 'see /etc/b.'\n";
    let rule = compile("x/paint", systemlint::yaml::from_str(yaml).unwrap()).unwrap();
    let document = json!({"files": {"/etc/a": 1}});
    let checks = lint(&document, &[rule], &[], "2026-11-18");
    let plain = lint_human(
        &document,
        &checks,
        0,
        true,
        false,
        false,
        Arrange::default(),
    );
    assert!(!plain.contains('\x1b'), "{plain}");
    assert!(
        plain.contains("Open “thing”"),
        "plain keeps the quotes: {plain}"
    );
    let painted = lint_human(&document, &checks, 0, true, false, true, Arrange::default());
    assert!(painted.contains("Open \x1b[36m“thing”\x1b[0m"), "{painted}");
    assert!(
        painted.contains("\x1b[36m/etc/b\x1b[0m."),
        "a path, its full stop left plain: {painted}"
    );
}

#[test]
fn compliance_rows_name_each_standard_and_hide_mapped_tags_by_default() {
    let mut fail = judged(Outcome::Fail, 7.5);
    fail.rule = "a/x".into();
    fail.tags = vec!["stig-ubuntu-26.04:V-1".into(), "hipaa:164.312(b)".into()];
    fail.standards = vec!["stig".into(), "hipaa".into()];
    let mut other = fail.clone();
    other.rule = "a/y".into();
    let mut pass = judged(Outcome::Pass, 0.0);
    pass.standards = vec!["cis".into()];
    let checks = vec![fail, other, pass];
    let text = lint_human(
        &json!({}),
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(text.contains("Final report\n\nRating"), "{text}");
    assert!(
        text.contains("cis               no violations found\n"),
        "{text}"
    );
    assert!(
        text.contains("stig              2 findings in 2 rules\n"),
        "{text}"
    );
    assert!(
        text.contains("hipaa             2 findings in 2 rules\n"),
        "{text}"
    );
    assert!(
        text.contains("References: stig-ubuntu-26.04:V-1\n"),
        "{text}"
    );
    let verbose = lint_human(
        &json!({}),
        &checks,
        0,
        false,
        true,
        false,
        Arrange::default(),
    );
    assert!(
        verbose.contains("References: stig-ubuntu-26.04:V-1, hipaa:164.312(b)\n"),
        "{verbose}"
    );
    let green = lint_human(
        &json!({}),
        &checks,
        0,
        false,
        false,
        true,
        Arrange::default(),
    );
    assert!(
        green.contains("\x1b[32mno violations found\x1b[0m"),
        "{green}"
    );
}

#[test]
fn the_summary_shows_the_baseline_counts_only_with_one() {
    let checks = vec![judged(Outcome::Fail, 8.0)];
    let document =
        json!({"collectors": {}, "meta": {"baseline": {"new": 2, "fixed": 1, "unchanged": 3}}});
    let text = lint_human(
        &document,
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(
        text.contains("Baseline          2 new, 1 fixed, 3 unchanged\n"),
        "{text}"
    );
    let none = lint_human(
        &json!({"collectors": {}}),
        &checks,
        0,
        false,
        false,
        false,
        Arrange::default(),
    );
    assert!(!none.contains("Baseline"), "{none}");
}

#[test]
fn fail_on_new_reaches_only_checks_marked_new() {
    let mut known = judged(Outcome::Fail, 8.0);
    known.baseline = Some(BaselineState::Unchanged);
    let mut fresh = judged(Outcome::Fail, 8.0);
    fresh.rule = "r2".into();
    fresh.baseline = Some(BaselineState::New);
    assert!(FailOn::New.reached(&[fresh.clone()]));
    assert!(!FailOn::New.reached(&[known]));
    assert!(!FailOn::Never.reached(&[fresh]));
    assert_eq!("new".parse::<FailOn>().unwrap(), FailOn::New);
}

const JUNIT: &str = "fact: apt.sources.*.uri\nexpect: {pattern: '^https://'}\nmessage: '{subject} fetches over {got}'\nfix: switch the source to “https://”\nseverity: warning\n";

#[test]
fn junit_reports_one_case_per_check_sorted_with_failures_and_fixes() {
    let document = facts("root");
    let checks = run(JUNIT, &document, &[]);
    let out = lint_junit(&document, &checks);
    assert!(
        out.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"systemlint\" tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"0\">\n  <testsuite name=\"host\" tests=\"2\" failures=\"1\" errors=\"0\" skipped=\"0\">\n"),
        "{out}"
    );
    let pass = out
        .find("<testcase classname=\"apt/https\" name=\"/etc/apt/sources.list.d/ubuntu.sources\"/>")
        .unwrap();
    let fail = out
        .find("<testcase classname=\"apt/https\" name=\"/etc/apt/sources.list.d/old.sources\">")
        .unwrap();
    assert!(fail < pass, "sorted by rule then subject: {out}");
    assert!(
        out.contains("<failure message=\"/etc/apt/sources.list.d/old.sources fetches over “http://old.example/debian”\">/etc/apt/sources.list.d/old.sources fetches over “http://old.example/debian”\nswitch the source to “https://”</failure>"),
        "{out}"
    );
}

#[test]
fn junit_skips_what_is_not_a_failure_and_escapes_xml() {
    let document = json!({"meta": {}});
    let checks = run("fact: nothing.here\nexpect: {const: 1}\n", &document, &[]);
    let out = lint_junit(&document, &checks);
    assert!(
        out.contains("tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"1\""),
        "{out}"
    );
    assert!(out.contains("<skipped message=\"unknown: "), "{out}");

    let document = json!({"meta": {}, "x": {"y": "<&"}});
    let checks = run(
        "fact: x.y\nexpect: {const: 1}\nmessage: '{got}'\n",
        &document,
        &[],
    );
    let out = lint_junit(&document, &checks);
    assert!(out.contains("message=\"“&lt;&amp;”\""), "{out}");
    assert!(out.contains(">“&lt;&amp;”</failure>"), "{out}");
}

#[test]
fn junit_puts_each_container_in_its_own_suite() {
    let document = facts("root");
    let checks = run(JUNIT, &document, &[]);
    let out = lint_junit_targets(&document, &checks, &[("ci/runner", &document, &checks)]);
    assert_eq!(out.matches("<testsuite ").count(), 2, "{out}");
    assert!(
        out.contains("<testsuite name=\"ci/runner\" tests=\"2\" failures=\"1\""),
        "{out}"
    );
    assert!(out.contains("tests=\"4\" failures=\"2\""), "{out}");
}

#[test]
fn jsonl_prints_one_sorted_object_per_check_and_names_every_target() {
    let document = facts("root");
    let checks = run(JUNIT, &document, &[]);
    let lines: Vec<Value> = lint_jsonl(&checks)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["rule"], "apt/https");
    assert_eq!(
        lines[0]["subject"][0],
        "/etc/apt/sources.list.d/old.sources"
    );
    assert_eq!(lines[1]["outcome"], "pass");
    let lines: Vec<Value> =
        lint_jsonl_targets(&document, &checks, &[("ci/runner", &document, &checks)])
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["target"], "host");
    assert_eq!(lines[3]["target"], "ci/runner");
}

#[test]
fn tap_numbers_each_check_with_a_directive_or_a_yaml_block() {
    let document = facts("root");
    let checks = run(JUNIT, &document, &[]);
    let out = lint_tap(&checks);
    assert!(
        out.starts_with("TAP version 14\n1..2\nnot ok 1 - apt/https: /etc/apt/sources.list.d/old.sources\n  ---\n"),
        "{out}"
    );
    assert!(
        out.ends_with("ok 2 - apt/https: /etc/apt/sources.list.d/ubuntu.sources\n"),
        "{out}"
    );
    let block: String = out
        .lines()
        .skip_while(|l| !l.starts_with("not ok"))
        .skip(1)
        .take_while(|l| *l != "  ...")
        .map(|l| l.strip_prefix("  ").unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let diagnostic: Value = systemlint::yaml::from_str(&block).unwrap();
    assert_eq!(diagnostic["severity"], "warning");
    assert_eq!(diagnostic["fix"], "switch the source to “https://”");

    let document = json!({"meta": {}});
    let checks = run("fact: nothing.here\nexpect: {const: 1}\n", &document, &[]);
    let out = lint_tap(&checks);
    assert!(out.contains("ok 1 - apt/https # SKIP unknown: "), "{out}");

    let out = lint_tap_targets(
        &facts("root"),
        &run(JUNIT, &facts("root"), &[]),
        &[(
            "ci/runner",
            &facts("root"),
            &run(JUNIT, &facts("root"), &[]),
        )],
    );
    assert!(out.contains("[host] apt/https: "), "{out}");
    assert!(out.contains("[ci/runner] apt/https: "), "{out}");
}

#[test]
fn nagios_answers_the_worst_level_and_counts_perfdata() {
    let document = facts("root");
    let checks = run(JUNIT, &document, &[]);
    let refs: Vec<&Check> = checks.iter().collect();
    assert_eq!(nagios(&refs), (1, "WARNING"));
    let line = lint_nagios(&refs);
    assert!(
        line.starts_with("SYSTEMLINT WARNING - 1 failing of 2 checks | "),
        "{line}"
    );
    assert!(line.contains("pass=1 fail=1 waived=0"), "{line}");

    let errors = run(
        "fact: apt.sources.*.uri\nexpect: {const: 1}\nseverity: error\n",
        &document,
        &[],
    );
    let refs: Vec<&Check> = errors.iter().collect();
    assert_eq!(nagios(&refs), (2, "CRITICAL"));

    let unknown = run(
        "fact: nothing.here\nexpect: {const: 1}\n",
        &json!({"meta": {}}),
        &[],
    );
    let refs: Vec<&Check> = unknown.iter().collect();
    assert_eq!(nagios(&refs), (3, "UNKNOWN"));
    assert_eq!(nagios(&[]), (0, "OK"));
}
