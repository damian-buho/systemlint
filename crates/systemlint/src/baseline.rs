// SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Reads a previous run’s findings by SARIF fingerprint, to mark the next run’s new, unchanged or fixed.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::judge::{BaselineState, Check};

/// The fingerprint key a SARIF result carries, and the one a baseline reads.
pub const KEY: &str = "systemlintSubject/v1";

/// The fingerprints of a previous run’s failing checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    pub failing: BTreeSet<String>,
}

/// What a run changed against its baseline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Delta {
    /// Findings this run has that the baseline did not.
    pub new: usize,
    /// Findings the baseline had that this run does not.
    pub fixed: usize,
    /// Findings both hold.
    pub unchanged: usize,
}

impl Baseline {
    /// Reads a saved `check --format json` report or SARIF log from `path`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("can’t read baseline {}: {e}", path.display()))?;
        let document: Value = crate::yaml::from_str(&text)
            .map_err(|e| format!("baseline {} is not JSON or YAML: {e}", path.display()))?;
        Self::from_document(&document).map_err(|e| format!("baseline {}: {e}", path.display()))
    }

    /// The failing fingerprints of a `check --format json` report (its `checks`) or a SARIF log (its `runs`).
    pub fn from_document(document: &Value) -> Result<Self, String> {
        let failing: BTreeSet<String> = if let Some(checks) = document["checks"].as_array() {
            checks
                .iter()
                .filter(|c| c["outcome"] == "fail" && c["waiver"]["active"] != true)
                .map(check_fingerprint)
                .collect::<Result<_, _>>()?
        } else if let Some(runs) = document["runs"].as_array() {
            runs.iter()
                .flat_map(|r| r["results"].as_array().into_iter().flatten())
                .filter(|r| {
                    r["kind"] == "fail" && r["suppressions"].as_array().is_none_or(Vec::is_empty)
                })
                .map(result_fingerprint)
                .collect::<Result<_, _>>()?
        } else {
            return Err("neither a check report (`checks`) nor a SARIF log (`runs`)".to_owned());
        };
        log::debug!("baseline holds {} failing fingerprints", failing.len());
        Ok(Self { failing })
    }

    /// Marks every failing check `new` or `unchanged`, answering the counts against this baseline.
    pub fn mark<'a>(&self, checks: impl IntoIterator<Item = &'a mut Check>) -> Delta {
        let mut seen = BTreeSet::new();
        for check in checks {
            if !check.is_failing() {
                continue;
            }
            let fingerprint = check.fingerprint();
            check.baseline = Some(if self.failing.contains(&fingerprint) {
                BaselineState::Unchanged
            } else {
                BaselineState::New
            });
            seen.insert(fingerprint);
        }
        let unchanged = seen.intersection(&self.failing).count();
        let delta = Delta {
            new: seen.len() - unchanged,
            fixed: self.failing.difference(&seen).count(),
            unchanged,
        };
        log::debug!(
            "against the baseline: {} new, {} fixed, {} unchanged",
            delta.new,
            delta.fixed,
            delta.unchanged
        );
        delta
    }
}

/// A check entry of a JSON report as its fingerprint, as the SARIF report writes it.
fn check_fingerprint(check: &Value) -> Result<String, String> {
    let rule = check["rule"]
        .as_str()
        .ok_or_else(|| "a check has no rule".to_owned())?;
    let subject = check["subject"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!("{rule}|{subject}"))
}

/// A SARIF result’s fingerprint, refused when a failing one carries none.
fn result_fingerprint(result: &Value) -> Result<String, String> {
    result["partialFingerprints"][KEY]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("a failing SARIF result has no {KEY} fingerprint"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Baseline, Delta};

    #[test]
    fn a_json_report_holds_its_unwaived_failures() {
        let document = json!({"checks": [
            {"rule": "a/x", "outcome": "fail", "subject": ["/etc/a"]},
            {"rule": "a/y", "outcome": "fail"},
            {"rule": "a/z", "outcome": "fail", "waiver": {"reason": "r", "until": "2026-12-31", "active": true}},
            {"rule": "a/w", "outcome": "pass"},
            {"rule": "a/v", "outcome": "unknown"}
        ]});
        let baseline = Baseline::from_document(&document).unwrap();
        assert_eq!(
            baseline.failing,
            ["a/x|/etc/a".to_owned(), "a/y|".to_owned()].into()
        );
    }

    #[test]
    fn a_sarif_log_holds_the_fingerprints_of_unsuppressed_failures() {
        let document = json!({"runs": [{"results": [
            {"kind": "fail", "partialFingerprints": {"systemlintSubject/v1": "a/x|/etc/a"}},
            {"kind": "fail", "partialFingerprints": {"systemlintSubject/v1": "a/y|"}, "suppressions": [{"kind": "external", "status": "accepted"}]},
            {"kind": "open", "partialFingerprints": {"systemlintSubject/v1": "a/z|"}},
            {"kind": "pass"}
        ]}]});
        let baseline = Baseline::from_document(&document).unwrap();
        assert_eq!(baseline.failing, ["a/x|/etc/a".to_owned()].into());
    }

    #[test]
    fn a_failing_sarif_result_without_a_fingerprint_is_refused() {
        let document = json!({"runs": [{"results": [{"kind": "fail"}]}]});
        assert!(
            Baseline::from_document(&document)
                .unwrap_err()
                .contains("no systemlintSubject/v1 fingerprint")
        );
    }

    #[test]
    fn neither_a_report_nor_a_sarif_log_is_refused() {
        assert!(
            Baseline::from_document(&json!({"meta": {}}))
                .unwrap_err()
                .contains("neither a check report")
        );
    }

    #[test]
    fn marking_counts_what_is_new_fixed_and_unchanged() {
        let baseline = Baseline {
            failing: ["a/known|".to_owned(), "a/fixed|".to_owned()].into(),
        };
        let mut checks: Vec<crate::judge::Check> = ["a/known", "a/new"]
            .into_iter()
            .map(|rule| crate::judge::Check {
                rule: rule.to_owned(),
                title: None,
                outcome: crate::judge::Outcome::Fail,
                subject: Vec::new(),
                fact: String::new(),
                severity: None,
                score: None,
                message: None,
                text: None,
                variables: Default::default(),
                unit: None,
                value: None,
                reason: None,
                collector: None,
                waiver: None,
                baseline: None,
                tags: Vec::new(),
                fix: None,
                remedy: None,
                docs: None,
                rationale: None,
                references: Vec::new(),
                standards: Vec::new(),
            })
            .collect();
        let delta = baseline.mark(checks.iter_mut());
        assert_eq!(
            delta,
            Delta {
                new: 1,
                fixed: 1,
                unchanged: 1
            }
        );
        let state = |rule: &str| {
            checks
                .iter()
                .find(|c| c.rule == rule)
                .and_then(|c| c.baseline)
        };
        assert_eq!(
            state("a/known"),
            Some(crate::judge::BaselineState::Unchanged)
        );
        assert_eq!(state("a/new"), Some(crate::judge::BaselineState::New));
    }
}
