// SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! Compares two facts documents path by path, ignoring what changes every run.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

/// One path’s change between two documents.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// The path holds this value only in the new document.
    Added(Value),
    /// The path held this value only in the old one.
    Removed(Value),
    /// Both documents hold the path, with different values.
    Changed { from: Value, to: Value },
}

/// Every change, keyed by its dotted path and sorted.
pub type Changes = BTreeMap<String, Change>;

/// The fact roots that change every run and are never a difference to report: the run’s own metadata,
/// the mount usage percentages and the running process table, whose pids differ each time.
const VOLATILE: [&str; 3] = ["meta", "mounts.usage", "processes.running"];

/// Whether `path` holds a fact that changes every run: under a [`VOLATILE`] root, or a process id.
fn volatile(path: &str) -> bool {
    let under = |root: &str| path == root || path.starts_with(&format!("{root}."));
    VOLATILE.iter().any(|root| under(root))
        || path
            .split('.')
            .any(|segment| matches!(segment, "pid" | "pids" | "ppid"))
}

/// Every change between `old` and `new`, sorted by path.
///
/// An object is walked key by key, so a changed setting is one line at its own path; an added or
/// removed subtree is one entry at its root, and an array is judged whole.
pub fn changes(old: &Value, new: &Value) -> Changes {
    let mut changes = Changes::new();
    walk("", Some(old), Some(new), &mut changes);
    changes
}

fn walk(path: &str, old: Option<&Value>, new: Option<&Value>, changes: &mut Changes) {
    if old == new || volatile(path) {
        return;
    }
    if let (Some(Value::Object(a)), Some(Value::Object(b))) = (old, new) {
        for key in a.keys().chain(b.keys().filter(|k| !a.contains_key(*k))) {
            walk(&join(path, key), a.get(key), b.get(key), changes);
        }
        return;
    }
    let change = match (old, new) {
        (Some(from), Some(to)) => Change::Changed {
            from: from.clone(),
            to: to.clone(),
        },
        (Some(value), None) => Change::Removed(value.clone()),
        (None, Some(value)) => Change::Added(value.clone()),
        (None, None) => return,
    };
    changes.insert(path.to_owned(), change);
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// The changes as `+`, `-` and `~` lines, one per path, the value as compact JSON.
pub fn text(changes: &Changes) -> String {
    changes
        .iter()
        .fold(String::new(), |mut out, (path, change)| {
            let line = match change {
                Change::Added(value) => format!("+ {path}: {value}"),
                Change::Removed(value) => format!("- {path}: {value}"),
                Change::Changed { from, to } => format!("~ {path}: {from} → {to}"),
            };
            let _ = writeln!(out, "{line}");
            out
        })
}

/// The changes as one JSON object with `added`, `removed` and `changed` maps, each sorted by path.
pub fn json(changes: &Changes) -> String {
    #[derive(Serialize)]
    struct Report<'a> {
        added: BTreeMap<&'a str, &'a Value>,
        removed: BTreeMap<&'a str, &'a Value>,
        changed: BTreeMap<&'a str, Changed<'a>>,
    }

    #[derive(Serialize)]
    struct Changed<'a> {
        from: &'a Value,
        to: &'a Value,
    }

    let mut report = Report {
        added: BTreeMap::new(),
        removed: BTreeMap::new(),
        changed: BTreeMap::new(),
    };
    for (path, change) in changes {
        match change {
            Change::Added(value) => {
                report.added.insert(path, value);
            }
            Change::Removed(value) => {
                report.removed.insert(path, value);
            }
            Change::Changed { from, to } => {
                report.changed.insert(path, Changed { from, to });
            }
        }
    }
    serde_json::to_string_pretty(&report)
        .map(|text| text + "\n")
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Change, changes, json, text, volatile};

    #[test]
    fn one_line_per_changed_setting_at_its_own_path() {
        let old =
            json!({"apt": {"sources": {"/etc/a.list": {"enabled": true, "uri": "http://a"}}}});
        let new =
            json!({"apt": {"sources": {"/etc/a.list": {"enabled": false, "uri": "http://a"}}}});
        let found = changes(&old, &new);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found["apt.sources./etc/a.list.enabled"],
            Change::Changed {
                from: json!(true),
                to: json!(false)
            }
        );
        assert_eq!(
            text(&found),
            "~ apt.sources./etc/a.list.enabled: true → false\n"
        );
    }

    #[test]
    fn a_whole_added_or_removed_subtree_is_one_entry_at_its_root() {
        let old = json!({"packages": {"a": {"version": "1"}}});
        let new = json!({"packages": {"b": {"version": "2"}}, "users": {"root": {"uid": 0}}});
        let found = changes(&old, &new);
        assert_eq!(
            found["packages.a"],
            Change::Removed(json!({"version": "1"}))
        );
        assert_eq!(found["packages.b"], Change::Added(json!({"version": "2"})));
        assert_eq!(found["users"], Change::Added(json!({"root": {"uid": 0}})));
    }

    #[test]
    fn an_array_is_judged_whole() {
        let old = json!({"sshd": {"global": {"Port": [22]}}});
        let new = json!({"sshd": {"global": {"Port": [22, 2222]}}});
        let found = changes(&old, &new);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found["sshd.global.Port"],
            Change::Changed {
                from: json!([22]),
                to: json!([22, 2222])
            }
        );
    }

    #[test]
    fn identical_documents_have_no_changes() {
        let document = json!({"os": {"release": {"ID": "ubuntu"}}, "meta": {"schema": 1}});
        assert!(changes(&document, &document).is_empty());
        assert_eq!(text(&changes(&document, &document)), "");
        assert_eq!(
            json(&changes(&document, &document)),
            "{\n  \"added\": {},\n  \"removed\": {},\n  \"changed\": {}\n}\n"
        );
    }

    #[test]
    fn what_changes_every_run_is_never_reported() {
        let old = json!({
            "meta": {"collected-at": "2026-11-11T12:00:00Z"},
            "mounts": {"usage": {"/": {"blocks": 10}}, "active": {"/": {}}},
            "processes": {
                "running": {"bash": [{"pid": 1, "ppid": 0}]},
                "services": {"ssh.service": {"pids": [10], "replaced": []}}
            }
        });
        let new = json!({
            "meta": {"collected-at": "2026-11-12T12:00:00Z"},
            "mounts": {"usage": {"/": {"blocks": 20}}, "active": {"/": {}}},
            "processes": {
                "running": {"bash": [{"pid": 2, "ppid": 1}]},
                "services": {"ssh.service": {"pids": [11], "replaced": []}}
            }
        });
        assert!(changes(&old, &new).is_empty());
        assert!(volatile("meta.collected-at"));
        assert!(volatile("mounts.usage./"));
        assert!(volatile("processes.running.bash"));
        assert!(volatile("processes.services.ssh.service.pids"));
        assert!(!volatile("processes.services.ssh.service.replaced"));
        assert!(!volatile("metadata"));
    }

    #[test]
    fn json_splits_every_change_into_its_kind() {
        let old = json!({"a": 1, "b": 2, "c": {"x": 1}});
        let new = json!({"a": 1, "b": 3, "d": 4});
        let found = changes(&old, &new);
        let report: serde_json::Value = serde_json::from_str(&json(&found)).unwrap();
        assert_eq!(report["added"], json!({"d": 4}));
        assert_eq!(report["removed"], json!({"c": {"x": 1}}));
        assert_eq!(report["changed"], json!({"b": {"from": 2, "to": 3}}));
    }
}
