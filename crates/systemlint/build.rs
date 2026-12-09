// SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
//
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::{Path, PathBuf};

/// The rank pf-bridge gives a link with no `priority`.
const PRIORITY_DEFAULT: i64 = 50;

#[derive(serde::Deserialize)]
struct Projectfile {
    #[serde(default)]
    links: Vec<Link>,
}

#[derive(serde::Deserialize)]
struct Link {
    #[serde(rename = "type")]
    kind: Option<String>,
    url: String,
    priority: Option<i64>,
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    rulesets(&root);
    issues(&root);
}

// Writes `issues.rs`, every `type: bugs` link of the projectfile, highest `priority` first as pf-bridge orders them.
fn issues(root: &Path) {
    let path = root.join("projectfile.yaml");
    println!("cargo::rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let projectfile: Projectfile =
        serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut bugs: Vec<Link> = projectfile
        .links
        .into_iter()
        .filter(|l| l.kind.as_deref() == Some("bugs"))
        .collect();
    bugs.sort_by_key(|l| std::cmp::Reverse(l.priority.unwrap_or(PRIORITY_DEFAULT)));
    assert!(
        !bugs.is_empty(),
        "{}: no links of type bugs",
        path.display()
    );
    let entries: String = bugs
        .iter()
        .map(|l| format!("    {:?},\n", l.url.trim_end_matches('/')))
        .collect();
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("issues.rs");
    std::fs::write(out, format!("&[\n{entries}]\n")).unwrap();
}

// Writes `rulesets.rs`, every shipped `rulesets/*.yaml` by file stem, for the built-in rule catalog.
fn rulesets(root: &Path) {
    let dir = root.join("rulesets");
    println!("cargo::rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "yaml"))
        .collect();
    files.sort();
    let entries: String = files
        .iter()
        .map(|path| {
            let path = path.canonicalize().unwrap();
            let stem = path.file_stem().unwrap().to_string_lossy();
            println!("cargo::rerun-if-changed={}", path.display());
            format!(
                "    ({stem:?}, include_str!({:?})),\n",
                path.display().to_string()
            )
        })
        .collect();
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("rulesets.rs");
    std::fs::write(out, format!("&[\n{entries}]\n")).unwrap();
}
