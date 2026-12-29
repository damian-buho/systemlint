// SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
//
// SPDX-License-Identifier: AGPL-3.0-only

//! The `parse:` steps the core runs around a plugin op: text steps on its inputs, tree steps on its facts.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Map, Value};
use systemlint_protocol::{Diagnostic, Input, scalar};

use crate::collector::{Shape, Text, Tree};

/// Each input’s text (a file’s content, a command’s stdout) through `steps`, in order.
pub fn text(steps: &[Text], inputs: &mut [Input]) {
    for input in inputs {
        let name = input.name();
        let content = match input {
            Input::File(file) => file.content.as_mut(),
            Input::Exec(run) => Some(&mut run.stdout),
            Input::Probe(_) => None,
        };
        let Some(content) = content else { continue };
        for step in steps {
            let before = content.len();
            *content = match step {
                Text::Section(header) => section(content, header),
                Text::Skip(lines) => content.split_inclusive('\n').skip(*lines).collect(),
            };
            log::trace!(
                "text step {step:?} on {name}: {before} bytes to {}",
                content.len()
            );
        }
    }
}

/// The indented lines under each line starting with `header`, up to a blank or unindented line.
fn section(content: &str, header: &str) -> String {
    let (mut kept, mut inside) = (String::new(), false);
    for line in content.split_inclusive('\n') {
        if line.starts_with(header) {
            inside = true;
        } else if line.trim().is_empty() || !line.starts_with(char::is_whitespace) {
            inside = false;
        } else if inside {
            kept.push_str(line);
        }
    }
    kept
}

/// `facts` through `steps`, in order, each problem a diagnostic naming its fact path; `now` is the run’s clock, RFC 3339, for `age`.
pub fn tree(steps: &[Tree], facts: &mut Value, diagnostics: &mut Vec<Diagnostic>, now: &str) {
    let now = crate::collect::epoch(now).unwrap_or_default();
    for step in steps {
        let segments: Vec<&str> = step
            .at
            .as_deref()
            .map_or_else(Vec::new, |at| at.split('.').collect());
        let mut matched = 0;
        visit(facts, &segments, String::new(), &mut |value, path| {
            matched += 1;
            shape(&step.shape, value, path, diagnostics, now);
        });
        log::debug!(
            "tree step {:?} at {:?} matched {matched} facts",
            step.shape,
            step.at
        );
    }
}

/// Calls `f` on every value at `segments` under `value`, `*` matching each key of a map.
fn visit(value: &mut Value, segments: &[&str], path: String, f: &mut dyn FnMut(&mut Value, &str)) {
    let Some((first, rest)) = segments.split_first() else {
        return f(value, &path);
    };
    let Value::Object(map) = value else {
        return log::trace!(
            "tree step path ends at {path:?}, a value, with {} segments left",
            segments.len()
        );
    };
    for (key, child) in map.iter_mut().filter(|(k, _)| *first == "*" || k == first) {
        visit(child, rest, join(&path, key), f);
    }
}

/// `key` appended to the dotted `path`.
fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// One step on the value at `path`: a key step on a map, a value step on each scalar at or below it.
fn shape(step: &Shape, value: &mut Value, path: &str, diagnostics: &mut Vec<Diagnostic>, now: i64) {
    let mut diagnose = |at: &str, message: String| {
        diagnostics.push(Diagnostic {
            path: at.to_owned(),
            line: None,
            message,
        })
    };
    match step {
        Shape::Nest(separator) | Shape::Flatten(separator) => {
            let Value::Object(map) = value else {
                return diagnose(path, format!("{step:?} takes a map, not {value}"));
            };
            let mut out = Map::new();
            for (key, child) in std::mem::take(map) {
                let placed = match step {
                    Shape::Nest(_) => nest(&mut out, &key, *separator, child),
                    _ => flatten(&mut out, key, *separator, child),
                };
                if let Err(message) = placed {
                    diagnose(path, message);
                }
            }
            *map = out;
        }
        Shape::Index(field) => {
            let Value::Array(items) = value else {
                return diagnose(path, format!("index takes a list, not {value}"));
            };
            let mut out = Map::new();
            for (i, item) in std::mem::take(items).into_iter().enumerate() {
                if let Err(message) = index(&mut out, field, item) {
                    diagnose(&join(path, &i.to_string()), message);
                }
            }
            log::trace!("index by {field} at {path:?} kept {} items", out.len());
            *value = Value::Object(out);
        }
        Shape::Only(paths) => {
            let Value::Object(map) = value else {
                return diagnose(path, format!("only takes a map, not {value}"));
            };
            let mut out = Map::new();
            for path in paths {
                let segments: Vec<&str> = path.split('.').collect();
                merge(&mut out, copy(map, &segments));
            }
            log::trace!("only at {path:?} kept {} of {} keys", out.len(), map.len());
            *map = out;
        }
        Shape::Rename(renames) => {
            let Value::Object(map) = value else {
                return diagnose(path, format!("rename takes a map, not {value}"));
            };
            if let Err(message) = rename_keys(map, renames) {
                diagnose(path, message);
            }
            log::trace!("rename at {path:?} kept {} keys", map.len());
        }
        Shape::Cidr => {
            let entries = match value {
                Value::Object(_) => 1,
                Value::Array(items) => items.len(),
                _ => 0,
            };
            match value {
                Value::Object(map) => {
                    if let Err(message) = cidr_address(map) {
                        diagnose(path, message);
                    }
                }
                Value::Array(items) => {
                    for (index, item) in items.iter_mut().enumerate() {
                        let at = join(path, &index.to_string());
                        let Value::Object(map) = item else {
                            diagnose(&at, format!("cidr takes a map, not {item}"));
                            continue;
                        };
                        if let Err(message) = cidr_address(map) {
                            diagnose(&at, message);
                        }
                    }
                }
                other => diagnose(path, format!("cidr takes a map or list, not {other}")),
            }
            log::trace!("cidr at {path:?} shaped {entries} entries");
        }
        _ => leaves(value, path, &mut |leaf, at| {
            if let Err(message) = convert(step, leaf, now) {
                diagnose(at, message);
            }
        }),
    }
}

/// Every value at `path` under `from`, `*` matching each key, the maps above a kept value kept too.
fn copy(from: &Map<String, Value>, path: &[&str]) -> Map<String, Value> {
    let Some((first, rest)) = path.split_first() else {
        return Map::new();
    };
    let mut out = Map::new();
    for (key, value) in from {
        if *first != "*" && key != first {
            continue;
        }
        if rest.is_empty() {
            out.insert(key.clone(), value.clone());
        } else if let Value::Object(inner) = value {
            let kept = copy(inner, rest);
            if !kept.is_empty() {
                out.insert(key.clone(), Value::Object(kept));
            }
        }
    }
    out
}

/// `from` merged into `into`, a map both hold merged in turn.
fn merge(into: &mut Map<String, Value>, from: Map<String, Value>) {
    for (key, value) in from {
        match (into.get_mut(&key), value) {
            (Some(Value::Object(into)), Value::Object(from)) => merge(into, from),
            (_, value) => drop(into.insert(key, value)),
        }
    }
}

/// Calls `f` on every scalar at or below `value`.
fn leaves(value: &mut Value, path: &str, f: &mut dyn FnMut(&mut Value, &str)) {
    match value {
        Value::Object(map) => map
            .iter_mut()
            .for_each(|(k, v)| leaves(v, &join(path, k), f)),
        Value::Array(items) => items
            .iter_mut()
            .enumerate()
            .for_each(|(i, v)| leaves(v, &join(path, &i.to_string()), f)),
        _ => f(value, path),
    }
}

/// Places `value` at `key` split on `separator` in `map`, refusing a key that crosses a value.
fn nest(
    map: &mut Map<String, Value>,
    key: &str,
    separator: char,
    value: Value,
) -> Result<(), String> {
    let segments: Vec<&str> = key.split(separator).collect();
    let (last, parents) = segments.split_last().ok_or("empty key")?;
    let mut at = map;
    for segment in parents {
        at = at
            .entry((*segment).to_owned())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| format!("{key} crosses {segment}, which holds a value"))?;
    }
    if at.get(*last).is_some_and(Value::is_object) {
        return Err(format!("{key} holds both a value and keys below it"));
    }
    at.insert((*last).to_owned(), value);
    Ok(())
}

/// Places `item` in `out` under its string or number at `field`, refusing one without it or with a key already there.
fn index(out: &mut Map<String, Value>, field: &str, item: Value) -> Result<(), String> {
    let key = match item.get(field) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return Err(format!("item has no string or number {field}; not kept")),
    };
    if out.contains_key(&key) {
        return Err(format!("{field} {key} repeats an earlier item; not kept"));
    }
    out.insert(key, item);
    Ok(())
}

/// Renames map keys without changing the map when two keys would collide.
fn rename_keys(
    map: &mut Map<String, Value>,
    renames: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut targets = BTreeSet::new();
    for key in map.keys() {
        let target = renames.get(key).cloned().unwrap_or_else(|| key.clone());
        if !targets.insert(target.clone()) {
            return Err(format!("rename to {target} collides; map left unchanged"));
        }
    }
    let old = std::mem::take(map);
    for (key, value) in old {
        let target = renames.get(&key).cloned().unwrap_or_else(|| key.clone());
        log::trace!("rename {key} to {target}");
        map.insert(target, value);
    }
    Ok(())
}

/// Turns `local` and `prefixlen` into a validated CIDR `address`, keeping other fields.
fn cidr_address(map: &mut Map<String, Value>) -> Result<(), String> {
    let local = map
        .get("local")
        .and_then(Value::as_str)
        .ok_or("cidr needs a string local")?
        .to_owned();
    let prefix = map
        .get("prefixlen")
        .and_then(Value::as_u64)
        .ok_or("cidr needs an integer prefixlen")?;
    let ip = local
        .parse::<IpAddr>()
        .map_err(|e| format!("local {local:?} is not an IP address: {e}"))?;
    let maximum = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > maximum {
        return Err(format!("prefixlen {prefix} exceeds {maximum} for {local}"));
    }
    if map.contains_key("address") {
        return Err("cidr would overwrite address".to_owned());
    }
    map.remove("local");
    map.remove("prefixlen");
    map.insert(
        "address".to_owned(),
        Value::String(format!("{local}/{prefix}")),
    );
    log::trace!("cidr {local}/{prefix} kept {} fields", map.len());
    Ok(())
}

/// Places every value below `value` in `out` under its keys joined on `separator`, refusing a key already there.
fn flatten(
    out: &mut Map<String, Value>,
    key: String,
    separator: char,
    value: Value,
) -> Result<(), String> {
    match value {
        Value::Object(map) if !map.is_empty() => map
            .into_iter()
            .try_for_each(|(k, v)| flatten(out, format!("{key}{separator}{k}"), separator, v)),
        value if out.contains_key(&key) => Err(format!("{key} is already a key; {value} not kept")),
        value => {
            out.insert(key, value);
            Ok(())
        }
    }
}

/// One scalar through a value step, left unchanged with the reason when it does not fit.
fn convert(step: &Shape, leaf: &mut Value, now: i64) -> Result<(), String> {
    if matches!(step, Shape::Age) {
        let Value::String(text) = leaf else {
            return Ok(());
        };
        let seconds = age_seconds(text, now)
            .ok_or_else(|| format!("{text:?} is not a duration, date or timestamp"))?;
        *leaf = Value::from(seconds);
        return Ok(());
    }
    let text = match leaf {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return Ok(()),
    };
    *leaf = match step {
        Shape::Split(by, fields) => split(&text, by.as_deref(), fields.as_deref())?,
        Shape::Bytes if leaf.is_number() => return Ok(()),
        Shape::Bytes => bytes(&text)?,
        Shape::Ranges(by) => ranges(&text, by)?,
        Shape::Nest(_)
        | Shape::Flatten(_)
        | Shape::Index(_)
        | Shape::Only(_)
        | Shape::Rename(_)
        | Shape::Cidr
        | Shape::Age => return Ok(()),
    };
    Ok(())
}

/// The seconds `text` lies before `now`: a duration (ISO 8601 or words), else a timestamp or date.
fn age_seconds(text: &str, now: i64) -> Option<i64> {
    if let Some(seconds) = duration_seconds(text) {
        return Some(seconds);
    }
    Some(now - timestamp_seconds(text)?)
}

/// The seconds in an ISO 8601 duration (`P7D`, `PT24H`, `P1W`) or words (`7 days`, `1 week 12 hours`).
fn duration_seconds(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.starts_with(['P', 'p']) {
        return iso_duration(text);
    }
    let (mut total, mut any) = (0i64, false);
    let mut words = text.split_whitespace();
    while let Some(number) = words.next() {
        let value: f64 = number.parse().ok()?;
        let factor = match words.next()?.to_ascii_lowercase().as_str() {
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "wk" | "wks" | "week" | "weeks" => 604_800,
            _ => return None,
        };
        total = total.checked_add((value * factor as f64) as i64)?;
        any = true;
    }
    any.then_some(total)
}

/// The seconds in an ISO 8601 duration: weeks, or days with an optional time part.
fn iso_duration(text: &str) -> Option<i64> {
    let rest = text.strip_prefix(['P', 'p'])?;
    let (date, time) = match rest.split_once(['T', 't']) {
        Some((date, time)) => (date, Some(time)),
        None => (rest, None),
    };
    let (mut total, mut any) = (0i64, false);
    let mut part = |text: &str, units: &[(char, i64)]| -> Option<()> {
        let mut rest = text;
        while !rest.is_empty() {
            let end = rest.find(|c: char| c.is_ascii_alphabetic())?;
            let (number, after) = rest.split_at(end);
            let value: f64 = number.parse().ok()?;
            let unit = after.chars().next()?;
            let factor = units
                .iter()
                .find(|(u, _)| *u == unit.to_ascii_uppercase())?
                .1;
            total = total.checked_add((value * factor as f64) as i64)?;
            any = true;
            rest = &after[unit.len_utf8()..];
        }
        Some(())
    };
    part(date, &[('W', 604_800), ('D', 86_400)])?;
    if let Some(time) = time {
        part(time, &[('H', 3600), ('M', 60), ('S', 1)])?;
    }
    any.then_some(total)
}

/// The seconds since the epoch a timestamp or date names, a date read as the midnight after it as uv reads it.
fn timestamp_seconds(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.len() == 10 {
        return crate::collect::epoch(&format!("{text}T00:00:00Z")).map(|s| s + 86_400);
    }
    let (body, offset) = match text.strip_suffix('Z').or_else(|| text.strip_suffix('z')) {
        Some(body) => (body, 0),
        None => {
            let at = text.len().checked_sub(6)?;
            let sign = text[at..]
                .chars()
                .next()
                .filter(|c| *c == '+' || *c == '-')?;
            let (hours, minutes) = text[at + 1..].split_once(':')?;
            let offset = hours.parse::<i64>().ok()? * 3600 + minutes.parse::<i64>().ok()? * 60;
            (&text[..at], if sign == '-' { -offset } else { offset })
        }
    };
    let body = body.split_once('.').map_or(body, |(whole, _)| whole);
    Some(crate::collect::epoch(&format!("{body}Z"))? - offset)
}

/// `text` split on blanks or a literal into typed words, as a list or a map of `fields`.
fn split(text: &str, by: Option<&str>, fields: Option<&[String]>) -> Result<Value, String> {
    let words: Vec<Value> = match by {
        None => text.split_whitespace().map(scalar).collect(),
        Some(literal) => text.split(literal).map(|w| scalar(w.trim())).collect(),
    };
    let Some(fields) = fields else {
        return Ok(Value::Array(words));
    };
    if words.len() != fields.len() {
        return Err(format!(
            "{text:?} holds {} fields, not the {} named",
            words.len(),
            fields.len()
        ));
    }
    Ok(Value::Object(fields.iter().cloned().zip(words).collect()))
}

/// The binary multiple each unit names, as the kernel prints `kB` for 1024 bytes.
const UNITS: &[(&str, u32)] = &[
    ("b", 0),
    ("k", 1),
    ("kb", 1),
    ("kib", 1),
    ("m", 2),
    ("mb", 2),
    ("mib", 2),
    ("g", 3),
    ("gb", 3),
    ("gib", 3),
    ("t", 4),
    ("tb", 4),
    ("tib", 4),
];

/// `<integer> <unit>` as a number of bytes; an integer with no unit stays as it is.
fn bytes(text: &str) -> Result<Value, String> {
    let text = text.trim();
    let digits = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} is not an integer and a unit"))?;
    let unit = unit.trim().to_ascii_lowercase();
    if unit.is_empty() {
        return Ok(scalar(text));
    }
    let power = UNITS
        .iter()
        .find(|(name, _)| *name == unit)
        .map(|(_, p)| *p)
        .ok_or_else(|| format!("{text:?} has unit {unit:?}, none of B, K, M, G, T (binary)"))?;
    1024_u64
        .checked_pow(power)
        .and_then(|m| number.checked_mul(m))
        .filter(|n| i64::try_from(*n).is_ok())
        .map(Value::from)
        .ok_or_else(|| format!("{text:?} is too many bytes to count"))
}

/// `a-b` and `a` items between `by` as `[{from, to}]`, an empty text none.
fn ranges(text: &str, by: &str) -> Result<Value, String> {
    let mut out = Vec::new();
    for item in text.split(by).map(str::trim).filter(|i| !i.is_empty()) {
        let (from, to) = item.split_once('-').unwrap_or((item, item));
        let parse = |n: &str| {
            n.trim()
                .parse::<u64>()
                .map_err(|_| format!("{item:?} is not a number or a-b range"))
        };
        let (from, to) = (parse(from)?, parse(to)?);
        if from > to {
            return Err(format!("{item:?} runs backwards"));
        }
        out.push(serde_json::json!({"from": from, "to": to}));
    }
    Ok(Value::Array(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::Parse;
    use serde_json::json;
    use systemlint_protocol::FileInput;

    fn parse(steps: Value) -> Parse {
        serde_json::from_value(steps).unwrap()
    }

    fn shaped(steps: Value, facts: Value) -> (Value, Vec<String>) {
        let (mut facts, mut diagnostics) = (facts, Vec::new());
        tree(
            &parse(steps).tree,
            &mut facts,
            &mut diagnostics,
            "2026-12-17T00:00:00Z",
        );
        (
            facts,
            diagnostics
                .into_iter()
                .map(|d| format!("{}: {}", d.path, d.message))
                .collect(),
        )
    }

    fn texted(steps: Value, content: &str) -> String {
        let mut inputs = [Input::File(FileInput {
            path: "/f".into(),
            content: Some(content.into()),
            content_base64: None,
            stat: None,
            statfs: None,
            absent: false,
        })];
        text(&parse(steps).text, &mut inputs);
        match &inputs[0] {
            Input::File(f) => f.content.clone().unwrap(),
            _ => unreachable!(),
        }
    }

    const OP: &str = r#"{"plugin": "formats", "op": "kv"}"#;

    fn op() -> Value {
        serde_json::from_str(OP).unwrap()
    }

    #[test]
    fn section_keeps_the_indented_lines_under_each_header_only() {
        let steps = json!([{"section": "Matching"}, op()]);
        assert_eq!(
            texted(
                steps.clone(),
                "Matching a:\n    x=1\n  y=2\n\n    z=3\nMatching b:\n    w=4\nOther:\n    v=5\n"
            ),
            "    x=1\n  y=2\n    w=4\n"
        );
        assert_eq!(texted(steps, "no header\n    x=1\n"), "");
    }

    #[test]
    fn skip_drops_the_first_lines_and_past_the_end_leaves_nothing() {
        assert_eq!(texted(json!([{"skip": 0}, op()]), "a\nb\n"), "a\nb\n");
        assert_eq!(texted(json!([{"skip": 1}, op()]), "a\nb"), "b");
        assert_eq!(texted(json!([{"skip": 3}, op()]), "a\nb\n"), "");
    }

    #[test]
    fn nest_and_flatten_undo_each_other_and_name_a_collision() {
        let flat = json!({"a.b": 1, "a.c.d": 2, "e": {}});
        let (nested, said) = shaped(json!([op(), {"nest": "."}]), flat.clone());
        assert_eq!(nested, json!({"a": {"b": 1, "c": {"d": 2}}, "e": {}}));
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(
            shaped(json!([op(), {"flatten": "."}]), nested).0,
            flat,
            "an empty map stays a value"
        );
        let (crossed, said) = shaped(json!([op(), {"nest": "."}]), json!({"a": 1, "a.b": 2}));
        assert_eq!((crossed, said.len()), (json!({"a": 1}), 1));
        let (kept, said) = shaped(
            json!([op(), {"flatten": "."}]),
            json!({"a.b": 1, "a": {"b": 2}}),
        );
        assert_eq!(
            (kept, said.len()),
            (json!({"a.b": 2}), 1),
            "the first key in order wins"
        );
    }

    #[test]
    fn split_types_each_field_and_leaves_a_miscount_named() {
        let at = |s: Value| json!([op(), s]);
        assert_eq!(
            shaped(
                at(json!({"split": "whitespace", "fields": ["min", "max"]})),
                json!({"r": "2000\t65535"})
            )
            .0,
            json!({"r": {"min": 2000, "max": 65535}})
        );
        assert_eq!(
            shaped(at(json!({"split": ","})), json!({"r": "a,,0644"})).0,
            json!({"r": ["a", "", "0644"]}),
            "an empty field is kept"
        );
        assert_eq!(
            shaped(at(json!({"split": "whitespace"})), json!({"r": "", "n": 7})).0,
            json!({"r": [], "n": [7]})
        );
        let (kept, said) = shaped(
            at(json!({"split": "whitespace", "fields": ["a", "b"]})),
            json!({"r": "1 2 3"}),
        );
        assert_eq!(
            (kept, said),
            (
                json!({"r": "1 2 3"}),
                vec![r#"r: "1 2 3" holds 3 fields, not the 2 named"#.to_owned()]
            )
        );
    }

    #[test]
    fn bytes_counts_binary_units_and_leaves_a_bare_number() {
        let (facts, said) = shaped(
            json!([op(), {"unit": "bytes"}]),
            json!({"MemTotal": "31943104 kB", "H": 0, "G": "1G", "B": "0 B", "Z": "0644"}),
        );
        assert_eq!(
            facts,
            json!({"MemTotal": 32_709_738_496_u64, "H": 0, "G": 1_073_741_824, "B": 0, "Z": "0644"})
        );
        assert!(said.is_empty(), "{said:?}");
        let (facts, said) = shaped(
            json!([op(), {"unit": "bytes"}]),
            json!({"x": "3 XB", "y": "9007199254740993 T", "z": "kB"}),
        );
        assert_eq!(
            (facts.clone(), said.len()),
            (
                json!({"x": "3 XB", "y": "9007199254740993 T", "z": "kB"}),
                3
            ),
            "{said:?}"
        );
    }

    #[test]
    fn index_keys_a_list_by_a_field_and_names_an_item_it_drops() {
        let (facts, said) = shaped(
            json!([op(), {"index": "name", "at": "devices"}]),
            json!({"devices": [{"name": "/dev/sda"}, {"name": 7}, {"type": "sat"}, {"name": "/dev/sda", "n": 2}]}),
        );
        assert_eq!(
            facts,
            json!({"devices": {"/dev/sda": {"name": "/dev/sda"}, "7": {"name": 7}}})
        );
        assert_eq!(
            said,
            [
                "devices.2: item has no string or number name; not kept",
                "devices.3: name /dev/sda repeats an earlier item; not kept"
            ]
        );
        let (facts, said) = shaped(json!([op(), {"index": "name"}]), json!({"name": "x"}));
        assert_eq!((facts, said.len()), (json!({"name": "x"}), 1), "{said:?}");
        assert!(serde_json::from_value::<Parse>(json!([op(), {"index": ""}])).is_err());
    }

    #[test]
    fn rename_and_cidr_shape_addresses_and_validate_prefix_edges() {
        let (facts, said) = shaped(
            json!([
                op(),
                {"rename": {"addr_info": "addresses", "address": "mac", "operstate": "state"}, "at": "*"},
                {"cidr": true, "at": "*.addresses"}
            ]),
            json!({"eth0": {
                "ifname": "eth0", "address": "04:68:74:61:c9:a3", "operstate": "UP",
                "mtu": 1500, "flags": ["PROMISC"],
                "addr_info": [
                    {"family": "inet", "local": "192.0.2.10", "prefixlen": 24, "scope": "global"},
                    {"family": "inet6", "local": "2001:db8::1", "prefixlen": 128, "dynamic": true}
                ]
            }}),
        );
        assert_eq!(
            facts,
            json!({"eth0": {
                "ifname": "eth0", "mac": "04:68:74:61:c9:a3", "state": "UP",
                "mtu": 1500, "flags": ["PROMISC"],
                "addresses": [
                    {"family": "inet", "address": "192.0.2.10/24", "scope": "global"},
                    {"family": "inet6", "address": "2001:db8::1/128", "dynamic": true}
                ]
            }})
        );
        assert!(said.is_empty(), "{said:?}");
        for (local, prefix, expected) in [
            ("192.0.2.1", 0, "192.0.2.1/0"),
            ("192.0.2.1", 32, "192.0.2.1/32"),
            ("2001:db8::1", 128, "2001:db8::1/128"),
        ] {
            let (facts, said) = shaped(
                json!([op(), {"cidr": true, "at": "item"}]),
                json!({"item": {"local": local, "prefixlen": prefix}}),
            );
            assert_eq!(facts["item"]["address"], json!(expected));
            assert!(said.is_empty(), "{said:?}");
        }
        for (local, prefix) in [
            ("192.0.2.1", -1),
            ("192.0.2.1", 33),
            ("2001:db8::1", 129),
            ("not-an-ip", 24),
        ] {
            let (facts, said) = shaped(
                json!([op(), {"cidr": true, "at": "item"}]),
                json!({"item": {"local": local, "prefixlen": prefix}}),
            );
            assert!(facts["item"].get("address").is_none(), "{facts}");
            assert_eq!(said.len(), 1, "{said:?}");
        }
        for item in [
            json!({"prefixlen": 24}),
            json!({"local": "192.0.2.1"}),
            json!({"local": "192.0.2.1", "prefixlen": 24, "address": "old"}),
        ] {
            let original = json!({"item": item});
            let (facts, said) = shaped(
                json!([op(), {"cidr": true, "at": "item"}]),
                original.clone(),
            );
            assert_eq!(facts, original);
            assert_eq!(said.len(), 1, "{said:?}");
        }
        let original = json!({"a": 1, "b": 2});
        let (facts, said) = shaped(json!([op(), {"rename": {"a": "b"}}]), original.clone());
        assert_eq!(facts, original);
        assert_eq!(said.len(), 1);
        for steps in [
            json!([op(), {"rename": {}}]),
            json!([op(), {"rename": {"": "x"}}]),
            json!([op(), {"cidr": false}]),
        ] {
            assert!(serde_json::from_value::<Parse>(steps).is_err());
        }
    }

    #[test]
    fn ranges_read_a_port_list_and_refuse_one_that_runs_backwards() {
        let at = json!([op(), {"ranges": ",", "at": "p"}]);
        assert_eq!(
            shaped(at.clone(), json!({"p": "8080, 9000-9010"})).0,
            json!({"p": [{"from": 8080, "to": 8080}, {"from": 9000, "to": 9010}]})
        );
        assert_eq!(
            shaped(at.clone(), json!({"p": "", "q": 1})).0,
            json!({"p": [], "q": 1}),
            "at names p alone"
        );
        assert_eq!(
            shaped(at.clone(), json!({"p": 22})).0,
            json!({"p": [{"from": 22, "to": 22}]})
        );
        let (kept, said) = shaped(at, json!({"p": "9010-9000"}));
        assert_eq!((kept, said.len()), (json!({"p": "9010-9000"}), 1));
    }

    #[test]
    fn only_keeps_the_named_paths_and_the_maps_above_them() {
        let facts = json!({
            "npm": {"/h/.npmrc": {"min-release-age": ["7"], "token": ["secret"]}},
            "uv": {"/h/uv.toml": {"exclude-newer": "7 days", "index": {"password": "x"}}}
        });
        assert_eq!(
            shaped(
                json!([op(), {"only": ["npm.*.min-release-age", "uv.*.exclude-newer"]}]),
                facts.clone()
            )
            .0,
            json!({
                "npm": {"/h/.npmrc": {"min-release-age": ["7"]}},
                "uv": {"/h/uv.toml": {"exclude-newer": "7 days"}}
            })
        );
        assert_eq!(
            shaped(
                json!([op(), {"only": ["*.*.min-release-age"]}]),
                facts.clone()
            )
            .0,
            json!({"npm": {"/h/.npmrc": {"min-release-age": ["7"]}}})
        );
        assert_eq!(
            shaped(json!([op(), {"only": ["uv.*.missing"]}]), facts).0,
            json!({}),
            "a path nothing holds keeps nothing"
        );
        for (steps, says) in [
            (json!([op(), {"only": []}]), "names no path"),
            (json!([op(), {"only": ["a..b"]}]), "whole segments"),
            (json!([op(), {"only": ["a*"]}]), "whole segments"),
        ] {
            let error = serde_json::from_value::<Parse>(steps.clone())
                .unwrap_err()
                .to_string();
            assert!(error.contains(says), "{steps}: {error}");
        }
    }

    #[test]
    fn age_reads_a_duration_or_timestamp_into_seconds_before_now() {
        let (facts, said) = shaped(
            json!([op(), {"age": "seconds"}]),
            json!({
                "days": "7 days", "week": "P1W", "hours": "PT24H", "mixed": "1 week 12 hours",
                "stamp": "2026-12-10T00:00:00Z", "date": "2026-12-09",
                "offset": "2026-12-16T00:00:00+02:00", "off": false, "bad": "soon"
            }),
        );
        assert_eq!(
            facts,
            json!({
                "days": 604800, "week": 604800, "hours": 86400, "mixed": 648000,
                "stamp": 604800, "date": 604800, "offset": 93600, "off": false, "bad": "soon"
            })
        );
        assert_eq!(said, ["bad: \"soon\" is not a duration, date or timestamp"]);
        let error = serde_json::from_value::<Parse>(json!([op(), {"age": "days"}]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("not seconds"), "{error}");
    }

    #[test]
    fn at_matching_nothing_changes_nothing_and_a_star_matches_each_key() {
        let facts = json!({"a": {"x": "1 2", "y": "3 4"}, "b": "5 6"});
        assert_eq!(
            shaped(
                json!([op(), {"split": "whitespace", "at": "c.*"}]),
                facts.clone()
            )
            .0,
            facts
        );
        assert_eq!(
            shaped(
                json!([op(), {"split": "whitespace", "at": "b.x"}]),
                facts.clone()
            )
            .0,
            facts,
            "a value has no keys below it"
        );
        assert_eq!(
            shaped(json!([op(), {"split": "whitespace", "at": "a.*"}]), facts).0,
            json!({"a": {"x": [1, 2], "y": [3, 4]}, "b": "5 6"})
        );
    }

    #[test]
    fn a_parse_list_takes_one_op_text_before_it_and_shapes_after_it() {
        assert_eq!(parse(op()).tree, Vec::new(), "a bare op is a list of one");
        for (steps, says) in [
            (json!([]), "names no plugin op"),
            (json!([op(), op()]), "second op"),
            (json!([op(), {"skip": 1}]), "goes before the op"),
            (json!([{"nest": "."}, op()]), "goes after the op"),
            (json!([op(), {"nest": ".", "flatten": "."}]), "exactly one"),
            (json!([op(), {"split": ""}]), "split is empty"),
            (json!([op(), {"fields": ["a"]}]), "exactly one"),
            (json!([op(), {"nest": ".", "fields": ["a"]}]), "give split"),
            (json!([op(), {"unit": "watts"}]), "not bytes"),
            (json!([op(), {"ranges": ""}]), "ranges is empty"),
            (json!([op(), {"nest": ".", "at": "a.b*"}]), "whole segments"),
            (
                json!([op(), {"nest": ".", "with": {"x": 1}}]),
                "belongs to the op",
            ),
            (
                json!([{"plugin": "formats", "op": "kv", "at": "a"}]),
                "belongs to a tree step",
            ),
            (json!([{"op": "kv"}]), "go together"),
            (json!([{"section": ""}, op()]), "section is empty"),
            (json!([op(), {"sort": true}]), "unknown field"),
            (json!("kv"), "neither an op nor a list"),
        ] {
            let error = serde_json::from_value::<Parse>(steps.clone())
                .unwrap_err()
                .to_string();
            assert!(error.contains(says), "{steps}: {error}");
        }
    }
}
