//! Compares each model with the table its strata build.

use std::collections::BTreeMap;

use crate::i18n::tf;
use crate::model::Set;
use crate::strata::Stratum;
use crate::value::Value;

/// One difference: kind is sql, no_table, missing, differs or extra.
#[derive(Debug, Clone, PartialEq)]
pub struct Disagreement {
    pub model: String,
    pub column: String,
    pub kind: String,
    pub table: String,
}

fn s<'a>(c: &'a Value, k: &str) -> &'a str {
    c.get(k).and_then(Value::as_str).unwrap_or("")
}

fn b(c: &Value, k: &str) -> bool {
    c.get(k) == Some(&Value::Bool(true))
}

/// The columns a model wants: those of the stratum generated from it.
fn wanted(set: &Set, name: &str) -> Vec<Value> {
    let src = set.stratum_toml(name, "x");
    crate::toml::parse(src.as_bytes())
        .ok()
        .and_then(|d| {
            d.get("op")
                .and_then(Value::as_array)
                .and_then(|a| a.first().cloned())
        })
        .and_then(|op| op.get("columns").and_then(Value::as_array).cloned())
        .unwrap_or_default()
}

/// Replays the declarative operations and compares, models in name order.
pub fn disagreements(set: &Set, all: &[Stratum]) -> Vec<Disagreement> {
    let mut tables: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut by_sql: BTreeMap<String, bool> = BTreeMap::new();
    let mut sql_only = false;
    for st in all {
        let over = !st.files.is_empty();
        if over && st.ops.is_empty() {
            sql_only = true;
        }
        for op in &st.ops {
            if !s(op, "create_table").is_empty() {
                let t = s(op, "create_table").to_string();
                let cols = op
                    .get("columns")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                tables.insert(
                    t.clone(),
                    cols.into_iter()
                        .map(|c| (s(&c, "name").to_string(), c))
                        .collect(),
                );
                *by_sql.entry(t).or_default() |= over;
            } else if !s(op, "drop_table").is_empty() {
                tables.remove(s(op, "drop_table"));
            } else if let (false, Some(c)) = (s(op, "add_column").is_empty(), op.get("column")) {
                let t = s(op, "add_column").to_string();
                if let Some(tb) = tables.get_mut(&t) {
                    tb.insert(s(c, "name").to_string(), c.clone());
                }
                *by_sql.entry(t).or_default() |= over;
            } else if let (false, Some(c)) = (s(op, "drop_column").is_empty(), op.get("column")) {
                let t = s(op, "drop_column").to_string();
                if let Some(tb) = tables.get_mut(&t) {
                    tb.remove(s(c, "name"));
                }
                *by_sql.entry(t).or_default() |= over;
            }
        }
    }
    let mut out = Vec::new();
    let d = |m: &str, c: &str, k: &str, t: &str| Disagreement {
        model: m.into(),
        column: c.into(),
        kind: k.into(),
        table: t.into(),
    };
    for (name, m) in &set.0 {
        if m.verified_by == "sql" {
            continue;
        }
        if sql_only || by_sql.get(&m.table).copied().unwrap_or(false) {
            out.push(d(name, "", "sql", &m.table));
            continue;
        }
        let Some(t) = tables.get(&m.table) else {
            out.push(d(name, "", "no_table", &m.table));
            continue;
        };
        let mut seen = Vec::new();
        for want in wanted(set, name) {
            let col = s(&want, "name").to_string();
            seen.push(col.clone());
            match t.get(&col) {
                None => out.push(d(name, &col, "missing", "")),
                Some(got) if differs(got, &want) => out.push(d(name, &col, "differs", "")),
                Some(_) => {}
            }
        }
        for c in t.keys() {
            if !seen.contains(c) {
                out.push(d(name, c, "extra", ""));
            }
        }
    }
    let account = set
        .0
        .values()
        .next()
        .map(|m| m.account.clone())
        .unwrap_or_default();
    if !account.is_empty() {
        if sql_only || by_sql.get("accounts").copied().unwrap_or(false) {
            out.push(d("account", "", "sql", "accounts"));
        } else if let Some(t) = tables.get("accounts") {
            let mut view = Set::default();
            view.0.insert(
                "account".into(),
                crate::model::Model {
                    name: "account".into(),
                    table: "accounts".into(),
                    key: "uuid".into(),
                    fields: account,
                    ..Default::default()
                },
            );
            for want in wanted(&view, "account").into_iter().skip(1) {
                let col = s(&want, "name").to_string();
                match t.get(&col) {
                    None => out.push(d("account", &col, "missing", "")),
                    Some(got) if differs(got, &want) => {
                        out.push(d("account", &col, "differs", ""));
                    }
                    Some(_) => {}
                }
            }
        } else {
            out.push(d("account", "", "no_table", "accounts"));
        }
    }
    out
}

fn differs(got: &Value, want: &Value) -> bool {
    let int = |c: &Value, k: &str| c.get(k).and_then(Value::as_int).unwrap_or(0);
    let od = |c: &Value| match s(c, "on_delete") {
        "" => "restrict".to_string(),
        x => x.to_string(),
    };
    let primary = b(got, "primary");
    let refs = s(want, "references");
    s(got, "type") != s(want, "type")
        || int(got, "length") != int(want, "length")
        || primary != b(want, "primary")
        || b(got, "unique") != b(want, "unique")
        || (b(got, "nullable") && !primary) != b(want, "nullable")
        || s(got, "references") != refs
        || (!refs.is_empty() && od(got) != od(want))
}

/// The disagreements as messages for the person who runs the check.
pub fn check(set: &Set, all: &[Stratum]) -> Vec<String> {
    disagreements(set, all)
        .into_iter()
        .map(|x| match x.kind.as_str() {
            "sql" => tf(
                "model %s: table %s is changed by SQL strata; declare verified_by = \"sql\" to skip the check",
                &[&x.model, &x.table],
            ),
            "no_table" => tf("model %s: no stratum creates table %s", &[&x.model, &x.table]),
            "missing" => tf("model %s: column %s is missing from the strata", &[&x.model, &x.column]),
            "differs" => tf("model %s: column %s differs from the strata", &[&x.model, &x.column]),
            _ => tf("model %s: column %s of the strata is not in the model", &[&x.model, &x.column]),
        })
        .collect()
}
