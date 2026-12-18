//! Loads app/views for the pages of a contract and checks each view.

use std::collections::BTreeMap;
use std::path::Path;

use super::{Set, Use};
use crate::contract::Contract;
use crate::i18n::tf;
use crate::schema::Schema;

/// Error pages a project may provide under app/views/errors/.
pub const ERROR_PAGE_CODES: [u16; 9] = [400, 403, 404, 405, 413, 415, 429, 500, 503];

/// None when the contract declares no page.
pub fn load_project(root: &Path, c: &Contract) -> Result<Option<Set>, String> {
    let mut uses: BTreeMap<&str, Vec<Use>> = BTreeMap::new();
    for r in c.routes.values().filter(|r| r.is_page()) {
        let u = if r.method == "GET" {
            Use {
                output: Some(&r.output),
                input: None,
            }
        } else {
            Use {
                output: None,
                input: r.input.as_ref(),
            }
        };
        uses.entry(r.view.as_str()).or_default().push(u);
    }
    if uses.is_empty() {
        return Ok(None);
    }
    let set = Set::load_models(&root.join("app/views"), Some(&c.models))
        .map_err(|e| tf("app/views: %w", &[&e]))?;
    let mut errs = Vec::new();
    for (view, u) in &uses {
        if !set.has(view) {
            errs.push(tf("view %q: app/views/%s.matcho is missing", &[view, view]));
            continue;
        }
        if let Err(e) = set.check(view, u) {
            errs.push(e.to_string());
        }
    }
    let err_out = Schema::compile(
        br#"{"type":"object","additionalProperties":false,"properties":{"status":{"type":"integer"},"message":{"type":"string","maxLength":1000}}}"#,
    )
    .expect("static schema");
    for code in ERROR_PAGE_CODES {
        let v = format!("errors/{code}");
        if set.has(&v) {
            let u = [Use {
                output: Some(&err_out),
                input: None,
            }];
            if let Err(e) = set.check(&v, &u) {
                errs.push(e.to_string());
            }
        }
    }
    if errs.is_empty() {
        Ok(Some(set))
    } else {
        Err(errs.join("\n"))
    }
}
