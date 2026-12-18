//! Binds the controllers of app/controllers/ to the resources of the
//! contract. An action declared without code gets the default behaviour,
//! served by the repository of the resource's model.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::contract::ACTIONS;
use crate::gateway::{Call, Fail, Kernel};
use crate::i18n::tf;
use crate::model::Model;
use crate::repo::{DEFAULT_LIMIT, Db, ListQuery, Repo, Store, Vein};
use crate::value::Value;

/// One action: the validated call in, data out.
pub type Action = Box<dyn Fn(&mut Call) -> Result<Value, Fail> + Send + Sync>;

/// The actions of one resource; an action left as None that the contract
/// declares gets the default behaviour.
#[derive(Default)]
pub struct Controller {
    pub index: Option<Action>,
    pub show: Option<Action>,
    pub create: Option<Action>,
    pub update: Option<Action>,
    pub delete: Option<Action>,
}

impl Controller {
    fn take(&mut self, action: &str) -> Option<Action> {
        match action {
            "index" => self.index.take(),
            "show" => self.show.take(),
            "create" => self.create.take(),
            "update" => self.update.take(),
            _ => self.delete.take(),
        }
    }

    fn has(&self, action: &str) -> bool {
        match action {
            "index" => self.index.is_some(),
            "show" => self.show.is_some(),
            "create" => self.create.is_some(),
            "update" => self.update.is_some(),
            _ => self.delete.is_some(),
        }
    }
}

/// Storage of the default actions.
pub struct Options {
    /// None: every declared action needs code.
    pub db: Option<Arc<dyn Db>>,
    /// Signs list cursors (derived "page-cursor" key).
    pub cursor_key: Vec<u8>,
}

/// Why the default behaviour cannot serve this action.
fn defaultable(m: &Model, action: &str) -> Option<String> {
    if action != "create" && action != "update" {
        return None;
    }
    for f in &m.fields {
        if f.secret {
            return Some(tf("secret field %s: write the action", &[&f.name]));
        }
        if action == "create" && f.readonly && f.required && f.default.is_none() {
            return Some(tf(
                "readonly field %s is required: write the action",
                &[&f.name],
            ));
        }
    }
    None
}

/// Registers the actions of every resource. Every resource needs a
/// controller, and a controller only holds declared actions.
pub fn mount(
    k: &mut Kernel,
    o: Options,
    controllers: BTreeMap<String, Controller>,
) -> Result<(), String> {
    mount_units(k, o, controllers, None)
}

/// As mount, with the token of the units serving models; None reads it
/// from SEHA_UNIT_TOKEN when a model is served by a unit.
pub fn mount_units(
    k: &mut Kernel,
    o: Options,
    mut controllers: BTreeMap<String, Controller>,
    unit_token: Option<[u8; 32]>,
) -> Result<(), String> {
    let c = k.contract().clone();
    let mut errs = Vec::new();
    for rs in &c.resources {
        let Some(mut ctl) = controllers.remove(&rs.name) else {
            errs.push(tf(
                "resource %s: no controller (app/controllers/%s)",
                &[&rs.name, &rs.name],
            ));
            continue;
        };
        for a in ACTIONS {
            if ctl.has(a) && !rs.actions.iter().any(|d| d == a) {
                errs.push(tf(
                    "resource %s: action %s has code but is not declared",
                    &[&rs.name, &a],
                ));
            }
        }
        let model = &c.models.0[&rs.model];
        if (!rs.with.is_empty() || !rs.seams.is_empty()) && !model.unit.is_empty() {
            errs.push(tf(
                "resource %s: with and seam need a model of this unit",
                &[&rs.name],
            ));
            continue;
        }
        let params = match crate::vein::seam_params(&c.models, model, &rs.seams) {
            Ok(p) => p,
            Err(e) => {
                errs.push(tf("resource %s: %w", &[&rs.name, &e]));
                continue;
            }
        };
        let vein = Vein {
            with: rs.with.clone(),
            seams: rs.seams.clone(),
            args: BTreeMap::new(),
        };
        let params: Vec<String> = params.into_keys().collect();
        let mut repo: Option<Arc<dyn Store>> = None;
        for a in &rs.actions {
            let id = format!("{}.{a}", rs.name);
            if let Some(h) = ctl.take(a) {
                k.handle(&id, move |call: &mut Call| h(call));
                continue;
            }
            if let Some(why) = defaultable(model, a) {
                errs.push(tf("resource %s: action %s: %w", &[&rs.name, a, &why]));
                continue;
            }
            if repo.is_none() && !model.unit.is_empty() {
                match unit_token.map_or_else(crate::unit::token_from_env, Ok) {
                    Ok(token) => {
                        let sock = crate::unit::socket_path(k.root(), &model.unit);
                        let client = crate::unit::Client::new(sock, token);
                        repo = Some(Arc::new(crate::unit::RemoteRepo::new(&rs.model, client)));
                    }
                    Err(e) => {
                        errs.push(tf(
                            "model %s: served by unit %s: %w",
                            &[&rs.model, &model.unit, &e],
                        ));
                        continue;
                    }
                }
            }
            if repo.is_none() {
                let Some(db) = &o.db else {
                    errs.push(tf(
                        "resource %s: action %s has no code and no database is open",
                        &[&rs.name, a],
                    ));
                    continue;
                };
                match Repo::new(&c.models, &rs.model, db.clone(), &o.cursor_key) {
                    Ok(r) => repo = Some(Arc::new(r)),
                    Err(e) => {
                        errs.push(tf("resource %s: %w", &[&rs.name, &e]));
                        continue;
                    }
                }
            }
            let r = repo.clone().expect("set above");
            let serial = model.key == "serial";
            k.handle(
                &id,
                default_action(r, a, serial, vein.clone(), params.clone()),
            );
        }
    }
    let remote = c.models.0.values().any(|m| !m.unit.is_empty());
    if errs.is_empty() && remote {
        match unit_token.map_or_else(crate::unit::token_from_env, Ok) {
            Ok(token) => errs.extend(crate::unit::check_units(
                k.root(),
                &c.models,
                "",
                token,
                std::time::Duration::from_secs(10),
            )),
            Err(e) => errs.push(e),
        }
    }
    for n in controllers.keys() {
        errs.push(tf(
            "controller %s: no such resource in contract/routes.toml",
            &[n],
        ));
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("\n"))
    }
}

fn ident(call: &Call, serial: bool) -> Result<Value, Fail> {
    let v = call.params.get("id").cloned().unwrap_or_default();
    if !serial {
        return Ok(Value::Str(v));
    }
    v.parse::<i64>()
        .map(Value::Int)
        .map_err(|_| Fail::new("resource.not_found", ""))
}

fn object(v: Option<&Value>) -> BTreeMap<String, Value> {
    match v {
        Some(Value::Object(m)) => m.clone(),
        _ => BTreeMap::new(),
    }
}

fn row(r: crate::repo::Row) -> Value {
    Value::Object(r)
}

fn default_action(
    r: Arc<dyn Store>,
    action: &str,
    serial: bool,
    vein: Vein,
    params: Vec<String>,
) -> impl Fn(&mut Call) -> Result<Value, Fail> + Send + Sync + 'static {
    let action = action.to_string();
    move |call: &mut Call| match action.as_str() {
        "index" => {
            let mut q = object(Some(&call.query));
            let cursor = q
                .remove("cursor")
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            let order = q
                .remove("order")
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            let desc = q.remove("desc") == Some(Value::Bool(true));
            let limit = q
                .remove("limit")
                .and_then(|v| v.as_int())
                .unwrap_or(DEFAULT_LIMIT);
            let (rows, next) = if vein.with.is_empty() && vein.seams.is_empty() {
                r.list(&q, &order, desc, &cursor, limit)?
            } else {
                let mut v = vein.clone();
                for p in &params {
                    if let Some(a) = q.remove(p) {
                        v.args.insert(p.clone(), a);
                    }
                }
                let lq = ListQuery {
                    filter: &q,
                    order: &order,
                    desc,
                    cursor: &cursor,
                    limit,
                };
                r.list_vein(&lq, &v)?
            };
            call.paginate(&next, limit);
            Ok(Value::object([(
                "items",
                Value::Array(rows.into_iter().map(row).collect()),
            )]))
        }
        "show" if !vein.with.is_empty() => r.find_with(&ident(call, serial)?, &vein.with).map(row),
        "show" => r.find(&ident(call, serial)?).map(row),
        "create" => r
            .create(&object(call.input.as_ref()), &BTreeMap::new())
            .map(row),
        "update" => r
            .update(&ident(call, serial)?, &object(call.input.as_ref()))
            .map(row),
        _ => r.delete(&ident(call, serial)?).map(row),
    }
}
