//! The API's description: an OpenAPI 3.1 document for each side ([`Side`]), made from the route
//! table, the types its handlers take and answer, and the texts of `torngat_api` (#562). For tests
//! and for `cargo run -p torngat-apiserver --features describe --example describe`, which writes
//! `api/openapi/`; never in a release build.
//!
//! No sentence of this crate goes into a document, only names (paths, parameters, fields,
//! permissions): the files are Apache-2.0, as all of `api/`.
//!
//! What is sent is described as strictly as the server reads it. What is answered is described
//! open: a later release may add a field, a value or a kind, and a client must take it. A type that
//! is not the same in both has two schemas, the one that is sent named `…Input`.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::marker::PhantomData;

use axum::http::StatusCode;
use schemars::generate::Contract;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::{Map, Value, json};
use torngat_api::describe as texts;
use torngat_api::error::ErrorBody;
use torngat_api::iam::RoleName;
use torngat_api::read::ReadParams;
use torngat_api::{Etag, Name, Operation};
use torngat_iam::{Class, Permission};

use self::ids::SHARED;
use crate::ApiError;
use crate::access_requests::{APPROVE, CANCEL, DENY, REVOKE};
use crate::auth::browser::{REFRESH, REGISTER};
use crate::auth::emergency::program::REDEEM;
use crate::merge::{Flat, Input, Only, Tagged, Update};
use crate::routes::{
    ACCESS_REQUEST, ACCESS_REQUESTS, Access, Call, Credential, ELIGIBILITIES, ELIGIBILITY,
    ScopeFrom, Side, Table, Verb,
};
use crate::shape::{BYTES, Form, MERGE_PATCH};

mod ids;
#[cfg(all(test, feature = "test-util"))]
mod tests;

/// Writes the schema of a type.
pub type Write = fn(&mut SchemaGenerator) -> Schema;

/// The schemas of a call's types ([`crate::shape::Shape`] has their names); `None` where it has no
/// such type, or one that is not JSON.
#[derive(Debug, Clone, Copy, Default)]
pub struct Schemas {
    pub query: Option<Write>,
    pub body: Option<Write>,
    pub answer: Option<Write>,
    /// The status of the answer.
    pub status: &'static str,
}

/// A generator of the schemas of what is sent, or of what is answered, that names them at `path`.
fn writes(contract: Contract, path: &str) -> SchemaGenerator {
    let settings = torngat_api::schema::generator().settings().clone();
    let path = path.trim_matches(['#', '/']);
    let settings = settings.with(|s| {
        s.contract = contract;
        s.definitions_path = format!("/{path}").into();
    });
    settings.into_generator()
}

/// Of what [`crate::merge`] reads as a `T`, the schema is that of `T`: that it refuses a field that is
/// not known is said of all that is sent ([`closed`]).
macro_rules! as_its_type {
    ($($reader:ident)+) => { $(
        impl<T: JsonSchema> JsonSchema for $reader<T> {
            fn inline_schema() -> bool {
                T::inline_schema()
            }

            fn schema_name() -> Cow<'static, str> {
                T::schema_name()
            }

            fn schema_id() -> Cow<'static, str> {
                T::schema_id()
            }

            fn json_schema(g: &mut SchemaGenerator) -> Schema {
                T::json_schema(g)
            }
        }
    )+ };
}

as_its_type!(Only Tagged);

/// What only the server sets is refused in a create, so it is not told.
impl<S: JsonSchema> JsonSchema for Input<S> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "Input".into()
    }

    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "object",
            "properties": {
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                "spec": g.subschema_for::<S>(),
            },
            "required": ["spec"],
        })
    }
}

/// What may be changed, and the rest of the object as it is answered: that is compared, so a client
/// may send it as it read it.
impl<U: JsonSchema, V: JsonSchema> JsonSchema for Flat<U, V> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "Flat".into()
    }

    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        let mut change = U::json_schema(g).to_value();
        // The types that the object names are in the document already: the change answers it.
        let mut read = V::json_schema(&mut writes(Contract::Serialize, SCHEMAS)).to_value();
        open(&mut read);
        let own = change.get_mut("properties").and_then(Value::as_object_mut);
        let read = read.get_mut("properties").and_then(Value::as_object_mut);
        for (own, read) in own.into_iter().zip(read) {
            for (name, mut field) in std::mem::take(read) {
                if !own.contains_key(&name) {
                    field["readOnly"] = true.into();
                    own.insert(name, field);
                }
            }
        }
        change.try_into().unwrap_or_default()
    }
}

/// Makes the schema of what is sent, every object in it too, refuse a field that is not known: each
/// reader does, those of [`crate::merge`] at every depth and any other type by itself
/// (`every_body_is_described_closed`).
fn closed(schema: &mut Value) {
    // What may be sent as it was read is compared, not read.
    if schema["readOnly"] == true {
        return;
    }
    if schema["properties"].is_object() && schema["additionalProperties"].is_null() {
        schema["additionalProperties"] = false.into();
    }
    within(schema).for_each(closed);
}

/// As [`crate::merge`] reads it. What only the server sets may be sent as it was read.
impl<S: JsonSchema> JsonSchema for Update<S> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "Update".into()
    }

    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        let as_read = json!({
            "type": "object",
            "readOnly": true,
            "description": texts::AS_READ,
        });
        json_schema!({
            "type": "object",
            "properties": {
                "metadata": as_read,
                "status": as_read,
                "etag": g.subschema_for::<Option<Etag>>(),
                "labels": {
                    "type": ["object", "null"],
                    "additionalProperties": {"type": ["string", "null"]},
                    "description": texts::LABELS,
                },
                "spec": g.subschema_for::<Patch<S>>(),
            },
        })
    }
}

/// What a change may have of a spec.
#[derive(Debug)]
pub struct Patch<S>(PhantomData<S>);

impl<S: JsonSchema> JsonSchema for Patch<S> {
    fn schema_name() -> Cow<'static, str> {
        format!("{}Patch", S::schema_name()).into()
    }

    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        let mut patch = S::json_schema(g).to_value();
        changed(&mut patch, g.definitions(), true);
        patch.try_into().unwrap_or_default()
    }
}

/// Makes `schema` that of a change of it: no field is needed in an object that is `merged`, and
/// one that is not known is refused at every depth. A list is replaced whole, so what is in it is
/// not merged. The objects of `named` are written out, as they are not themselves in a change.
fn changed(schema: &mut Value, named: &Map<String, Value>, merged: bool) {
    let object = |s: &Value| s["type"] == "object";
    let of = schema["$ref"].as_str().and_then(|to| to.rsplit('/').next());
    if let Some(of) = of.and_then(|of| named.get(of))
        && (object(of) || list(of, "oneOf").iter().any(object))
    {
        let about = schema.get("description").cloned();
        *schema = of.clone();
        if let Some(about) = about {
            schema["description"] = about;
        }
    }
    let kinds = list(schema, "oneOf");
    // A choice without its fields is any of them.
    if merged && kinds.iter().any(object) {
        without(schema, "oneOf");
        schema["anyOf"] = kinds.into();
    }
    if merged {
        without(schema, "required");
    }
    if schema["properties"].is_object() {
        schema["additionalProperties"] = false.into();
    }
    let in_a_list = schema.get_mut("items").map(Value::take);
    within(schema).for_each(|s| changed(s, named, merged));
    if let Some(mut item) = in_a_list {
        changed(&mut item, named, false);
        schema["items"] = item;
    }
}

/// Always: two shapes are told apart by the names of their types.
impl PartialEq for Schemas {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Schemas {}

/// Where a document has its schemas, and where those of what is sent are until they are named.
const SCHEMAS: &str = "#/components/schemas/";
const SENT: &str = "#/components/sent/";

/// The files, by their path in the repository.
pub fn files() -> Result<[(&'static str, String); 2], String> {
    let table = crate::routes::table();
    let file = |side| -> Result<String, String> {
        let document = sorted(document(&table, side)?);
        let text = serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?;
        Ok(text + "\n")
    };
    Ok([
        ("api/openapi/customer.json", file(Side::Tenant)?),
        ("api/openapi/operator.json", file(Side::Platform)?),
    ])
}

/// The same with every object's fields in order, whatever `serde_json` keeps.
fn sorted(v: Value) -> Value {
    match v {
        Value::Object(fields) => {
            let mut fields: Vec<_> = fields.into_iter().collect();
            fields.sort_by(|(a, _), (b, _)| a.cmp(b));
            let fields = fields.into_iter().map(|(k, v)| (k, sorted(v)));
            Value::Object(fields.collect())
        }
        Value::Array(items) => items.into_iter().map(sorted).collect(),
        other => other,
    }
}

/// The document of one side: its calls, and only the types they reach.
pub fn document(table: &Table, side: Side) -> Result<Value, String> {
    let mut writer = Writer::new();
    let mut paths = Map::new();
    for call in table.calls() {
        if !crate::routes::sides_of(call.path).contains(&side) {
            continue;
        }
        let path = format!("{}{}", call.path, call.suffix);
        let operation = operation(table, call, &mut writer).map_err(|e| format!("{path}: {e}"))?;
        let on = paths.entry(path).or_insert_with(|| json!({}));
        on[call.verb.method().as_str().to_lowercase()] = operation;
    }
    let refusals: Result<Map<String, Value>, String> = refusals()
        .into_iter()
        .map(|code| Ok((refusal(code), refused(code, &mut writer)?)))
        .collect();
    let mut document = json!({
        "openapi": "3.1.0",
        "info": {
            "title": match side {
                Side::Tenant => texts::CUSTOMER,
                Side::Platform => texts::OPERATOR,
            },
            "version": texts::VERSION,
            "license": {"name": "Apache License 2.0", "identifier": "Apache-2.0"},
        },
        "paths": paths,
        "components": {
            "responses": refusals?,
            "securitySchemes": {
                "adminKey": {"type": "mutualTLS", "description": match side {
                    Side::Tenant => texts::ACCOUNT_KEY,
                    Side::Platform => texts::ADMIN_KEY,
                }},
                "providerToken": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": texts::PROVIDER_TOKEN,
                },
                "session": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": texts::SESSION,
                },
            },
        },
    });
    writer.finish(&mut document)?;
    for_public(&mut document);
    Ok(document)
}

/// Collects the schemas that a document names: of what is sent, and of what is answered.
struct Writer {
    sent: SchemaGenerator,
    answered: SchemaGenerator,
}

impl Writer {
    fn new() -> Self {
        Self {
            sent: writes(Contract::Deserialize, SENT),
            answered: writes(Contract::Serialize, SCHEMAS),
        }
    }

    /// Puts every schema that was named into the document, and says where each is.
    fn finish(mut self, document: &mut Value) -> Result<(), String> {
        let mut all = self.answered.take_definitions(true);
        all.values_mut().for_each(open);
        let mut sent = self.sent.take_definitions(true);
        sent.values_mut().for_each(closed);
        let own = differ(&sent, &all);
        let name = |name: &str| {
            let suffix = if own.contains(name) { "Input" } else { "" };
            format!("{}{suffix}", short(name))
        };
        let place = |to: &mut String| {
            if let Some(of) = to.strip_prefix(SENT) {
                *to = format!("{SCHEMAS}{}", name(of));
            } else if let Some(of) = to.strip_prefix(SCHEMAS) {
                *to = format!("{SCHEMAS}{}", short(of));
            }
        };
        let mut all = renamed(all, short)?;
        let mut sent = renamed(sent, name)?;
        all.values_mut().for_each(|v| references(v, &place));
        sent.values_mut().for_each(|v| references(v, &place));
        references(document, &place);
        for (name, schema) in sent {
            // The same in both is one type.
            if all.get(&name).is_some_and(|answered| *answered != schema) {
                return Err(one_name(&name));
            }
            all.insert(name, schema);
        }
        document["components"]["schemas"] = all.into();
        Ok(())
    }
}

/// The name of a schema: a `Placed<InstancePhase>` is a `PlacedInstance`, as its alias is named.
fn short(name: &str) -> String {
    match name.strip_prefix("Placed") {
        Some(of) => format!("Placed{}", of.replacen("Phase", "", 1)),
        None => name.to_owned(),
    }
}

/// `schemas` with the names that `to` gives them.
fn renamed(
    schemas: Map<String, Value>,
    to: impl Fn(&str) -> String,
) -> Result<Map<String, Value>, String> {
    let mut all = Map::new();
    for (name, schema) in schemas {
        let name = to(&name);
        if all.insert(name.clone(), schema).is_some() {
            return Err(one_name(&name));
        }
    }
    Ok(all)
}

fn one_name(name: &str) -> String {
    format!("two types would be named {name}")
}

/// Calls `f` on the target of each `$ref` in `v`.
fn references(v: &mut Value, f: &impl Fn(&mut String)) {
    match v {
        Value::Object(fields) => {
            if let Some(Value::String(to)) = fields.get_mut("$ref") {
                f(to);
            }
            fields.values_mut().for_each(|v| references(v, f));
        }
        Value::Array(items) => items.iter_mut().for_each(|v| references(v, f)),
        _ => {}
    }
}

/// The names under which `sent` and `answered` have different schemas, or schemas that name such
/// a one.
fn differ(sent: &Map<String, Value>, answered: &Map<String, Value>) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    loop {
        let before = found.len();
        for (name, schema) in sent.iter().filter(|(name, _)| answered.contains_key(*name)) {
            let mut schema = schema.clone();
            references(&mut schema, &|to| {
                if let Some(of) = to.strip_prefix(SENT)
                    && !found.contains(of)
                {
                    *to = format!("{SCHEMAS}{of}");
                }
            });
            if schema != answered[name] {
                found.insert(name.clone());
            }
        }
        if found.len() == before {
            return found;
        }
    }
}

/// The alternatives under `keyword`; none where it has none.
fn list(schema: &Value, keyword: &str) -> Vec<Value> {
    schema[keyword].as_array().cloned().unwrap_or_default()
}

/// Every schema directly in `schema`: of a field, an item, an alternative.
fn within(schema: &mut Value) -> impl Iterator<Item = &mut Value> {
    let fields = schema.as_object_mut().into_iter().flatten();
    fields.flat_map(|(keyword, v)| -> Vec<&mut Value> {
        match (keyword.as_str(), v) {
            ("properties", Value::Object(fields)) => fields.values_mut().collect(),
            ("oneOf" | "anyOf" | "allOf", Value::Array(any)) => any.iter_mut().collect(),
            ("items" | "additionalProperties", v @ Value::Object(_)) => vec![v],
            _ => Vec::new(),
        }
    })
}

/// Makes the schema of an answer take what a later release may add: a field, a value of an enum, a
/// kind of an object.
fn open(schema: &mut Value) {
    if schema["additionalProperties"] == false {
        without(schema, "additionalProperties");
    }
    let one_of = list(schema, "oneOf");
    let values = |s: &Value| s["enum"].is_array() || s["const"].is_string();
    if schema["enum"].is_array() || (!one_of.is_empty() && one_of.iter().all(values)) {
        if let Ok(schema) = schema.try_into() {
            torngat_api::schema::open(schema);
        }
        return;
    }
    // `anyOf` is also what may be `null`, or is a text or a number: no kinds of an object.
    let mut kinds = [one_of, list(schema, "anyOf")].concat();
    if kinds.iter().any(|k| k["type"] == "object") {
        kinds.push(json!({"type": "object"}));
        without(schema, "oneOf");
        schema["anyOf"] = kinds.into();
    }
    within(schema).for_each(open);
}

fn without(schema: &mut Value, keyword: &str) {
    if let Some(fields) = schema.as_object_mut() {
        fields.remove(keyword);
    }
}

/// The name of an answer that every operation may give.
fn refusal(code: StatusCode) -> String {
    format!("Error{}", code.as_u16())
}

/// The statuses that every operation may answer and that are not its own: those of an [`ApiError`],
/// and those the server gives before or beside one.
fn refusals() -> BTreeSet<StatusCode> {
    let errors = ApiError::kinds().iter().map(|k| k.code);
    let others = texts::ANSWERS.iter().map(|(code, _)| *code);
    errors
        .chain(others.filter_map(|c| StatusCode::from_u16(c).ok()))
        .collect()
}

/// What such an answer has.
fn refused(code: StatusCode, writer: &mut Writer) -> Result<Value, String> {
    let text = texts::ANSWERS.iter().find(|(c, _)| *c == code.as_u16());
    let (_, text) = text.ok_or_else(|| format!("{code} has no text in torngat_api::describe"))?;
    let mut answer = json!({"description": text});
    let mut kinds = ApiError::kinds().iter().filter(|k| k.code == code);
    if kinds.clone().next().is_some() {
        let body = writer.answered.subschema_for::<ErrorBody>();
        answer["content"] = json!({"application/json": {"schema": body}});
    }
    if kinds.any(|k| k.retry_after) {
        let seconds = json!({"type": "integer", "minimum": 0});
        answer["headers"] = json!({
            "Retry-After": {"description": texts::RETRY_AFTER, "schema": seconds},
        });
    }
    if code == StatusCode::TEMPORARY_REDIRECT {
        answer["headers"] = json!({
            "Location": {"description": texts::LOCATION, "schema": {"type": "string"}},
        });
    }
    Ok(answer)
}

/// The permission that a call asks, if it asks one.
fn permission(call: &Call) -> Option<Permission> {
    match call.access {
        Access::Needs(needs) => Some(needs.permission),
        Access::AnyCaller
        | Access::SignedIn { .. }
        | Access::Named(_)
        | Access::Exchange
        | Access::Session
        | Access::Stranger => None,
    }
}

/// The operation's id: its permission's name, unless other calls ask for the same one.
fn id(table: &Table, call: &Call) -> Result<&'static str, String> {
    let asked = permission(call);
    let same = table.calls().iter().filter(|c| permission(c) == asked);
    if let Some(p) = asked
        && same.count() == 1
    {
        return Ok(p.name());
    }
    let name = format!("{} {}{}", call.verb.method(), call.path, call.suffix);
    let shared = SHARED.iter().find(|(call, _)| *call == name);
    let (_, id) = shared.ok_or("shares its permission, and has no name in `SHARED`")?;
    Ok(id)
}

fn scope(of: ScopeFrom) -> &'static str {
    match of {
        ScopeFrom::Platform => "platform",
        ScopeFrom::Organization => "organization",
        ScopeFrom::Folder => "folder",
        ScopeFrom::Project => "project",
    }
}

fn operation(table: &Table, call: &Call, writer: &mut Writer) -> Result<Value, String> {
    let mut responses = Map::new();
    for code in refusals() {
        let to = format!("#/components/responses/{}", refusal(code));
        responses.insert(code.as_str().into(), json!({"$ref": to}));
    }
    let (code, answer) = answer(call, writer);
    responses.insert(code.into(), answer);

    let mut operation = json!({
        "operationId": id(table, call)?,
        "parameters": parameters(call, &mut writer.sent)?,
        "responses": responses,
        "security": security(call),
    });
    if let Some(body) = body(call, &mut writer.sent) {
        operation["requestBody"] = body;
    }
    match call.access {
        Access::AnyCaller => operation["x-torngat-access"] = "any-caller".into(),
        Access::SignedIn { scope: on } => {
            operation["x-torngat-access"] = "signed-in".into();
            operation["description"] = match on {
                Some(on) => {
                    operation["x-torngat-scope"] = scope(on).into();
                    match call.path {
                        ELIGIBILITIES | ELIGIBILITY => texts::ELIGIBILITIES,
                        ACCESS_REQUESTS | ACCESS_REQUEST => texts::ACCESS_REQUESTS,
                        _ => texts::BELONGS,
                    }
                }
                None => texts::SIGNED_IN,
            }
            .into();
        }
        Access::Named(by) => {
            operation["x-torngat-access"] = "named".into();
            operation["x-torngat-scope"] = scope(by.scope).into();
            operation["description"] = match call.suffix {
                APPROVE => texts::APPROVE_ACCESS_REQUEST,
                DENY => texts::DENY_ACCESS_REQUEST,
                CANCEL => texts::CANCEL_ACCESS_REQUEST,
                REVOKE => texts::REVOKE_ACCESS_REQUEST,
                _ => texts::ASK_FOR_ACCESS,
            }
            .into();
        }
        Access::Exchange | Access::Session | Access::Stranger => {
            let (access, text) = match call.access {
                Access::Exchange => ("provider-token", texts::EXCHANGE),
                Access::Stranger if call.path == REDEEM => ("nobody-known", texts::REDEEM),
                Access::Stranger if is_a_browser_s(call) => ("own-session", texts::BROWSER),
                Access::Stranger => ("nobody-known", texts::STRANGER),
                _ if call.verb == Verb::Post => ("own-session", texts::VISIT),
                _ => ("own-session", texts::OWN_SESSION),
            };
            operation["x-torngat-access"] = access.into();
            operation["x-torngat-scope"] = scope(ScopeFrom::Organization).into();
            operation["description"] = text.into();
        }
        Access::Needs(needs) => {
            operation["x-torngat-permission"] = needs.permission.name().into();
            operation["x-torngat-scope"] = scope(needs.scope).into();
        }
    }
    let no_role_holds = permission(call).is_some_and(|p| p.class() == Class::KeyOnly);
    if call.key_alone || no_role_holds {
        operation["x-torngat-access"] = "admin-key".into();
        operation["description"] = texts::KEY_ALONE.into();
    }
    if call.shape.answer.starts_with("torngat_api::view::List<") {
        operation["x-torngat-paged"] = true.into();
    }
    if call.verb != Verb::Get && call.shape.answer == std::any::type_name::<Operation>() {
        operation["x-torngat-long-running"] = true.into();
    }
    Ok(operation)
}

/// Whether a browser asks it by itself, for a session that it binds.
fn is_a_browser_s(call: &Call) -> bool {
    [REGISTER, REFRESH].contains(&call.path)
}

/// What a caller proves who they are with: one of these.
fn security(call: &Call) -> Value {
    match (call.access, call.access.credential()) {
        // With a code, of nobody known yet ([`crate::auth::exchange::code`]).
        (Access::Exchange, _) => json!([{"providerToken": []}, {}]),
        // The visit: a service account asks with its key.
        (Access::Session, _) if call.verb == Verb::Post => {
            json!([{"adminKey": []}, {"session": []}])
        }
        (Access::Session, _) => json!([{"session": []}]),
        (Access::Stranger, _) if is_a_browser_s(call) => json!([{"session": []}]),
        (Access::Stranger, _) => json!([]),
        (_, Credential::TenantOrAdministrator) => json!([{"adminKey": []}, {"session": []}]),
        (_, Credential::Administrator) => json!([{"adminKey": []}]),
    }
}

/// Those of the path, of the call's query, and on a read those that every read takes.
fn parameters(call: &Call, g: &mut SchemaGenerator) -> Result<Vec<Value>, String> {
    let mut all: Vec<_> = path_parameters(call.path, g).collect();
    if let Some(query) = call.shape.schemas.query {
        all.extend(query_parameters(query, g));
    }
    if call.verb == Verb::Get {
        all.extend(query_parameters(ReadParams::json_schema, g));
    }
    for p in &mut all {
        let text = parameter_text(call.path, p);
        let text =
            text.ok_or_else(|| format!("{} has no text in torngat_api::describe", p["name"]))?;
        p["description"] = text.into();
    }
    Ok(all)
}

/// By its place in the path where that says more than its name ([`texts::PARAMETERS`]).
fn parameter_text(path: &str, p: &Value) -> Option<&'static str> {
    let name = p["name"].as_str()?;
    let text = |of: &str| {
        let mut all = texts::PARAMETERS.iter();
        all.find(|(n, _)| *n == of).map(|(_, text)| *text)
    };
    let segments: Vec<_> = path.split('/').collect();
    let own = format!("{{{name}}}");
    let mut placed = segments
        .windows(2)
        .filter(|w| p["in"] == "path" && w[1] == own);
    let placed = placed.find_map(|w| text(&w.join("/")));
    placed.or_else(|| text(name))
}

/// The `{name}` segments of a path, in order.
fn path_parameters(path: &str, g: &mut SchemaGenerator) -> impl Iterator<Item = Value> {
    let names = path.split(['{', '}']).skip(1).step_by(2);
    names.map(|name| {
        let schema = match name {
            "part" => json!({
                "type": "integer",
                "minimum": 1,
                "maximum": torngat_uploads::MAX_PARTS,
            }),
            // One that cannot be read may have any id.
            "id" | "binding" | "eligibility" | "request" => json!({"type": "string"}),
            "operation" => json!({"type": "string", "format": "uuid"}),
            "role" => g.subschema_for::<RoleName>().to_value(),
            _ => g.subschema_for::<Name>().to_value(),
        };
        json!({"name": name, "in": "path", "required": true, "schema": schema})
    })
}

/// A schema that is written where it is used: the generator finishes only those that it names.
fn here(write: Write, g: &mut SchemaGenerator) -> Value {
    let mut schema = write(g);
    for t in g.transforms_mut() {
        t.transform(&mut schema);
    }
    schema.to_value()
}

/// The fields of a query's type, each a parameter; the type itself has no name in the document.
fn query_parameters(query: Write, g: &mut SchemaGenerator) -> Vec<Value> {
    let mut schema = here(query, g);
    without_texts(&mut schema);
    let required = schema["required"].as_array().cloned().unwrap_or_default();
    let fields = schema["properties"].as_object().cloned();
    let parameter = |(name, mut schema): (String, Value)| {
        let required = required.iter().any(|r| *r == name);
        never_null(&mut schema);
        json!({"name": name, "in": "query", "required": required, "schema": schema})
    };
    fields.into_iter().flatten().map(parameter).collect()
}

/// Takes the texts out of a schema of this crate's; those of the types that it names stay.
fn without_texts(schema: &mut Value) {
    without(schema, "description");
    within(schema).for_each(without_texts);
}

/// Of a field that is left out, never `null`.
fn never_null(schema: &mut Value) {
    if let Some(Value::Array(types)) = schema.get_mut("type") {
        types.retain(|t| t != "null");
        if let [one] = types.as_slice() {
            schema["type"] = one.clone();
        }
    }
    if let Some(Value::Array(any)) = schema.get_mut("anyOf") {
        any.retain(|s| s["type"] != "null");
        if let [one] = any.as_slice() {
            *schema = one.clone();
        }
    }
}

fn body(call: &Call, g: &mut SchemaGenerator) -> Option<Value> {
    let name = call.shape.body?;
    let Some(write) = call.shape.schemas.body else {
        return Some(json!({
            "required": true,
            "content": {BYTES: {}},
            "x-torngat-max-bytes": torngat_uploads::MAX_PART_BYTES,
        }));
    };
    let mut schema = here(write, g);
    closed(&mut schema);
    let media = call.shape.media?;
    let change = media == MERGE_PATCH;
    // The texts of a change are those of `torngat_api` ([`Update`]).
    if !change && !name.starts_with("torngat_api::") {
        without_texts(&mut schema);
    }
    let mut body = json!({
        "required": !call.shape.may_be_empty,
        "content": {media: {"schema": schema}},
    });
    if change {
        body["description"] = texts::MERGE_PATCH.into();
    }
    Some(body)
}

/// The successful answer, by its status.
fn answer(call: &Call, writer: &mut Writer) -> (&'static str, Value) {
    match (call.shape.form, call.shape.schemas.answer) {
        (Form::Upgrade, _) => (
            "101",
            json!({
                "description": texts::CONSOLE,
                "x-torngat-websocket": {"messages": "binary"},
            }),
        ),
        (Form::Json, Some(write)) => {
            let content = json!({"application/json": {"schema": write(&mut writer.answered)}});
            (
                call.shape.schemas.status,
                json!({"description": texts::DONE, "content": content}),
            )
        }
        (Form::Json | Form::Bytes, _) => {
            let mut answer = json!({"description": texts::DATA, "content": {BYTES: {}}});
            if permission(call) == Some(Permission::PlatformBackupDownload) {
                let header = json!({"description": texts::DIGEST, "schema": {"type": "string"}});
                answer["headers"] = json!({"Repr-Digest": header});
            }
            ("200", answer)
        }
    }
}

/// Makes every text one for the people who use the API.
fn for_public(v: &mut Value) {
    match v {
        Value::Object(fields) => {
            if let Some(Value::String(text)) = fields.get_mut("description") {
                *text = texts::public(text);
            }
            fields.values_mut().for_each(for_public);
        }
        Value::Array(items) => items.iter_mut().for_each(for_public),
        _ => {}
    }
}
