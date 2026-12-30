//! The JSON Schema of each type of this crate that is read or written as JSON on the wire, for the
//! API's description (#562); the API server has query and body types of its own. Built only with the
//! feature `schema`, which no release build has.
//!
//! A schema is derived from the `serde` attributes that read and write the type. What a derive
//! cannot know is here: the types read by code of our own, times and addresses, and the enums that
//! take a value they do not know. The tests hold each schema to what its type's reader takes.

use std::borrow::Cow;
use std::marker::PhantomData;

use schemars::generate::SchemaSettings;
use schemars::transform::RecursiveTransform;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde_json::{Map, Value, json};

use crate::iam::{PLATFORM_ROLE_PREFIX, RoleName};
use crate::meta::ObjectMeta;
use crate::name::MAX_NAME_LEN;
use crate::network::{Cidr, IpRange};
use crate::node::{Role, UNKNOWN_PARTS, UnknownParts};
use crate::external::AccountReference;
use crate::view::{View, ViewMeta};
use crate::{Name, Object};

#[cfg(test)]
mod tests;

/// Writes the schemas, each named type once under `components.schemas` as OpenAPI has them, with
/// the keywords `validate.rs` knows and no others. A field that a reader takes as absent is not
/// required.
pub fn generator() -> SchemaGenerator {
    let settings = SchemaSettings::draft2020_12().with(|s| {
        s.meta_schema = None;
        s.definitions_path = "/components/schemas".into();
    });
    let settings = settings.with_transform(RecursiveTransform(keep_known));
    settings.into_generator()
}

/// Takes out what the description does not say, and says what the derive leaves out.
fn keep_known(schema: &mut Schema) {
    // A default is the server's to choose, and may change. A set is read with a value twice.
    for keyword in ["title", "default", "uniqueItems"] {
        schema.remove(keyword);
    }
    // The keys of a map: any text, as far as the description says.
    if let Some(Value::Object(keys)) = schema.remove("patternProperties")
        && let Some((_, value)) = keys.into_iter().next()
    {
        schema.insert("additionalProperties".into(), value);
    }
    let (least, most) = match schema.get("format").and_then(Value::as_str) {
        Some("uint32") => (json!(0), json!(u32::MAX)),
        Some("uint64") => (json!(0), json!(u64::MAX)),
        Some("int32") => (json!(i32::MIN), json!(i32::MAX)),
        Some("int64") => (json!(i64::MIN), json!(i64::MAX)),
        _ => return,
    };
    for (keyword, bound) in [("minimum", least), ("maximum", most)] {
        if schema.get(keyword).is_none() {
            schema.insert(keyword.into(), bound);
        }
    }
}

/// For an enum with `#[serde(other)]`: any text, the values known today in words. A client that
/// took them for all there are would fail on a later release's.
pub fn open(schema: &mut Schema) {
    let list = |v: Option<&Value>| v.and_then(Value::as_array).cloned().unwrap_or_default();
    // A variant with a doc comment is a `const` of its own, the others are one `enum`.
    let mut known = list(schema.get("enum"));
    for variant in list(schema.get("oneOf")) {
        known.extend(variant.get("const").cloned());
        known.extend(list(variant.get("enum")));
    }
    let known: Vec<&str> = known.iter().filter_map(Value::as_str).collect();
    let about = schema.get("description").and_then(Value::as_str);
    let about = format!(
        "{}\n\nKnown values: `{}`. A later release may add others.",
        about.unwrap_or_default(),
        known.join("`, `")
    );
    *schema = json_schema!({"type": "string", "description": about.trim_start()});
}

/// The schema of a type written as a text: its name is the type's.
macro_rules! text {
    ($($t:ident: $($keyword:literal = $says:expr),+;)+) => {
        $(
            impl JsonSchema for $t {
                fn schema_name() -> Cow<'static, str> {
                    stringify!($t).into()
                }

                fn json_schema(_: &mut SchemaGenerator) -> Schema {
                    json_schema!({"type": "string", $($keyword: $says),+})
                }
            }
        )+
    };
}

/// A time as RFC 3339 has it.
#[derive(Debug)]
pub struct Time;

/// An IP address and a port.
#[derive(Debug)]
pub struct SocketAddress;

/// The two texts of an entry of an allocation's devices.
#[derive(Debug)]
pub struct NameAndId;

impl JsonSchema for NameAndId {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "NameAndId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "array",
            "items": {"type": "string"},
            "maxItems": 2,
            "description": "Always two: the request's name, then the device's id.",
        })
    }
}

/// A `T` or `null`, never left out. An `Option` is not required.
#[derive(Debug)]
pub struct OrNull<T>(PhantomData<T>);

impl<T: JsonSchema> JsonSchema for OrNull<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        format!("{}OrNull", T::schema_name()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        generator.subschema_for::<Option<T>>()
    }
}

/// What a [`Name`] is.
fn name() -> String {
    format!("[a-z]([a-z0-9-]{{0,{}}}[a-z0-9])?", MAX_NAME_LEN - 2)
}

/// A part of an IPv4 address.
const OCTET: &str = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

text! {
    Time:
        "format" = "date-time",
        "description" = "A time as RFC 3339 has it.";
    SocketAddress:
        "format" = "ip-port",
        "description" = "An IP address and a port: `192.0.2.1:7443` or `[2001:db8::1]:7443`.";
    Name:
        "pattern" = format!("^{}$", name()),
        "description" = "Lowercase letters, digits and `-`: the first a letter, the last not `-`.";
    RoleName:
        "pattern" = format!("^({}\\.)?{}$", PLATFORM_ROLE_PREFIX.trim_end_matches('.'), name()),
        "description" = "A role's name; a role of the platform's has `platform.` before it.";
    AccountReference:
        "pattern" = format!("^[0-9a-f]{{{}}}$", AccountReference::LEN),
        "description" = "What the platform made for one service account in one other organization. It is no secret.";
    Cidr:
        "pattern" = format!("^({OCTET}\\.){{3}}{OCTET}/(3[0-2]|[12]?[0-9])$"),
        "description" = "An IPv4 network, `a.b.c.d/n`; the bits after the first `n` are zero.";
    IpRange:
        "format" = "ip-range",
        "description" = "A range of addresses, IPv4 or IPv6, as `203.0.113.0/24`: the number is 1 or more, and the bits after that many are zero.";
}

/// A map from a role to a `V`: no key but a role's name.
#[derive(Debug)]
pub struct ByRole<V>(PhantomData<V>);

impl<V: JsonSchema> JsonSchema for ByRole<V> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        format!("{}ByRole", V::schema_name()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let value = generator.subschema_for::<V>().to_value();
        let roles = Role::ALL.iter().map(|r| (r.name().into(), value.clone()));
        let roles: Map<String, Value> = roles.collect();
        json_schema!({"type": "object", "properties": roles, "additionalProperties": false})
    }
}

impl JsonSchema for UnknownParts {
    fn schema_name() -> Cow<'static, str> {
        "UnknownParts".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type": "object", "properties": {UNKNOWN_PARTS: {
            "description": "`true` when the node reported a part that the server does not know; \
                absent otherwise.",
        }}})
    }
}

/// `{metadata, spec, status}`.
fn resource<M: JsonSchema, S: JsonSchema, St: JsonSchema>(
    generator: &mut SchemaGenerator,
    required: &[&str],
) -> Schema {
    json_schema!({
        "type": "object",
        "properties": {
            "metadata": generator.subschema_for::<M>(),
            "spec": generator.subschema_for::<S>(),
            "status": generator.subschema_for::<St>(),
        },
        "required": required,
    })
}

/// What an `InstanceSpec` is of: an `Instance`.
fn kind<S: JsonSchema>() -> String {
    let spec = S::schema_name();
    spec.strip_suffix("Spec").unwrap_or(&spec).to_owned()
}

impl<S: JsonSchema, St: JsonSchema> JsonSchema for Object<S, St> {
    fn schema_name() -> Cow<'static, str> {
        kind::<S>().into()
    }

    fn schema_id() -> Cow<'static, str> {
        format!("Object of {}, {}", S::schema_id(), St::schema_id()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        resource::<ObjectMeta, S, St>(generator, &["metadata", "spec"])
    }
}

impl<S: JsonSchema, St: JsonSchema> JsonSchema for View<S, St> {
    fn schema_name() -> Cow<'static, str> {
        format!("{}View", kind::<S>()).into()
    }

    fn schema_id() -> Cow<'static, str> {
        format!("View<{}, {}>", S::schema_id(), St::schema_id()).into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        resource::<ViewMeta, S, St>(generator, &["metadata", "spec", "status"])
    }
}
