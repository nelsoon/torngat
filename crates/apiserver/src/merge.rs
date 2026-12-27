//! The bodies that clients write: of a `PATCH` ([`Update`]) and of a create ([`Input`], [`Only`],
//! [`Tagged`]).
//!
//! In both, a field that the type does not have is refused at every depth, by the decoding itself
//! ([`Known`]): there is no list of fields to keep in step. A type that looks for its fields itself
//! (tagged, untagged, with a flattened part) would hide an unknown one: a body with such a part is
//! refused, but for a flattened part of texts alone, which only the test of every kind finds. A
//! name sent twice in one object is refused, and so is, at a create, what only the server sets.
//!
//! A `PATCH` is a JSON merge patch (RFC 7396) of an object's `labels` and `spec`, with the `etag` it
//! is conditioned on.
//!
//! What is sent changes, the rest stays. An object is merged field by field, a list replaced whole.
//! `null` clears a field that can be without a value, and is refused on any other. What only the
//! server sets may be sent as it was read, and is refused when it is not what the object has.
//!
//! [`crate::crud::update_object`] applies it, for every kind, to the object as read for that write.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::marker::PhantomData;

use serde::de::value::{MapAccessDeserializer, MapDeserializer, SeqDeserializer};
use serde::de::{
    DeserializeOwned, Error as _, IgnoredAny, IntoDeserializer, MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use torngat_api::Etag;

use crate::ApiError;
use crate::auth::Authorized;
use crate::handlers::UNREADABLE_BODY;
use crate::query::fields;

/// What only the server sets, by the names it has in an object as read.
const SERVER_SET: [&str; 4] = ["metadata", "status", "etag", "uid"];

/// Said of a create with `name`, one of [`SERVER_SET`], in its body, `null` too. There is no object
/// yet that it could be compared with. Not ignored: whoever sends an object as read to make another
/// would lose its labels, which are in `metadata`, and not know.
fn set_by_the_platform(name: &str) -> String {
    format!(
        "{name} is set by the platform: remove it from what you send (an object's labels go in \
         labels, at the top level)"
    )
}

/// The [`set_by_the_platform`] that the parser's error `text` holds. The answer is made here again,
/// so that nothing else of the text is in it.
pub(crate) fn server_set_in(text: &str) -> Option<String> {
    let mut said = SERVER_SET.iter().map(|name| set_by_the_platform(name));
    said.find(|said| text.contains(said.as_str()))
}

/// The body of a create as sent: no name twice in an object, and nothing that only the server sets.
fn sent<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let Distinct(value) = Distinct::deserialize(d)?;
    match SERVER_SET.iter().find(|name| value.get(name).is_some()) {
        Some(name) => Err(D::Error::custom(set_by_the_platform(name))),
        None => Ok(value),
    }
}

/// The body of a create, read as a `T`.
#[derive(Debug)]
pub struct Only<T>(pub(crate) T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Only<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let read = known(sent(d)?).map(Self);
        read.ok_or_else(|| D::Error::custom("not the body of this create"))
    }
}

/// [`Only`] for a `T` with a tagged part, which [`Known`] refuses: each part of `T` must refuse an
/// unknown field itself (`deny_unknown_fields`). It takes a list for a structure, as serde does.
#[derive(Debug)]
pub struct Tagged<T>(pub(crate) T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Tagged<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(sent(d)?).map(Self).map_err(D::Error::custom)
    }
}

/// What a client sends to make an object whose spec is `S`: this and nothing else.
#[derive(Debug, Clone, Deserialize)]
#[serde(from = "Only<New<S>>", bound = "S: DeserializeOwned")]
pub struct Input<S> {
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) spec: S,
}

impl<S> Input<S> {
    /// Of an object that a request about something else makes too.
    pub(crate) fn of(spec: S) -> Self {
        let labels = BTreeMap::new();
        Self { labels, spec }
    }
}

/// [`Input`] as [`Only`] reads it.
#[derive(Deserialize)]
struct New<S> {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    spec: S,
}

impl<S> From<Only<New<S>>> for Input<S> {
    fn from(Only(New { labels, spec }): Only<New<S>>) -> Self {
        Self { labels, spec }
    }
}

/// A change of an object whose spec is `S`. `etag`, if given, must match (AIP-154).
#[derive(Debug, Deserialize)]
#[serde(from = "Sent", bound = "")]
pub struct Update<S> {
    sent: Sent,
    tidy: fn(&mut S),
}

/// The body as sent. `Some(None)`: `null`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sent {
    etag: Option<Etag>,
    #[serde(default, deserialize_with = "labels")]
    labels: Option<Labels>,
    #[serde(default, deserialize_with = "distinct")]
    spec: Option<Value>,
    #[serde(default, deserialize_with = "distinct")]
    metadata: Option<Value>,
    #[serde(default, deserialize_with = "distinct")]
    status: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    uid: Option<IgnoredAny>,
}

type Labels = Option<BTreeMap<String, Option<String>>>;

/// A field that is there, `null` too.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// [`present`], with each name once in every object: serde's maps and `serde_json` keep the last.
/// The value is the one that was checked: read a second time as a [`Value`], a text in it could be
/// taken for JSON (`serde_json`'s raw values).
fn distinct<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Distinct::deserialize(d).map(|Distinct(value)| Some(value))
}

fn labels<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Labels>, D::Error> {
    let Distinct(value) = Distinct::deserialize(d)?;
    Labels::deserialize(value)
        .map(Some)
        .map_err(D::Error::custom)
}

/// A JSON value with no name twice in an object.
struct Distinct(Value);

impl<'de> Deserialize<'de> for Distinct {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(DistinctVisitor).map(Self)
    }
}

struct DistinctVisitor;

impl<'de> Visitor<'de> for DistinctVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with no name twice in an object")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Distinct(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(items.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some((name, Distinct(value))) = map.next_entry::<String, _>()? {
            if fields.insert(name, value).is_some() {
                return Err(A::Error::custom("a name twice in an object"));
            }
        }
        Ok(fields.into())
    }
}

impl<S> From<Sent> for Update<S> {
    fn from(sent: Sent) -> Self {
        Self { sent, tidy: |_| {} }
    }
}

impl<S> Update<S> {
    /// With `tidy` run on every merged spec: what a client may write and is not stored so.
    pub(crate) fn tidied(self, tidy: fn(&mut S)) -> Self {
        Self { tidy, ..self }
    }

    pub(crate) fn etag(&self) -> Option<&Etag> {
        self.sent.etag.as_ref()
    }

    /// Whether what only the server sets is to be compared ([`Update::compare`]). Refused for a
    /// caller who may not read the object, as the answer would tell of it; and a `uid`, which no
    /// object with a `spec` has at its top.
    pub(crate) async fn compares(&self, by: &Authorized) -> Result<bool, ApiError> {
        let sent = &self.sent;
        let compares = sent.metadata.is_some() || sent.status.is_some();
        if sent.uid.is_some() || (compares && !by.may_read().await?) {
            return Err(ApiError::InvalidArgument(
                "metadata and status are set by the platform: a change has labels, spec and etag \
                 at the top level"
                    .into(),
            ));
        }
        Ok(compares)
    }

    /// Refuses what was sent of the metadata and the status if it is not what `shown`, the object as
    /// the caller reads it, has. The same is ignored: an object can be sent back as it was read.
    /// Another is not: whoever changes `metadata.labels` would change nothing, and not know.
    pub(crate) fn compare(&self, shown: &impl Serialize) -> Result<(), ApiError> {
        let shown = serde_json::to_value(shown)?;
        let parts = [
            ("metadata", &self.sent.metadata),
            ("status", &self.sent.status),
        ];
        for (name, sent) in parts {
            let differs = sent.as_ref().and_then(|s| differs(s, &shown[name], name));
            if let Some(at) = differs {
                let more = " (labels are changed in labels, at the top level)";
                return Err(not_as_read(&at, more));
            }
        }
        Ok(())
    }

    /// Whether `spec` is all that it asks to change. Not looked at: the etag, and what was sent of the
    /// metadata and the status, which changes nothing ([`Update::compare`]).
    pub(crate) fn only_asks(&self, spec: &Value) -> bool {
        let sent = &self.sent;
        sent.spec.as_ref() == Some(spec) && sent.labels.is_none() && sent.uid.is_none()
    }

    /// Changes `labels` as asked, by key; whether it was asked.
    pub(crate) fn relabel(&self, labels: &mut BTreeMap<String, String>) -> bool {
        match &self.sent.labels {
            None => return false,
            Some(None) => labels.clear(),
            Some(Some(sent)) => {
                for (key, value) in sent {
                    match value {
                        Some(value) => labels.insert(key.clone(), value.clone()),
                        None => labels.remove(key),
                    };
                }
            }
        }
        true
    }
}

impl<S: Serialize + DeserializeOwned> Update<S> {
    /// `stored` with the change asked for; `None` when none is.
    pub(crate) fn spec_on(&self, stored: &S) -> Result<Option<S>, ApiError> {
        let Some(patch) = &self.sent.spec else {
            return Ok(None);
        };
        let mut merged =
            serde_json::to_value(stored).map_err(|e| ApiError::Internal(e.to_string()))?;
        merge(&mut merged, patch);
        // The parser's text can repeat what was sent.
        let unreadable = || ApiError::InvalidArgument(UNREADABLE_BODY.into());
        let mut spec = known(merged).ok_or_else(unreadable)?;
        (self.tidy)(&mut spec);
        Ok(Some(spec))
    }
}

/// A change of an object that has no metadata and no spec, whose fields are all at its top. `U` is
/// what may be changed of it, `V` the object as it is read: a field of `V` that `U` does not have is
/// the server's, and compared as [`Update`] compares the metadata. So there is no list of them, and
/// one added to `V` is one. A field that neither has is refused.
#[derive(Debug)]
pub struct Flat<U, V> {
    pub(crate) change: U,
    rest: Map<String, Value>,
    read: PhantomData<fn() -> V>,
}

impl<'de, U: DeserializeOwned, V: DeserializeOwned> Deserialize<'de> for Flat<U, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let Distinct(sent) = Distinct::deserialize(d)?;
        let Value::Object(sent) = sent else {
            return Err(D::Error::custom("not an object"));
        };
        let (change, rest): (Map<_, _>, Map<_, _>) = sent
            .into_iter()
            .partition(|(name, _)| fields::<U>().contains(&name.as_str()));
        let all_read = rest
            .keys()
            .all(|name| fields::<V>().contains(&name.as_str()));
        let change = known(change.into()).filter(|_| all_read);
        Ok(Self {
            change: change.ok_or_else(|| D::Error::custom("not the body of this change"))?,
            rest,
            read: PhantomData,
        })
    }
}

impl<U: DeserializeOwned, V: Serialize> Flat<U, V> {
    /// As [`Update::compares`].
    pub(crate) async fn compares(&self, by: &Authorized) -> Result<bool, ApiError> {
        let compares = !self.rest.is_empty();
        if compares && !by.may_read().await? {
            let changed = fields::<U>().join(", ");
            let said = format!("the platform sets the rest: a change has only {changed}");
            return Err(ApiError::InvalidArgument(said));
        }
        Ok(compares)
    }

    /// As [`Update::compare`].
    pub(crate) fn compare(&self, shown: &V) -> Result<(), ApiError> {
        let shown = serde_json::to_value(shown)?;
        let differs = |(name, sent): (&String, &Value)| match shown.get(name) {
            Some(shown) => differs(sent, shown, name),
            None => (!sent.is_null()).then(|| name.clone()),
        };
        let differs = self.rest.iter().find_map(differs);
        differs.map_or(Ok(()), |at| Err(not_as_read(&at, "")))
    }

    /// Whether the field `name`, one of the server's, was sent: once compared, as the object has it.
    pub(crate) fn names(&self, name: &str) -> bool {
        self.rest.contains_key(name)
    }
}

/// The refusal of a change whose `at` is not what the object has.
fn not_as_read(at: &str, more: &str) -> ApiError {
    ApiError::InvalidArgument(format!(
        "{at} is not what the object has now: remove it, or read the object again{more}"
    ))
}

/// Where `sent`, at the path `at`, is not what is `shown`. Of an object only the fields sent are
/// compared, but the labels whole: one taken away is no change of them either. A `null` is what is
/// not shown. A field that is not shown is not named, as its name may be a text sent by mistake.
fn differs(sent: &Value, shown: &Value, at: &str) -> Option<String> {
    match (sent, shown) {
        (Value::Object(sent), Value::Object(shown)) if at != "metadata.labels" => {
            sent.iter().find_map(|(name, sent)| match shown.get(name) {
                Some(shown) => differs(sent, shown, &format!("{at}.{name}")),
                None => (!sent.is_null()).then(|| at.to_owned()),
            })
        }
        _ => (sent != shown).then(|| at.to_owned()),
    }
}

/// Merges `patch` into `target` (RFC 7396), but leaves a `null` as the field's value: whether the
/// field can be without one is its type's to say.
fn merge(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                merge(target.entry(key.as_str()).or_insert(Value::Null), value);
            }
        }
        (target, patch) => target.clone_from(patch),
    }
}

/// `value` as a `T`; `None` when it is none, or has a field at any depth that `T` does not have.
fn known<T: DeserializeOwned>(value: Value) -> Option<T> {
    let unknown = Cell::new(false);
    let read = T::deserialize(Known {
        value,
        unknown: &unknown,
    });
    read.ok().filter(|_| !unknown.get())
}

/// Reads a JSON value and notes when the type ignores a part of it, which it does with a field it
/// does not have. Unlike serde alone it takes no list for a structure.
struct Known<'a> {
    value: Value,
    unknown: &'a Cell<bool>,
}

impl<'a> Known<'a> {
    /// The same for a part of the value.
    fn part(unknown: &'a Cell<bool>) -> impl Fn(Value) -> Known<'a> {
        move |value| Known { value, unknown }
    }

    /// The value in its own form.
    fn read<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, serde_json::Error> {
        let part = Self::part(self.unknown);
        match self.value {
            Value::Object(fields) => {
                let fields = fields.into_iter().map(|(key, value)| (key, part(value)));
                visitor.visit_map(MapDeserializer::new(fields))
            }
            Value::Array(items) => {
                visitor.visit_seq(SeqDeserializer::new(items.into_iter().map(part)))
            }
            plain => plain.deserialize_any(visitor),
        }
    }
}

/// The methods of [`Known`] that take the value as it is: the visitor refuses another form.
macro_rules! read {
    ($($method:ident)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            self.read(visitor)
        })*
    };
}

impl<'de> IntoDeserializer<'de, serde_json::Error> for Known<'_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Known<'_> {
    type Error = serde_json::Error;

    /// Asked for by a type that takes whatever comes. One that then looks for its fields itself
    /// would hide a field it does not have, so only a text is given (a time asks so): anything else
    /// is refused.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if !self.value.is_string() {
            return Err(Self::Error::custom("a type that takes any value"));
        }
        self.read(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.unknown.set(true);
        visitor.visit_unit()
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.value {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if !self.value.is_object() {
            return Err(Self::Error::custom("not an object"));
        }
        self.read(visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    /// A choice: its name, or an object with that one field.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let part = Self::part(self.unknown);
        match self.value {
            Value::Object(fields) if fields.len() == 1 => {
                let fields = fields.into_iter().map(|(key, value)| (key, part(value)));
                let choice = MapDeserializer::new(fields);
                visitor.visit_enum(MapAccessDeserializer::new(choice))
            }
            plain => plain.deserialize_enum(name, variants, visitor),
        }
    }

    read! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_f32
        deserialize_f64 deserialize_str deserialize_string deserialize_seq
    }

    // In no spec: refused.
    serde::forward_to_deserialize_any! {
        i128 u128 char bytes byte_buf unit unit_struct tuple tuple_struct identifier
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
