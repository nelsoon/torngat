//! The parameters of a request's query (#145): one that its route does not take, or one sent twice,
//! refuses the request. Not ignored: whoever sends a misspelt `request_id` would take the create for
//! one that is safe to send again.
//!
//! Which parameters a route takes is read from its handler's type, as what it answers is: the fields
//! of the type it reads the query as ([`Takes`]), and of [`ReadParams`], which every route takes.
//! [`crate::routes`] keeps them in the table ([`crate::routes::Route::query`]), and the gate checks
//! them ([`check`]), so a handler that reads no query refuses every other parameter too.

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Extension, Path, Query, State, WebSocketUpgrade};
use axum::http::Uri;
use axum::{Json, body::Body};
use serde::de::value::{Error, MapDeserializer};
use serde::de::{DeserializeOwned, Deserializer, Error as _, Visitor};
use serde::forward_to_deserialize_any;
use torngat_api::read::ReadParams;

use crate::ApiError;
use crate::handlers::OrEmpty;

/// The longest name that a refusal repeats: longer than any that is a parameter's.
const MAX_NAME: usize = 32;

/// What a handler extracts from a request, and which parameters of its query that is. A handler is
/// taken in the routes only if each part of it says so.
pub trait Takes {
    /// None, if it does not read the query.
    fn parameters() -> &'static [&'static str] {
        &[]
    }

    /// Whether it refuses every other parameter itself, those that every route takes too.
    fn refuses_others() -> bool {
        false
    }
}

impl<T: DeserializeOwned> Takes for Result<Query<T>, QueryRejection> {
    fn parameters() -> &'static [&'static str] {
        fields::<T>()
    }

    fn refuses_others() -> bool {
        let one = [(NO_PARAMETER, "")].into_iter();
        let read = T::deserialize(MapDeserializer::<_, Error>::new(one));
        read.is_err_and(|e| e.to_string().starts_with("unknown field"))
    }
}

/// A name that no type has a field of.
const NO_PARAMETER: &str = "-";

impl<T> Takes for State<T> {}
impl<T> Takes for Extension<T> {}
impl<T> Takes for Option<Extension<T>> {}
impl<T> Takes for Path<T> {}
impl<T> Takes for Result<Json<T>, JsonRejection> {}
impl<T> Takes for OrEmpty<T> {}
impl Takes for Result<WebSocketUpgrade, WebSocketUpgradeRejection> {}
impl Takes for Body {}

/// Refuses `uri` when its query has a parameter that is not one of `taken` and that not every route
/// takes, or has one twice. The answer names it, but for a name no parameter could have, which may be
/// a text sent by mistake; never its value.
pub(crate) fn check(uri: &Uri, taken: &[&str]) -> Result<(), ApiError> {
    let sent = sent(uri)?;
    let of_all = fields::<ReadParams>();
    for (i, (name, _)) in sent.iter().enumerate() {
        let name = name.as_str();
        if !taken.contains(&name) && !of_all.contains(&name) {
            let plain = |c: u8| c.is_ascii_lowercase() || c == b'_';
            let named = (1..=MAX_NAME).contains(&name.len()) && name.bytes().all(plain);
            return Err(if named {
                refused(&format!("this request does not take the parameter {name}"))
            } else {
                refused("this request does not take one of its parameters")
            });
        }
        if sent[..i].iter().any(|(before, _)| before == name) {
            return Err(twice(name));
        }
    }
    Ok(())
}

/// The value of the parameter `name` in the query of `uri`, if it is there, for who decides on it before
/// [`check`] has looked at the query.
pub(crate) fn one(uri: &Uri, name: &str) -> Result<Option<String>, ApiError> {
    let sent = sent(uri)?.into_iter();
    let mut values = sent.filter(|(n, _)| n == name).map(|(_, v)| v);
    match (values.next(), values.next()) {
        (value, None) => Ok(value),
        _ => Err(twice(name)),
    }
}

fn sent(uri: &Uri) -> Result<Vec<(String, String)>, ApiError> {
    let sent = Query::try_from_uri(uri).map(|Query(sent)| sent);
    sent.map_err(|_| refused("it is not one"))
}

fn refused(why: &str) -> ApiError {
    ApiError::InvalidArgument(format!("invalid query: {why}"))
}

fn twice(name: &str) -> ApiError {
    refused(&format!("it has the parameter {name} twice"))
}

/// The names of the fields that `T` is read by. None for a type that is no plain structure, one with
/// a flattened part too: then every parameter is refused, and no request of the route works.
pub(crate) fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
    let mut found: &'static [&'static str] = &[];
    // Reads nothing: it is always an error.
    let _ = T::deserialize(Fields(&mut found));
    found
}

/// Notes the fields of the structure that is asked for.
struct Fields<'a>(&'a mut &'static [&'static str]);

impl<'de> Deserializer<'de> for Fields<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        Err(Error::custom("nothing to read"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        *self.0 = fields;
        self.deserialize_any(visitor)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
    }
}
