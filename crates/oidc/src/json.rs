//! JSON as a token and a key set may hold it: one object, no name given twice at any depth.
//!
//! `serde_json::Value` is not used: it keeps the last of two values of one name without a word,
//! where another reader may keep the first. The caller bounds the input's size; serde_json bounds
//! the depth (128), and what is kept is a small multiple of the input.

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

/// A value. No `Debug`: it holds a token's content.
#[derive(PartialEq)]
pub(crate) enum Json {
    Text(String),
    Integer(i64),
    List(Vec<Json>),
    Object(Object),
    False,
    /// `null`, `true`, a fraction, an integer over 64 bits: nothing read here takes one.
    Other,
}

impl Json {
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// An object's members, sorted by name, each name once.
#[derive(PartialEq)]
pub(crate) struct Object(Box<[(String, Json)]>);

impl Object {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, JsonFault> {
        let twice = Cell::new(false);
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let value = Reader { twice: &twice }.deserialize(&mut de);
        match (value, de.end()) {
            (Ok(Json::Object(object)), Ok(())) => Ok(object),
            _ if twice.get() => Err(JsonFault::NameTwice),
            _ => Err(JsonFault::Malformed),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Json> {
        let at = self.0.binary_search_by(|(n, _)| n.as_str().cmp(name));
        at.ok().map(|at| &self.0[at].1)
    }

    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Json::text)
    }
}

/// Why bytes are not an object. serde_json's own errors are dropped: they can quote the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonFault {
    Malformed,
    NameTwice,
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    twice: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for Reader<'_> {
    type Value = Json;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Json, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader<'_> {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Other)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(if value { Json::Other } else { Json::False })
    }

    fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Integer(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
        Ok(i64::try_from(value).map_or(Json::Other, Json::Integer))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
        Ok(Json::Other)
    }

    fn visit_str<E>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut list = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            list.push(value);
        }
        Ok(Json::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members = Vec::new();
        while let Some(name) = map.next_key::<String>()? {
            members.push((name, map.next_value_seed(self)?));
        }
        members.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            self.twice.set(true);
            return Err(A::Error::custom("a name given twice"));
        }
        Ok(Json::Object(Object(members.into_boxed_slice())))
    }
}
