//! Checks a JSON value against a JSON Schema (2020-12), for the keywords the API's description uses
//! and no others (#562). For tests: a schema with another keyword is an error, not a check that is
//! left out.

use std::cmp::Ordering::{self, Greater, Less};

use serde_json::{Map, Value};

/// Why a value is not what a schema says, or why the schema cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    #[error("{at}: {why}")]
    Value { at: String, why: String },
    #[error("the schema: {0}")]
    Schema(String),
}

/// Checks `value` against `schema`, whose `$ref`s are pointers into `document`.
pub fn validate(document: &Value, schema: &Value, value: &Value) -> Result<(), Invalid> {
    Check { document }.schema(schema, value, "$")
}

struct Check<'a> {
    document: &'a Value,
}

fn wrong<T>(at: &str, why: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid::Value {
        at: at.into(),
        why: why.into(),
    })
}

fn bad<T>(why: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid::Schema(why.into()))
}

fn list<'a>(key: &str, v: &'a Value) -> Result<&'a [Value], Invalid> {
    v.as_array()
        .map_or_else(|| bad(format!("{key} is no list")), |l| Ok(l.as_slice()))
}

/// Whether `value` has the type of this name.
fn has_type(name: &str, value: &Value) -> Result<bool, Invalid> {
    Ok(match name {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        other => return bad(format!("no type is named {other:?}")),
    })
}

/// `a` compared with `b`, exactly when both are integers.
fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    let int = |v: &Value| {
        let signed = v.as_i64().map(i128::from);
        let int = signed.or_else(|| v.as_u64().map(i128::from));
        // 2^64 and more is a float here, and the greatest `u64` as a float is 2^64.
        int.or_else(|| v.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i128))
    };
    match (int(a), int(b)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

/// Whether `s` has the form of this name; one that is not known is an error.
fn has_format(name: &str, s: &str) -> Result<bool, Invalid> {
    use time::format_description::well_known::Rfc3339;
    Ok(match name {
        "date-time" => time::OffsetDateTime::parse(s, &Rfc3339).is_ok(),
        "uuid" => uuid::Uuid::try_parse(s).is_ok(),
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ip" => s.parse::<std::net::IpAddr>().is_ok(),
        "ip-port" => s.parse::<std::net::SocketAddr>().is_ok(),
        "ip-range" => crate::network::IpRange::parse(s).is_ok(),
        other => return bad(format!("no format of a string is known as {other:?}")),
    })
}

/// The formats that only say how a number is held; its bounds are said by `minimum` and `maximum`.
const NUMBERS: [&str; 10] = [
    "int8", "uint8", "int16", "uint16", "int32", "uint32", "int64", "uint64", "uint", "double",
];

impl Check<'_> {
    fn schema(&self, schema: &Value, value: &Value, at: &str) -> Result<(), Invalid> {
        match schema {
            Value::Bool(true) => Ok(()),
            Value::Bool(false) => wrong(at, "nothing is allowed here"),
            Value::Object(keywords) => keywords
                .iter()
                .try_for_each(|(key, says)| self.keyword(keywords, key, says, value, at)),
            _ => bad(format!("{schema} is no schema")),
        }
    }

    fn keyword(
        &self,
        all: &Map<String, Value>,
        key: &str,
        says: &Value,
        value: &Value,
        at: &str,
    ) -> Result<(), Invalid> {
        let bound = |found: Value, refused: Ordering| match compare(&found, says) {
            Some(o) if o == refused => wrong(at, format!("{key} is {says}, not {found}")),
            Some(_) => Ok(()),
            None => bad(format!("{key} is no number")),
        };
        match (key, value) {
            ("description" | "readOnly", _) => Ok(()),
            ("$ref", _) => {
                let to = says.as_str().and_then(|s| s.strip_prefix('#'));
                match to.and_then(|p| self.document.pointer(p)) {
                    Some(schema) => self.schema(schema, value, at),
                    None => bad(format!("nothing is at {says}")),
                }
            }
            ("type", _) => {
                let one = std::slice::from_ref(says);
                for name in says.as_array().map_or(one, Vec::as_slice) {
                    if has_type(name.as_str().unwrap_or_default(), value)? {
                        return Ok(());
                    }
                }
                wrong(at, format!("{value} is no {says}"))
            }
            ("enum", _) if list(key, says)?.contains(value) => Ok(()),
            ("const", _) if says == value => Ok(()),
            ("enum" | "const", _) => wrong(at, format!("{value} is not of {says}")),
            ("allOf", _) => {
                let mut each = list(key, says)?.iter();
                each.try_for_each(|s| self.schema(s, value, at))
            }
            ("anyOf" | "oneOf", _) => {
                let (mut fit, mut why) = (0, Vec::new());
                for s in list(key, says)? {
                    match self.schema(s, value, at) {
                        Ok(()) => fit += 1,
                        Err(e @ Invalid::Value { .. }) => why.push(e.to_string()),
                        Err(e) => return Err(e),
                    }
                }
                if fit == 1 || (fit > 1 && key == "anyOf") {
                    return Ok(());
                }
                wrong(at, format!("{fit} of {key} fit: {}", why.join("; ")))
            }
            ("properties", Value::Object(fields)) => {
                let Some(known) = says.as_object() else {
                    return bad("properties is no object");
                };
                let mut there = known
                    .iter()
                    .filter_map(|(k, s)| Some((k, s, fields.get(k)?)));
                there.try_for_each(|(k, s, v)| self.schema(s, v, &format!("{at}.{k}")))
            }
            ("required", Value::Object(fields)) => {
                let missing = |k: &&Value| !k.as_str().is_some_and(|k| fields.contains_key(k));
                match list(key, says)?.iter().find(missing) {
                    Some(k) => wrong(at, format!("{k} is missing")),
                    None => Ok(()),
                }
            }
            ("additionalProperties", Value::Object(fields)) => {
                let known = all.get("properties").and_then(Value::as_object);
                let mut more = fields
                    .iter()
                    .filter(|(k, _)| !known.is_some_and(|known| known.contains_key(*k)));
                more.try_for_each(|(k, v)| self.schema(says, v, &format!("{at}.{k}")))
            }
            ("items", Value::Array(items)) => {
                let mut each = items.iter().enumerate();
                each.try_for_each(|(i, v)| self.schema(says, v, &format!("{at}[{i}]")))
            }
            ("maxItems", Value::Array(items)) => bound(items.len().into(), Greater),
            ("minLength", Value::String(s)) => bound(s.chars().count().into(), Less),
            ("maxLength", Value::String(s)) => bound(s.chars().count().into(), Greater),
            ("minimum", Value::Number(_)) => bound(value.clone(), Less),
            ("maximum", Value::Number(_)) => bound(value.clone(), Greater),
            ("pattern", Value::String(s)) => {
                if matches(says.as_str().unwrap_or_default(), s)? {
                    return Ok(());
                }
                wrong(at, format!("{s:?} does not match {says}"))
            }
            ("format", _) => {
                let name = says.as_str().unwrap_or_default();
                match value {
                    _ if NUMBERS.contains(&name) => Ok(()),
                    Value::String(s) if !has_format(name, s)? => {
                        wrong(at, format!("{s:?} is no {name}"))
                    }
                    _ => Ok(()),
                }
            }
            (
                "properties"
                | "required"
                | "additionalProperties"
                | "items"
                | "maxItems"
                | "minLength"
                | "maxLength"
                | "minimum"
                | "maximum"
                | "pattern",
                _,
            ) => Ok(()),
            _ => bad(format!("{key:?} is not a keyword the description uses")),
        }
    }
}

/// One part of a pattern, and how often it may come.
struct Part {
    what: What,
    least: usize,
    most: usize,
}

enum What {
    /// One character of these ranges.
    One(Vec<(char, char)>),
    /// One of these sequences.
    Group(Vec<Vec<Part>>),
}

/// Whether `text` is, whole, what `pattern` says. Of regular expressions it knows characters, `\`
/// before one that would have a meaning, sets (`[a-z-]`), groups (`(?:a|b)` and `(a|b)`), and `?`,
/// `*`, `+`, `{n}` and `{n,m}`; the pattern starts with `^` and ends with `$`, as every one in the
/// description must: one that does not would match a part of a text.
fn matches(pattern: &str, text: &str) -> Result<bool, Invalid> {
    let whole = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$'));
    let Some(whole) = whole else {
        return bad(format!("{pattern:?} is not a pattern of a whole text"));
    };
    let mut rest = whole.chars().peekable();
    let choices = choices(&mut rest)?;
    if rest.next().is_some() {
        return bad(format!("{pattern:?} closes a group it did not open"));
    }
    let text: Vec<char> = text.chars().collect();
    let mut ends = choices.iter().flat_map(|c| sequence(c, &text, 0));
    Ok(ends.any(|end| end == text.len()))
}

type Rest<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// The alternatives up to the end or a `)`.
fn choices(rest: &mut Rest<'_>) -> Result<Vec<Vec<Part>>, Invalid> {
    let mut all = Vec::new();
    let mut now = Vec::new();
    while let Some(c) = rest.next_if(|c| *c != ')') {
        let what = match c {
            '|' => {
                all.push(std::mem::take(&mut now));
                continue;
            }
            '(' => {
                if rest.next_if_eq(&'?').is_some() && rest.next() != Some(':') {
                    return bad("a group of a kind that is not known");
                }
                let inner = choices(rest)?;
                if rest.next() != Some(')') {
                    return bad("a group without its end");
                }
                What::Group(inner)
            }
            '[' => What::One(set(rest)?),
            '\\' => match rest.next() {
                Some(c) if c.is_ascii_punctuation() => What::One(vec![(c, c)]),
                other => return bad(format!("\\ before {other:?}")),
            },
            '.' | '^' | '$' | '*' | '+' | '?' | '{' | '}' | ']' => {
                return bad(format!("{c:?} where it is not known"));
            }
            c => What::One(vec![(c, c)]),
        };
        let (least, most) = times(rest)?;
        now.push(Part { what, least, most });
    }
    all.push(now);
    Ok(all)
}

/// A set, after its `[`.
fn set(rest: &mut Rest<'_>) -> Result<Vec<(char, char)>, Invalid> {
    let mut ranges = Vec::new();
    loop {
        match rest.next() {
            Some(']') if !ranges.is_empty() => return Ok(ranges),
            None | Some('^' | '[' | ']' | '\\') => return bad("a set that is not known"),
            Some(from) => {
                let mut ahead = rest.clone();
                let to = match (ahead.next(), ahead.next()) {
                    (Some('-'), Some(to)) if to != ']' => {
                        *rest = ahead;
                        to
                    }
                    _ => from,
                };
                ranges.push((from, to));
            }
        }
    }
}

/// How often the part before may come.
fn times(rest: &mut Rest<'_>) -> Result<(usize, usize), Invalid> {
    let Some(c) = rest.next_if(|c| matches!(c, '?' | '*' | '+' | '{')) else {
        return Ok((1, 1));
    };
    Ok(match c {
        '?' => (0, 1),
        '*' => (0, usize::MAX),
        '+' => (1, usize::MAX),
        _ => {
            let said: String = rest.by_ref().take_while(|c| *c != '}').collect();
            let (least, most) = said.split_once(',').unwrap_or((&said, &said));
            match (least.parse(), most.parse()) {
                (Ok(least), Ok(most)) => (least, most),
                _ => return bad(format!("{{{said}}} is not known")),
            }
        }
    })
}

/// Where in `text` the parts can end when they start at `from`: each place once, so that no
/// pattern takes long.
fn sequence(parts: &[Part], text: &[char], from: usize) -> Vec<usize> {
    let mut at = vec![from];
    for part in parts {
        let mut ends = if part.least == 0 {
            at.clone()
        } else {
            Vec::new()
        };
        for n in 1..=part.most {
            at = at.iter().flat_map(|&i| once(part, text, i)).collect();
            at.sort_unstable();
            at.dedup();
            if n >= part.least {
                // A place already reached leads nowhere new.
                at.retain(|i| !ends.contains(i));
                ends.extend(&at);
            }
            if at.is_empty() {
                break;
            }
        }
        at = ends;
    }
    at
}

/// Where the part, once, can end when it starts at `from`.
fn once(part: &Part, text: &[char], from: usize) -> Vec<usize> {
    match &part.what {
        What::One(ranges) => {
            let fits = |c: &&char| ranges.iter().any(|(a, b)| (a..=b).contains(c));
            let end = text.get(from).filter(fits).map(|_| from + 1);
            end.into_iter().collect()
        }
        What::Group(choices) => {
            let ends = choices.iter().flat_map(|c| sequence(c, text, from));
            ends.collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(schema: &Value, value: Value) -> Result<(), Invalid> {
        validate(schema, schema, &value)
    }

    /// Each keyword of the closed list, with a value it takes and one it refuses.
    #[test]
    fn every_keyword_accepts_and_refuses() {
        let to = json!({"$defs": {"a": {"type": "null"}}, "x": {"$ref": "#/$defs/a"}});
        assert_eq!(validate(&to, &to["x"], &json!(null)), Ok(()));
        assert!(validate(&to, &to["x"], &json!(1)).is_err());
        let either = json!([{"type": "integer"}, {"type": "number"}]);
        let closed = json!({"properties": {"a": {}}, "additionalProperties": false});
        let uuid = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d";
        for (schema, good, wrong) in [
            (json!({"type": "integer"}), json!(u64::MAX), json!(1.5)),
            (json!({"type": ["string", "null"]}), json!(null), json!(1)),
            (json!({"type": "number"}), json!(1.5), json!("1.5")),
            (json!({"type": "boolean"}), json!(true), json!(0)),
            (
                json!({"properties": {"a": {"type": "null"}}}),
                json!({"a": null, "b": 1}),
                json!({"a": 1}),
            ),
            (json!({"required": ["a"]}), json!({"a": null}), json!({})),
            (closed, json!({"a": 1}), json!({"a": 1, "b": 1})),
            (
                json!({"additionalProperties": {"type": "string"}}),
                json!({"a": "b"}),
                json!({"a": 1}),
            ),
            (
                json!({"items": {"type": "null"}}),
                json!([null]),
                json!([1]),
            ),
            (json!({"maxItems": 1}), json!([1]), json!([1, 2])),
            (json!({"enum": ["a", "b"]}), json!("b"), json!("c")),
            (json!({"const": "a"}), json!("a"), json!("b")),
            (json!({"oneOf": either}), json!(1.5), json!(1)),
            (json!({"anyOf": either}), json!(1), json!("1")),
            (
                json!({"allOf": [{"type": "integer"}, {"minimum": 2}]}),
                json!(2),
                json!(1),
            ),
            (json!({"minimum": 3}), json!(3), json!(2)),
            (json!({"maximum": 3}), json!(3), json!(4)),
            (
                json!({"maximum": u64::MAX - 1}),
                json!(u64::MAX - 1),
                json!(u64::MAX),
            ),
            (
                json!({"maximum": u64::MAX}),
                json!(u64::MAX),
                json!(18_446_744_073_709_551_616.0),
            ),
            (json!({"minLength": 1}), json!("é"), json!("")),
            (json!({"maxLength": 1}), json!("é"), json!("ab")),
            (json!({"pattern": "^a+$"}), json!("aa"), json!("ab")),
            (
                json!({"format": "date-time"}),
                json!("2026-12-23T01:02:03.5Z"),
                json!("2026-12-23"),
            ),
            (json!({"format": "ipv4"}), json!("10.0.0.1"), json!("::1")),
            (json!({"format": "ip"}), json!("::1"), json!("x")),
            (json!({"format": "ip-port"}), json!("[::1]:1"), json!("::1")),
            (json!({"format": "uuid"}), json!(uuid), json!("0193b2a4")),
        ] {
            assert_eq!(check(&schema, good), Ok(()), "{schema}");
            let refused = check(&schema, wrong);
            assert!(matches!(refused, Err(Invalid::Value { .. })), "{schema}");
        }
    }

    /// A schema that this does not know whole is an error whatever the value: a check is never
    /// left out in silence.
    #[test]
    fn a_schema_it_does_not_know_is_an_error() {
        for schema in [
            json!({"unevaluatedProperties": false}),
            json!({"type": "text"}),
            json!({"format": "email"}),
            json!({"$ref": "#/$defs/gone"}),
            json!({"pattern": "a"}),
            json!({"pattern": "^\\d$"}),
            json!({"pattern": "^(?=a)$"}),
            json!({"pattern": "^a)$"}),
            json!({"anyOf": [{"type": "string"}, {"not": {}}]}),
            json!(3),
        ] {
            let refused = check(&schema, json!("a"));
            assert!(matches!(refused, Err(Invalid::Schema(_))), "{schema}");
        }
    }

    #[test]
    fn a_pattern_matches_the_whole_text() {
        let long = format!("{}b", "a".repeat(200));
        for (pattern, good, wrong) in [
            (
                "^[a-z]([a-z0-9-]{0,3}[a-z0-9])?$",
                &["a", "ab", "a-b", "a---b"][..],
                &["", "-a", "a-", "A", "a----b", "a.b", "a\n"][..],
            ),
            ("^(?:a|bc)+$", &["a", "abc", "bca"], &["", "b", "ac"]),
            ("^v1\\.[0-9]{2}$", &["v1.10"], &["v1x10", "v1.1", "v1.100"]),
            ("^a*b?$", &["", "aaab", "b", &long], &["ba", "bb"]),
            ("^(a*)*$", &["", "aaaa"], &[&long]),
        ] {
            for s in good {
                assert_eq!(matches(pattern, s), Ok(true), "{pattern} {s:?}");
            }
            for s in wrong {
                assert_eq!(matches(pattern, s), Ok(false), "{pattern} {s:?}");
            }
        }
    }
}
