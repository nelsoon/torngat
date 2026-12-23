//! The operator's freeze of an organization or a project (#552 R3-12): a record of its own,
//! `holds/orgs/<org>` or `holds/orgs/<org>/projects/<project>`, never a change of what the
//! customer asked for. While the record is there, no instance under its scope is placed or
//! started, and its node stops those that run. Here, because the controller and the API server
//! both name it; it is no part of the public API (`api/`).
//!
//! At-rest format, version 1: JSON
//! `{"v":1,"uid":"<uuid>","node_uid":"<uuid>","level":"stopped","deletes":"refused",
//! "reason":"<1..500 bytes>","by":"<1..300 bytes>","time":"<RFC 3339>","changes":[]}`, no other
//! field, at most [`MAX_HOLD_BYTES`]. `node_uid` is the id of the organization or project frozen.
//!
//! **What freezes is the record's key, not its content** ([`Frozen`]): a record of another
//! version, one that does not decode or one over a bound freezes the scope its key names all the
//! same. Its reason is the operator's: never logged, and sent to no node.
//!
//! **A key is a name**, and a project's name can be another project's later. So what is frozen is
//! not deleted (`crates/apiserver/src/tenancy/delete.rs`): a project's delete ends on the condition
//! that no freeze is on it, and an organization's name is never used again. What writes a freeze
//! does it on the condition that the state key is that of the object it means, and active.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::{Name, Scope};
use torngat_store::{Key, KeyError, Prefix};
use uuid::Uuid;

/// The format's version.
pub const VERSION: u32 = 1;

/// Largest record, in bytes.
pub const MAX_HOLD_BYTES: usize = 16 << 10;

/// Longest reason, in bytes.
pub const MAX_REASON_BYTES: usize = 500;

/// Longest name of who froze it, in bytes.
pub const MAX_BY_BYTES: usize = 300;

/// Most freezes in the platform (owner's decision, #552): what a node is told of them
/// (`torngat_api::node::NodeHolds`) is one object of the `Sync` stream, and this many of the
/// longest entries, all on one node, fit in it. What writes a freeze refuses one more: that many
/// projects are frozen by their organization.
pub const MAX_FREEZES: usize = 6_000;

/// One freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// [`VERSION`].
    pub v: u32,
    /// The freeze's own id.
    pub uid: Uuid,
    /// The id of the organization or project it freezes.
    pub node_uid: Uuid,
    pub level: Level,
    pub deletes: Deletes,
    /// Why, in the operator's words.
    pub reason: String,
    /// Who froze it.
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// Its later changes, kept as read: nothing writes one yet.
    pub changes: Vec<serde_json::Value>,
}

/// How far a freeze goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Its instances are stopped, and none starts.
    Stopped,
}

/// Whether the customer may delete what is frozen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deletes {
    Refused,
}

/// A record of another version, one that does not decode, or one out of its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a freeze record of another version, or that does not decode")]
pub struct Unreadable;

impl Hold {
    /// A stored record, if it is of this version and shape. One that is not still freezes the
    /// scope its key names.
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        if bytes.len() > MAX_HOLD_BYTES {
            return Err(Unreadable);
        }
        let h: Self = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
        let ok = h.v == VERSION
            && (1..=MAX_REASON_BYTES).contains(&h.reason.len())
            && (1..=MAX_BY_BYTES).contains(&h.by.len());
        ok.then_some(h).ok_or(Unreadable)
    }

    /// As stored.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

/// The freeze of the organization `org`.
pub fn org_key(org: &Name) -> Result<Key, KeyError> {
    Key::new("holds", ["orgs", org.as_str()])
}

/// The freeze of the project `project` of `org`.
pub fn project_key(org: &Name, project: &Name) -> Result<Key, KeyError> {
    Key::new(
        "holds",
        ["orgs", org.as_str(), "projects", project.as_str()],
    )
}

/// The freeze of the organization or project `of` by a record of its own (not of a project by its
/// organization's); `None` for the platform, which has none.
pub fn key_of(of: &Scope) -> Option<Result<Key, KeyError>> {
    match of {
        Scope::Organization { org } => Some(org_key(org)),
        Scope::Project { org, project } => Some(project_key(org, project)),
        _ => None,
    }
}

/// Every freeze in force.
pub fn prefix() -> Result<Prefix, KeyError> {
    Prefix::new("holds", ["orgs"])
}

/// The organization or project `key` is under (`<keyspace>/orgs/<org>[/projects/<project>]`), and
/// whether the key ends there.
fn scope_at(key: &Key) -> Option<(Scope, bool)> {
    let mut segs = key.as_str().split('/').skip(1);
    if segs.next() != Some("orgs") {
        return None;
    }
    let org = Name::new(segs.next()?).ok()?;
    match (segs.next(), segs.next()) {
        (Some("projects"), Some(project)) => {
            let project = Name::new(project).ok()?;
            Some((Scope::Project { org, project }, segs.next().is_none()))
        }
        (next, _) => Some((Scope::Organization { org }, next.is_none())),
    }
}

/// The organization or project a resource's `key` is under.
pub fn scope_of(key: &Key) -> Option<Scope> {
    scope_at(key).map(|(scope, _)| scope)
}

/// The scopes frozen, as the records under [`prefix`] name them: kept by the scheduler's view and
/// by the node index, each from its own watch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frozen(BTreeSet<Scope>);

impl Frozen {
    /// Applies the freeze record at `key` (`None`: deleted): any value freezes the scope the key
    /// names, also one that does not decode (logged, never its content). The scope, if this froze
    /// it or lifted its freeze. A key of another shape names no scope: logged, nothing is frozen.
    pub fn apply(&mut self, key: &Key, value: Option<&[u8]>) -> Option<Scope> {
        let Some((scope, true)) = scope_at(key) else {
            tracing::error!(
                key = key.as_str(),
                "a freeze under a key that names no organization or project: it freezes nothing"
            );
            return None;
        };
        if value.is_some_and(|v| Hold::decode(v).is_err()) {
            tracing::error!(
                key = key.as_str(),
                "a freeze record does not decode: what its key names is frozen all the same"
            );
        }
        let changed = match value {
            Some(_) => self.0.insert(scope.clone()),
            None => self.0.remove(&scope),
        };
        changed.then_some(scope)
    }

    /// Whether `scope` is frozen by a record of its own (not by its organization's).
    pub fn holds(&self, scope: &Scope) -> bool {
        self.0.contains(scope)
    }

    /// Whether the resource at `key` is frozen: by its project's freeze or its organization's.
    pub fn covers(&self, key: &Key) -> bool {
        if self.0.is_empty() {
            return false;
        }
        match scope_of(key) {
            Some(Scope::Project { org, project }) => {
                self.holds(&Scope::Organization { org: org.clone() })
                    || self.holds(&Scope::Project { org, project })
            }
            Some(scope) => self.holds(&scope),
            None => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const V1: &[u8] = br#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node_uid":"0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8","level":"stopped","deletes":"refused","reason":"unpaid since October","by":"admin:ops","time":"2026-12-22T10:00:00Z","changes":[]}"#;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    fn org(o: &str) -> Scope {
        Scope::Organization { org: n(o) }
    }

    fn project(o: &str, p: &str) -> Scope {
        Scope::Project {
            org: n(o),
            project: n(p),
        }
    }

    /// Version 1, byte for byte. Added, never edited: a record stored by this release must read
    /// the same in every later one.
    #[test]
    fn the_freeze_record_known_answer() {
        let hold = Hold {
            v: 1,
            uid: "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b".parse().unwrap(),
            node_uid: "0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8".parse().unwrap(),
            level: Level::Stopped,
            deletes: Deletes::Refused,
            reason: "unpaid since October".into(),
            by: "admin:ops".into(),
            time: OffsetDateTime::from_unix_timestamp(1_797_933_600).unwrap(),
            changes: Vec::new(),
        };
        assert_eq!(
            String::from_utf8(hold.encode().unwrap()).unwrap(),
            String::from_utf8(V1.to_vec()).unwrap()
        );
        assert_eq!(Hold::decode(V1), Ok(hold));
    }

    /// The keys, as stored. Added, never edited.
    #[test]
    fn the_freeze_keys_known_answer() {
        let (o, p) = (
            org_key(&n("acme")).unwrap(),
            project_key(&n("acme"), &n("web")).unwrap(),
        );
        assert_eq!(o.as_str(), "holds/orgs/acme");
        assert_eq!(p.as_str(), "holds/orgs/acme/projects/web");
        assert_eq!(
            prefix().unwrap().as_str().trim_end_matches('/'),
            "holds/orgs"
        );
        assert!(o.has_prefix(&prefix().unwrap()) && p.has_prefix(&prefix().unwrap()));
        assert_eq!(scope_of(&o), Some(org("acme")));
        assert_eq!(scope_of(&p), Some(project("acme", "web")));
    }

    /// Another version, level or shape, a field more, a text empty or too long, or too large.
    #[test]
    fn a_freeze_record_out_of_its_form_is_unreadable() {
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let with = |from: &str, to: &str| {
            let s = v1.replace(from, to);
            assert_ne!(s, v1, "{from}");
            s
        };
        for bad in [
            with(r#""v":1"#, r#""v":2"#),
            with(r#""stopped""#, r#""paused""#),
            with(r#""refused""#, r#""allowed""#),
            with(r#""changes":[]"#, r#""changes":[],"more":1"#),
            with("unpaid since October", ""),
            with("unpaid since October", &"x".repeat(MAX_REASON_BYTES + 1)),
            with("admin:ops", ""),
            with("admin:ops", &"x".repeat(MAX_BY_BYTES + 1)),
            format!("{}{v1}", " ".repeat(MAX_HOLD_BYTES)),
            "not json".to_owned(),
        ] {
            assert_eq!(Hold::decode(bad.as_bytes()), Err(Unreadable));
        }
        let longest = with("unpaid since October", &"x".repeat(MAX_REASON_BYTES))
            .replace("admin:ops", &"y".repeat(MAX_BY_BYTES));
        assert!(Hold::decode(longest.as_bytes()).is_ok());
    }

    /// A record freezes the scope its key names whatever it says, and only that scope; a project
    /// is frozen by its own record or its organization's.
    #[test]
    fn a_freeze_is_of_the_scope_its_key_names() {
        let vm = |o: &str, p: &str| {
            Key::new("compute", ["orgs", o, "projects", p, "instances", "vm"]).unwrap()
        };
        let acme = org_key(&n("acme")).unwrap();
        let web = project_key(&n("acme"), &n("web")).unwrap();
        let mut f = Frozen::default();
        assert!(!f.covers(&vm("acme", "web")));
        assert_eq!(f.apply(&web, Some(V1)), Some(project("acme", "web")));
        assert_eq!(f.apply(&web, Some(b"{}")), None, "frozen already");
        assert!(f.covers(&vm("acme", "web")));
        assert!(!f.covers(&vm("acme", "db")) && !f.covers(&vm("acme-2", "web")));
        assert_eq!(f.apply(&acme, Some(b"no record")), Some(org("acme")));
        assert!(f.covers(&vm("acme", "db")) && !f.covers(&vm("acme-2", "web")));
        assert_eq!(f.apply(&web, None), Some(project("acme", "web")));
        assert!(f.covers(&vm("acme", "web")), "by its organization");
        for other in [
            &["orgs", "acme", "more"][..],
            &["orgs", "acme", "projects"],
            &["orgs", "acme", "projects", "web", "more"],
            &["elsewhere"],
        ] {
            let k = Key::new("holds", other.iter().copied()).unwrap();
            assert_eq!(f.apply(&k, Some(V1)), None, "{k}");
        }
        assert_eq!(f.apply(&acme, None), Some(org("acme")));
        assert!(f.is_empty());
        assert!(!f.covers(&Key::new("platform", ["nodes", "n1"]).unwrap()));
    }
}
