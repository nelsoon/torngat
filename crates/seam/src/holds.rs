//! The operator's suspension of an organization or a project (#552 R3-12): a record of its own,
//! `holds/orgs/<org>` or `holds/orgs/<org>/projects/<project>`, never a change of what the
//! customer asked for. While the record is there, the API refuses the customer's changes, and an
//! instance being deleted is not removed, unless the record allows deletes. At the level `stopped`
//! no instance under its scope is placed or started, and its node stops those that run; at
//! `changes` they are placed, started and kept running as if there were no suspension, and no node is
//! told of it. Here, because the controller and the API server both name it; it is no part of the
//! public API (`api/`).
//!
//! At-rest format, version 1: JSON
//! `{"v":1,"uid":"<uuid>","node_uid":"<uuid>","level":"changes|stopped",
//! "deletes":"refused|allowed","reason":"<1..500 bytes>","by":"<1..1024 bytes>",
//! "time":"<RFC 3339>","changes":[..]}`, no other field, at most [`MAX_HOLD_BYTES`]. `node_uid` is
//! the id of the organization or project suspended. `changes` has one entry for each later change
//! ([`Change`]) that there was room for, the first one first; what the record itself says is what
//! the last change made of it.
//!
//! **What suspends is the record's key** ([`Suspended`]): a record of another version, one that does
//! not decode or one over a bound suspends the scope its key names all the same, at `stopped` and
//! with deletes refused, whatever it said before. Only a record that can be read is less. Its
//! reason is never logged and sent to no node; the customer reads it.
//!
//! A suspension that is resumed moves to `holds/ended/` and the same path, with its id ([`ended_key`]):
//! the same record with one field more, `"lifted":{"by":"..","time":"..","reason":".."}`, of the
//! same bounds. It suspends nothing. The operator's own note is apart, `platform/holdnotes/<uid>`
//! ([`Note`]), and never the customer's to read.
//!
//! **A key is a name**, and a project's name can be another project's later. So what is suspended is
//! not deleted (`crates/apiserver/src/tenancy/delete.rs`): a project's delete ends on the condition
//! that no suspension is on it, and an organization's name is never used again. A suspension is written on
//! the condition that the state key is that of the object it means, and active, and resumed on the
//! condition that neither the record nor the state key changed since they were read
//! (`crates/apiserver/src/platform/suspensions.rs`).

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
pub const MAX_REASON_BYTES: usize = torngat_api::suspension::MAX_REASON_BYTES;

/// Most changes of one suspension.
pub const MAX_CHANGES: usize = torngat_api::suspension::MAX_CHANGES;

/// Longest name of who suspended it, or resumed it, in bytes.
pub const MAX_BY_BYTES: usize = 1 << 10;

/// Most suspensions in the platform (owner's decision, #552): what a node is told of them
/// (`torngat_api::node::NodeHolds`) is one object of the `Sync` stream, and this many of the
/// longest entries, all on one node, fit in it. What writes a suspension refuses one more: that many
/// projects are suspended by their organization.
pub const MAX_SUSPENSIONS: usize = 6_000;

/// One suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// [`VERSION`].
    pub v: u32,
    /// The suspension's own id.
    pub uid: Uuid,
    /// The id of the organization or project it suspends.
    pub node_uid: Uuid,
    pub level: Level,
    pub deletes: Deletes,
    /// Why, in the operator's words.
    pub reason: String,
    /// Who suspended it.
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// Its later changes ([`Change`]), kept as read: one that does not decode leaves the suspension
    /// readable, so that it can be resumed by its id.
    pub changes: Vec<serde_json::Value>,
    /// Its end; only in a record under [`ended_prefix`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifted: Option<Resumed>,
}

/// One entry of [`Hold::changes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// Who changed it.
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
    pub from: Terms,
    pub to: Terms,
}

/// What a suspension says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub level: Level,
    pub deletes: Deletes,
}

impl Terms {
    /// The strictest there is: what a record that cannot be read says.
    pub const UNREADABLE: Self = Self {
        level: Level::Stopped,
        deletes: Deletes::Refused,
    };

    /// Whether a suspension that says this leaves its customer something that it did not when it said
    /// `before`, also when it is stricter in the rest.
    pub fn loosens(self, before: Self) -> bool {
        // Taken apart by name: a field added later does not build until it is decided here.
        let Self { level, deletes } = self;
        let Self {
            level: level_before,
            deletes: deletes_before,
        } = before;
        level < level_before || deletes < deletes_before
    }

    pub fn allows_deletes(self) -> bool {
        self.deletes == Deletes::Allowed
    }

    /// Whether the instances are stopped, and none starts.
    pub fn stops(self) -> bool {
        self.level == Level::Stopped
    }
}

/// The end of a suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resumed {
    /// Who resumed it.
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
}

/// The operator's note on a suspension.
///
/// At-rest format, version 1: JSON `{"v":1,"note":"<1..500 bytes>"}`, no other field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// [`VERSION`].
    pub v: u32,
    pub note: String,
}

impl Note {
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        let n: Self = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
        let ok = n.v == VERSION && (1..=MAX_REASON_BYTES).contains(&n.note.len());
        ok.then_some(n).ok_or(Unreadable)
    }
}

/// How far a suspension goes, the strictest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// The customer's changes are refused; its instances run.
    Changes,
    /// Its instances are stopped too, and none starts.
    Stopped,
}

impl Level {
    /// As it is stored and told.
    pub fn name(self) -> &'static str {
        match self {
            Self::Changes => "changes",
            Self::Stopped => "stopped",
        }
    }
}

/// Whether the customer may delete what is suspended, the strictest last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deletes {
    /// What is in it, not the organization or project suspended itself.
    Allowed,
    Refused,
}

/// A record of another version, one that does not decode, or one out of its bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a suspension record of another version, or that does not decode")]
pub struct Unreadable;

impl Hold {
    /// A stored record, if it is of this version and shape. One that is not still suspends the
    /// scope its key names.
    pub fn decode(bytes: &[u8]) -> Result<Self, Unreadable> {
        if bytes.len() > MAX_HOLD_BYTES {
            return Err(Unreadable);
        }
        let h: Self = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
        h.in_bounds().then_some(h).ok_or(Unreadable)
    }

    /// As stored. An error for a record that [`decode`](Self::decode) would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let bytes = serde_json::to_vec(self)?;
        if !self.in_bounds() || bytes.len() > MAX_HOLD_BYTES {
            return Err(serde::ser::Error::custom(
                "a suspension record out of its bounds",
            ));
        }
        Ok(bytes)
    }

    /// What it says now.
    pub fn terms(&self) -> Terms {
        Terms {
            level: self.level,
            deletes: self.deletes,
        }
    }

    /// Whether what is in what it suspends may be deleted.
    pub fn allows_deletes(&self) -> bool {
        self.terms().allows_deletes()
    }

    /// Whether it has no more changes than it may, and room left for the longest end that a resume
    /// can write.
    pub fn can_still_end(&self) -> bool {
        let mut ended = self.clone();
        // The characters that JSON writes longest: a reason has no control character.
        ended.lifted = Some(Resumed {
            by: "\u{1}".repeat(MAX_BY_BYTES),
            time: self.time,
            reason: "\"".repeat(MAX_REASON_BYTES),
        });
        self.changes.len() <= MAX_CHANGES && ended.encode().is_ok()
    }

    fn in_bounds(&self) -> bool {
        let said = |by: &str, reason: &str| {
            (1..=MAX_BY_BYTES).contains(&by.len()) && (1..=MAX_REASON_BYTES).contains(&reason.len())
        };
        let resumed = self.lifted.as_ref();
        self.v == VERSION
            && said(&self.by, &self.reason)
            && resumed.is_none_or(|l| said(&l.by, &l.reason))
    }
}

/// The suspension of the organization `org`.
pub fn org_key(org: &Name) -> Result<Key, KeyError> {
    Key::new("holds", ["orgs", org.as_str()])
}

/// The suspension of the project `project` of `org`.
pub fn project_key(org: &Name, project: &Name) -> Result<Key, KeyError> {
    Key::new(
        "holds",
        ["orgs", org.as_str(), "projects", project.as_str()],
    )
}

/// The suspension of the organization or project `of` by a record of its own (not of a project by its
/// organization's); `None` for the platform, which has none.
pub fn key_of(of: &Scope) -> Option<Result<Key, KeyError>> {
    match of {
        Scope::Organization { org } => Some(org_key(org)),
        Scope::Project { org, project } => Some(project_key(org, project)),
        _ => None,
    }
}

/// The keys of the suspensions that `of` is under: its organization's, and a project's own.
pub fn keys_over(of: &Scope) -> Result<Vec<Key>, KeyError> {
    let org = match of {
        Scope::Project { org, .. } => Some(org_key(org)),
        _ => None,
    };
    org.into_iter().chain(key_of(of)).collect()
}

/// Every suspension in force.
pub fn prefix() -> Result<Prefix, KeyError> {
    Prefix::new("holds", ["orgs"])
}

/// The resumed suspension `uid` of the organization `org`, or of its project `project`.
pub fn ended_key(org: &Name, project: Option<&Name>, uid: Uuid) -> Result<Key, KeyError> {
    let (org, uid) = (org.as_str(), uid.to_string());
    match project {
        None => Key::new("holds", ["ended", "orgs", org, &uid]),
        Some(p) => Key::new(
            "holds",
            ["ended", "orgs", org, "projects", p.as_str(), &uid],
        ),
    }
}

/// Every suspension that was resumed.
pub fn ended_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("holds", ["ended", "orgs"])
}

/// Every resumed suspension of the organization `org` and its projects, or of its project `project`.
pub fn ended_of(org: &Name, project: Option<&Name>) -> Result<Prefix, KeyError> {
    let org = org.as_str();
    match project {
        None => Prefix::new("holds", ["ended", "orgs", org]),
        Some(p) => Prefix::new("holds", ["ended", "orgs", org, "projects", p.as_str()]),
    }
}

/// The operator's note on the suspension `uid`.
pub fn note_key(uid: &str) -> Result<Key, KeyError> {
    Key::new("platform", ["holdnotes", uid])
}

/// Every note on a suspension.
pub fn notes_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["holdnotes"])
}

/// What the suspension recorded at `key` is on, one in force or one resumed. `None`: a key of another
/// shape.
pub fn suspended_at(key: &Key) -> Option<Scope> {
    let segs: Vec<&str> = key.as_str().split('/').collect();
    let (org, project) = match segs[..] {
        ["holds", "orgs", org] | ["holds", "ended", "orgs", org, _] => (org, None),
        ["holds", "orgs", org, "projects", p]
        | ["holds", "ended", "orgs", org, "projects", p, _] => (org, Some(p)),
        _ => return None,
    };
    let org = Name::new(org).ok()?;
    Some(match project {
        None => Scope::Organization { org },
        Some(p) => Scope::Project {
            org,
            project: Name::new(p).ok()?,
        },
    })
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

/// What the suspension recorded as `value` says; one that cannot be read, the strictest.
pub fn terms_in(value: &[u8]) -> Terms {
    Hold::decode(value).map_or(Terms::UNREADABLE, |h| h.terms())
}

/// The scopes whose instances are stopped, as the records under [`prefix`] name them: kept by the
/// scheduler's view and by the node index, each from its own watch. A suspension that refuses changes
/// alone is not in it: the instances under it are placed and run as any other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Suspended(BTreeSet<Scope>);

impl Suspended {
    /// Applies the suspension record at `key` (`None`: deleted): any value stops the scope the key
    /// names, also one that does not decode (logged, never its content), but one that says that it
    /// does not. The scope, if this stopped it or ended that. A key of another shape names no scope:
    /// logged, nothing is suspended.
    pub fn apply(&mut self, key: &Key, value: Option<&[u8]>) -> Option<Scope> {
        let Some((scope, true)) = scope_at(key) else {
            tracing::error!(
                key = key.as_str(),
                "a suspension under a key that names no organization or project: it suspends nothing"
            );
            return None;
        };
        if value.is_some_and(|v| Hold::decode(v).is_err()) {
            tracing::error!(
                key = key.as_str(),
                "a suspension record does not decode: what its key names is suspended all the same"
            );
        }
        let changed = if value.is_some_and(|v| terms_in(v).stops()) {
            self.0.insert(scope.clone())
        } else {
            self.0.remove(&scope)
        };
        changed.then_some(scope)
    }

    /// Whether `scope` is stopped by a record of its own (not by its organization's).
    pub fn holds(&self, scope: &Scope) -> bool {
        self.0.contains(scope)
    }

    /// Whether the resource at `key` is stopped: by its project's suspension or its organization's.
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
    fn the_suspension_record_known_answer() {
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
            lifted: None,
        };
        assert_eq!(
            String::from_utf8(hold.encode().unwrap()).unwrap(),
            String::from_utf8(V1.to_vec()).unwrap()
        );
        assert_eq!(Hold::decode(V1), Ok(hold));
    }

    /// The keys, as stored. Added, never edited.
    #[test]
    fn the_suspension_keys_known_answer() {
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

    /// A resumed suspension and a note, version 1, byte for byte. Added, never edited.
    #[test]
    fn the_lifted_suspension_and_the_note_known_answer() {
        let end = r#","lifted":{"by":"admin:ops","time":"2026-12-23T10:00:00Z","reason":"paid"}}"#;
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let bytes = format!("{}{end}", v1.strip_suffix('}').unwrap());
        let hold = Hold {
            lifted: Some(Resumed {
                by: "admin:ops".into(),
                time: OffsetDateTime::from_unix_timestamp(1_798_020_000).unwrap(),
                reason: "paid".into(),
            }),
            ..Hold::decode(V1).unwrap()
        };
        assert_eq!(String::from_utf8(hold.encode().unwrap()).unwrap(), bytes);
        assert_eq!(Hold::decode(bytes.as_bytes()), Ok(hold));

        let bytes = r#"{"v":1,"note":"ticket 4711"}"#;
        let note = Note {
            v: 1,
            note: "ticket 4711".into(),
        };
        assert_eq!(serde_json::to_string(&note).unwrap(), bytes);
        assert_eq!(Note::decode(bytes.as_bytes()), Ok(note));
        for (part, bad) in [
            (r#""v":1"#, r#""v":2"#),
            ("ticket 4711", ""),
            ("4711\"", "4711\",\"more\":1"),
        ] {
            let bad = bytes.replace(part, bad);
            assert_eq!(Note::decode(bad.as_bytes()), Err(Unreadable), "{bad}");
        }
    }

    /// The keys of a resumed suspension and of a note, as stored; what a suspension's key says it is on.
    /// Added, never edited.
    #[test]
    fn the_lifted_suspension_s_keys_known_answer() {
        let id = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
        let (acme, web, uid) = (n("acme"), n("web"), id.parse().unwrap());
        let of_org = ended_key(&acme, None, uid).unwrap();
        let of_web = ended_key(&acme, Some(&web), uid).unwrap();
        assert_eq!(of_org.as_str(), format!("holds/ended/orgs/acme/{id}"));
        let want = format!("holds/ended/orgs/acme/projects/web/{id}");
        assert_eq!(of_web.as_str(), want);
        let note = note_key(id).unwrap();
        assert_eq!(note.as_str(), format!("platform/holdnotes/{id}"));
        assert!(note.has_prefix(&notes_prefix().unwrap()));
        for (key, of) in [
            (org_key(&acme).unwrap(), org("acme")),
            (of_org, org("acme")),
            (project_key(&acme, &web).unwrap(), project("acme", "web")),
            (of_web, project("acme", "web")),
        ] {
            assert_eq!(suspended_at(&key), Some(of), "{key}");
            let ended = key.has_prefix(&ended_prefix().unwrap());
            assert_eq!(key.has_prefix(&prefix().unwrap()), !ended, "{key}");
        }
        assert_eq!(suspended_at(&note), None);
        let below = Key::new("holds", ["orgs", "acme", "projects"]).unwrap();
        assert_eq!(suspended_at(&below), None);
    }

    /// Another version, level or shape, a field more, a text empty or too long, or too large.
    #[test]
    fn a_suspension_record_out_of_its_form_is_unreadable() {
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let with = |from: &str, to: &str| {
            let s = v1.replace(from, to);
            assert_ne!(s, v1, "{from}");
            s
        };
        for bad in [
            with(r#""v":1"#, r#""v":2"#),
            with(r#""stopped""#, r#""paused""#),
            with(r#""refused""#, r#""all""#),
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

    /// A changed suspension, version 1, byte for byte. Added, never edited.
    #[test]
    fn the_changed_suspension_known_answer() {
        let entry = r#"{"by":"admin:ops","time":"2026-12-23T10:00:00Z","reason":"cleaning up","from":{"level":"stopped","deletes":"refused"},"to":{"level":"stopped","deletes":"allowed"}}"#;
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let bytes = v1
            .replace(r#""deletes":"refused""#, r#""deletes":"allowed""#)
            .replace(r#""changes":[]"#, &format!(r#""changes":[{entry}]"#));
        let before = Hold::decode(V1).unwrap();
        let mut hold = before.clone();
        hold.deletes = Deletes::Allowed;
        let change = Change {
            by: "admin:ops".into(),
            time: OffsetDateTime::from_unix_timestamp(1_798_020_000).unwrap(),
            reason: "cleaning up".into(),
            from: before.terms(),
            to: hold.terms(),
        };
        assert_eq!(serde_json::to_string(&change).unwrap(), entry);
        assert_eq!(serde_json::from_str::<Change>(entry).unwrap(), change);
        hold.changes = vec![serde_json::to_value(&change).unwrap()];
        assert_eq!(Hold::decode(bytes.as_bytes()), Ok(hold.clone()));
        assert_eq!(Hold::decode(&hold.encode().unwrap()), Ok(hold.clone()));
        assert!(hold.allows_deletes() && !before.allows_deletes());
    }

    /// A suspension has no more changes than the most, and none that leaves its resume no room.
    #[test]
    fn a_changed_suspension_keeps_room_for_its_end() {
        for (by, reason, all) in [(9, 100, true), (700, MAX_REASON_BYTES, false)] {
            let mut hold = Hold::decode(V1).unwrap();
            let change = Change {
                by: "b".repeat(by),
                time: hold.time,
                reason: "r".repeat(reason),
                from: hold.terms(),
                to: hold.terms(),
            };
            let change = serde_json::to_value(change).unwrap();
            while hold.can_still_end() {
                hold.changes.push(change.clone());
            }
            hold.changes.pop();
            let taken = hold.changes.len();
            assert!(taken > 0 && taken <= MAX_CHANGES, "{taken}");
            assert_eq!(taken == MAX_CHANGES, all, "{taken}");
            hold.lifted = Some(Resumed {
                by: "\u{1}".repeat(MAX_BY_BYTES),
                time: hold.time,
                reason: "\"".repeat(MAX_REASON_BYTES),
            });
            assert!(hold.encode().is_ok());
        }
    }

    /// What cannot be read again is not written: a record that no resume by its id finds would stay.
    /// The longest name of who asked, a signed-in person's, is under 700 bytes and fits.
    #[test]
    fn a_record_out_of_its_bounds_is_not_encoded() {
        let made = |by: usize, lifted_by: usize| {
            let mut hold = Hold::decode(V1).unwrap();
            hold.by = "x".repeat(by);
            hold.lifted = Some(Resumed {
                by: "y".repeat(lifted_by),
                time: hold.time,
                reason: "paid".into(),
            });
            hold
        };
        for (by, lifted_by) in [(700, 700), (MAX_BY_BYTES, MAX_BY_BYTES)] {
            let hold = made(by, lifted_by);
            assert_eq!(Hold::decode(&hold.encode().unwrap()), Ok(hold));
        }
        for (by, lifted_by) in [(MAX_BY_BYTES + 1, 1), (1, MAX_BY_BYTES + 1), (0, 1), (1, 0)] {
            let bad = made(by, lifted_by);
            assert!(bad.encode().is_err(), "{by} {lifted_by}");
            assert_eq!(
                Hold::decode(&serde_json::to_vec(&bad).unwrap()),
                Err(Unreadable)
            );
        }
        let mut long = made(1, 1);
        long.changes = vec!["z".repeat(MAX_HOLD_BYTES).into()];
        assert!(long.encode().is_err());
    }

    /// A record suspends the scope its key names whatever it says, and only that scope; a project
    /// is suspended by its own record or its organization's.
    #[test]
    fn a_suspension_is_of_the_scope_its_key_names() {
        let vm = |o: &str, p: &str| {
            Key::new("compute", ["orgs", o, "projects", p, "instances", "vm"]).unwrap()
        };
        let acme = org_key(&n("acme")).unwrap();
        let web = project_key(&n("acme"), &n("web")).unwrap();
        let mut f = Suspended::default();
        assert!(!f.covers(&vm("acme", "web")));
        assert_eq!(f.apply(&web, Some(V1)), Some(project("acme", "web")));
        assert_eq!(f.apply(&web, Some(b"{}")), None, "suspended already");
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

    /// A suspension that refuses changes alone, version 1, byte for byte. Added, never edited.
    #[test]
    fn the_suspension_of_changes_known_answer() {
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let bytes = v1.replace(r#""level":"stopped""#, r#""level":"changes""#);
        assert_ne!(bytes, v1);
        let hold = Hold {
            level: Level::Changes,
            ..Hold::decode(V1).unwrap()
        };
        assert_eq!(String::from_utf8(hold.encode().unwrap()).unwrap(), bytes);
        assert_eq!(Hold::decode(bytes.as_bytes()), Ok(hold));
    }

    /// Every change of what a suspension says, by whether it loosens: one that loosens in one thing and
    /// is stricter in the other does.
    #[test]
    fn what_loosens_a_suspension() {
        let said = |level, deletes| Terms { level, deletes };
        let free = said(Level::Changes, Deletes::Allowed);
        let runs = said(Level::Changes, Deletes::Refused);
        let deletes = said(Level::Stopped, Deletes::Allowed);
        let strict = said(Level::Stopped, Deletes::Refused);
        for (before, now, loosens) in [
            (free, free, false),
            (free, runs, false),
            (free, deletes, false),
            (free, strict, false),
            (runs, free, true),
            (runs, runs, false),
            (runs, deletes, true),
            (runs, strict, false),
            (deletes, free, true),
            (deletes, runs, true),
            (deletes, deletes, false),
            (deletes, strict, false),
            (strict, free, true),
            (strict, runs, true),
            (strict, deletes, true),
            (strict, strict, false),
        ] {
            assert_eq!(now.loosens(before), loosens, "{before:?} to {now:?}");
        }
        assert_eq!(terms_in(b"no record"), strict);
    }

    /// A suspension that refuses changes alone stops nothing. Made to stop, or damaged, it does; made
    /// to refuse changes alone again, it ends that as a resume does.
    #[test]
    fn a_suspension_of_changes_stops_nothing() {
        let v1 = String::from_utf8(V1.to_vec()).unwrap();
        let changes = v1.replace("stopped", "changes").into_bytes();
        let key = project_key(&n("acme"), &n("web")).unwrap();
        let web = Some(project("acme", "web"));
        let mut f = Suspended::default();
        for (value, told, stopped) in [
            (Some(&changes[..]), None, false),
            (Some(V1), web.clone(), true),
            (Some(&changes[..]), web.clone(), false),
            (Some(b"damaged"), web.clone(), true),
            (Some(&changes[..]), web, false),
            (None, None, false),
        ] {
            assert_eq!(f.apply(&key, value), told);
            assert_eq!(f.is_empty(), !stopped);
        }
    }
}
