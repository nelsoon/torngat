//! An instance, a volume, an image or a network is what its store key says (#571): its scope and its
//! name are read from the key, and written over what the record says of itself. The seam's lists go
//! by the key, so who may write a customer's keys reaches nothing of another scope by what it writes
//! in a record.
//!
//! The one place that builds these keys, reads them back and decodes these records, for the
//! controller and for the operations of the seam. The seam's checks of a call look at no value.

use std::borrow::Cow;

use serde::Serialize;
use serde::de::{DeserializeOwned, Error as _};
use torngat_api::compute::Instance;
use torngat_api::identity::IdentityProvider;
use torngat_api::image::{Image, ImagePhase, ImageStatus};
use torngat_api::network::{HostNetwork, Network, NetworkStatus, ProviderNetwork};
use torngat_api::node::Node;
use torngat_api::operation::OperationError;
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{StoragePool, Volume, VolumeType};
use torngat_api::{Name, Object, ObjectMeta, Scope};
use torngat_store::{Key, KeyError};
use uuid::Uuid;

/// How the create of the image with this status ended, if it did: with no error once it is ready. For
/// the leader, which ends the create's operation, and for a delete that comes before its pass.
pub fn image_create_ended(status: &ImageStatus) -> Option<Option<OperationError>> {
    match status.phase {
        ImagePhase::Ready => Some(None),
        ImagePhase::Failed => Some(Some(OperationError {
            code: "INTERNAL".into(),
            reason: None,
            message: (status.message.clone()).unwrap_or_else(|| "the import failed".into()),
        })),
        _ => None,
    }
}

/// `compute/<scope>/instances/<name>`.
pub fn instance_key(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    let mut s = scope.segments();
    s.extend(["instances", name.as_str()]);
    Key::new("compute", s)
}

/// `storage/[<scope>/]volumes/<name>`: like the API server, an object of the platform has no scope
/// segment.
pub fn volume_key(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    Key::new("storage", scoped(scope, "volumes", name))
}

/// `images/[<scope>/]images/<name>`.
pub fn image_key(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    Key::new("images", scoped(scope, "images", name))
}

/// `network/[<scope>/]networks/<name>`.
pub fn network_key(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    Key::new("network", scoped(scope, "networks", name))
}

fn scoped<'a>(scope: &'a Scope, kind: &'a str, name: &'a Name) -> Vec<&'a str> {
    let mut s = match scope {
        Scope::Platform => vec![],
        s => s.segments(),
    };
    s.extend([kind, name.as_str()]);
    s
}

/// The scope and the name that `build` makes `key` of: `None` when there are none, so when it does not
/// build `key` again from what is read.
fn parts(key: &Key, build: Build) -> Option<(Scope, Name)> {
    let segs: Vec<&str> = key.as_str().split('/').skip(1).collect();
    let [scope @ .., _, name] = segs.as_slice() else {
        return None;
    };
    let new = |s: &str| Name::new(s).ok();
    let scope = match scope {
        [] | ["platform"] => Scope::Platform,
        ["orgs", org] => Scope::Organization { org: new(org)? },
        ["orgs", org, "projects", project] => Scope::Project {
            org: new(org)?,
            project: new(project)?,
        },
        _ => return None,
    };
    let name = new(name)?;
    (build(&scope, &name).is_ok_and(|k| k == *key)).then_some((scope, name))
}

type Build = fn(&Scope, &Name) -> Result<Key, KeyError>;

/// A kind of object whose record is in a scope.
pub trait Scoped: Serialize + DeserializeOwned {
    /// What builds its key.
    const KEY: Build;
    fn metadata(&mut self) -> &mut ObjectMeta;
}

/// The scope and the name of the record of kind `T` at `key`; `None` for a key that is not of this kind.
pub fn place<T: Scoped>(key: &Key) -> Option<(Scope, Name)> {
    parts(key, T::KEY)
}

/// A record in the scope and under the name of its key.
#[derive(Debug)]
pub struct Read<T> {
    pub record: T,
    /// Whether what is stored says another scope or another name.
    pub corrected: bool,
}

impl<T: Serialize> Read<T> {
    /// What to give out for `stored`, which this was read from: the same bytes unless the record was
    /// corrected.
    pub fn bytes<'a>(&self, stored: &'a [u8]) -> Result<Cow<'a, [u8]>, serde_json::Error> {
        if self.corrected {
            return Ok(serde_json::to_vec(&self.record)?.into());
        }
        Ok(stored.into())
    }
}

/// The record `bytes` stored at `key`, in the scope and under the name that the key says. An error for
/// bytes that do not decode, and for a key that is not of this kind.
pub fn read<T: Scoped>(key: &Key, bytes: &[u8]) -> Result<Read<T>, serde_json::Error> {
    let mut record: T = serde_json::from_slice(bytes)?;
    let Some((scope, name)) = place::<T>(key) else {
        return Err(serde_json::Error::custom("not a key of this kind"));
    };
    let m = record.metadata();
    let corrected = m.scope != scope || m.name != name;
    (m.scope, m.name) = (scope, name);
    Ok(Read { record, corrected })
}

/// The uid that a stored object says, read alone: also of one that does not decode as its kind.
pub fn uid(value: &[u8]) -> Option<Uuid> {
    let v: serde_json::Value = serde_json::from_slice(value).ok()?;
    v.pointer("/metadata/uid")?.as_str()?.parse().ok()
}

/// `value` as the record of the identity provider `name` of `of`, an organization or the platform;
/// `None`: it is none that can be used.
pub fn identity_provider(of: &Scope, name: &str, value: &[u8]) -> Option<IdentityProvider> {
    // Serde alone reads a list too, as the fields in their order, and takes `disabled` for false when
    // it is not there: right for a request, not for a record, where it is the emergency stop.
    let stored: serde_json::Value = serde_json::from_slice(value).ok()?;
    stored.pointer("/spec/disabled")?;
    let read: IdentityProvider = serde_json::from_slice(value).ok()?;
    let m = &read.metadata;
    let its_own = m.scope == *of && m.name.as_str() == name && !m.uid.is_nil();
    let can_be = read.status.keys_generation < u64::MAX && read.spec.validate().is_ok();
    (its_own && can_be).then_some(read)
}

/// What a store record is decoded as, with its key.
pub trait Record: DeserializeOwned {
    fn decode(_key: &Key, bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

/// Kinds whose record is what its key says ([`read`]).
macro_rules! scoped {
    ($($t:ty: $key:path),*) => {$(
        impl Scoped for $t {
            const KEY: Build = $key;
            fn metadata(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
        }
        impl Record for $t {
            fn decode(key: &Key, bytes: &[u8]) -> Result<Self, serde_json::Error> {
                Ok(read(key, bytes)?.record)
            }
        }
    )*};
}
scoped!(
    Instance: instance_key,
    Volume: volume_key,
    Image: image_key,
    Network: network_key,
    // A network whose status alone is changed: its spec stays as it is stored.
    Object<serde_json::Value, NetworkStatus>: network_key
);

/// Of the records of one kind that say one uid, at `keys`, the one that is used (#571): the only one, or
/// the only one at a key that the customers' caller cannot write. `None`: which one is honest cannot
/// be told.
pub fn used<'a>(keys: impl IntoIterator<Item = &'a Key>) -> Option<&'a Key> {
    let mut keys = keys.into_iter();
    let first = keys.next()?;
    let Some(second) = keys.next() else {
        return Some(first);
    };
    let mut ours = [first, second]
        .into_iter()
        .chain(keys)
        .filter(|k| !crate::TENANT_WRITES.holds_key(k.as_str()));
    ours.next().filter(|_| ours.next().is_none())
}

// Of the platform alone, which no customers' program writes: as they are stored.
impl Record for HostNetwork {}
impl Record for ImageSettings {}
impl Record for Node {}
impl Record for ProviderNetwork {}
impl Record for StoragePool {}
impl Record for VolumeType {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use serde_json::json;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    fn scopes() -> [Scope; 5] {
        let project = |org, project| Scope::Project {
            org: n(org),
            project: n(project),
        };
        [
            Scope::Platform,
            Scope::Organization { org: n("acme") },
            project("acme", "web"),
            project("system", "tools"),
            // Names that are words of a key.
            project("orgs", "projects"),
        ]
    }

    const KINDS: [(Build, &str); 4] = [
        (instance_key, "instances"),
        (volume_key, "volumes"),
        (image_key, "images"),
        (network_key, "networks"),
    ];

    /// Of the records of one uid, one at a key that the customers' caller cannot write is the one used
    /// (#571), wherever it is among them; without exactly one such record, none is, unless it is alone.
    /// The kinds this is asked of are on that caller's list under `orgs` alone, and not under the
    /// platform's own organization: the rule rests on it.
    #[test]
    fn a_customers_record_is_never_used_before_one_of_the_platform() {
        let [platform, _, acme, system, other] = scopes();
        for (build, kind) in &KINDS[..3] {
            let at = |s: &Scope, name| build(s, &n(name)).unwrap();
            for s in scopes() {
                let customers = s != platform && s != system;
                let listed = crate::TENANT_WRITES.holds_key(at(&s, "a").as_str());
                assert_eq!(listed, customers, "{kind} of {s:?}");
            }
            for ours in [at(&platform, "a"), at(&system, "a")] {
                let (x, y) = (at(&acme, "a"), at(&other, "a"));
                for keys in [[&ours, &x, &y], [&x, &ours, &y], [&x, &y, &ours]] {
                    assert_eq!(used(keys), Some(&ours));
                }
                assert_eq!(used([&ours]), Some(&ours));
                assert_eq!(used([&x]), Some(&x));
                assert_eq!(used([&x, &y]), None);
            }
            assert_eq!(used([&at(&system, "a"), &at(&platform, "a")]), None);
        }
        assert_eq!(used([]), None);
    }

    /// Each builder's key reads back as what it was built of, whatever the scope, also under names
    /// that are words of a key; and no other builder's reads it.
    #[test]
    fn a_key_reads_back_as_what_it_was_built_of() {
        for (i, (build, _)) in KINDS.iter().enumerate() {
            for scope in scopes() {
                for name in ["web", "volumes", "instances", "images", "networks", "orgs"] {
                    let key = build(&scope, &n(name)).unwrap();
                    assert_eq!(parts(&key, *build), Some((scope.clone(), n(name))));
                    for (j, (other, _)) in KINDS.iter().enumerate() {
                        assert!(i == j || parts(&key, *other).is_none(), "{key:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_key_that_does_not_read_back_is_unreadable() {
        let volume = |scope: &Scope| {
            json!({"metadata": {"name": "a", "scope": scope},
            "spec": {"volume_type": "fast", "size_gib": 1}})
        };
        let bytes = serde_json::to_vec(&volume(&scopes()[2])).unwrap();
        for segs in [
            &["a"][..],
            &["platform", "volumes", "a"],
            &["orgs", "acme", "projects", "web", "volumes"],
            &["orgs", "acme", "projects", "web", "disks", "a"],
            &["orgs", "acme", "projects", "web", "volumes", "a", "b"],
            &["orgs", "acme", "folders", "web", "volumes", "a"],
            &["orgs", "acme", "projects", "9web", "volumes", "a"],
        ] {
            let key = Key::new("storage", segs.iter().copied()).unwrap();
            assert!(read::<Volume>(&key, &bytes).is_err(), "{key:?}");
        }
        let key = volume_key(&scopes()[2], &n("a")).unwrap();
        assert!(!read::<Volume>(&key, &bytes).unwrap().corrected);
        assert!(read::<Volume>(&key, b"{}").is_err());
    }

    /// Each of the four kinds, in the platform's scope too: a record that says another scope, or
    /// another name, is of its key's; nothing else of it changes, and an honest one keeps its bytes.
    #[test]
    fn the_key_wins_over_what_a_record_says() {
        fn check<T: Scoped>(spec: serde_json::Value) {
            let bytes = |scope: &Scope, name: &str| {
                let m = json!({"name": name, "scope": scope, "uid": uuid::Uuid::from_u128(7),
                    "labels": {"a": "b"}, "generation": 3});
                serde_json::to_vec(&json!({"metadata": m, "spec": spec})).unwrap()
            };
            let stored = |b: &[u8]| serde_json::to_vec(&serde_json::from_slice::<T>(b).unwrap());
            for at in scopes() {
                let key = T::KEY(&at, &n("a")).unwrap();
                let honest = bytes(&at, "a");
                for (scope, name) in scopes().iter().flat_map(|s| [(s, "a"), (s, "b")]) {
                    let bytes = bytes(scope, name);
                    let read = read::<T>(&key, &bytes).unwrap();
                    assert_eq!(read.corrected, *scope != at || name != "a", "{key:?}");
                    let now = serde_json::to_vec(&read.record).unwrap();
                    assert_eq!(now, stored(&honest).unwrap(), "{key:?}");
                    let given = if read.corrected { &now } else { &bytes };
                    assert_eq!(*read.bytes(&bytes).unwrap(), given[..], "{key:?}");
                }
            }
        }
        check::<Instance>(json!({"vcpus": 1, "memory_mib": 64}));
        check::<Volume>(json!({"volume_type": "fast", "size_gib": 1}));
        let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
        check::<Image>(json!({"source": source, "volume_type": "fast"}));
        check::<Network>(json!({"private": {"cidr": "10.0.0.0/24"}}));
    }
}
