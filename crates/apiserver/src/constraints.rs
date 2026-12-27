//! The limits of an organization (#561): their route, and what asks them.
//!
//! They bind what a request makes or makes larger in a project, whoever sends it: a person, an
//! account, and the administrator's key too, which can change them. The organization's own limits
//! ([`crate::custom_limits`]) are asked with them, of every create and change of a kind that they are
//! on, and what is said here of both holds for those too. Nothing else asks them: what
//! the platform writes by itself (the boot disk of an instance that was let in, the volumes of an
//! image) follows from a request that did, and a restore writes back what the backup holds, the
//! limits with the rest.
//!
//! They are read for each attempt of a write, and the write is on the condition that they are as
//! read, or still absent ([`held`]). So no limit set in between is passed by: the write fails and
//! the request is checked against the new ones. That is apart from the proof of the request
//! ([`crate::auth::proof`]), which a change of the limits does not move.
//!
//! The gate comes first: who may not make a thing at all is told that, and nothing of the limits.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::Serialize;
use torngat_api::compute::{InstanceSpec, PowerState};
use torngat_api::constraints::{
    self as limits, Constraints, ConstraintsRecord, ConstraintsSpec, ProjectImages,
    PutConstraintsRequest, Unreadable, Violation,
};
use torngat_api::custom_limit::LimitedKind;
use torngat_api::custom_limit::views::{ImageView, InstanceView, NetworkView, Seen, VolumeView};
use torngat_api::image::ImageSpec;
use torngat_api::network::{
    HostNetworkSpec, NetworkSpec, PoolScope, ProviderNetwork, ProviderNetworkSpec,
};
use torngat_api::storage::{StoragePoolSpec, VolumeSpec, VolumeTypeSpec};
use torngat_api::{Name, Object, Scope};
use torngat_iam::Principal;
use torngat_store::{Condition, Key, Operation, StoreError, Versioned};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::invalid;
use crate::custom_limits::judged;
use crate::handlers::{body, in_own_task, name, now, store_key};
use crate::merge::Flat;
use crate::networks::{PROVIDER_NETWORKS, exists};
use crate::revision::{etag, etag_position};
use crate::tenancy::{log_change, path, transact_within};
use crate::{ApiError, AppState};

// ---------- what a request asks ----------

/// What a request asks that a limit may be on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Ask<'a> {
    Vcpus(u32),
    MemoryMib(u64),
    /// The size of a volume, and the field that says it.
    VolumeGib(&'static str, u64),
    /// An image fetched from an address (`true`), or uploaded.
    Image(bool),
    /// A network on this provider network.
    On(&'a Name),
}

/// A spec that objects are made of: what a create or a change of one must be checked with, so that
/// none goes without. Every kind says both for itself.
pub(crate) trait Asks: Sized {
    /// The volume type it names: its record is a condition of the create.
    fn volume_type(&self) -> Option<&Name>;

    /// What it asks more than `old`, the object's spec before; `None`: all of it, as it is made.
    /// What does not grow asks nothing: a limit set since then is on nobody's way.
    fn asks(&self, old: Option<&Self>) -> Vec<Ask<'_>>;

    /// What a custom limit reads of an object of it.
    type View: Default + Serialize + Send + Sync + 'static;

    /// The kind that a custom limit names for it, and the object `of` as its formula reads it.
    /// `None`: no custom limit is ever on it.
    fn seen<So>(of: &Object<Self, So>) -> Option<(LimitedKind, Seen<Self::View>)>;

    /// Whether all that it changes of `old` is that it stops.
    fn only_stops(&self, _old: &Self) -> bool {
        false
    }
}

/// `ask` of `new`, if that is more than there was.
fn more<'a, T: PartialOrd>(old: Option<T>, new: T, ask: impl Fn(T) -> Ask<'a>) -> Option<Ask<'a>> {
    old.is_none_or(|old| new > old).then(|| ask(new))
}

impl Asks for InstanceSpec {
    fn volume_type(&self) -> Option<&Name> {
        self.boot_disk.as_ref().map(|b| &b.volume_type)
    }

    fn asks(&self, old: Option<&Self>) -> Vec<Ask<'_>> {
        let boot = |s: &Self| s.boot_disk.as_ref().map(|b| b.size_gib);
        let disk = |gib| Ask::VolumeGib("spec.boot_disk.size_gib", gib);
        let asks = [
            more(old.map(|o| o.vcpus), self.vcpus, Ask::Vcpus),
            more(old.map(|o| o.memory_mib), self.memory_mib, Ask::MemoryMib),
            boot(self).and_then(|gib| more(old.and_then(boot), gib, disk)),
        ];
        asks.into_iter().flatten().collect()
    }

    type View = InstanceView;

    fn seen<So>(of: &Object<Self, So>) -> Option<(LimitedKind, Seen<InstanceView>)> {
        Some((LimitedKind::Instance, of.into()))
    }

    fn only_stops(&self, old: &Self) -> bool {
        let stopped = Self {
            power_state: PowerState::Stopped,
            ..old.clone()
        };
        *self == stopped
    }
}

impl Asks for VolumeSpec {
    fn volume_type(&self) -> Option<&Name> {
        Some(&self.volume_type)
    }

    fn asks(&self, old: Option<&Self>) -> Vec<Ask<'_>> {
        let size = |gib| Ask::VolumeGib("spec.size_gib", gib);
        let grows = more(old.map(|o| o.size_gib), self.size_gib, size);
        grows.into_iter().collect()
    }

    type View = VolumeView;

    fn seen<So>(of: &Object<Self, So>) -> Option<(LimitedKind, Seen<VolumeView>)> {
        Some((LimitedKind::Volume, of.into()))
    }
}

impl Asks for ImageSpec {
    fn volume_type(&self) -> Option<&Name> {
        Some(&self.volume_type)
    }

    /// Its source never changes.
    fn asks(&self, old: Option<&Self>) -> Vec<Ask<'_>> {
        let new = old.is_none().then(|| Ask::Image(self.source.url.is_some()));
        new.into_iter().collect()
    }

    type View = ImageView;

    fn seen<So>(of: &Object<Self, So>) -> Option<(LimitedKind, Seen<ImageView>)> {
        Some((LimitedKind::Image, of.into()))
    }
}

impl Asks for NetworkSpec {
    fn volume_type(&self) -> Option<&Name> {
        None
    }

    /// The provider network it is on never changes.
    fn asks(&self, old: Option<&Self>) -> Vec<Ask<'_>> {
        match self {
            Self::Provider { network } if old.is_none() => vec![Ask::On(network)],
            _ => Vec::new(),
        }
    }

    type View = NetworkView;

    fn seen<So>(of: &Object<Self, So>) -> Option<(LimitedKind, Seen<NetworkView>)> {
        Some((LimitedKind::Network, of.into()))
    }
}

/// The specs of the platform's own objects, which are in no organization.
macro_rules! of_the_platform {
    ($($spec:ty),*) => {$(
        impl Asks for $spec {
            fn volume_type(&self) -> Option<&Name> {
                None
            }

            fn asks(&self, _: Option<&Self>) -> Vec<Ask<'_>> {
                Vec::new()
            }

            type View = ();

            fn seen<So>(_: &Object<Self, So>) -> Option<(LimitedKind, Seen<()>)> {
                None
            }
        }
    )*};
}
of_the_platform!(
    ProviderNetworkSpec,
    VolumeTypeSpec,
    HostNetworkSpec,
    StoragePoolSpec
);

// ---------- the check ----------

/// Checks the object `new` in `scope`, as it would be stored, a create or a change of `old`, against
/// the limits of its organization, as they are now: refused with every limit it goes over, those of
/// the organization's own that are false too, or the conditions that they are still these, for the
/// write. None when nothing is asked, or of the platform, which has no limits. A record that cannot be
/// read refuses with `503`: it is never taken for no limit.
///
/// A limit that the request goes over is said also when another cannot be asked: nothing that is
/// answered later would let it pass.
pub(crate) async fn held<S: Asks, So>(
    st: &AppState,
    scope: &Scope,
    old: Option<&Object<S, So>>,
    new: &Object<S, So>,
) -> Result<Vec<Condition>, ApiError> {
    let asks = new.spec.asks(old.map(|old| &old.spec));
    let fixed = fixed(st, scope, &asks);
    let (fixed, own) = tokio::join!(fixed, judged(st, scope, old, new));
    let (mut over, as_read) = fixed?;
    let own = match own {
        Err(_) if !over.is_empty() => return Err(ApiError::ConstraintViolated(over)),
        own => own?,
    };
    over.extend(own.over);
    if !over.is_empty() {
        return Err(ApiError::ConstraintViolated(over));
    }
    if !own.failed.is_empty() {
        return Err(ApiError::ConstraintFailed(own.failed));
    }
    Ok(as_read.into_iter().chain(own.as_read).collect())
}

/// What `asks` go over of the fixed limits, and the condition that these are as read, if they were.
async fn fixed(
    st: &AppState,
    scope: &Scope,
    asks: &[Ask<'_>],
) -> Result<(Vec<(String, Violation)>, Option<Condition>), ApiError> {
    let (Scope::Project { org, .. } | Scope::Organization { org }) = scope else {
        return Ok((Vec::new(), None));
    };
    if asks.is_empty() {
        return Ok((Vec::new(), None));
    }
    let key = constraints_key(org)?;
    let (spec, as_read) = match st.seam.get(&key).await? {
        None => (ConstraintsSpec::default(), Condition::Absent { key }),
        Some(v) => {
            let read = ConstraintsRecord::decode(&v.value);
            let record = read.map_err(|e| {
                log_unreadable(org, e);
                ApiError::LimitsUnreadable(org.clone())
            })?;
            let revision = v.revision;
            (record.spec, Condition::Revision { key, revision })
        }
    };
    let mut over = Vec::new();
    for ask in asks {
        // The one that takes a read, made only when it counts.
        let external = match ask {
            Ask::On(network) if !spec.network.external_networks => {
                let found: Option<ProviderNetwork> =
                    exists(st, &PROVIDER_NETWORKS, &Scope::Platform, network).await?;
                found.is_none_or(|p| p.spec.pool.scope == PoolScope::External)
            }
            _ => false,
        };
        over.extend(violation(&spec, *ask, external, org));
    }
    Ok((over, Some(as_read)))
}

/// The limit of `spec` that `ask` goes over, and what is said of it. `external`: the provider network
/// that it names is one.
fn violation(
    spec: &ConstraintsSpec,
    ask: Ask<'_>,
    external: bool,
    org: &Name,
) -> Option<(String, Violation)> {
    let at_most = |limited, field, asked: u64, limit: Option<u64>| {
        let limit = limit.filter(|limit| asked > *limit)?;
        let text = format!("{field} is {asked}: orgs/{org} allows at most {limit} ({limited})");
        Some((text, Violation::new(limited, field, limit, org)))
    };
    let not = |limited, field, limit: &str, allows: &str| {
        let text = format!("{field}: orgs/{org} allows {allows} ({limited})");
        Some((text, Violation::new(limited, field, limit, org)))
    };
    let largest = spec.compute.max_instance;
    match ask {
        Ask::Vcpus(n) => {
            let limit = largest.vcpus.map(u64::from);
            at_most(limits::MAX_INSTANCE, "spec.vcpus", n.into(), limit)
        }
        Ask::MemoryMib(n) => {
            let limit = largest.memory_mib;
            at_most(limits::MAX_INSTANCE, "spec.memory_mib", n, limit)
        }
        Ask::VolumeGib(field, n) => {
            at_most(limits::MAX_VOLUME, field, n, spec.storage.max_volume_gib)
        }
        Ask::Image(fetched) => {
            let (limited, field) = (limits::PROJECT_IMAGES, "spec.source");
            match spec.compute.project_images {
                ProjectImages::UploadsOnly if fetched => not(
                    limited,
                    field,
                    "uploads_only",
                    "only images that are uploaded",
                ),
                ProjectImages::None => not(limited, field, "none", "no image of a project's own"),
                ProjectImages::Any | ProjectImages::UploadsOnly => None,
            }
        }
        Ask::On(_) if external => not(
            limits::EXTERNAL_NETWORKS,
            "spec.provider.network",
            "false",
            "no network with external addresses",
        ),
        Ask::On(_) => None,
    }
}

// ---------- the route ----------

type Body<T> = Result<Json<T>, JsonRejection>;

/// Where the limits of `org` are. Not below its state key: a change of them decides nothing of who may
/// do what.
fn constraints_key(org: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "constraints"])
}

fn log_unreadable(org: &Name, why: Unreadable) {
    tracing::error!(%org, error = %why, "the stored limits of an organization cannot be used");
}

/// The limits stored in `v`. One that cannot be read is said to be so, to be set again.
fn answer(st: &AppState, org: &Name, v: Option<Versioned>) -> Constraints {
    let revision = v.as_ref().map_or(0, |v| v.revision);
    let read = v.map(|v| ConstraintsRecord::decode(&v.value));
    let none = Constraints {
        spec: None,
        etag: etag(st.cluster, revision),
        update_time: None,
        unreadable: false,
    };
    match read {
        None => Constraints {
            spec: Some(ConstraintsSpec::default()),
            ..none
        },
        Some(Ok(r)) => Constraints {
            spec: Some(r.spec),
            update_time: Some(r.update_time),
            ..none
        },
        Some(Err(e)) => {
            log_unreadable(org, e);
            Constraints {
                unreadable: true,
                ..none
            }
        }
    }
}

pub async fn get_constraints(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
) -> Result<Show<Constraints>, ApiError> {
    authorized.there()?;
    let org = name("organization", &org)?;
    let found = st.seam.get(&constraints_key(&org)?).await?;
    Ok(Show(answer(&st, &org, found)))
}

/// Replaces all the limits, on the condition that they are those the etag is of: the one of none
/// (revision 0) while nobody set any. One that cannot be read is replaced the same way. What only
/// the platform sets may be sent as it was read, and is refused when it is not what is there now.
pub async fn put_constraints(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Flat<PutConstraintsRequest, Constraints>>,
) -> Result<Show<Constraints>, ApiError> {
    let asked = body(b)?;
    asked.change.spec.validate().map_err(invalid)?;
    let org = name("organization", &org)?;
    let key = constraints_key(&org)?;
    let sent_at = etag_position(st.cluster, &asked.change.etag)?;
    if asked.compares(&authorized).await? {
        let found = st.seam.get(&key).await?;
        // Of other limits than those the etag is of, the write says that they changed.
        if found.as_ref().map_or(0, |v| v.revision) == sent_at {
            asked.compare(&answer(&st, &org, found))?;
        }
    }
    let as_read = match sent_at {
        0 => Condition::Absent { key: key.clone() },
        revision => Condition::Revision {
            key: key.clone(),
            revision,
        },
    };
    let record = ConstraintsRecord::new(asked.change.spec, now(), by.author());
    let value = record.encode()?;
    let within = authorized.within()?;
    in_own_task(async move {
        let put = Operation::Put {
            key,
            value: value.clone(),
        };
        let done = transact_within(&within, vec![as_read], vec![put]).await?;
        let object = path(&within.of);
        log_change(&by, "limits of", &object, within.uid, "changed", &done);
        match done {
            Ok(revision) => Ok(Show(answer(&st, &org, Some(Versioned { value, revision })))),
            Err(StoreError::ConditionFailed { .. }) => Err(ApiError::Aborted(
                "the limits changed: read them again and retry".into(),
            )),
            Err(e) => Err(e.into()),
        }
    })
    .await
}
