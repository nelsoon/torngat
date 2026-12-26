//! What the formula of a custom limit can read: for each kind a closed list of fields, its view.
//!
//! - A field has the name it has in the object, except where the object's shape would leave it out:
//!   **every field is always there**, `0`, `false`, empty text or an empty list when it is not set.
//! - A field is only ever added. One that is released is never removed or renamed, and never means
//!   something else: that takes a view with another number, and the old one stays for the formulas
//!   written for it.
//! - Never in a view: user data, SSH keys, an image's full address (it can hold an access token),
//!   status, and who asks.
//!
//! A limit on volumes is on those made as volumes. A boot disk is made with its instance, and only a
//! limit on instances sees it (`resource.spec.boot_disk`).
//!
//! The formula program knows the fields from `formulas/views/`, one file for each kind, made from
//! the types here ([`declaration`]); a test fails when one is stale.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use super::{LimitedKind, LimitedMethod};
use crate::compute::{BootDisk, Capability, DiskRef, ImageRef, InstanceSpec, PowerState};
use crate::image::{ImageSource, ImageSpec, host};
use crate::network::{InterfaceRef, NetworkSpec};
use crate::storage::VolumeSpec;
use crate::{Name, Object, ObjectMeta};

/// The type of a field, as `formulas/views/` says it: `"int"`, `"bool"`, `"string"`, or one of
/// `{"list": type}`, `{"map": type}` (its keys are text) and `{"object": {field: type}}`.
pub trait Typed {
    fn declared() -> Value;
}

macro_rules! typed {
    ($($t:ty => $name:literal),*) => {
        $(impl Typed for $t {
            fn declared() -> Value {
                json!($name)
            }
        })*
    };
}
typed!(u32 => "int", u64 => "int", bool => "bool", String => "string",
    Name => "string", Capability => "string", LimitedMethod => "string");

impl<T: Typed> Typed for Vec<T> {
    fn declared() -> Value {
        json!({"list": T::declared()})
    }
}

impl<K, T: Typed> Typed for BTreeMap<K, T> {
    fn declared() -> Value {
        json!({"map": T::declared()})
    }
}

/// Declares the structs of a view and with each its type, so that the two cannot differ.
macro_rules! view {
    ($($(#[$doc:meta])* $name:ident $(<$s:ident>)? {
        $($(#[$field_doc:meta])* $field:ident: $t:ty,)*
    })*) => {
        $(
            $(#[$doc])*
            #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
            pub struct $name $(<$s>)? {
                $($(#[$field_doc])* pub $field: $t,)*
            }

            impl $(<$s: Typed>)? Typed for $name $(<$s>)? {
                fn declared() -> Value {
                    json!({"object": {$(stringify!($field): <$t>::declared()),*}})
                }
            }
        )*
    };
}

view! {
    /// An object: `resource`, and `old`.
    Seen<S> {
        name: String,
        labels: BTreeMap<String, String>,
        spec: S,
    }

    InstanceView {
        vcpus: u32,
        memory_mib: u64,
        /// `running` or `stopped`: what is asked for.
        power_state: String,
        capabilities: Vec<Capability>,
        /// An instance without one has a `size_gib` of 0.
        boot_disk: BootDiskView,
        disks: Vec<DiskView>,
        interfaces: Vec<InterfaceView>,
    }

    BootDiskView {
        volume_type: String,
        size_gib: u64,
        keep: bool,
        /// A blank disk has an empty `name`.
        image: ImageRefView,
    }

    ImageRefView {
        name: String,
        platform: bool,
    }

    DiskView {
        volume: String,
    }

    InterfaceView {
        network: String,
    }

    VolumeView {
        volume_type: String,
        size_gib: u64,
        delete_protection: bool,
    }

    ImageView {
        source: ImageSourceView,
        volume_type: String,
        description: String,
    }

    ImageSourceView {
        /// Fetched from an address; otherwise uploaded.
        fetched: bool,
        /// The host of the address given, without user, port or path: small letters, no dot at the
        /// end, an IPv6 address in its short form and without brackets. The first host only: the
        /// node follows a redirect to another.
        host: String,
    }

    NetworkView {
        /// `private` or `provider`.
        kind: String,
        /// A private network's addresses, `a.b.c.d/n`.
        cidr: String,
        /// The provider network's name.
        provider_network: String,
    }

    /// The project of the object.
    ProjectView {
        name: String,
        /// Its tags and those it has from its organization, by name.
        tags: BTreeMap<Name, Name>,
    }
}

/// How the object is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestView {
    pub method: LimitedMethod,
}

/// All that a formula can read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Input<S> {
    /// The object as it would be stored.
    pub resource: Seen<S>,
    /// The object before an update; at a create, one with nothing set.
    pub old: Seen<S>,
    pub project: ProjectView,
    pub request: RequestView,
}

impl<S: Default> Input<S> {
    pub fn create(resource: impl Into<Seen<S>>, project: ProjectView) -> Self {
        Self::new(
            LimitedMethod::Create,
            Seen::default(),
            resource.into(),
            project,
        )
    }

    pub fn update(
        old: impl Into<Seen<S>>,
        resource: impl Into<Seen<S>>,
        project: ProjectView,
    ) -> Self {
        Self::new(LimitedMethod::Update, old.into(), resource.into(), project)
    }

    fn new(method: LimitedMethod, old: Seen<S>, resource: Seen<S>, project: ProjectView) -> Self {
        Self {
            resource,
            old,
            project,
            request: RequestView { method },
        }
    }
}

/// The number of the views of this release, which is kept with each stored limit.
pub const VIEW: u32 = 1;

impl LimitedKind {
    /// The view of this kind, with its number, as the formula program is asked for it.
    pub fn view(self) -> &'static str {
        match self {
            Self::Instance => "limit/instance/1",
            Self::Volume => "limit/volume/1",
            Self::Image => "limit/image/1",
            Self::Network => "limit/network/1",
        }
    }
}

/// The view of `kind` with the type of every field: the content of its file in `formulas/views/`.
pub fn declaration(kind: LimitedKind) -> Value {
    fn fields<S: Typed>() -> Value {
        json!({
            "resource": Seen::<S>::declared(),
            "old": Seen::<S>::declared(),
            "project": ProjectView::declared(),
            "request": {"object": {"method": LimitedMethod::declared()}},
        })
    }
    let fields = match kind {
        LimitedKind::Instance => fields::<InstanceView>(),
        LimitedKind::Volume => fields::<VolumeView>(),
        LimitedKind::Image => fields::<ImageView>(),
        LimitedKind::Network => fields::<NetworkView>(),
    };
    json!({"view": kind.view(), "fields": fields})
}

// Every spec and the metadata are taken apart whole: a field added to one does not compile until it
// is in the view or left out by name.

impl<S> Seen<S> {
    fn new(metadata: &ObjectMeta, spec: S) -> Self {
        let ObjectMeta {
            name,
            scope: _,
            uid: _,
            cell: _,
            labels,
            generation: _,
            etag: _,
            create_time: _,
            update_time: _,
            delete_time: _,
        } = metadata;
        Self {
            name: name.to_string(),
            labels: labels.clone(),
            spec,
        }
    }
}

impl<So> From<&Object<InstanceSpec, So>> for Seen<InstanceView> {
    fn from(i: &Object<InstanceSpec, So>) -> Self {
        let InstanceSpec {
            vcpus,
            memory_mib,
            capabilities,
            power_state,
            claims: _,
            boot_disk,
            disks,
            interfaces,
            ssh_keys: _,
            user_data: _,
        } = &i.spec;
        let disk = |DiskRef { volume }: &DiskRef| DiskView {
            volume: volume.to_string(),
        };
        let interface = |InterfaceRef { network }: &InterfaceRef| InterfaceView {
            network: network.to_string(),
        };
        Self::new(
            &i.metadata,
            InstanceView {
                vcpus: *vcpus,
                memory_mib: *memory_mib,
                power_state: power(*power_state).to_owned(),
                capabilities: capabilities.iter().copied().collect(),
                boot_disk: boot_disk.as_ref().map(Into::into).unwrap_or_default(),
                disks: disks.iter().map(disk).collect(),
                interfaces: interfaces.iter().map(interface).collect(),
            },
        )
    }
}

impl From<&BootDisk> for BootDiskView {
    fn from(disk: &BootDisk) -> Self {
        let BootDisk {
            volume_type,
            size_gib,
            keep,
            image,
        } = disk;
        let of_image = |ImageRef { name, platform }: &ImageRef| ImageRefView {
            name: name.to_string(),
            platform: *platform,
        };
        Self {
            volume_type: volume_type.to_string(),
            size_gib: *size_gib,
            keep: *keep,
            image: image.as_ref().map(of_image).unwrap_or_default(),
        }
    }
}

impl<So> From<&Object<VolumeSpec, So>> for Seen<VolumeView> {
    fn from(v: &Object<VolumeSpec, So>) -> Self {
        let VolumeSpec {
            volume_type,
            size_gib,
            delete_protection,
        } = &v.spec;
        Self::new(
            &v.metadata,
            VolumeView {
                volume_type: volume_type.to_string(),
                size_gib: *size_gib,
                delete_protection: *delete_protection,
            },
        )
    }
}

impl<So> From<&Object<ImageSpec, So>> for Seen<ImageView> {
    fn from(i: &Object<ImageSpec, So>) -> Self {
        let ImageSpec {
            source: ImageSource { url, checksum: _ },
            volume_type,
            description,
        } = &i.spec;
        Self::new(
            &i.metadata,
            ImageView {
                source: ImageSourceView {
                    fetched: url.is_some(),
                    host: url.as_deref().and_then(host).unwrap_or_default(),
                },
                volume_type: volume_type.to_string(),
                description: description.clone(),
            },
        )
    }
}

impl<So> From<&Object<NetworkSpec, So>> for Seen<NetworkView> {
    fn from(n: &Object<NetworkSpec, So>) -> Self {
        let (kind, cidr, provider_network) = match &n.spec {
            NetworkSpec::Private { cidr } => ("private", cidr.to_string(), String::new()),
            NetworkSpec::Provider { network } => ("provider", String::new(), network.to_string()),
        };
        Self::new(
            &n.metadata,
            NetworkView {
                kind: kind.to_owned(),
                cidr,
                provider_network,
            },
        )
    }
}

/// As in the API: a formula compares with the word that a client sends.
fn power(p: PowerState) -> &'static str {
    match p {
        PowerState::Running => "running",
        PowerState::Stopped => "stopped",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::view::samples;

    fn project() -> ProjectView {
        let name = |s| Name::new(s).unwrap();
        ProjectView {
            name: "shop".into(),
            tags: BTreeMap::from([(name("env"), name("prod"))]),
        }
    }

    fn json(v: impl Serialize) -> Value {
        serde_json::to_value(v).unwrap()
    }

    /// `value` has the fields that `declared` says, no other, each of its type.
    fn is_as_declared(value: &Value, declared: &Value, at: &str) {
        match value {
            Value::Object(fields) if declared.get("object").is_some() => {
                let known = declared["object"].as_object().unwrap();
                assert_eq!(fields.len(), known.len(), "{at}");
                for (name, v) in fields {
                    is_as_declared(v, &known[name], &format!("{at}.{name}"));
                }
            }
            Value::Object(entries) => {
                for v in entries.values() {
                    is_as_declared(v, &declared["map"], at);
                }
            }
            Value::Array(all) => {
                for v in all {
                    is_as_declared(v, &declared["list"], at);
                }
            }
            Value::Number(n) => assert!(n.is_i64() && declared == "int", "{at}"),
            Value::Bool(_) => assert_eq!(declared, "bool", "{at}"),
            Value::String(_) => assert_eq!(declared, "string", "{at}"),
            Value::Null => panic!("{at} is not there"),
        }
    }

    /// The input as JSON, after a look at its declaration.
    fn seen(kind: LimitedKind, input: &impl Serialize) -> Value {
        let v = json(input);
        is_as_declared(&v, &json!({"object": declaration(kind)["fields"]}), "");
        v
    }

    /// What a formula reads of each kind, version 1. Fields are added here, never removed or
    /// renamed: a stored formula means what it meant.
    #[test]
    fn the_views_known_answers() {
        let labels = json(samples::instance().metadata.labels);
        let shop = json!({"name": "shop", "tags": {"env": "prod"}});
        let create = json!({"method": "create"});

        assert_eq!(
            seen(
                LimitedKind::Instance,
                &Input::create(&samples::instance(), project())
            ),
            json!({
                "resource": {"name": "vm", "labels": labels, "spec": {
                    "vcpus": 2,
                    "memory_mib": 2048,
                    "power_state": "running",
                    "capabilities": ["live_migratable"],
                    "boot_disk": {
                        "volume_type": "fast",
                        "size_gib": 10,
                        "keep": true,
                        "image": {"name": "debian", "platform": true},
                    },
                    "disks": [{"volume": "data"}],
                    "interfaces": [{"network": "net"}],
                }},
                "old": {"name": "", "labels": {}, "spec": {
                    "vcpus": 0,
                    "memory_mib": 0,
                    "power_state": "",
                    "capabilities": [],
                    "boot_disk": {
                        "volume_type": "",
                        "size_gib": 0,
                        "keep": false,
                        "image": {"name": "", "platform": false},
                    },
                    "disks": [],
                    "interfaces": [],
                }},
                "project": shop,
                "request": create,
            })
        );

        assert_eq!(
            seen(
                LimitedKind::Volume,
                &Input::create(&samples::volume(), project())
            ),
            json!({
                "resource": {"name": "vm-boot", "labels": labels, "spec":
                    {"volume_type": "fast", "size_gib": 10, "delete_protection": true}},
                "old": {"name": "", "labels": {}, "spec":
                    {"volume_type": "", "size_gib": 0, "delete_protection": false}},
                "project": shop,
                "request": create,
            })
        );

        assert_eq!(
            seen(
                LimitedKind::Image,
                &Input::create(&samples::image(), project())
            ),
            json!({
                "resource": {"name": "debian", "labels": labels, "spec": {
                    "source": {"fetched": true, "host": "images.example"},
                    "volume_type": "fast",
                    "description": "Debian",
                }},
                "old": {"name": "", "labels": {}, "spec": {
                    "source": {"fetched": false, "host": ""},
                    "volume_type": "",
                    "description": "",
                }},
                "project": shop,
                "request": create,
            })
        );

        for (network, spec) in samples::networks()[1..].iter().zip([
            json!({"kind": "private", "cidr": "192.0.2.0/24", "provider_network": ""}),
            json!({"kind": "provider", "cidr": "", "provider_network": "public"}),
        ]) {
            assert_eq!(
                seen(LimitedKind::Network, &Input::create(network, project())),
                json!({
                    "resource": {"name": "net", "labels": labels, "spec": spec},
                    "old": {"name": "", "labels": {}, "spec":
                        {"kind": "", "cidr": "", "provider_network": ""}},
                    "project": shop,
                    "request": create,
                })
            );
        }
    }

    #[test]
    fn a_formula_reads_an_object_before_and_after_its_update() {
        let before = samples::volume();
        let mut after = before.clone();
        after.spec.size_gib = 20;
        let v = seen(
            LimitedKind::Volume,
            &Input::update(&before, &after, project()),
        );
        assert_eq!(v["old"]["spec"]["size_gib"], 10);
        assert_eq!(v["resource"]["spec"]["size_gib"], 20);
        assert_eq!(v["request"], json!({"method": "update"}));
    }

    /// A formula compares with the words of the API.
    #[test]
    fn the_words_of_a_view_are_those_of_the_api() {
        for i in samples::instances() {
            let seen = Seen::from(&i).spec;
            assert_eq!(json(seen.power_state), json(i.spec.power_state));
            assert_eq!(json(seen.capabilities), json(&i.spec.capabilities));
        }
        for n in samples::networks() {
            let kind = Seen::from(&n).spec.kind;
            assert!(json(&n.spec).get(&kind).is_some(), "{kind}");
        }
        let mut bare = samples::instance();
        bare.spec.boot_disk = None;
        assert_eq!(Seen::from(&bare).spec.boot_disk, BootDiskView::default());
    }

    /// The host alone, and one spelling of each: a limit on it is not passed by writing it
    /// otherwise. The rest of the address can hold a token.
    #[test]
    fn a_formula_reads_the_host_of_an_image_and_no_more_of_its_address() {
        let source = |url: Option<&str>| {
            let mut i = samples::image();
            i.spec.source.url = url.map(str::to_owned);
            Seen::from(&i).spec.source
        };
        for (url, host) in [
            (
                "https://images.example/a/b.qcow2?token=s3cret",
                "images.example",
            ),
            ("https://images.example?token=s3cret", "images.example"),
            ("https://images.example:8443/a", "images.example"),
            ("https://Images.EXAMPLE/a", "images.example"),
            ("https://images.example./a", "images.example"),
            ("https://192.0.2.7:443/a", "192.0.2.7"),
            ("https://[2001:DB8:0:0::7]:443/a", "2001:db8::7"),
            ("https://[2001:db8::7]/a", "2001:db8::7"),
            ("https://[::ffff:192.0.2.7]/a", "192.0.2.7"),
            ("https://[::FFFF:c000:207]/a", "192.0.2.7"),
        ] {
            assert!(crate::image::valid_url(url), "{url}");
            let seen = source(Some(url));
            assert_eq!((seen.fetched, seen.host.as_str()), (true, host), "{url}");
        }
        assert_eq!(source(None), ImageSourceView::default());
        // An address with a user is no image's; nothing of it would be shown either.
        let user = source(Some("https://ann:s3cret@images.example/a"));
        assert_eq!((user.fetched, user.host.as_str()), (true, ""));
    }

    /// `formulas/views/` as this release makes it. After a change of a view:
    /// `TORNGAT_WRITE_VIEWS=1 cargo test -p torngat-api formula_views`.
    #[test]
    fn the_files_of_the_formula_views_are_not_stale() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formulas/views");
        let mut files = Vec::new();
        for kind in LimitedKind::ALL {
            let file = format!("{}.json", kind.view().replace('/', "-"));
            let content = format!("{:#}\n", declaration(kind));
            if std::env::var_os("TORNGAT_WRITE_VIEWS").is_some() {
                std::fs::write(dir.join(&file), &content).unwrap();
            }
            let found = std::fs::read_to_string(dir.join(&file)).unwrap();
            assert_eq!(found, content, "{file} is stale: see this test's comment");
            files.push(file);
        }
        let mut found: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        found.sort();
        assert_eq!(found, files);
    }
}
