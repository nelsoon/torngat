//! Images: disk contents that boot disks are made from.
//!
//! An image is imported once, into a read-only, encrypted volume of the image's volume type. The
//! operator publishes *platform* images that every project can use; a project can import its own.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::Name;
use crate::meta::Object;

pub type Image = Object<ImageSpec, ImageStatus>;

pub const MAX_URL_LEN: usize = 2048;
/// Suffix of the name of the volume that holds an image.
const IMAGE_SUFFIX: &str = "-image";
/// Suffix of the name of the volume that an image is downloaded into.
const STAGING_SUFFIX: &str = "-staging";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageError {
    #[error(
        "source.url must be an https:// URL of at most {MAX_URL_LEN} printable ASCII characters, with a host and no user name, password or fragment; an IPv4 address is written a.b.c.d"
    )]
    Url,
    #[error("the checksum must be lowercase hex: 64 digits for sha256, 128 for sha512")]
    Checksum,
    #[error(
        "description is longer than {} bytes or has control characters",
        crate::storage::MAX_DESCRIPTION_LEN
    )]
    Description,
    #[error("the image's name is too long for its volumes' (\"<name>-staging\")")]
    Name,
    #[error("only the description of an image can change")]
    Immutable,
}

/// The expected digest of the downloaded file, lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Checksum {
    Sha256(String),
    Sha512(String),
}

impl Checksum {
    fn validate(&self) -> Result<(), ImageError> {
        let (hex, len) = match self {
            Checksum::Sha256(h) => (h, 64),
            Checksum::Sha512(h) => (h, 128),
        };
        let ok = hex.len() == len && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if ok {
            Ok(())
        } else {
            Err(ImageError::Checksum)
        }
    }
}

/// Where the image comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageSource {
    /// The `https` address that the image is downloaded from, a public one. Without one, the image is
    /// uploaded through the API.
    ///
    /// Downloaded by a node. Only public addresses are reached, unless the operator allows others
    /// for platform images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub checksum: Checksum,
}

/// The host of `url`, an https one, and the port if it names one: what follows the last colon that is
/// not an IPv6 literal's own.
fn host_and_port(url: &str) -> Option<(&str, Option<&str>)> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    Some(match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    })
}

/// Whether `url` is an absolute https URL with a host, and nothing that would be a secret
/// (credentials) or that a server never sees (a fragment). The node parses it again and checks
/// where it leads.
pub fn valid_url(url: &str) -> bool {
    let Some((host, port)) = host_and_port(url) else {
        return false;
    };
    if url.len() > MAX_URL_LEN || !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('#') {
        return false;
    }
    let number = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    is_host(host) && port.is_none_or(number)
}

/// Whether `host` is an IPv6 address in brackets, or has only the characters of a name or an IPv4
/// address: another parser cannot take another part of the URL for the host.
fn is_host(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        let address = rest.strip_suffix(']').map(str::parse::<Ipv6Addr>);
        return matches!(address, Some(Ok(_)));
    }
    let of_name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
    !host.is_empty() && host.bytes().all(of_name)
}

/// Whether an image may be asked for at `url`, a [`valid_url`]: its host has no other spelling than
/// those that [`host`] folds. An IPv4 address is written `a.b.c.d` (not `3221225991`, `0xc0.0.2.7`,
/// which some readers take: what ends in a number is an address), and a name has one dot at its end
/// at most. The node does not ask it: it looks at the address that a host leads to.
fn has_plain_host(url: &str) -> bool {
    let host = host_and_port(url).map_or("", |(host, _)| host);
    let name = host.strip_suffix('.').unwrap_or(host);
    let last = name.rsplit('.').next().unwrap_or_default();
    let hex = last.strip_prefix("0x").or(last.strip_prefix("0X"));
    let is_number = last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    !is_number || name.parse::<Ipv4Addr>().is_ok()
}

/// The host of `url`, a [`valid_url`], in one spelling of those that name it: small letters, no dot
/// at the end, an IPv6 address in its short form and without its brackets, or as the IPv4 address
/// that it stands for (`::ffff:a.b.c.d`). `None` for any other address: a part of it could be a
/// user's name.
pub(crate) fn host(url: &str) -> Option<String> {
    if !valid_url(url) {
        return None;
    }
    let (host, _) = host_and_port(url)?;
    let address = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    if let Some(address) = address.and_then(|a| a.parse::<Ipv6Addr>().ok()) {
        return Some(address.to_canonical().to_string());
    }
    Some(host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase())
}

/// Whether `url` can be the address of an identity provider's document: a [`valid_url`] whose host
/// is alone or with port 443, so that no fetch is aimed at another service (the platform's own API
/// among them).
pub fn valid_provider_url(url: &str) -> bool {
    let port = host_and_port(url).map(|(_, port)| port);
    valid_url(url) && matches!(port, Some(None | Some("443")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageSpec {
    pub source: ImageSource,
    /// Where the image is kept. Boot disks made from it can be of any type.
    pub volume_type: Name,
    #[serde(default)]
    pub description: String,
}

impl ImageSpec {
    pub fn validate(&self) -> Result<(), ImageError> {
        let taken = |url: &str| valid_url(url) && has_plain_host(url);
        if self.source.url.as_deref().is_some_and(|url| !taken(url)) {
            return Err(ImageError::Url);
        }
        self.source.checksum.validate()?;
        if self.description.len() > crate::storage::MAX_DESCRIPTION_LEN
            || self.description.chars().any(crate::is_hidden)
        {
            return Err(ImageError::Description);
        }
        Ok(())
    }

    /// Whether an image may change from `self` to `new`: only its description.
    pub fn validate_update(&self, new: &Self) -> Result<(), ImageError> {
        new.validate()?;
        if (&self.source, &self.volume_type) != (&new.source, &new.volume_type) {
            return Err(ImageError::Immutable);
        }
        Ok(())
    }
}

/// The volume that holds the image `image`.
pub fn image_volume(image: &Name) -> Result<Name, ImageError> {
    Name::new(format!("{image}{IMAGE_SUFFIX}")).map_err(|_| ImageError::Name)
}

/// The volume that the image `image` is downloaded into.
pub fn staging_volume(image: &Name) -> Result<Name, ImageError> {
    Name::new(format!("{image}{STAGING_SUFFIX}")).map_err(|_| ImageError::Name)
}

/// The name of the image that the volume `volume` holds or stages, if it is named like one.
pub fn image_of(volume: &Name) -> Option<Name> {
    let v = volume.as_str();
    let image = v
        .strip_suffix(IMAGE_SUFFIX)
        .or_else(|| v.strip_suffix(STAGING_SUFFIX))?;
    Name::new(image).ok()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImagePhase {
    /// Waits for a node.
    #[default]
    Pending,
    Importing,
    /// Can be used.
    Ready,
    /// See `message`. Delete the image and make it again.
    Failed,
    Deleting,
}

/// Detected from the file's content, never from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Raw,
    Qcow2,
}

impl ImageFormat {
    /// As in JSON and in node reports.
    pub fn as_str(self) -> &'static str {
        match self {
            ImageFormat::Raw => "raw",
            ImageFormat::Qcow2 => "qcow2",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [ImageFormat::Raw, ImageFormat::Qcow2]
            .into_iter()
            .find(|f| f.as_str() == s)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageStatus {
    #[serde(default)]
    pub phase: ImagePhase,
    /// The node that imports the image.
    ///
    /// Operator's view; not for tenants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<Name>,
    /// Server-set. The id of `node`, as it was when the import was given to it: the import is on
    /// the node of that name only while that one has this id.
    ///
    /// The unique id of the node `node` names (#181), server-set: copied from that node's record
    /// when the import is given to it, never taken from a client, cleared with `node`. A
    /// reference is to the node only while its record under that name holds this id: without it, or
    /// with another, the import is on no node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<uuid::Uuid>,
    /// Size of the file to download, as the server of its URL told it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<ImageFormat>,
    /// Size of the disk that the image holds: boot disks made from it are at least this big.
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Its upload is complete and matches its checksum (for an image without a URL).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uploaded: bool,
    /// When the import last moved on: its node was chosen, or the node reported.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub progress_time: Option<time::OffsetDateTime>,
    /// The operation of its create until the image is ready or failed, then that of its delete
    /// (`metadata.delete_time`), done when it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<uuid::Uuid>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #181: `node_uid` on the wire, a known answer added: written as a string beside the node,
    /// left out when empty, and a status of an earlier release (without it) still read.
    #[test]
    fn an_image_status_node_uid_known_answer() {
        let uid: uuid::Uuid = "0193a5b0-7e00-7000-8000-000000000001"
            .parse()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let with = ImageStatus {
            node_uid: Some(uid),
            node: Some(Name::new("n1").unwrap_or_else(|e| unreachable!("{e}"))),
            ..ImageStatus::default()
        };
        let v = serde_json::to_value(&with).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(v["node_uid"], "0193a5b0-7e00-7000-8000-000000000001");
        let back: ImageStatus = serde_json::from_value(v).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, with);
        let without =
            serde_json::to_value(ImageStatus::default()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(without.get("node_uid").is_none(), "{without}");
        let old: ImageStatus = serde_json::from_str("{}").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(old.node_uid, None);
    }

    fn spec(url: &str) -> ImageSpec {
        ImageSpec {
            source: ImageSource {
                url: Some(url.into()),
                checksum: Checksum::Sha256("0".repeat(64)),
            },
            volume_type: Name::new("fast").unwrap_or_else(|e| unreachable!("{e}")),
            description: String::new(),
        }
    }

    #[test]
    fn urls() {
        for ok in [
            "https://cloud.example/debian-13-genericcloud-amd64.qcow2",
            "https://cloud.example:8443/a?b=c",
            "https://10.0.0.1/x",
            "https://[2001:db8::1]/x",
            "https://[2001:db8::1]:443/x",
            "https://h",
            "https://a_bucket.s3.example/x",
            "https://CLOUD.example./x",
            "https://[::ffff:192.0.2.1]/x",
            "https://cloud.example/a:b@c/[x]?u=https://d:1",
            "https://192.0.2.7./x",
            "https://7.example/x",
            "https://192.0.2.0xyz/x",
        ] {
            assert_eq!(spec(ok).validate(), Ok(()), "{ok}");
        }
        let long = format!("https://h/{}", "a".repeat(MAX_URL_LEN));
        for bad in [
            "http://cloud.example/x",
            "file:///etc/passwd",
            "https://",
            "https:///x",
            "https://user:pw@cloud.example/x",
            "https://user@cloud.example/x",
            "https://cloud.example/x#frag",
            "https://cloud.example/a b",
            "https://cloud.example:/x",
            "https://cloud.example:ab/x",
            "https://[2001:db8::1/x",
            "https://[zzz]/x",
            "https://2001:db8::1/x",
            "https://a<b/x",
            "https://[fe80::1%25eth0]/x",
            "https://cloud.example/\u{e9}",
            "HTTPS://cloud.example/x",
            // 192.0.2.7 and a name, spelled otherwise.
            "https://3221225991/x",
            "https://0xc0.0.2.7/x",
            "https://0300.0.2.7/x",
            "https://192.0.519/x",
            "https://192.0.2.0X7/x",
            "https://192.0.2.0x/x",
            "https://cloud.example../x",
            "https://./x",
            &long,
        ] {
            assert_eq!(spec(bad).validate(), Err(ImageError::Url), "{bad}");
        }
    }

    #[test]
    fn checksums() {
        let with = |c| ImageSpec {
            source: ImageSource {
                url: Some("https://h/x".into()),
                checksum: c,
            },
            ..spec("https://h/x")
        };
        assert_eq!(with(Checksum::Sha512("ab".repeat(64))).validate(), Ok(()));
        for bad in [
            Checksum::Sha256("0".repeat(63)),
            Checksum::Sha256("0".repeat(128)),
            Checksum::Sha256("A".repeat(64)),
            Checksum::Sha512("0".repeat(64)),
            Checksum::Sha512("g".repeat(128)),
        ] {
            assert_eq!(with(bad).validate(), Err(ImageError::Checksum));
        }
        let json: Checksum = serde_json::from_str(&format!(r#"{{"sha256":"{}"}}"#, "a".repeat(64)))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(json, Checksum::Sha256("a".repeat(64)));
    }

    #[test]
    fn only_the_description_changes() {
        let a = spec("https://h/x");
        let mut b = a.clone();
        b.description = "Debian 13".into();
        assert_eq!(a.validate_update(&b), Ok(()));
        let mut c = a.clone();
        c.source.url = Some("https://h/y".into());
        assert_eq!(a.validate_update(&c), Err(ImageError::Immutable));
        let mut d = a.clone();
        d.volume_type = Name::new("slow").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(a.validate_update(&d), Err(ImageError::Immutable));
        let mut e = a.clone();
        e.description = "a\u{202e}b".into();
        assert_eq!(a.validate_update(&e), Err(ImageError::Description));
    }

    #[test]
    fn volume_names() {
        let n = |s: &str| Name::new(s).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(image_volume(&n("debian")), Ok(n("debian-image")));
        assert_eq!(staging_volume(&n("debian")), Ok(n("debian-staging")));
        let long = n(&"a".repeat(63));
        assert_eq!(staging_volume(&long), Err(ImageError::Name));
        assert_eq!(image_of(&n("debian-image")), Some(n("debian")));
        assert_eq!(image_of(&n("debian-staging")), Some(n("debian")));
        assert_eq!(image_of(&n("a-staging-image")), Some(n("a-staging")));
        assert_eq!(image_of(&n("debian")), None);
        assert_eq!(image_of(&n("a--image")), None);
    }
}
