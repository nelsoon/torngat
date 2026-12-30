//! An organization's service accounts as they are stored: the account, its keys by their
//! fingerprints, and how many keys the organization has.
//!
//! No secret is among them: a key is known by the SHA-256 of its public half, and nobody sends the
//! rest. Each value carries its version and is read only in the form it is written in: a field that
//! this version does not know could say that a key is good for less, so such a record is refused.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::iam::{AccountOwner, MAX_ACCOUNT_KEYS, UsableFrom};
use torngat_api::external::{AccountReference, MAX_ACCOUNT_TRUSTS};
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

use crate::Format;

/// A key in its account's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountKey {
    /// No other key of the account has it.
    pub name: Name,
    /// As [`AdminFingerprint`] is written; no other key of the account has it.
    pub fingerprint: String,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    pub created_by: String,
}

/// A service account of another organization that may come to act as the account whose record this is
/// in. Both uids are the server's: one made again under either name is another one, and not trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredTrust {
    pub organization: Name,
    pub organization_uid: Uuid,
    /// No other trust of the account names it, in that organization.
    pub account: Name,
    pub account_uid: Uuid,
    /// What its organization had for this one when the trust was made.
    pub reference: AccountReference,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
}

impl StoredTrust {
    /// Whether it is of `account` of `organization`, by name.
    pub fn names(&self, organization: &Name, account: &Name) -> bool {
        self.organization == *organization && self.account == *account
    }

    /// Whether it says what `other` does, whoever made each and when.
    pub fn is_as(&self, other: &Self) -> bool {
        self.names(&other.organization, &other.account)
            && self.organization_uid == other.organization_uid
            && self.account_uid == other.account_uid
            && self.reference == other.reference
    }
}

/// A service account as stored, at-rest format version 1: JSON with these fields and no other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRecord {
    pub v: Format,
    pub uid: Uuid,
    pub owner: AccountOwner,
    /// The uid of the organization that owns it.
    pub owner_uid: Uuid,
    /// The name in its key.
    pub name: Name,
    /// None of its keys works while it is set.
    pub disabled: bool,
    /// At most [`MAX_ACCOUNT_KEYS`].
    pub keys: Vec<AccountKey>,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
    /// Where its keys work; left out for everywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable_from: Option<UsableFrom>,
    /// At most [`MAX_ACCOUNT_TRUSTS`]; left out for none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusts: Vec<StoredTrust>,
}

impl AccountRecord {
    /// The account `name` of `owner` in `value`; `None` when it is not one that this version
    /// writes, or is another one's.
    pub fn decode(owner: &AccountOwner, name: &str, value: &[u8]) -> Option<Self> {
        let read: Self = exact(value)?;
        let its_own = read.owner == *owner && read.name.as_str() == name && !read.uid.is_nil();
        let good = |(at, k): (usize, &AccountKey)| {
            let same =
                |other: &AccountKey| other.name == k.name || other.fingerprint == k.fingerprint;
            AdminFingerprint::parse(&k.fingerprint).is_ok() && !read.keys[..at].iter().any(same)
        };
        let can_be = read.keys.len() <= MAX_ACCOUNT_KEYS && read.keys.iter().enumerate().all(good);
        let can_be = can_be && good_from(read.usable_from.as_ref()) && read.can_trust();
        (its_own && can_be).then_some(read)
    }

    /// Whether an account can have these trusts: not too many, none twice, each of another organization.
    fn can_trust(&self) -> bool {
        let good = |(at, t): (usize, &StoredTrust)| {
            let twice = |other: &StoredTrust| other.names(&t.organization, &t.account);
            let there = !t.organization_uid.is_nil() && !t.account_uid.is_nil();
            let outside = self.owner.node().org() != Some(&t.organization);
            there && outside && !self.trusts[..at].iter().any(twice)
        };
        self.trusts.len() <= MAX_ACCOUNT_TRUSTS && self.trusts.iter().enumerate().all(good)
    }

    /// What is stored under the fingerprint of `key`, one of this account's.
    pub fn key_record(&self, key: &AccountKey) -> AccountKeyRecord {
        AccountKeyRecord {
            v: Format,
            owner: KeyOwner::Organization {},
            organization_uid: self.owner_uid,
            account: self.name.clone(),
            account_uid: self.uid,
            key: key.name.clone(),
            expire_time: key.expire_time,
            disabled: self.disabled,
            usable_from: self.usable_from.clone(),
        }
    }
}

/// Whether an account can have it: one without a range, or with too many, is of no version.
fn good_from(from: Option<&UsableFrom>) -> bool {
    from.is_none_or(|from| from.validate().is_ok())
}

/// Whose account a key is of, among those of the organization that its record is in. A project's
/// is a form of its own, which this version does not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyOwner {
    /// Braces, as serde lets a variant without them take any field.
    Organization {},
}

/// What is stored under the fingerprint of a service account's key, at-rest format version 1: JSON
/// with these fields and no other. Written only with its account's record, which it follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountKeyRecord {
    pub v: Format,
    pub owner: KeyOwner,
    /// The uid of the organization it was recorded in: one made again under the name has none of
    /// the first one's keys.
    pub organization_uid: Uuid,
    pub account: Name,
    pub account_uid: Uuid,
    /// The key's name.
    pub key: Name,
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    /// As the account's.
    pub disabled: bool,
    /// As the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable_from: Option<UsableFrom>,
}

impl AccountKeyRecord {
    /// The record in `value`; `None` when it is not one that this version writes.
    pub fn decode(value: &[u8]) -> Option<Self> {
        exact(value).filter(|read: &Self| good_from(read.usable_from.as_ref()))
    }

    /// Whether `value` says that it is a key of the organization's own account `name`, in whatever
    /// version: the keys of an account whose record cannot be read are found by it, to be deleted.
    pub fn says_of(value: &[u8], name: &Name) -> bool {
        let read: Value = serde_json::from_slice(value).unwrap_or_default();
        read["account"] == name.as_str() && read["owner"]["kind"] == "organization"
    }
}

/// How many keys the accounts in an organization have, at-rest format version 1:
/// `{"v":1,"keys":n}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountKeyCount {
    pub v: Format,
    pub keys: usize,
}

impl AccountKeyCount {
    /// The count in `value`; `None` when it is not one that this version writes.
    pub fn decode(value: &[u8]) -> Option<Self> {
        exact(value)
    }
}

/// `value` as a `T`, only in the form in which one is written, but for the order of its fields:
/// serde takes other forms too, such as an array of the fields in their order.
fn exact<T: Serialize + DeserializeOwned>(value: &[u8]) -> Option<T> {
    let read: T = serde_json::from_slice(value).ok()?;
    let stored: Value = serde_json::from_slice(value).ok()?;
    (serde_json::to_value(&read).ok()? == stored).then_some(read)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const HEX: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
    const ACCOUNT: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","owner":{"kind":"organization","org":"acme"},"owner_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","name":"app","disabled":false,"keys":[{"name":"ci","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","create_time":"2026-12-23T10:00:00Z","expire_time":"2027-03-23T10:00:00Z","created_by":"laptop"}],"create_time":"2026-12-23T09:00:00Z","created_by":"laptop"}"#;
    const KEY: &str = r#"{"v":1,"owner":{"kind":"organization"},"organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","account":"app","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","key":"ci","expire_time":"2027-03-23T10:00:00Z","disabled":false}"#;
    /// With the addresses that its keys work from.
    const RANGED: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","owner":{"kind":"organization","org":"acme"},"owner_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","name":"app","disabled":false,"keys":[{"name":"ci","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","create_time":"2026-12-23T10:00:00Z","expire_time":"2027-03-23T10:00:00Z","created_by":"laptop"}],"create_time":"2026-12-23T09:00:00Z","created_by":"laptop","usable_from":{"addresses":["203.0.113.0/24","2001:db8:12::/48"]}}"#;
    const RANGED_KEY: &str = r#"{"v":1,"owner":{"kind":"organization"},"organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","account":"app","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","key":"ci","expire_time":"2027-03-23T10:00:00Z","disabled":false,"usable_from":{"addresses":["203.0.113.0/24","2001:db8:12::/48"]}}"#;
    /// With an account of another organization that it trusts.
    const TRUSTING: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","owner":{"kind":"organization","org":"acme"},"owner_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","name":"app","disabled":false,"keys":[{"name":"ci","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","create_time":"2026-12-23T10:00:00Z","expire_time":"2027-03-23T10:00:00Z","created_by":"laptop"}],"create_time":"2026-12-23T09:00:00Z","created_by":"laptop","trusts":[{"organization":"partner","organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70","account":"prog","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a71","reference":"00112233445566778899aabbccddeeff","create_time":"2026-12-27T10:00:00Z","created_by":"laptop"}]}"#;
    const COUNT: &str = r#"{"v":1,"keys":3}"#;

    /// Times are stored to the nanosecond.
    const FRACTIONS: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","owner":{"kind":"organization","org":"acme"},"owner_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","name":"app","disabled":true,"keys":[{"name":"ci","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","create_time":"2026-12-23T10:00:00.5Z","expire_time":"2027-03-23T10:00:00.123456789Z","created_by":"laptop"}],"create_time":"2026-12-23T09:00:00.000000001Z","created_by":"laptop"}"#;

    fn acme() -> AccountOwner {
        let org = Name::new("acme").unwrap();
        AccountOwner::Organization { org }
    }

    fn account(value: &[u8]) -> Option<AccountRecord> {
        AccountRecord::decode(&acme(), "app", value)
    }

    /// The three formats, the order of the fields included; and a key's record is its account's.
    #[test]
    fn the_stored_accounts_known_answer() {
        let read = account(ACCOUNT.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), ACCOUNT);
        assert!(ACCOUNT.contains(HEX));
        let key = read.key_record(&read.keys[0]);
        assert_eq!(serde_json::to_string(&key).unwrap(), KEY);
        assert_eq!(AccountKeyRecord::decode(KEY.as_bytes()), Some(key));
        let count = AccountKeyCount::decode(COUNT.as_bytes()).unwrap();
        assert_eq!(
            (count.keys, serde_json::to_string(&count).unwrap()),
            (3, COUNT.into())
        );
        let off = AccountRecord {
            disabled: true,
            ..read
        };
        assert!(off.key_record(&off.keys[0]).disabled);
        let read = account(FRACTIONS.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), FRACTIONS);
        assert_eq!(read.keys[0].expire_time.nanosecond(), 123_456_789);
    }

    /// So with the addresses. A range that no request can set, and a field that this version does not
    /// know, refuse the record whole: it would say that a key is good for less.
    #[test]
    fn the_stored_addresses_known_answer() {
        let read = account(RANGED.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), RANGED);
        let key = read.key_record(&read.keys[0]);
        assert_eq!(serde_json::to_string(&key).unwrap(), RANGED_KEY);
        assert_eq!(AccountKeyRecord::decode(RANGED_KEY.as_bytes()), Some(key));
        let range = "203.0.113.0/24";
        for bad in [
            json!(null),
            json!({}),
            json!({"addresses": []}),
            json!({"addresses": vec![range; 17]}),
            json!({"addresses": ["203.0.113.7/24"]}),
            json!({"addresses": ["0.0.0.0/0"]}),
            json!({"addresses": [range], "networks": []}),
            json!([[range]]),
        ] {
            let with = |text: &str| {
                let mut record: Value = serde_json::from_str(text).unwrap();
                record["usable_from"] = bad.clone();
                record.to_string().into_bytes()
            };
            assert_eq!(account(&with(ACCOUNT)), None, "{bad}");
            assert_eq!(AccountKeyRecord::decode(&with(KEY)), None, "{bad}");
        }
    }

    /// So with those that it trusts, which its keys' records do not have. An account without any has no
    /// such field, as before there were trusts ([`ACCOUNT`]). One that no request can store refuses the
    /// record whole.
    #[test]
    fn the_stored_trusts_known_answer() {
        let read = account(TRUSTING.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), TRUSTING);
        let key = read.key_record(&read.keys[0]);
        assert_eq!(serde_json::to_string(&key).unwrap(), KEY);
        assert!(account(ACCOUNT.as_bytes()).unwrap().trusts.is_empty());

        let good: Value = serde_json::from_str(TRUSTING).unwrap();
        let one = &good["trusts"][0];
        let other = |field: &str, value: Value| {
            let mut other = one.clone();
            other[field] = value;
            other
        };
        let is_read = |trusts: Value| {
            let mut record = good.clone();
            record["trusts"] = trusts;
            account(record.to_string().as_bytes()).is_some()
        };
        let named = |n: usize| -> Vec<_> {
            let one = |i| other("account", json!(format!("p{i}")));
            (0..n).map(one).collect()
        };
        assert!(is_read(json!(named(MAX_ACCOUNT_TRUSTS))));
        assert!(is_read(json!([one, other("organization", json!("third"))])));
        let mut less = one.clone();
        less.as_object_mut().unwrap().remove("created_by");
        for bad in [
            json!(null),
            json!([]),
            json!(named(MAX_ACCOUNT_TRUSTS + 1)),
            // Twice, also with another uid.
            json!([one, other("account_uid", json!(Uuid::from_u128(1)))]),
            json!([less]),
            json!([other("until", json!("2027-01-01T00:00:00Z"))]),
            json!([other("organization", json!("acme"))]),
            json!([other("organization_uid", json!(Uuid::nil()))]),
            json!([other("account_uid", json!(Uuid::nil()))]),
            json!([other("reference", json!("0011"))]),
        ] {
            assert!(!is_read(bad.clone()), "{bad}");
        }

        // The account of a project is of the project's organization.
        let owner = json!({"kind": "project", "org": "acme", "project": "web"});
        let of_project: AccountOwner = serde_json::from_value(owner.clone()).unwrap();
        for (trusts, can_be) in [("partner", true), ("acme", false)] {
            let mut record = good.clone();
            record["owner"] = owner.clone();
            record["trusts"] = json!([other("organization", json!(trusts))]);
            let value = record.to_string();
            let read = AccountRecord::decode(&of_project, "app", value.as_bytes());
            assert_eq!(read.is_some(), can_be, "{trusts}");
        }
    }

    /// Another version, a field too many or too few, another form and another one's record are
    /// refused, never guessed. So is a key of a project's account.
    #[test]
    fn a_stored_account_of_another_form_is_refused() {
        type Reads = fn(&[u8]) -> bool;
        let all: [(&str, Reads); 3] = [
            (ACCOUNT, |v| account(v).is_some()),
            (KEY, |v| AccountKeyRecord::decode(v).is_some()),
            (COUNT, |v| AccountKeyCount::decode(v).is_some()),
        ];
        for (text, reads) in all {
            assert!(reads(text.as_bytes()));
            let good: Value = serde_json::from_str(text).unwrap();
            let fields = good.as_object().unwrap();
            for field in fields.keys() {
                let mut less = good.clone();
                less.as_object_mut().unwrap().remove(field);
                assert!(
                    !reads(less.to_string().as_bytes()),
                    "without {field}: {text}"
                );
            }
            for (field, value) in [("v", json!(2)), ("v", json!("1")), ("ceiling", json!("x"))] {
                let mut other = good.clone();
                other[field] = value;
                assert!(!reads(other.to_string().as_bytes()), "{field}: {text}");
            }
            let values: Vec<_> = fields.values().collect();
            assert!(
                !reads(json!(values).to_string().as_bytes()),
                "a list: {text}"
            );
            assert!(!reads(b"") && !reads(b"null"));
        }
        let mut of_project: Value = serde_json::from_str(KEY).unwrap();
        of_project["owner"] =
            json!({"kind": "project", "project": "web", "project_uid": Uuid::nil()});
        assert_eq!(
            AccountKeyRecord::decode(of_project.to_string().as_bytes()),
            None
        );
        let good: Value = serde_json::from_str(ACCOUNT).unwrap();
        let key = &good["keys"][0];
        let mut more = key.clone();
        more["ceiling"] = json!("viewer");
        let mut bad = key.clone();
        bad["fingerprint"] = json!(HEX);
        let (mut same_name, mut same_print) = (key.clone(), key.clone());
        same_name["fingerprint"] = json!(format!("torngatk1-sha256:{}", "01".repeat(32)));
        same_print["name"] = json!("next");
        let mut second = same_name.clone();
        second["name"] = json!("next");
        let mut two = good.clone();
        two["keys"] = json!([key, second]);
        assert!(account(two.to_string().as_bytes()).is_some());
        for (field, value) in [
            ("uid", json!(Uuid::nil())),
            ("name", json!("web")),
            ("owner", json!({"kind": "organization", "org": "other"})),
            ("owner", json!({"kind": "platform"})),
            ("keys", json!([key, key, key])),
            ("keys", json!([more])),
            ("keys", json!([bad])),
            ("keys", json!([key, same_name])),
            ("keys", json!([key, same_print])),
        ] {
            let mut other = good.clone();
            other[field] = value.clone();
            assert_eq!(
                account(other.to_string().as_bytes()),
                None,
                "{field}: {value}"
            );
        }
    }
}
