//! Where sessions and the accounts that Torngat keeps itself are stored, as keys that the store takes.
#![allow(clippy::unwrap_used)]

use torngat_api::Name;
use torngat_iam::{
    PLATFORM_SESSION_COUNT_PATH, emergency_account_path, emergency_code_path, emergency_use_path,
    local_account_path, local_code_path, local_group_name_path, local_group_path,
    local_user_name_path, local_user_path, platform_session_path, session_count_path, session_path,
    visit_count_path, visit_path,
};
use torngat_pki::SessionId;
use torngat_seam::{PLATFORM_WRITES, TENANT_WRITES};
use torngat_store::{Key, Prefix};

/// A format at rest: what is here never changes. The customers' API may write the account and
/// its uses, and not the code record, which blocks and opens it (Q799 b).
#[test]
fn the_emergency_account_s_keys_known_answer() {
    let acme = Name::new("acme").unwrap();
    let (keyspace, account) = emergency_account_path(&acme);
    let (_, used) = emergency_use_path(&acme, ("signins", "007"));
    let (_, code) = emergency_code_path(&acme);
    for (path, stored, is_written) in [
        (&account[..], "iam/orgs/acme/local/emergency/account", true),
        (&used, "iam/orgs/acme/local/emergency/signins/007", true),
        (&code, "iam/emergency/orgs/acme", false),
    ] {
        let key = Key::new(keyspace, path.iter().copied()).unwrap();
        assert_eq!(key.as_str(), stored);
        assert_eq!(TENANT_WRITES.holds_key(stored), is_written, "{stored}");
    }
}

/// A format at rest: what is here never changes. The customers' API may write all of them, the longest
/// names too, and the operators' API none.
#[test]
fn a_local_user_s_keys_known_answer() {
    let uid = "0193b2a4-0000-7000-8000-000000000001";
    let longest = "a".repeat(63);
    for (org, name) in [("acme", "marie"), (&longest, &longest)] {
        let [of, user] = [org, name].map(|name| Name::new(name).unwrap());
        for ((keyspace, path), below) in [
            (local_user_path(&of, uid), format!("users/{uid}")),
            (
                local_user_name_path(&of, &user),
                format!("usernames/{name}"),
            ),
            (local_account_path(&of, uid), format!("accounts/{uid}")),
            (local_code_path(&of, uid), format!("codes/{uid}")),
            (local_group_path(&of, uid), format!("groups/{uid}")),
            (
                local_group_name_path(&of, &user),
                format!("groupnames/{name}"),
            ),
        ] {
            let key = Key::new(keyspace, path).unwrap();
            assert_eq!(key.as_str(), format!("iam/orgs/{org}/local/{below}"));
            assert!(TENANT_WRITES.holds_key(key.as_str()), "{below}");
            assert!(!PLATFORM_WRITES.holds_key(key.as_str()), "{below}");
        }
    }
    let parsed: uuid::Uuid = uid.parse().unwrap();
    assert_eq!(parsed.to_string(), uid, "as a uid is written");
}

/// `crates/accounts` depends on no other crate for it, and has the rule of a name itself.
#[test]
fn a_local_user_s_name_is_a_name_of_the_api() {
    let uid = uuid::Uuid::from_u128(1);
    let made = |name: &str| {
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let user = torngat_accounts::User::new(uid, uid, name, "", "", now).is_ok();
        let group = torngat_accounts::Group::new(uid, uid, name, "", "", now).is_ok();
        assert_eq!(user, group, "{name:?}");
        user
    };
    let (longest, longer) = ("a".repeat(63), "a".repeat(64));
    let mut names: Vec<String> = ["", "-", "a-", "a--b", "0a", "a0", &longest, &longer]
        .map(str::to_owned)
        .into();
    // Every character alone, first, inside and last.
    for c in (0..=0x17f).filter_map(char::from_u32) {
        names.extend([
            format!("{c}"),
            format!("{c}a"),
            format!("a{c}a"),
            format!("a{c}"),
        ]);
    }
    for name in names {
        assert_eq!(made(&name), Name::new(&*name).is_ok(), "{name:?}");
    }
}

/// A format at rest: what is here never changes. The 64 digits of a holder are two segments, as one
/// has at most 63 characters; the first of them alone is a prefix that finds one part in 256.
/// `Key::new` refuses a key or a segment that is too long, also with the longest name.
#[test]
fn the_session_keys_known_answer() {
    let holder = "8affd3fbc3028d0e54b22a9e377e530f8e24ad7461e3917c01a5b7669f633a22";
    let id = "05".repeat(16);
    let session = SessionId::parse(holder, &id).unwrap();
    let below =
        format!("sessions/8a/ffd3fbc3028d0e54b22a9e377e530f8e24ad7461e3917c01a5b7669f633a22/{id}");
    let longest = "a".repeat(63);
    assert!(Name::new("a".repeat(64)).is_err());
    for org in ["acme", &longest] {
        let name = Name::new(org).unwrap();
        let (keyspace, path) = session_path(&name, &session);
        let key = Key::new(keyspace, path).unwrap();
        assert_eq!(key.as_str(), format!("iam/orgs/{org}/{below}"));
        let part = Prefix::new("iam", ["orgs", org, "sessions", "8a"]).unwrap();
        assert!(key.has_prefix(&part));
        let (keyspace, path) = session_count_path(&name);
        let count = Key::new(keyspace, path).unwrap();
        assert_eq!(count.as_str(), format!("iam/orgs/{org}/sessioncount"));
    }
    // A visit's place names both organizations, the longest names too.
    for (at, home) in [("acme", "corp"), (&longest, &longest)] {
        let [at_name, home_name] = [at, home].map(|name| Name::new(name).unwrap());
        let (keyspace, path) = visit_path(&at_name, &home_name, &session);
        let key = Key::new(keyspace, path).unwrap();
        assert_eq!(key.as_str(), format!("iam/orgs/{at}/visits/{home}/{below}"));
        let (keyspace, path) = visit_count_path(&at_name, &home_name);
        let count = Key::new(keyspace, path).unwrap();
        let stored = format!("iam/orgs/{at}/visits/{home}/count");
        assert_eq!(count.as_str(), stored);
        assert!(
            [key, count]
                .iter()
                .all(|k| TENANT_WRITES.holds_key(k.as_str()))
        );
    }
    let (keyspace, path) = platform_session_path(&session);
    let key = Key::new(keyspace, path).unwrap();
    assert_eq!(key.as_str(), format!("iam/platform/{below}"));
    let (keyspace, path) = PLATFORM_SESSION_COUNT_PATH;
    let count = Key::new(keyspace, path).unwrap();
    assert_eq!(count.as_str(), "iam/platform/sessioncount");
}
