//! Who a request is made as: the answer to a caller that asks who it is.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Name;
use crate::identity::Groups;

/// The caller, by its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WhoAmI {
    /// An administrator key.
    AdminKey { name: Name },
    /// A person who signed in with an identity provider of an organization, or of the platform.
    User {
        /// Whether they are of another organization than the one that was asked: `organization` is
        /// theirs. Left out when they are not.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        guest: bool,
        /// `null` for a person of the platform. Never left out.
        ///
        /// An answer without it is refused, which `Option` alone would read as `null`.
        #[cfg_attr(feature = "schema", schemars(with = "crate::schema::OrNull<Name>"))]
        #[serde(deserialize_with = "Option::deserialize")]
        organization: Option<Name>,
        /// The provider's name.
        provider: Name,
        provider_uid: Uuid,
        /// The person's identifier at the provider, exactly as it gives it: what a grant to them
        /// has as its `id`.
        subject: String,
        /// The name that a local user has now, whose `subject` is a uid. Left out for anybody else, when
        /// it could not be told, and in the answer that makes a session at another organization: `whoami`
        /// there says it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_name: Option<String>,
        groups: Groups,
        /// Whether the provider names groups by a name that another group can have later, not by an
        /// id.
        groups_are_names: bool,
        /// The end of the session, which is that of the provider's token it was made from: the
        /// token's own, or when it is older than its provider's tokens may be, if that is sooner.
        #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
        #[serde(with = "time::serde::rfc3339")]
        until: OffsetDateTime,
    },
    ServiceAccount {
        /// Its full name, its owner in it: `orgs/acme/projects/dev/serviceAccounts/app`.
        name: String,
        uid: Uuid,
        /// The service account of another organization that makes the request as this one. Left out
        /// when the account itself does, with a key of its own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acting_for: Option<ActingService>,
        /// The address that the API sees the caller at: what `usable_from` of the account is compared
        /// with, and, with `acting_for`, that of the service account named there too.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<IpAddr>,
    },
}

/// A service account that acts as one of another organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ActingService {
    /// Its organization.
    pub organization: Name,
    /// Its name there.
    pub account: Name,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The answer for each kind of caller, byte for byte, read back as it was. Groups that are not
    /// stated are `null`: never left out, and never an empty list.
    #[test]
    fn the_whoami_answer_known_answer() {
        let name = |s| Name::new(s).unwrap();
        let user = |groups| WhoAmI::User {
            guest: false,
            organization: Some(name("acme")),
            provider: name("corp"),
            provider_uid: Uuid::from_u128(7),
            subject: "a \"b\"".into(),
            user_name: None,
            groups,
            groups_are_names: true,
            until: OffsetDateTime::UNIX_EPOCH,
        };
        let known_user = |groups| {
            [
                r#"{"kind":"user","organization":"acme","provider":"corp","#,
                r#""provider_uid":"00000000-0000-0000-0000-000000000007","subject":"a \"b\"","#,
                r#""groups":"#,
                groups,
                r#","groups_are_names":true,"until":"1970-01-01T00:00:00Z"}"#,
            ]
            .concat()
        };
        let key = WhoAmI::AdminKey {
            name: name("laptop"),
        };
        let account = |source| WhoAmI::ServiceAccount {
            name: "orgs/acme/serviceAccounts/app".into(),
            uid: Uuid::from_u128(8),
            acting_for: None,
            source,
        };
        let known_account = concat!(
            r#"{"kind":"service_account","name":"orgs/acme/serviceAccounts/app","#,
            r#""uid":"00000000-0000-0000-0000-000000000008"}"#
        );
        let seen = known_account.replace('}', r#","source":"192.0.2.1"}"#);
        let stated = Groups::Stated(vec!["dev".into(), "ops".into()]);
        for (answer, known) in [
            (key, r#"{"kind":"admin_key","name":"laptop"}"#.to_owned()),
            (user(stated), known_user(r#"["dev","ops"]"#)),
            (user(Groups::Stated(Vec::new())), known_user("[]")),
            (user(Groups::NotStated), known_user("null")),
            (account(None), known_account.to_owned()),
            (account(Some([192, 0, 2, 1].into())), seen),
        ] {
            assert_eq!(serde_json::to_string(&answer).unwrap(), known);
            assert_eq!(serde_json::from_str::<WhoAmI>(&known).unwrap(), answer);
        }
        let silent = known_user("null").replace(r#""groups":null,"#, "");
        assert!(serde_json::from_str::<WhoAmI>(&silent).is_err());

        // Of somebody of another organization, and of nobody else, it says so.
        let mut visitor = user(Groups::NotStated);
        if let WhoAmI::User { guest, .. } = &mut visitor {
            *guest = true;
        }
        let known = known_user("null").replacen(r#""user","#, r#""user","guest":true,"#, 1);
        assert_eq!(serde_json::to_string(&visitor).unwrap(), known);
        assert_eq!(serde_json::from_str::<WhoAmI>(&known).unwrap(), visitor);

        // The name of a local user goes beside the uid that they are known by.
        let mut local = user(Groups::NotStated);
        if let WhoAmI::User { user_name, .. } = &mut local {
            *user_name = Some("marie".into());
        }
        let known = known_user("null").replace(r#""groups":"#, r#""user_name":"marie","groups":"#);
        assert_eq!(serde_json::to_string(&local).unwrap(), known);
        assert_eq!(serde_json::from_str::<WhoAmI>(&known).unwrap(), local);
    }

    /// Who acts as an account of another organization is said beside it, byte for byte.
    #[test]
    fn who_acts_as_an_account_known_answer() {
        let answer = WhoAmI::ServiceAccount {
            name: "orgs/partner/serviceAccounts/app".into(),
            uid: Uuid::from_u128(8),
            acting_for: Some(ActingService {
                organization: Name::new("acme").unwrap(),
                account: Name::new("agent").unwrap(),
            }),
            source: Some([192, 0, 2, 1].into()),
        };
        let known = concat!(
            r#"{"kind":"service_account","name":"orgs/partner/serviceAccounts/app","#,
            r#""uid":"00000000-0000-0000-0000-000000000008","#,
            r#""acting_for":{"organization":"acme","account":"agent"},"source":"192.0.2.1"}"#
        );
        assert_eq!(serde_json::to_string(&answer).unwrap(), known);
        assert_eq!(serde_json::from_str::<WhoAmI>(known).unwrap(), answer);
    }

    /// An operator who signed in is of no organization, and the answer says so: one that does not
    /// say is refused, not taken for an operator's.
    #[test]
    fn a_platform_person_has_no_organization() {
        let answer = WhoAmI::User {
            guest: false,
            organization: None,
            provider: Name::new("staff").unwrap(),
            provider_uid: Uuid::from_u128(7),
            subject: "ann".into(),
            user_name: None,
            groups: Groups::NotStated,
            groups_are_names: false,
            until: OffsetDateTime::UNIX_EPOCH,
        };
        let known = concat!(
            r#"{"kind":"user","organization":null,"provider":"staff","#,
            r#""provider_uid":"00000000-0000-0000-0000-000000000007","subject":"ann","#,
            r#""groups":null,"groups_are_names":false,"until":"1970-01-01T00:00:00Z"}"#
        );
        assert_eq!(serde_json::to_string(&answer).unwrap(), known);
        assert_eq!(serde_json::from_str::<WhoAmI>(known).unwrap(), answer);
        let silent = known.replace(r#""organization":null,"#, "");
        assert!(serde_json::from_str::<WhoAmI>(&silent).is_err());
    }
}
