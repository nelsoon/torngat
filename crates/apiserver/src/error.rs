//! Errors, answered as an [`ErrorBody`] (the AIP-193 shape), with `details` where a client may want
//! the reason apart from the text ([`ApiError::PrincipalInFlight`],
//! [`ApiError::ApiBusy`], [`ApiError::PermissionDenied`], [`ApiError::Suspended`],
//! [`ApiError::ConstraintViolated`], [`ApiError::ConstraintsUnreadable`], [`ApiError::QuotaExceeded`]).

use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use torngat_api::constraints::{ConstraintViolated, Violation};
use torngat_api::custom_constraint::{ConstraintFailed, Failure};
use torngat_api::error::{ErrorBody, ErrorDetail, ErrorInfo, Status};
use torngat_api::iam::{
    ACCOUNT_DISABLED, DENIED_BY_RULE, KEY_EXPIRED, MAX_CUSTOM_ROLES_NAMED, MAX_DENY_RULES_NAMED,
    PermissionDenied, RoleName,
};
use torngat_api::quota::{QUOTA_EXCEEDED, QUOTA_UNREADABLE};
use torngat_api::session::{
    ORGANIZATION_SESSIONS_FULL, PERSON_SESSIONS_FULL, SERVICE_SESSIONS_FULL, SESSION_ENDED,
    SIGN_IN_NOT_FINISHED,
};
use torngat_api::user::SUPER_ADMIN_ONLY;
use torngat_api::{Name, Scope};
use torngat_seam::OpError;
use torngat_seam::holds::Hold;
use torngat_store::{QuotaOver, StoreError};

use crate::shares::Place;

/// What `Retry-After` says when nothing was done and the request may be sent again, in seconds:
/// about an election's length when no leader is known.
const RETRY_AFTER: &str = "1";
/// The same where an upload found no room: about as long as until those that are done are removed
/// (`torngat_controller::uploads::UPLOADS_EVERY`).
const ROOM_AFTER: &str = "60";

/// The roles that hold a permission where it was asked, from the catalogue: never what the caller,
/// or anyone, holds. Or, for a caller whose roles would have allowed it, the rules that refuse it.
#[derive(Debug, Default)]
pub struct WouldDo {
    pub predefined: Vec<RoleName>,
    /// Those of the organization (or the platform), for a caller who belongs to it.
    pub custom: Vec<RoleName>,
    /// The deny rules, by full name; then no role is named, as none would do.
    pub rules: Vec<String>,
    /// The tags that a condition of them, or of a role binding of the caller, needs and that are not
    /// there; for a caller who may read tags.
    pub missing_tags: Vec<Name>,
}

impl WouldDo {
    /// That `permission` was refused on `resource`, and by which rules, if by any.
    fn says(&self, permission: torngat_iam::Permission, resource: &str) -> String {
        let mut says = if self.rules.is_empty() {
            let who = match permission {
                // Who runs a project may ask for this, and have every role on it.
                torngat_iam::Permission::TenancyProjectQuotasUpdate => {
                    ": an administrator of the organization sets the limits of its projects"
                }
                _ => "",
            };
            format!("{permission} is not granted on {resource}{who}")
        } else {
            let by = self.named_rules().join(", ");
            format!("{permission} is denied on {resource} by {by}")
        };
        if !self.missing_tags.is_empty() {
            let tags: Vec<_> = self.missing_tags.iter().map(Name::as_str).collect();
            says += &format!(
                ": a condition needs the tag {}, which it does not have",
                tags.join(" or ")
            );
        }
        says
    }

    fn named_rules(&self) -> &[String] {
        &self.rules[..self.rules.len().min(MAX_DENY_RULES_NAMED)]
    }
}

/// What a request would pass, and what can be done.
fn over_quotas(over: &[QuotaOver]) -> String {
    let limits = over.iter().map(|o| {
        let QuotaOver {
            name,
            of,
            limit,
            asked,
            ..
        } = o;
        format!("{of} would pass its limit of {limit} {name} ({asked} asked)")
    });
    let limits: Vec<_> = limits.collect();
    // The project's come first.
    let mut ask: Vec<_> = over.iter().map(|o| who_sets(&o.layer)).collect();
    ask.dedup();
    format!(
        "{}: nothing was made or changed. Delete something, or ask {} for more",
        limits.join("; "),
        ask.join(" and ")
    )
}

/// Who sets the limits of a layer ([`QuotaOver::layer`]).
fn who_sets(layer: &str) -> &'static str {
    match layer {
        "project" => "an administrator of the organization",
        _ => "the platform's operator",
    }
}

fn same_as(id: Option<&str>) -> String {
    id.map(|id| format!(": role binding {id} gives the same"))
        .unwrap_or_default()
}

/// By what somebody has it only for a time: for a move no condition counts.
fn only_by(reach: torngat_iam::Reach) -> &'static str {
    match reach {
        torngat_iam::Reach::Place => " or under a condition",
        _ => ", by an access request",
    }
}

/// What who has something only for a time may do with it.
fn only_to_others(reach: torngat_iam::Reach) -> &'static str {
    use torngat_iam::Reach;
    match reach {
        Reach::StoredRole => {
            "you add no permission to a role that is there. Make a new role, and give that to others"
        }
        Reach::PerhapsGiver => {
            "you give it to others, not to yourself, and your sign-in does not say whether you are in a \
             group that you name. Sign in again, so that it says your groups, or name users"
        }
        Reach::Place => {
            "a move changes who has access, so you need a role that does not end and has no \
             condition: on what you move, on where it is and on where it goes"
        }
        Reach::Giver | Reach::Others => {
            "you give it to others, not to yourself or a group that you are in, and are no approver of it"
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("authentication required")]
    Unauthenticated,
    /// The caller's token was signed by a provider of the organization, and is refused all the same:
    /// one of those with a [`torngat_oidc::Refusal::public_reason`], which is in the `details`.
    #[error("{0}")]
    TokenRefused(torngat_oidc::Refusal),
    /// Too many refused requests from the caller's address ([`crate::auth::RefusalLimit`]), or from it
    /// with this one key ([`crate::auth::bounds`]).
    #[error("too many failed authentications from this address: wait a minute")]
    TooManyRefusals,
    /// Too many requests from the caller's address are having their key checked at once
    /// ([`crate::auth::MAX_CHECKS_IN_FLIGHT`], #157): `429` with `Retry-After`, the connection
    /// kept. Nothing was judged or counted.
    #[error("too many requests from this address are being authenticated at once: retry")]
    TooManyInFlight,
    /// A change that may be made so many times in a time, before that time is over (an identity
    /// provider's keys thrown away, #557), or one at a time while another is made: `429` with
    /// `Retry-After`, the seconds left. Nothing was done.
    #[error("{why}: retry in {wait} s")]
    TooSoon { why: String, wait: u64 },
    /// The caller has as many requests being served at once as one principal may from the network
    /// ([`crate::places::MAX_PER_PRINCIPAL`]): `429` with `Retry-After`, the connection kept.
    /// Nothing was done.
    #[error("too many requests of this key are being served at once by this controller: retry")]
    PrincipalInFlight,
    /// This controller serves as many requests at once as it may ([`crate::places::MAX_REQUESTS`]):
    /// as [`ApiError::PrincipalInFlight`]. Says nothing of who else is served.
    #[error("this controller is serving as many requests at once as it can: retry")]
    ApiBusy,
    /// As many of this are under way for all callers as may be ([`crate::shares`]): as
    /// [`ApiError::ApiBusy`].
    #[error("this controller is serving as many {} at once as it can: retry", .0.plural())]
    Busy(Place),
    /// The organization has as many of this at once as one may ([`crate::shares`]): as
    /// [`ApiError::PrincipalInFlight`].
    #[error("this organization has as many {} at once as it may: end one, or retry", .0.plural())]
    OrganizationInFlight(Place),
    /// No upload may take more of the controller's disk now ([`torngat_uploads::Disk::floor`]):
    /// `429` with a `Retry-After` of a minute. Nothing was done; earlier parts stay.
    #[error("there is no room for uploads now, so nothing was done: retry later")]
    UploadsFull,
    /// The organization's uploads take their whole share: as [`ApiError::UploadsFull`].
    #[error(
        "the uploads of this organization take as much room as they may now, so nothing was done: \
         finish or delete an image that is being uploaded, or retry later"
    )]
    OrganizationUploadsFull,
    /// The request's body did not arrive in its time ([`crate::body_time`]): `408`, and the
    /// connection is closed. Nothing was done.
    #[error("the request's body did not arrive in time: nothing was done")]
    BodyTooSlow,
    #[error("{0} not found")]
    NotFound(String),
    /// An administrator asked the customers' API for the platform's own organization
    /// ([`torngat_api::tenancy::is_on_operators_side`]): `404`, saying where it is. Nobody else is
    /// told ([`crate::auth`]).
    #[error(
        "this organization is not served here: it is the platform's own, on the operators' API \
         (by default port 8444 of a controller, or 8081 on the controller itself), under the name \
         platform.torngat"
    )]
    OnOperatorsSide,
    #[error("{0} already exists")]
    AlreadyExists(String),
    /// As [`ApiError::AlreadyExists`], for a name that cannot be taken though no live object has
    /// it: the message says why.
    #[error("{0}")]
    NameTaken(String),
    #[error("{0}")]
    Aborted(String),
    #[error("{0}")]
    FailedPrecondition(String),
    /// The request goes over limits of its organization (#561): all of them, with a text for each.
    #[error("{}", .0.iter().map(|(text, _)| text.as_str()).collect::<Vec<_>>().join("; "))]
    ConstraintViolated(Vec<(String, Violation)>),
    /// Custom constraints of its organization have no answer for the request, and none that has one refuses
    /// it (#561). To come again does not help.
    #[error(
        "{} of {} could not be checked for this request, so nothing was made or changed: ask an \
         administrator of the organization",
        .0.iter().map(|f| f.constraint.as_str()).collect::<Vec<_>>().join(", "),
        .0.first().map_or("the organization", |f| f.set_on.as_str())
    )]
    ConstraintFailed(Vec<Failure>),
    /// The constraints of the organization, which the request must be checked against, cannot be read:
    /// `503` without `Retry-After`, as it stays so until they are set again. Its reason is what
    /// tells a client that nothing was done, which a `503` like that does not say otherwise.
    #[error(
        "the constraints of orgs/{0} cannot be read, so nothing was made or changed: its administrator \
         sets them again"
    )]
    ConstraintsUnreadable(torngat_api::Name),
    /// The same of its custom constraints, which are one record of their own.
    #[error(
        "the custom constraints of orgs/{0} cannot be read, so nothing was made or changed: its \
         administrator deletes them all and makes them again"
    )]
    CustomConstraintsUnreadable(torngat_api::Name),
    /// The record of this project cannot be read, so it may be in the folder that was to be deleted:
    /// `503` without `Retry-After`, as it stays so until the record is repaired.
    #[error(
        "the record of {0} cannot be read, and it may be in this folder: the folder is not deleted. \
         Tell the operator of the platform"
    )]
    ProjectUnreadable(String),
    /// The request would pass limits of a quota (#145): all of them. Nothing was done, and to come again
    /// does not help. `403`, as Google's and OpenStack's compute answer it: clients send a `429` again.
    #[error("{}", over_quotas(.0))]
    QuotaExceeded(Vec<QuotaOver>),
    /// The limits that the request must be checked against cannot be read: nothing was done, and it stays
    /// so until they are set again, by whom depends on the layer. `503` without `Retry-After`, as
    /// [`ApiError::ConstraintsUnreadable`].
    #[error(
        "the limits of the {layer}'s quota cannot be read, so nothing was made or changed: {} sets \
         them again",
        who_sets(layer)
    )]
    QuotaUnreadable { layer: String },
    /// What is left of a quota may go to other requests that are on their way: nothing was done, `503` with
    /// `Retry-After`. Never said when the request would be refused without them.
    #[error(
        "other requests on their way may take what is left of the quota: this one did nothing, retry"
    )]
    QuotaBusy,
    /// The program that checks customers' formulas gave no answer: it does not run now, or was busy
    /// all along ([`crate::formulas`]). Nothing was done: `503` with `Retry-After`.
    #[error("a formula cannot be checked now, so nothing was made or changed: retry")]
    FormulasUnanswered,
    /// The discovery document of an organization's identity provider is not held, and is asked for if
    /// that may be now ([`torngat_oidc::ProviderKeys::keys`]). Nothing was done.
    #[error(
        "the identity provider's own description is not here yet, so nothing was done: retry. If it \
         stays so, the provider does not answer, or its ca is not right"
    )]
    ProviderUnread,
    #[error("service unavailable, retry")]
    Unavailable,
    /// The controller program gives no uid now for the object to make (too many are asked for, it does
    /// not lead, or the wait for one was too long: [`crate::places::UID_WITHIN`]), or does not know
    /// the one it was made with, twice ([`crate::creates::with_new_uid`]): this request did nothing,
    /// `503` with `Retry-After`.
    #[error("nothing new can be made at this moment: this request did nothing, retry")]
    NoUid,
    /// No controller is known to lead now (an election, or a controller cut off from the others):
    /// `503` with `Retry-After`. Names no controller.
    #[error("no controller leads the cluster now: retry")]
    NoLeader,
    /// This controller has not applied the administrator keys yet (a member catching up), so it
    /// cannot tell where to send the caller: nothing was done, `503` with `Retry-After` as
    /// [`ApiError::NoLeader`]. Names no controller.
    #[error("this controller has not caught up with the cluster yet: retry")]
    NotCaughtUp,
    /// The caller's key could not be checked now (the store, or this replica's copy, did not
    /// answer): nothing was done, `503` with `Retry-After` as [`ApiError::NoLeader`] (#144 8d).
    #[error("the caller's key cannot be checked now: retry")]
    KeyUnchecked,
    /// The caller's token could not be checked now: its provider's keys are not held yet, the
    /// organization's providers were not read, or they kept changing. Nothing was done, `503` with
    /// `Retry-After` as [`ApiError::NoLeader`].
    #[error("a sign-in cannot be checked now: retry")]
    SignInUnchecked,
    /// The same answer, where the store answered and what it holds of the organization cannot be read.
    #[error("a sign-in cannot be checked now: retry")]
    SignInUnreadable,
    /// The caller's session, whose secret held, is over: its time, or the settings of the provider it was
    /// made by. `401`: a new sign-in gives another.
    #[error("this session has ended: sign in again")]
    SessionEnded,
    /// The caller's key, which its connection proved, is of a service account that is disabled: `401`.
    #[error("this key's service account is disabled")]
    AccountDisabled,
    /// The caller's key, which its connection proved, is a service account's and is past its
    /// `expire_time`: `401`.
    #[error("this service account's key has ended: use another")]
    KeyExpired,
    /// As many sign-ins are made at once as may be, in the caller's organization or on this
    /// controller, or the organization changed too often, or it took too long, to end this one, or the
    /// organization is full of sessions that ended and are being removed ([`crate::auth::exchange`]).
    /// The caller has no session: `503` with `Retry-After`. One that took too long may have made a
    /// session that nobody holds.
    #[error("too many sign-ins are being made at once: retry")]
    SignInBusy,
    /// The caller's session is not ended, as the organization's sessions kept changing. Nothing was
    /// done: `503` with `Retry-After`.
    #[error("this session could not be ended now: retry")]
    SessionNotEnded,
    /// The organization has as many sessions as it may, those kept for its administrators apart:
    /// `429` without `Retry-After`, as waiting a second does not help. Nothing was done.
    #[error(
        "this organization has the most sessions it can have: sign out elsewhere, or ask its \
         administrator"
    )]
    SessionsFull,
    /// A sign-in in a browser of somebody who has as many sessions as they can, none of them of one:
    /// it ends no other kind. The same answer.
    #[error("you have the most sessions you can have, none of them of a browser: sign out of one")]
    PersonSessionsFull,
    /// A switch of a service account that has as many as it can as that account. The same answer.
    #[error(
        "this service account has the most sessions it can have as that account: use one of them for \
         many requests, until it ends"
    )]
    ServiceSessionsFull,
    /// A switch that is not made, whatever the reason: the other organization is not there, is being
    /// deleted or does not let the caller's in, the caller's own does not let them out, or they came by a
    /// switch themselves or by the super admin ([`crate::auth::switch`]). Which it is is not told.
    #[error(
        "you cannot go to that organization: both must allow it, and you go there from a sign-in of \
         your own at yours"
    )]
    NoSwitch,
    /// The same, to a service account: also when its own organization does not allow it there, when the
    /// account that it named is not there or is disabled, and when that one does not trust it with this
    /// reference or does not work from the caller's address.
    #[error(
        "this service account cannot act there as that account: the two organizations must have agreed, \
         its own must allow it there, and the account there must trust it with this reference and work \
         from the address that this one calls from"
    )]
    NoImpersonation,
    /// With a cookie, or for a session of the web interface, from anything but its own pages: any page
    /// under the same domain has the browser send the cookie. Nothing was looked at, and nothing is
    /// counted.
    #[error("this can be asked by the web interface's own pages alone")]
    OtherOrigin,
    /// The same answer, to a token whose signature was checked and which was refused by a list of
    /// providers that may be out of date: that check is work, so it is counted against the caller's
    /// address as a refusal.
    #[error("a sign-in cannot be checked now: retry")]
    SignInRefusedForNow,
    /// A sign-in with a provider's code that ended without a session, whoever's fault it is: the provider
    /// did not answer, or something else than a token, or refuses the organization's client, or the platform
    /// could not go on. Which it is is in the log. Not `Retry-After`: the code may be used up, so to send the
    /// same request again helps nobody.
    #[error(
        "this sign-in could not be finished now: begin it again, and if it stays so, ask an \
         administrator of the organization"
    )]
    SignInNotFinished,
    /// The caller, authenticated, does not have the permission its request needs. Names the
    /// permission and what it was asked on, both from the request itself.
    #[error("{}", .roles.says(*.permission, .resource))]
    PermissionDenied {
        permission: torngat_iam::Permission,
        resource: String,
        roles: Box<WouldDo>,
    },
    /// The operator suspended what the request would change, or what it is in (#552). Only for a caller
    /// who may make the change otherwise: anyone else gets [`ApiError::PermissionDenied`], which does
    /// not tell of the suspension. Who made it, and the operator's note, are not told.
    #[error("{of} is suspended by the platform's operator{}", why(.reason.as_deref()))]
    Suspended {
        of: String,
        /// These three `None`: its record cannot be read.
        suspension: Option<uuid::Uuid>,
        level: Option<torngat_seam::holds::Level>,
        reason: Option<String>,
    },
    /// A [`ApiError::PermissionDenied`] of a request that had saved something by then: only its
    /// message differs ([`ApiError::having_saved`]).
    #[error("{0}")]
    DeniedAfter(DeniedAfter),
    /// The caller does not belong to the organization of the path, whether it is there or not.
    #[error("only who is signed in to {0} can ask this")]
    NotOf(String),
    /// No record names the caller for what they ask, or there is none: which of the two is not told
    /// ([`crate::routes::Access::Named`]).
    #[error("{0}")]
    NotNamed(&'static str),
    /// The caller gives a role of which they lack this permission there themselves. What it says is
    /// what [`ApiError::PermissionDenied`] says.
    #[error(
        "the role {role} is given only by who holds all of it: {}",
        .roles.says(*.permission, .resource)
    )]
    RoleNotHeld {
        /// With its owner ([`crate::role_bindings::role_as`]).
        role: String,
        permission: torngat_iam::Permission,
        resource: String,
        roles: Box<WouldDo>,
    },
    /// The caller makes a role with this permission, or adds it to one, and lacks it there
    /// themselves. The same.
    #[error(
        "a role is made only of what its maker holds: {}",
        .roles.says(*.permission, .resource)
    )]
    PermissionNotHeld {
        permission: torngat_iam::Permission,
        resource: String,
        roles: Box<WouldDo>,
    },
    /// The caller has this permission there only for a time, by an approval (for a move, or under another
    /// condition), and what they give can come back to them.
    #[error(
        "you have {permission} on {resource} only for a time{}: {}",
        only_by(*.reach),
        only_to_others(*.reach)
    )]
    HeldForATime {
        permission: torngat_iam::Permission,
        resource: String,
        reach: torngat_iam::Reach,
    },
    /// The same role is given to the same user, group or account there already: by the role binding
    /// `id`, which only a caller who may list them there is told.
    #[error("{what} already exists{}", same_as(.id.as_deref()))]
    AlreadyGiven { what: String, id: Option<String> },
    /// The key is the service account's already, under this name: a request sent again, its first
    /// answer lost, is done.
    #[error("this key is recorded for the service account already, as {0}")]
    KeyRecorded(torngat_api::Name),
    /// It would leave the organization without anybody to administer it, or lock its own caller out:
    /// the message says why.
    #[error("{0}")]
    WouldLockOut(String),
    /// The change is an administrator key's alone, and its caller is somebody else.
    #[error("only an administrator key can make this change")]
    AdminKeyOnly,
    /// A role that has no permission here is not given: whoever had it would have what it comes to hold.
    #[error(
        "the role has no permission on this server: it can be given once it has one (on the platform and in \
         `system`, an administrator's key can give it as it is)"
    )]
    AdminKeyOnlyEmptyRole,
    /// The customers' API takes an administrator's key for nothing (owner's decision Q839) but what an
    /// access for support allows that the organization approved. One answer, whatever is asked, whether the
    /// organization is there and whatever it approved.
    #[error(
        "an administrator's key does nothing on the customers' API but what an organization approved \
         for the platform's support, until it ends: no such access allows this now. What is the \
         platform's, and the organization system, is on the operators' API (port 8444). In a customer's \
         organization, its people, its service accounts and its super admin do what is to be done"
    )]
    AdminKeyRefused,
    /// As [`ApiError::AdminKeyOnly`], in an organization that can repair it itself: its super admin may too.
    #[error(
        "only the organization's super admin (in `system`, an administrator's key) can make this change"
    )]
    KeyOrSuperAdminOnly,
    /// The change is the organization's super admin's alone: the message says why, and that one signs in
    /// with it.
    #[error("{0}")]
    SuperAdminOnly(String),
    /// Whether the caller has the permission could not be decided (logged): nothing was done,
    /// `503` with `Retry-After`. Never an allow.
    #[error("the permission this request needs cannot be checked now: retry")]
    PermissionUnchecked,
    /// The same answer, where the store did not answer in time, or no place to read was free.
    #[error("the permission this request needs cannot be checked now: retry")]
    PermissionUnread,
    /// As [`ApiError::PermissionUnchecked`], because of the organization's deny rules: one of them
    /// cannot be read, or there are too many. Told to who belongs to the organization, so that who
    /// may repair them knows; it lasts until they are.
    #[error(
        "the deny rules of the organization cannot be used: nothing is allowed in it until they are \
         repaired"
    )]
    DenyRulesUnreadable,
    /// A condition that could make the difference has no answer now, of a role binding that would let
    /// the caller in or of a deny rule that would refuse them (#559). Told so to nobody else: whoever
    /// gets it belongs to the organization. The same request may have another answer a moment later.
    #[error(
        "a condition of a role binding or of a deny rule has no answer now, and this request needs it: \
         retry"
    )]
    ConditionUnanswered,
    /// A project cannot be made yet: what an earlier one of its name left is still being removed,
    /// and each request removes a part. It was not made, `503` with `Retry-After`.
    #[error("what the deleted {0} left is still being removed: retry")]
    NotCleared(String),
    /// What this path names is being deleted, and the record of its delete's operation is not there: not
    /// a `404`, which would say that the deleted thing is gone.
    #[error(
        "{0} is still being deleted, but the record of its operation is lost: read it until it is gone"
    )]
    OperationLost(String),
    /// Details are logged, never returned to the client.
    #[error("internal error")]
    Internal(String),
}

/// The reason of a suspension, after what it is on.
fn why(reason: Option<&str>) -> String {
    reason.map_or_else(String::new, |r| format!(": {r}"))
}

/// What [`ApiError::DeniedAfter`] says, and the refusal it is, a [`ApiError::PermissionDenied`]: only
/// [`ApiError::having_saved`] makes one.
#[derive(Debug)]
pub struct DeniedAfter {
    denied: Box<ApiError>,
    saved: String,
}

impl std::fmt::Display for DeniedAfter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.denied, self.saved)
    }
}

/// A kind of [`ApiError`]: what each of its answers has in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorKind {
    /// The variant's name.
    pub name: &'static str,
    pub code: StatusCode,
    pub status: Status,
    /// Nothing was done: it carries `Retry-After`, the client may send the request elsewhere, or
    /// again after a while.
    pub retry_after: bool,
}

/// The table of the kinds. A variant without its row does not compile.
macro_rules! kinds {
    ($($name:ident: $code:ident $status:ident $retry_after:literal,)+) => {
        impl ApiError {
            /// Every kind of error an answer can be.
            pub fn kinds() -> &'static [ErrorKind] {
                &[$(ErrorKind {
                    name: stringify!($name),
                    code: StatusCode::$code,
                    status: Status::$status,
                    retry_after: $retry_after,
                },)+]
            }

            fn kind(&self) -> ErrorKind {
                match self {
                    $(Self::$name { .. } => ErrorKind {
                        name: stringify!($name),
                        code: StatusCode::$code,
                        status: Status::$status,
                        retry_after: $retry_after,
                    },)+
                }
            }
        }
    };
}

// The HTTP status, the status in the body, and whether it carries `Retry-After`.
kinds! {
    InvalidArgument: BAD_REQUEST InvalidArgument false,
    Unauthenticated: UNAUTHORIZED Unauthenticated false,
    TokenRefused: UNAUTHORIZED Unauthenticated false,
    TooManyRefusals: TOO_MANY_REQUESTS ResourceExhausted false,
    TooManyInFlight: TOO_MANY_REQUESTS ResourceExhausted true,
    TooSoon: TOO_MANY_REQUESTS ResourceExhausted true,
    PrincipalInFlight: TOO_MANY_REQUESTS ResourceExhausted true,
    ApiBusy: TOO_MANY_REQUESTS ResourceExhausted true,
    Busy: TOO_MANY_REQUESTS ResourceExhausted true,
    OrganizationInFlight: TOO_MANY_REQUESTS ResourceExhausted true,
    UploadsFull: TOO_MANY_REQUESTS ResourceExhausted true,
    OrganizationUploadsFull: TOO_MANY_REQUESTS ResourceExhausted true,
    BodyTooSlow: REQUEST_TIMEOUT DeadlineExceeded false,
    NotFound: NOT_FOUND NotFound false,
    OnOperatorsSide: NOT_FOUND NotFound false,
    AlreadyExists: CONFLICT AlreadyExists false,
    NameTaken: CONFLICT AlreadyExists false,
    Aborted: CONFLICT Aborted false,
    FailedPrecondition: BAD_REQUEST FailedPrecondition false,
    ConstraintViolated: BAD_REQUEST ConstraintViolated false,
    ConstraintFailed: BAD_REQUEST ConstraintFailed false,
    QuotaExceeded: FORBIDDEN ResourceExhausted false,
    QuotaUnreadable: SERVICE_UNAVAILABLE Unavailable false,
    QuotaBusy: SERVICE_UNAVAILABLE Unavailable true,
    ConstraintsUnreadable: SERVICE_UNAVAILABLE Unavailable false,
    CustomConstraintsUnreadable: SERVICE_UNAVAILABLE Unavailable false,
    ProjectUnreadable: SERVICE_UNAVAILABLE Unavailable false,
    FormulasUnanswered: SERVICE_UNAVAILABLE Unavailable true,
    ProviderUnread: SERVICE_UNAVAILABLE Unavailable true,
    Unavailable: SERVICE_UNAVAILABLE Unavailable false,
    NoUid: SERVICE_UNAVAILABLE Unavailable true,
    NoLeader: SERVICE_UNAVAILABLE Unavailable true,
    NotCaughtUp: SERVICE_UNAVAILABLE Unavailable true,
    KeyUnchecked: SERVICE_UNAVAILABLE Unavailable true,
    SignInUnchecked: SERVICE_UNAVAILABLE Unavailable true,
    SignInUnreadable: SERVICE_UNAVAILABLE Unavailable true,
    SessionEnded: UNAUTHORIZED Unauthenticated false,
    AccountDisabled: UNAUTHORIZED Unauthenticated false,
    KeyExpired: UNAUTHORIZED Unauthenticated false,
    SignInBusy: SERVICE_UNAVAILABLE Unavailable true,
    SessionNotEnded: SERVICE_UNAVAILABLE Unavailable true,
    SessionsFull: TOO_MANY_REQUESTS ResourceExhausted false,
    PersonSessionsFull: TOO_MANY_REQUESTS ResourceExhausted false,
    ServiceSessionsFull: TOO_MANY_REQUESTS ResourceExhausted false,
    NoSwitch: FORBIDDEN PermissionDenied false,
    NoImpersonation: FORBIDDEN PermissionDenied false,
    OtherOrigin: FORBIDDEN PermissionDenied false,
    SignInRefusedForNow: SERVICE_UNAVAILABLE Unavailable true,
    SignInNotFinished: SERVICE_UNAVAILABLE Unavailable false,
    PermissionDenied: FORBIDDEN PermissionDenied false,
    Suspended: FORBIDDEN PermissionDenied false,
    DeniedAfter: FORBIDDEN PermissionDenied false,
    NotOf: FORBIDDEN PermissionDenied false,
    NotNamed: FORBIDDEN PermissionDenied false,
    RoleNotHeld: FORBIDDEN PermissionDenied false,
    PermissionNotHeld: FORBIDDEN PermissionDenied false,
    HeldForATime: FORBIDDEN PermissionDenied false,
    AlreadyGiven: CONFLICT AlreadyExists false,
    KeyRecorded: CONFLICT AlreadyExists false,
    WouldLockOut: CONFLICT WouldLockOut false,
    AdminKeyOnly: FORBIDDEN PermissionDenied false,
    AdminKeyOnlyEmptyRole: FORBIDDEN PermissionDenied false,
    AdminKeyRefused: FORBIDDEN PermissionDenied false,
    KeyOrSuperAdminOnly: FORBIDDEN PermissionDenied false,
    SuperAdminOnly: FORBIDDEN PermissionDenied false,
    PermissionUnchecked: SERVICE_UNAVAILABLE Unavailable true,
    PermissionUnread: SERVICE_UNAVAILABLE Unavailable true,
    DenyRulesUnreadable: SERVICE_UNAVAILABLE Unavailable true,
    ConditionUnanswered: SERVICE_UNAVAILABLE Unavailable true,
    NotCleared: SERVICE_UNAVAILABLE Unavailable true,
    OperationLost: INTERNAL_SERVER_ERROR Internal false,
    Internal: INTERNAL_SERVER_ERROR Internal false,
}

impl ApiError {
    /// The refusal of a change by the suspension of `of`, whose record is `hold` if it can be read.
    pub(crate) fn suspended(of: &Scope, hold: Option<Hold>) -> Self {
        let (suspension, level, reason) = match hold {
            Some(h) => (Some(h.uid), Some(h.level), Some(h.reason)),
            None => (None, None, None),
        };
        let of = crate::tenancy::path(of);
        ApiError::Suspended {
            of,
            suspension,
            level,
            reason,
        }
    }

    /// This error, which says what was `saved` all the same if it is a
    /// [`ApiError::PermissionDenied`]; any other as it is.
    pub(crate) fn having_saved(self, saved: String) -> Self {
        match self {
            ApiError::PermissionDenied { .. } => ApiError::DeniedAfter(DeniedAfter {
                denied: Box::new(self),
                saved,
            }),
            e => e,
        }
    }

    fn parts(&self) -> (StatusCode, &'static str) {
        let kind = self.kind();
        (kind.code, kind.status.name())
    }

    /// Whether nothing is wrong with the request, as far as was seen (a `5xx`).
    pub(crate) fn is_the_server_s(&self) -> bool {
        self.kind().code.is_server_error()
    }

    /// Whether a caller may do something was not told because the store or the program that runs the
    /// conditions did not answer, or was not asked for want of a place: asking again later helps, and
    /// nothing says that they may not.
    pub(crate) fn is_unanswered(&self) -> bool {
        matches!(
            self,
            ApiError::Unavailable
                | ApiError::KeyUnchecked
                | ApiError::SignInUnchecked
                | ApiError::PermissionUnread
                | ApiError::ConditionUnanswered
        )
    }

    /// It says that the same request sent again can do (`Retry-After`).
    pub(crate) fn says_come_again(&self) -> bool {
        self.kind().retry_after
    }

    /// It is the refusal of who came, of whatever reason: `401`.
    pub(crate) fn is_unauthenticated(&self) -> bool {
        self.parts().0 == StatusCode::UNAUTHORIZED
    }

    /// A client takes it that nothing was done: a `401` too, after which it signs in again and
    /// repeats the request.
    pub(crate) fn says_nothing_was_done(&self) -> bool {
        self.is_unauthenticated() || self.says_come_again()
    }

    /// The AIP-193 `details`: one for each limit of a quota that is passed, else that of [`Self::detail`].
    fn details(&self) -> Vec<ErrorDetail> {
        let ApiError::QuotaExceeded(over) = self else {
            return self.detail().into_iter().collect();
        };
        let passed = over.iter().map(|o| {
            let about = [
                ("asked", o.asked.to_string()),
                ("layer", o.layer.clone()),
                ("limit", o.limit.to_string()),
                ("quota", o.name.clone()),
                ("resource", o.of.clone()),
            ];
            ErrorDetail::Reason {
                domain: torngat_pki::API_NAME.to_owned(),
                metadata: about.map(|(k, v)| (k.to_owned(), v)).into(),
                reason: QUOTA_EXCEEDED.to_owned(),
            }
        });
        passed.collect()
    }

    /// The one entry of the AIP-193 `details` of any other error: which bound on the requests served at once
    /// ([`crate::places`]) refused the request, or why the caller's token was, as the `reason` of an
    /// `ErrorInfo`, or which role binding gives the same, which key of the account it is already,
    /// or that the limits cannot be read, that a condition has no answer, or that the key is an
    /// administrator's; or `SUSPENDED`
    /// as that, with what is suspended, the suspension's id, its level and the operator's reason; or the
    /// permission it lacks and the roles that would do ([`torngat_api::iam::PermissionDenied`]); or the
    /// limits it goes over ([`torngat_api::constraints::ConstraintViolated`]), or those without an answer.
    fn detail(&self) -> Option<ErrorDetail> {
        let place = |of: &str| BTreeMap::from([("place".to_owned(), of.to_owned())]);
        let none = BTreeMap::new();
        let (reason, metadata) = match self {
            ApiError::PrincipalInFlight => ("PRINCIPAL_IN_FLIGHT", place("request")),
            ApiError::ApiBusy => ("API_BUSY", place("request")),
            ApiError::Busy(of) => ("API_BUSY", place(of.name())),
            ApiError::OrganizationInFlight(of) => ("ORGANIZATION_IN_FLIGHT", place(of.name())),
            ApiError::UploadsFull => ("UPLOADS_FULL", none),
            ApiError::OrganizationUploadsFull => ("ORGANIZATION_UPLOADS_FULL", none),
            ApiError::SessionsFull => (ORGANIZATION_SESSIONS_FULL, none),
            ApiError::PersonSessionsFull => (PERSON_SESSIONS_FULL, none),
            ApiError::ServiceSessionsFull => (SERVICE_SESSIONS_FULL, none),
            ApiError::SessionEnded => (SESSION_ENDED, none),
            ApiError::SignInNotFinished => (SIGN_IN_NOT_FINISHED, none),
            ApiError::AccountDisabled => (ACCOUNT_DISABLED, none),
            ApiError::KeyExpired => (KEY_EXPIRED, none),
            ApiError::TokenRefused(refusal) => (refusal.public_reason()?, none),
            ApiError::AlreadyGiven { id, .. } => {
                let id = id.iter().map(|id| ("role_binding".to_owned(), id.clone()));
                ("ROLE_ALREADY_GIVEN", id.collect())
            }
            ApiError::DeniedAfter(e) => return e.denied.detail(),
            ApiError::AdminKeyRefused => ("ADMIN_KEY_REFUSED", none),
            ApiError::SuperAdminOnly(_) => (SUPER_ADMIN_ONLY, none),
            ApiError::DenyRulesUnreadable => ("DENY_RULES_UNREADABLE", none),
            ApiError::ConditionUnanswered => ("CONDITION_UNANSWERED", none),
            ApiError::ConstraintsUnreadable(_) => ("CONSTRAINTS_UNREADABLE", none),
            ApiError::CustomConstraintsUnreadable(_) => ("CUSTOM_CONSTRAINTS_UNREADABLE", none),
            ApiError::QuotaUnreadable { .. } => (QUOTA_UNREADABLE, none),
            ApiError::KeyRecorded(name) => {
                let key = BTreeMap::from([("key".to_owned(), name.to_string())]);
                ("KEY_ALREADY_RECORDED", key)
            }
            ApiError::PermissionDenied {
                permission,
                resource,
                roles,
            }
            | ApiError::PermissionNotHeld {
                permission,
                resource,
                roles,
            }
            | ApiError::RoleNotHeld {
                permission,
                resource,
                roles,
                ..
            } => {
                return Some(ErrorDetail::PermissionDenied(PermissionDenied {
                    custom_roles: (roles.custom.iter().take(MAX_CUSTOM_ROLES_NAMED))
                        .cloned()
                        .collect(),
                    decided_by: roles.named_rules().to_vec(),
                    more_roles: roles.custom.len() > MAX_CUSTOM_ROLES_NAMED,
                    permission: permission.name().to_owned(),
                    reason: (!roles.rules.is_empty()).then(|| DENIED_BY_RULE.to_owned()),
                    resource: resource.clone(),
                    roles: roles.predefined.clone(),
                }));
            }
            ApiError::Suspended {
                of,
                suspension,
                level,
                reason,
            } => {
                let mut about = vec![("resource", of.clone())];
                if let (Some(suspension), Some(level), Some(reason)) = (suspension, level, reason) {
                    about.extend([
                        ("suspension", suspension.to_string()),
                        ("level", level.name().to_owned()),
                        ("suspension_reason", reason.clone()),
                    ]);
                }
                let about = about.into_iter().map(|(k, v)| (k.to_owned(), v));
                ("SUSPENDED", about.collect())
            }
            ApiError::ConstraintViolated(over) => {
                let violations = over.iter().map(|(_, v)| v.clone()).collect();
                return Some(ErrorDetail::ConstraintViolated(ConstraintViolated {
                    violations,
                }));
            }
            ApiError::ConstraintFailed(failures) => {
                return Some(ErrorDetail::ConstraintFailed(ConstraintFailed {
                    failures: failures.clone(),
                }));
            }
            _ => return None,
        };
        Some(ErrorDetail::Reason {
            domain: torngat_pki::API_NAME.to_owned(),
            metadata,
            reason: reason.to_owned(),
        })
    }

    /// Logs this error of a request whose client went away: its status, and an internal error's
    /// detail; other messages are left out, as they may quote the request.
    pub(crate) fn log_unanswered(&self) {
        let detail = match self {
            ApiError::Internal(d) => d.as_str(),
            _ => "",
        };
        tracing::warn!(
            status = self.parts().1,
            detail,
            "a request ended in an error after its client went away"
        );
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            // `Unavailable` from a write is an unknown outcome: the client reads the object first
            // (its etag; a create that was made answers `ALREADY_EXISTS` when repeated).
            StoreError::NotLeader { .. } | StoreError::Closed | StoreError::Unavailable => {
                ApiError::Unavailable
            }
            StoreError::UidNotIssued => ApiError::NoUid,
            StoreError::QuotaExceeded(over) => ApiError::QuotaExceeded(over),
            StoreError::QuotaUnreadable { layer, .. } => ApiError::QuotaUnreadable { layer },
            StoreError::QuotaBusy => ApiError::QuotaBusy,
            StoreError::ValueTooLarge | StoreError::TransactionTooLarge => {
                ApiError::InvalidArgument("object too large".into())
            }
            StoreError::PreconditionFailed { .. } => {
                ApiError::Aborted("the object changed; re-read it and retry".into())
            }
            // A write that was decided again, and refused.
            StoreError::Io(e) => match crate::auth::proof::refused(e) {
                Ok(refused) => refused,
                Err(e) => ApiError::Internal(StoreError::Io(e).to_string()),
            },
            other => ApiError::Internal(other.to_string()),
        }
    }
}

/// A named operation of the controller program (`torngat_seam::operations`) that refused or failed:
/// its refusal is the caller's to fix (`FAILED_PRECONDITION`), a conflict is tried again
/// (`ABORTED`), the store's errors as above. The API calls none of the operations that sign
/// (#144 S2-3a-1) or join (S2-3a-2), nor `Volume.Key` (S2-3b), whose refusals the other variants
/// are: mapped all the same, by their kind (a name taken and a thing not found as the caller's to
/// fix, keeping their text, which `ALREADY_EXISTS` and `NOT_FOUND` would extend; too many in
/// progress as "retry"; a key lost for good as internal).
impl From<OpError> for ApiError {
    fn from(e: OpError) -> Self {
        match e {
            e @ (OpError::Refused(_)
            | OpError::Holds(_)
            | OpError::Denied(_)
            | OpError::Exists(_)
            | OpError::NotFound(_)) => ApiError::FailedPrecondition(e.to_string()),
            OpError::Exhausted(_) => ApiError::Unavailable,
            OpError::Conflict(m) => ApiError::Aborted(m),
            e @ OpError::ProofMoved => ApiError::Aborted(e.to_string()),
            OpError::Invalid(m) => ApiError::InvalidArgument(m),
            OpError::Unavailable(_) => ApiError::Unavailable,
            OpError::Member(e) => crate::platform::members::member_err(e),
            OpError::Store(e) => e.into(),
            OpError::Internal(m) | OpError::Unimplemented(m) | OpError::Lost(m) => {
                ApiError::Internal(m)
            }
        }
    }
}

impl From<torngat_api::compute::InstanceError> for ApiError {
    fn from(e: torngat_api::compute::InstanceError) -> Self {
        match e {
            torngat_api::compute::InstanceError::DisksWhileRunning
            | torngat_api::compute::InstanceError::ResizeWhileRunning => {
                ApiError::FailedPrecondition(e.to_string())
            }
            e => ApiError::InvalidArgument(e.to_string()),
        }
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        ApiError::Internal(format!("encoding: {e}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(detail) = &self {
            tracing::error!(%detail, "internal error");
        }
        let kind = self.kind();
        let error = ErrorInfo {
            code: kind.code.as_u16(),
            details: self.details(),
            message: self.to_string(),
            status: kind.status,
        };
        let mut resp = (kind.code, Json(ErrorBody { error })).into_response();
        // A refused caller does not keep its connection: hyper closes it after this answer, so
        // that refused requests cannot hold connections open. Nor does one whose body did not come, nor
        // one whose credential has ended: that is counted nowhere, so each try costs them a handshake.
        if matches!(
            self,
            ApiError::Unauthenticated
                | ApiError::SessionEnded
                | ApiError::AccountDisabled
                | ApiError::KeyExpired
                | ApiError::TokenRefused(_)
                | ApiError::TooManyRefusals
                | ApiError::OtherOrigin
                | ApiError::BodyTooSlow
        ) {
            resp.headers_mut().insert(
                axum::http::header::CONNECTION,
                axum::http::HeaderValue::from_static("close"),
            );
        }
        if kind.retry_after {
            let after = match self {
                ApiError::TooSoon { wait, .. } => wait.into(),
                ApiError::UploadsFull | ApiError::OrganizationUploadsFull => {
                    axum::http::HeaderValue::from_static(ROOM_AFTER)
                }
                _ => axum::http::HeaderValue::from_static(RETRY_AFTER),
            };
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, after);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    /// An error of each kind, and the body it was answered with before the body had a type
    /// ([`ErrorBody`]): the same bytes, and every kind of the table is here.
    #[tokio::test]
    async fn an_error_answer_is_the_same_bytes_as_before() {
        let s = String::from;
        let roles = |predefined: &[&str], custom: usize| WouldDo {
            predefined: predefined
                .iter()
                .map(|r| RoleName::new(*r).unwrap())
                .collect(),
            custom: (0..custom)
                .map(|i| RoleName::new(format!("r-{i}")).unwrap())
                .collect(),
            ..WouldDo::default()
        };
        let roles = |predefined: &[&str], custom: usize| Box::new(roles(predefined, custom));
        let acme = torngat_api::Name::new("acme").unwrap();
        let over = Violation::new("max_disks", "spec.disks", 4, &acme);
        let passed = |name: &str, limit, asked| QuotaOver {
            name: name.to_owned(),
            layer: s("organization"),
            of: s("orgs/acme"),
            limit,
            asked,
        };
        let of_web = |over| QuotaOver {
            layer: s("project"),
            of: s("orgs/acme/projects/web"),
            ..over
        };
        let denied = ApiError::PermissionDenied {
            permission: torngat_iam::Permission::ComputeInstancesGet,
            resource: s("orgs/acme"),
            roles: WouldDo {
                rules: vec![s("orgs/acme/denyRules/no-reads")],
                ..WouldDo::default()
            }
            .into(),
        };
        let answers = [
            (
                ApiError::InvalidArgument(s("a \"b\" <é>")),
                r#"{"error":{"code":400,"message":"a \"b\" <é>","status":"INVALID_ARGUMENT"}}"#,
            ),
            (
                ApiError::Unauthenticated,
                r#"{"error":{"code":401,"message":"authentication required","status":"UNAUTHENTICATED"}}"#,
            ),
            (
                ApiError::TokenRefused(torngat_oidc::Refusal::TokenExpired),
                r#"{"error":{"code":401,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"TOKEN_EXPIRED"}],"message":"the token has expired","status":"UNAUTHENTICATED"}}"#,
            ),
            (
                ApiError::TooManyRefusals,
                r#"{"error":{"code":429,"message":"too many failed authentications from this address: wait a minute","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::TooManyInFlight,
                r#"{"error":{"code":429,"message":"too many requests from this address are being authenticated at once: retry","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::TooSoon {
                    why: s("w"),
                    wait: 7,
                },
                r#"{"error":{"code":429,"message":"w: retry in 7 s","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::PrincipalInFlight,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"place":"request"},"reason":"PRINCIPAL_IN_FLIGHT"}],"message":"too many requests of this key are being served at once by this controller: retry","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::ApiBusy,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"place":"request"},"reason":"API_BUSY"}],"message":"this controller is serving as many requests at once as it can: retry","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::Busy(Place::Upload),
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"place":"upload"},"reason":"API_BUSY"}],"message":"this controller is serving as many parts of uploads at once as it can: retry","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::OrganizationInFlight(Place::ConsoleOutput),
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"place":"console_output"},"reason":"ORGANIZATION_IN_FLIGHT"}],"message":"this organization has as many console outputs at once as it may: end one, or retry","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::UploadsFull,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"UPLOADS_FULL"}],"message":"there is no room for uploads now, so nothing was done: retry later","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::OrganizationUploadsFull,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"ORGANIZATION_UPLOADS_FULL"}],"message":"the uploads of this organization take as much room as they may now, so nothing was done: finish or delete an image that is being uploaded, or retry later","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::BodyTooSlow,
                r#"{"error":{"code":408,"message":"the request's body did not arrive in time: nothing was done","status":"DEADLINE_EXCEEDED"}}"#,
            ),
            (
                ApiError::NotFound(s("x")),
                r#"{"error":{"code":404,"message":"x not found","status":"NOT_FOUND"}}"#,
            ),
            (
                ApiError::OnOperatorsSide,
                r#"{"error":{"code":404,"message":"this organization is not served here: it is the platform's own, on the operators' API (by default port 8444 of a controller, or 8081 on the controller itself), under the name platform.torngat","status":"NOT_FOUND"}}"#,
            ),
            (
                ApiError::AlreadyExists(s("x")),
                r#"{"error":{"code":409,"message":"x already exists","status":"ALREADY_EXISTS"}}"#,
            ),
            (
                ApiError::NameTaken(s("x")),
                r#"{"error":{"code":409,"message":"x","status":"ALREADY_EXISTS"}}"#,
            ),
            (
                ApiError::Aborted(s("x")),
                r#"{"error":{"code":409,"message":"x","status":"ABORTED"}}"#,
            ),
            (
                ApiError::FailedPrecondition(s("x")),
                r#"{"error":{"code":400,"message":"x","status":"FAILED_PRECONDITION"}}"#,
            ),
            (
                ApiError::ConstraintViolated(vec![(s("too many"), over)]),
                r#"{"error":{"code":400,"details":[{"@type":"api.torngat/ConstraintViolated","violations":[{"constraint":"max_disks","field":"spec.disks","limit":"4","set_on":"orgs/acme"}]}],"message":"too many","status":"CONSTRAINT_VIOLATED"}}"#,
            ),
            (
                ApiError::ConstraintFailed(vec![Failure::new(&acme, &acme)]),
                r#"{"error":{"code":400,"details":[{"@type":"api.torngat/ConstraintFailed","failures":[{"constraint":"custom/acme","set_on":"orgs/acme"}]}],"message":"custom/acme of orgs/acme could not be checked for this request, so nothing was made or changed: ask an administrator of the organization","status":"CONSTRAINT_FAILED"}}"#,
            ),
            (
                ApiError::QuotaExceeded(vec![
                    passed("vcpus", 40, 8),
                    passed("storage_gib", 2048, 20),
                ]),
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"asked":"8","layer":"organization","limit":"40","quota":"vcpus","resource":"orgs/acme"},"reason":"QUOTA_EXCEEDED"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"asked":"20","layer":"organization","limit":"2048","quota":"storage_gib","resource":"orgs/acme"},"reason":"QUOTA_EXCEEDED"}],"message":"orgs/acme would pass its limit of 40 vcpus (8 asked); orgs/acme would pass its limit of 2048 storage_gib (20 asked): nothing was made or changed. Delete something, or ask the platform's operator for more","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::QuotaUnreadable {
                    layer: s("organization"),
                },
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"QUOTA_UNREADABLE"}],"message":"the limits of the organization's quota cannot be read, so nothing was made or changed: the platform's operator sets them again","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::QuotaBusy,
                r#"{"error":{"code":503,"message":"other requests on their way may take what is left of the quota: this one did nothing, retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::ConstraintsUnreadable(acme.clone()),
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"CONSTRAINTS_UNREADABLE"}],"message":"the constraints of orgs/acme cannot be read, so nothing was made or changed: its administrator sets them again","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::CustomConstraintsUnreadable(acme.clone()),
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"CUSTOM_CONSTRAINTS_UNREADABLE"}],"message":"the custom constraints of orgs/acme cannot be read, so nothing was made or changed: its administrator deletes them all and makes them again","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::ProjectUnreadable(s("orgs/acme/projects/web")),
                r#"{"error":{"code":503,"message":"the record of orgs/acme/projects/web cannot be read, and it may be in this folder: the folder is not deleted. Tell the operator of the platform","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::FormulasUnanswered,
                r#"{"error":{"code":503,"message":"a formula cannot be checked now, so nothing was made or changed: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::ProviderUnread,
                r#"{"error":{"code":503,"message":"the identity provider's own description is not here yet, so nothing was done: retry. If it stays so, the provider does not answer, or its ca is not right","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::Unavailable,
                r#"{"error":{"code":503,"message":"service unavailable, retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::NoUid,
                r#"{"error":{"code":503,"message":"nothing new can be made at this moment: this request did nothing, retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::NoLeader,
                r#"{"error":{"code":503,"message":"no controller leads the cluster now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::NotCaughtUp,
                r#"{"error":{"code":503,"message":"this controller has not caught up with the cluster yet: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::KeyUnchecked,
                r#"{"error":{"code":503,"message":"the caller's key cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SignInUnchecked,
                r#"{"error":{"code":503,"message":"a sign-in cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SignInUnreadable,
                r#"{"error":{"code":503,"message":"a sign-in cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SessionEnded,
                r#"{"error":{"code":401,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"SESSION_ENDED"}],"message":"this session has ended: sign in again","status":"UNAUTHENTICATED"}}"#,
            ),
            (
                ApiError::AccountDisabled,
                r#"{"error":{"code":401,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"ACCOUNT_DISABLED"}],"message":"this key's service account is disabled","status":"UNAUTHENTICATED"}}"#,
            ),
            (
                ApiError::KeyExpired,
                r#"{"error":{"code":401,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"KEY_EXPIRED"}],"message":"this service account's key has ended: use another","status":"UNAUTHENTICATED"}}"#,
            ),
            (
                ApiError::SignInBusy,
                r#"{"error":{"code":503,"message":"too many sign-ins are being made at once: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SessionNotEnded,
                r#"{"error":{"code":503,"message":"this session could not be ended now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SessionsFull,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"ORGANIZATION_SESSIONS_FULL"}],"message":"this organization has the most sessions it can have: sign out elsewhere, or ask its administrator","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::PersonSessionsFull,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"PERSON_SESSIONS_FULL"}],"message":"you have the most sessions you can have, none of them of a browser: sign out of one","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::ServiceSessionsFull,
                r#"{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"SERVICE_SESSIONS_FULL"}],"message":"this service account has the most sessions it can have as that account: use one of them for many requests, until it ends","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::NoSwitch,
                r#"{"error":{"code":403,"message":"you cannot go to that organization: both must allow it, and you go there from a sign-in of your own at yours","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::NoImpersonation,
                r#"{"error":{"code":403,"message":"this service account cannot act there as that account: the two organizations must have agreed, its own must allow it there, and the account there must trust it with this reference and work from the address that this one calls from","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::OtherOrigin,
                r#"{"error":{"code":403,"message":"this can be asked by the web interface's own pages alone","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::SignInRefusedForNow,
                r#"{"error":{"code":503,"message":"a sign-in cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::SignInNotFinished,
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"SIGN_IN_NOT_FINISHED"}],"message":"this sign-in could not be finished now: begin it again, and if it stays so, ask an administrator of the organization","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::PermissionDenied {
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: roles(&["viewer"], 0),
                },
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","decided_by":[],"permission":"compute.instances.get","resource":"orgs/acme","roles":["viewer"]}],"message":"compute.instances.get is not granted on orgs/acme","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::Suspended {
                    of: s("orgs/acme"),
                    suspension: Some(uuid::Uuid::nil()),
                    level: Some(torngat_seam::holds::Level::Stopped),
                    reason: Some(s("unpaid")),
                },
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"suspension":"00000000-0000-0000-0000-000000000000","suspension_reason":"unpaid","level":"stopped","resource":"orgs/acme"},"reason":"SUSPENDED"}],"message":"orgs/acme is suspended by the platform's operator: unpaid","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                denied.having_saved(s("the labels were saved")),
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","decided_by":["orgs/acme/denyRules/no-reads"],"permission":"compute.instances.get","reason":"DENIED_BY_RULE","resource":"orgs/acme","roles":[]}],"message":"compute.instances.get is denied on orgs/acme by orgs/acme/denyRules/no-reads: the labels were saved","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::NotOf(s("orgs/acme")),
                r#"{"error":{"code":403,"message":"only who is signed in to orgs/acme can ask this","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::NotNamed("no record names you"),
                r#"{"error":{"code":403,"message":"no record names you","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::RoleNotHeld {
                    role: s("editor"),
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: roles(&[], 1),
                },
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","custom_roles":["r-0"],"decided_by":[],"permission":"compute.instances.get","resource":"orgs/acme","roles":[]}],"message":"the role editor is given only by who holds all of it: compute.instances.get is not granted on orgs/acme","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::PermissionNotHeld {
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: roles(&["viewer"], 0),
                },
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","decided_by":[],"permission":"compute.instances.get","resource":"orgs/acme","roles":["viewer"]}],"message":"a role is made only of what its maker holds: compute.instances.get is not granted on orgs/acme","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::HeldForATime {
                    permission: torngat_iam::Permission::IamRoleBindingsCreate,
                    resource: s("orgs/acme"),
                    reach: torngat_iam::Reach::StoredRole,
                },
                r#"{"error":{"code":403,"message":"you have iam.roleBindings.create on orgs/acme only for a time, by an access request: you add no permission to a role that is there. Make a new role, and give that to others","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::AlreadyGiven {
                    what: s("x"),
                    id: Some(s("b1")),
                },
                r#"{"error":{"code":409,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"role_binding":"b1"},"reason":"ROLE_ALREADY_GIVEN"}],"message":"x already exists: role binding b1 gives the same","status":"ALREADY_EXISTS"}}"#,
            ),
            (
                ApiError::KeyRecorded(torngat_api::Name::new("ci").unwrap()),
                r#"{"error":{"code":409,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"key":"ci"},"reason":"KEY_ALREADY_RECORDED"}],"message":"this key is recorded for the service account already, as ci","status":"ALREADY_EXISTS"}}"#,
            ),
            (
                ApiError::WouldLockOut(s("x")),
                r#"{"error":{"code":409,"message":"x","status":"WOULD_LOCK_OUT"}}"#,
            ),
            (
                ApiError::AdminKeyOnly,
                r#"{"error":{"code":403,"message":"only an administrator key can make this change","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::AdminKeyOnlyEmptyRole,
                r#"{"error":{"code":403,"message":"the role has no permission on this server: it can be given once it has one (on the platform and in `system`, an administrator's key can give it as it is)","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::AdminKeyRefused,
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"ADMIN_KEY_REFUSED"}],"message":"an administrator's key does nothing on the customers' API but what an organization approved for the platform's support, until it ends: no such access allows this now. What is the platform's, and the organization system, is on the operators' API (port 8444). In a customer's organization, its people, its service accounts and its super admin do what is to be done","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::KeyOrSuperAdminOnly,
                r#"{"error":{"code":403,"message":"only the organization's super admin (in `system`, an administrator's key) can make this change","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::SuperAdminOnly(s("x")),
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"SUPER_ADMIN_ONLY"}],"message":"x","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::PermissionUnchecked,
                r#"{"error":{"code":503,"message":"the permission this request needs cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::PermissionUnread,
                r#"{"error":{"code":503,"message":"the permission this request needs cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::DenyRulesUnreadable,
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"DENY_RULES_UNREADABLE"}],"message":"the deny rules of the organization cannot be used: nothing is allowed in it until they are repaired","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::ConditionUnanswered,
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"CONDITION_UNANSWERED"}],"message":"a condition of a role binding or of a deny rule has no answer now, and this request needs it: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::NotCleared(s("project")),
                r#"{"error":{"code":503,"message":"what the deleted project left is still being removed: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::OperationLost(s("orgs/acme/projects/web/volumes/data")),
                r#"{"error":{"code":500,"message":"orgs/acme/projects/web/volumes/data is still being deleted, but the record of its operation is lost: read it until it is gone","status":"INTERNAL"}}"#,
            ),
            (
                ApiError::Internal(s("not said")),
                r#"{"error":{"code":500,"message":"internal error","status":"INTERNAL"}}"#,
            ),
        ];
        let kinds: Vec<_> = answers.iter().map(|(e, _)| e.kind()).collect();
        assert_eq!(kinds, ApiError::kinds());
        // The other forms of a detail.
        let named: Vec<_> = (0..MAX_CUSTOM_ROLES_NAMED)
            .map(|i| format!("\"r-{i}\""))
            .collect();
        let more = format!(
            r#"{{"error":{{"code":403,"details":[{{"@type":"api.torngat/PermissionDenied","custom_roles":[{}],"decided_by":[],"more_roles":true,"permission":"compute.instances.get","resource":"orgs/acme","roles":[]}}],"message":"compute.instances.get is not granted on orgs/acme","status":"PERMISSION_DENIED"}}}}"#,
            named.join(",")
        );
        let forms = [
            (
                ApiError::PermissionDenied {
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: roles(&[], MAX_CUSTOM_ROLES_NAMED + 1),
                },
                more.as_str(),
            ),
            // By a rule whose condition needs tags that are not there.
            (
                ApiError::PermissionDenied {
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: WouldDo {
                        rules: vec![s("orgs/acme/denyRules/r1")],
                        missing_tags: ["env", "team"].map(|t| Name::new(t).unwrap()).into(),
                        ..WouldDo::default()
                    }
                    .into(),
                },
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","decided_by":["orgs/acme/denyRules/r1"],"permission":"compute.instances.get","reason":"DENIED_BY_RULE","resource":"orgs/acme","roles":[]}],"message":"compute.instances.get is denied on orgs/acme by orgs/acme/denyRules/r1: a condition needs the tag env or team, which it does not have","status":"PERMISSION_DENIED"}}"#,
            ),
            // A project's own limit beside its organization's: who sets each is said.
            (
                ApiError::QuotaExceeded(vec![
                    of_web(passed("vcpus", 8, 9)),
                    passed("vcpus", 40, 9),
                ]),
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"asked":"9","layer":"project","limit":"8","quota":"vcpus","resource":"orgs/acme/projects/web"},"reason":"QUOTA_EXCEEDED"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"asked":"9","layer":"organization","limit":"40","quota":"vcpus","resource":"orgs/acme"},"reason":"QUOTA_EXCEEDED"}],"message":"orgs/acme/projects/web would pass its limit of 8 vcpus (9 asked); orgs/acme would pass its limit of 40 vcpus (9 asked): nothing was made or changed. Delete something, or ask an administrator of the organization and the platform's operator for more","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::QuotaExceeded(vec![of_web(passed("images", 1, 1))]),
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"asked":"1","layer":"project","limit":"1","quota":"images","resource":"orgs/acme/projects/web"},"reason":"QUOTA_EXCEEDED"}],"message":"orgs/acme/projects/web would pass its limit of 1 images (1 asked): nothing was made or changed. Delete something, or ask an administrator of the organization for more","status":"RESOURCE_EXHAUSTED"}}"#,
            ),
            (
                ApiError::QuotaUnreadable {
                    layer: s("project"),
                },
                r#"{"error":{"code":503,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"QUOTA_UNREADABLE"}],"message":"the limits of the project's quota cannot be read, so nothing was made or changed: an administrator of the organization sets them again","status":"UNAVAILABLE"}}"#,
            ),
            // A suspension whose record cannot be read.
            (
                ApiError::Suspended {
                    of: s("orgs/acme"),
                    suspension: None,
                    level: None,
                    reason: None,
                },
                r#"{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{"resource":"orgs/acme"},"reason":"SUSPENDED"}],"message":"orgs/acme is suspended by the platform's operator","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::AlreadyGiven {
                    what: s("x"),
                    id: None,
                },
                r#"{"error":{"code":409,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","metadata":{},"reason":"ROLE_ALREADY_GIVEN"}],"message":"x already exists","status":"ALREADY_EXISTS"}}"#,
            ),
        ];
        for (e, text) in answers.into_iter().chain(forms) {
            let kind = e.kind();
            let resp = e.into_response();
            assert_eq!(resp.status(), kind.code, "{kind:?}");
            let retry = resp.headers().get(axum::http::header::RETRY_AFTER);
            let wait = match kind.name {
                "TooSoon" => "7",
                "UploadsFull" | "OrganizationUploadsFull" => "60",
                _ => "1",
            };
            assert_eq!(
                retry.map(axum::http::HeaderValue::as_bytes),
                kind.retry_after.then_some(wait.as_bytes()),
                "{kind:?}"
            );
            let sent = axum::body::to_bytes(resp.into_body(), 1 << 16).await;
            assert_eq!(sent.unwrap(), text, "{kind:?}");
        }
    }

    /// The kinds that say "nothing was done, send it again", all of them.
    #[test]
    fn every_error_kind_is_in_the_table() {
        let retried = ApiError::kinds().iter().filter(|k| k.retry_after);
        assert_eq!(
            retried.map(|k| k.name).collect::<Vec<_>>(),
            [
                "TooManyInFlight",
                "TooSoon",
                "PrincipalInFlight",
                "ApiBusy",
                "Busy",
                "OrganizationInFlight",
                "UploadsFull",
                "OrganizationUploadsFull",
                "QuotaBusy",
                "FormulasUnanswered",
                "ProviderUnread",
                "NoUid",
                "NoLeader",
                "NotCaughtUp",
                "KeyUnchecked",
                "SignInUnchecked",
                "SignInUnreadable",
                "SignInBusy",
                "SessionNotEnded",
                "SignInRefusedForNow",
                "PermissionUnchecked",
                "PermissionUnread",
                "DenyRulesUnreadable",
                "ConditionUnanswered",
                "NotCleared",
            ]
        );
        assert_eq!(ApiError::kinds().len(), 72);
    }

    /// What an open console waits for: a store that does not answer, in each form that a check of a
    /// caller may give it, or a condition without an answer, and no other answer, though it is a `503`
    /// too.
    #[test]
    fn only_what_the_store_did_not_answer_is_unanswered() {
        for e in [
            ApiError::from(StoreError::Unavailable),
            ApiError::KeyUnchecked,
            ApiError::SignInUnchecked,
            ApiError::PermissionUnread,
            ApiError::ConditionUnanswered,
        ] {
            assert!(e.is_unanswered(), "{e:?}");
        }
        for e in [
            ApiError::Unauthenticated,
            ApiError::SessionEnded,
            ApiError::SignInUnreadable,
            ApiError::PermissionUnchecked,
            ApiError::DenyRulesUnreadable,
            ApiError::Internal(String::new()),
        ] {
            assert!(!e.is_unanswered(), "{e:?}");
        }
    }

    /// A store that cannot answer in time, has no leader here or is stopping is "try again"
    /// (503), never an internal error: for a write that timed out the client reads the object
    /// first. A write too large for one entry is the caller's to fix.
    #[test]
    fn a_store_that_cannot_answer_now_is_unavailable() {
        for e in [
            StoreError::Unavailable,
            StoreError::NotLeader { leader: None },
            StoreError::Closed,
        ] {
            let a = ApiError::from(e);
            assert_eq!(a.parts(), (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE"));
        }
        let a = ApiError::from(StoreError::TransactionTooLarge);
        assert_eq!(a.parts(), (StatusCode::BAD_REQUEST, "INVALID_ARGUMENT"));
        let a = ApiError::from(StoreError::Raft("raft stopped".into()));
        assert_eq!(a.parts().0, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A local read whose task failed (the handle's `JoinError`, #144 S2-5d) is the store's
    /// `Io`, here or across the seam's socket (its variant crosses): a definite failure, `500`,
    /// never "try again".
    #[test]
    fn a_local_read_whose_task_failed_is_an_internal_error() {
        let a = ApiError::from(StoreError::Io(std::io::Error::other("a task failed")));
        assert_eq!(a.parts(), (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL"));
    }

    /// A refusal of a request that had saved something differs from the bare one in its message only:
    /// the same status, headers and details. No other error is made one.
    #[tokio::test]
    async fn a_refusal_that_says_what_was_saved_differs_in_its_message_only() {
        let denied = || ApiError::PermissionDenied {
            permission: torngat_iam::Permission::PlatformNodesUpdate,
            resource: "platform".into(),
            roles: WouldDo {
                predefined: vec![RoleName::new("platform.admin").unwrap()],
                ..WouldDo::default()
            }
            .into(),
        };
        let answer = async |e: ApiError| {
            let (head, body) = e.into_response().into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let message = body["error"]["message"].take();
            (head.status, head.headers, body, message)
        };
        let bare = answer(denied()).await;
        let after = answer(denied().having_saved("the labels were saved".into())).await;
        assert_eq!(bare.0, StatusCode::FORBIDDEN);
        assert_eq!(
            bare.2["error"]["details"][0]["permission"],
            "platform.nodes.update"
        );
        assert_eq!((after.0, after.1, after.2), (bare.0, bare.1, bare.2));
        let said = bare.3.as_str().unwrap();
        assert_eq!(after.3, format!("{said}: the labels were saved"));
        for e in [ApiError::Unauthenticated, ApiError::AdminKeyOnly] {
            let said = e.to_string();
            let same = e.having_saved("the labels were saved".into());
            assert_eq!(same.to_string(), said);
        }
    }

    /// A create that got no uid says that it did nothing, and when to retry.
    #[test]
    fn a_create_without_a_uid_is_a_503_to_retry_after_a_second() {
        let resp = ApiError::from(StoreError::UidNotIssued).into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let after = resp.headers().get(axum::http::header::RETRY_AFTER);
        assert_eq!(after, Some(&axum::http::HeaderValue::from_static("1")));
        assert!(
            ApiError::NoUid
                .to_string()
                .contains("this request did nothing")
        );
    }

    /// No leader known: `503` with `Retry-After: 1`, and a message that names no controller. The
    /// same for a controller that has not caught up (nothing was done either); any other `503`
    /// has no `Retry-After` (its outcome may be unknown).
    #[test]
    fn no_leader_is_a_503_to_retry_after_a_second() {
        for e in [ApiError::NoLeader, ApiError::NotCaughtUp] {
            let resp = e.into_response();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                resp.headers().get(axum::http::header::RETRY_AFTER),
                Some(&axum::http::HeaderValue::from_static("1"))
            );
        }
        let resp = ApiError::Unavailable.into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .is_none()
        );
        assert_eq!(
            ApiError::NoLeader.to_string(),
            "no controller leads the cluster now: retry"
        );
    }

    /// A request over a bound on those served at once is `429` with `Retry-After: 1`, its
    /// connection kept, and says which bound in the text and as an AIP-193 reason; no other error
    /// has `details`.
    #[tokio::test]
    async fn the_429_says_which_bound_and_keeps_the_connection() {
        use axum::http::header;
        for (e, reason, message) in [
            (
                ApiError::PrincipalInFlight,
                "PRINCIPAL_IN_FLIGHT",
                "too many requests of this key are being served at once by this controller: retry",
            ),
            (
                ApiError::ApiBusy,
                "API_BUSY",
                "this controller is serving as many requests at once as it can: retry",
            ),
        ] {
            let resp = e.into_response();
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
            assert!(resp.headers().get(header::CONNECTION).is_none());
            assert_eq!(
                body(resp).await,
                json!({"error": {
                    "code": 429,
                    "status": "RESOURCE_EXHAUSTED",
                    "message": message,
                    "details": [{
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "reason": reason,
                        "domain": "api.torngat",
                        "metadata": {"place": "request"},
                    }],
                }})
            );
        }
        let other = body(ApiError::TooManyInFlight.into_response()).await;
        assert!(other["error"].get("details").is_none(), "{other}");
    }

    async fn body(resp: Response) -> serde_json::Value {
        let b = axum::body::to_bytes(resp.into_body(), 1 << 16).await;
        serde_json::from_slice(&b.unwrap_or_default()).unwrap_or_default()
    }

    /// Whoever is refused for what they came with is answered on a connection that then closes, also
    /// where it was good before.
    #[test]
    fn a_refused_credential_closes_the_connection() {
        for e in [
            ApiError::Unauthenticated,
            ApiError::SessionEnded,
            ApiError::AccountDisabled,
            ApiError::KeyExpired,
        ] {
            let resp = e.into_response();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(resp.headers()[axum::http::header::CONNECTION], "close");
        }
    }

    /// #157: a request over its address's cap on key checks in flight is `429`, a message of its
    /// own, `Retry-After: 1`, and keeps its connection (nothing was judged); a full count of
    /// refusals is `429` as before, and closes it.
    #[test]
    fn the_two_429s() {
        use axum::http::{HeaderValue, header};
        let resp = ApiError::TooManyInFlight.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            ApiError::TooManyInFlight.parts().1,
            "RESOURCE_EXHAUSTED",
            "status"
        );
        assert_eq!(
            resp.headers().get(header::RETRY_AFTER),
            Some(&HeaderValue::from_static("1"))
        );
        assert!(resp.headers().get(header::CONNECTION).is_none());
        assert_eq!(
            ApiError::TooManyInFlight.to_string(),
            "too many requests from this address are being authenticated at once: retry"
        );
        let resp = ApiError::TooManyRefusals.into_response();
        assert_eq!(
            ApiError::TooManyRefusals.parts(),
            (StatusCode::TOO_MANY_REQUESTS, "RESOURCE_EXHAUSTED")
        );
        assert_eq!(
            resp.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
        assert!(resp.headers().get(header::RETRY_AFTER).is_none());
        assert_eq!(
            ApiError::TooManyRefusals.to_string(),
            "too many failed authentications from this address: wait a minute"
        );
    }
}
