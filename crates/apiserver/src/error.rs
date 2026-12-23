//! Errors, answered as an [`ErrorBody`] (the AIP-193 shape), with `details` where a client may want
//! the reason apart from the text ([`ApiError::PrincipalInFlight`],
//! [`ApiError::ApiBusy`], [`ApiError::PermissionDenied`]).

use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use torngat_api::error::{ErrorBody, ErrorDetail, ErrorInfo, Status};
use torngat_api::iam::PermissionDenied;
use torngat_seam::OpError;
use torngat_seam::holds::Hold;
use torngat_store::StoreError;

/// What `Retry-After` says when nothing was done and the request may be sent again, in seconds:
/// about an election's length when no leader is known.
const RETRY_AFTER: &str = "1";

/// The roles that hold a permission where it was asked, from the catalogue: never what the caller,
/// or anyone, holds. Or, for a caller whose roles would have allowed it, the rules that refuse it.
#[derive(Debug, Default)]
pub struct WouldDo {
    pub predefined: Vec<RoleName>,
    /// Those of the organization (or the platform), for a caller who belongs to it.
    pub custom: Vec<RoleName>,
    /// The deny rules, by full name; then no role is named, as none would do.
    pub rules: Vec<String>,
}

impl WouldDo {
    /// That `permission` was refused on `resource`, and by which rules, if by any.
    fn says(&self, permission: torngat_iam::Permission, resource: &str) -> String {
        if self.rules.is_empty() {
            return format!("{permission} is not granted on {resource}");
        }
        let by = self.named_rules().join(", ");
        format!("{permission} is denied on {resource} by {by}")
    }

    fn named_rules(&self) -> &[String] {
        &self.rules[..self.rules.len().min(MAX_DENY_RULES_NAMED)]
    }
}

fn same_as(id: Option<&str>) -> String {
    id.map(|id| format!(": role binding {id} gives the same"))
        .unwrap_or_default()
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
    /// Too many refused requests from the caller's address ([`crate::auth::RefusalLimit`]).
    #[error("too many failed authentications from this address: wait a minute")]
    TooManyRefusals,
    /// Too many requests from the caller's address are having their key checked at once
    /// ([`crate::auth::MAX_CHECKS_IN_FLIGHT`], #157): `429` with `Retry-After`, the connection
    /// kept. Nothing was judged or counted.
    #[error("too many requests from this address are being authenticated at once: retry")]
    TooManyInFlight,
    /// A change that may be made so many times in a time, before that time is over (an identity
    /// provider's keys thrown away, #557), or one at a time while another is made: `429` with `Retry-After`, the seconds left. Nothing was
    /// done.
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
    /// The limits of the organization, which the request must be checked against, cannot be read:
    /// `503` without `Retry-After`, as it stays so until they are set again. Its reason is what
    /// tells a client that nothing was done, which a `503` like that does not say otherwise.
    #[error(
        "the limits of orgs/{0} cannot be read, so nothing was made or changed: its administrator \
         sets them again"
    )]
    LimitsUnreadable(torngat_api::Name),
    #[error("service unavailable, retry")]
    Unavailable,
    /// The controller program gives no uid now for the object to make (too many are asked for, or it
    /// does not lead), or does not know the one it was made with, twice ([`crate::creates::with_new_uid`]): this
    /// request did nothing, `503` with `Retry-After`.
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
    /// The same answer, to a token whose signature was checked and which was refused by a list of
    /// providers that may be out of date: that check is work, so it is counted against the caller's
    /// address as a refusal.
    #[error("a sign-in cannot be checked now: retry")]
    SignInRefusedForNow,
    /// The caller, authenticated, does not have the permission its request needs. Names the
    /// permission and what it was asked on, both from the request itself.
    #[error("{}", .roles.says(*.permission, .resource))]
    PermissionDenied {
        permission: torngat_iam::Permission,
        resource: String,
        roles: WouldDo,
    },
    /// The operator froze what the request would change, or what it is in (#552). Only for a caller
    /// who may make the change otherwise: anyone else gets [`ApiError::PermissionDenied`], which does
    /// not tell of the freeze. Who made it, and the operator's note, are not told.
    #[error("{of} is frozen by the platform's operator{}", why(.reason.as_deref()))]
    Frozen {
        of: String,
        /// These three `None`: its record cannot be read.
        freeze: Option<uuid::Uuid>,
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
        roles: WouldDo,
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
        roles: WouldDo,
    },
    /// The same role is given to the same user, group or account there already: by the role binding
    /// `id`, which only a caller who may list them there is told.
    #[error("{what} already exists{}", same_as(.id.as_deref()))]
    AlreadyGiven { what: String, id: Option<String> },
    /// Without it, nobody could administer the organization any more: the message says why.
    #[error("{0}")]
    WouldLockOut(String),
    /// The change is an administrator key's alone, and its caller is somebody else.
    #[error("only an administrator key can make this change")]
    AdminKeyOnly,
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
    /// A project cannot be made yet: what an earlier one of its name left is still being removed,
    /// and each request removes a part. It was not made, `503` with `Retry-After`.
    #[error("what the deleted {0} left is still being removed: retry")]
    NotCleared(String),
    /// Details are logged, never returned to the client.
    #[error("internal error")]
    Internal(String),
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
    TooManyRefusals: TOO_MANY_REQUESTS ResourceExhausted false,
    TooManyInFlight: TOO_MANY_REQUESTS ResourceExhausted true,
    TooSoon: TOO_MANY_REQUESTS ResourceExhausted true,
    PrincipalInFlight: TOO_MANY_REQUESTS ResourceExhausted true,
    ApiBusy: TOO_MANY_REQUESTS ResourceExhausted true,
    BodyTooSlow: REQUEST_TIMEOUT DeadlineExceeded false,
    NotFound: NOT_FOUND NotFound false,
    AlreadyExists: CONFLICT AlreadyExists false,
    NameTaken: CONFLICT AlreadyExists false,
    Aborted: CONFLICT Aborted false,
    FailedPrecondition: BAD_REQUEST FailedPrecondition false,
    Unavailable: SERVICE_UNAVAILABLE Unavailable false,
    NoLeader: SERVICE_UNAVAILABLE Unavailable true,
    NotCaughtUp: SERVICE_UNAVAILABLE Unavailable true,
    KeyUnchecked: SERVICE_UNAVAILABLE Unavailable true,
    PermissionDenied: FORBIDDEN PermissionDenied false,
    PermissionUnchecked: SERVICE_UNAVAILABLE Unavailable true,
    NotCleared: SERVICE_UNAVAILABLE Unavailable true,
    Internal: INTERNAL_SERVER_ERROR Internal false,
}

impl ApiError {
    /// The refusal of a change by the freeze of `of`, whose record is `hold` if it can be read.
    pub(crate) fn frozen(of: &Scope, hold: Option<Hold>) -> Self {
        let (freeze, level, reason) = match hold {
            Some(h) => (Some(h.uid), Some(h.level), Some(h.reason)),
            None => (None, None, None),
        };
        let of = crate::tenancy::path(of);
        ApiError::Frozen {
            of,
            freeze,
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

    /// The one entry of the `details`: which bound on the requests served at once
    /// ([`crate::places`]) refused the request, or the permission it lacks and the roles that would
    /// do.
    fn detail(&self) -> Option<ErrorDetail> {
        let reason = match self {
            ApiError::PrincipalInFlight => "PRINCIPAL_IN_FLIGHT",
            ApiError::ApiBusy => "API_BUSY",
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
                    decided_by: Vec::new(),
                    permission: permission.name().to_owned(),
                    resource: resource.clone(),
                    roles: roles.clone(),
                }));
            }
            _ => return None,
        };
        Some(ErrorDetail::Reason {
            domain: torngat_pki::API_NAME.to_owned(),
            metadata: BTreeMap::from([("place".to_owned(), "request".to_owned())]),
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

/// A `google.rpc.ErrorInfo`, whose `metadata` is a map of texts.
fn error_info(reason: &str, metadata: Value) -> Value {
    json!({
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": reason,
        "domain": torngat_pki::API_NAME,
        "metadata": metadata,
    })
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
            torngat_api::compute::InstanceError::DisksWhileRunning => {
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
            details: self.detail().into_iter().collect(),
            message: self.to_string(),
            status: kind.status,
        };
        let mut resp = (kind.code, Json(ErrorBody { error })).into_response();
        // A refused caller does not keep its connection: hyper closes it after this answer, so
        // that refused requests cannot hold connections open. Nor does one whose body did not come.
        if matches!(
            self,
            ApiError::Unauthenticated
                | ApiError::TokenRefused(_)
                | ApiError::TooManyRefusals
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
                _ => axum::http::HeaderValue::from_static(RETRY_AFTER),
            };
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, after);
        }
        resp
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    /// An error of each kind, and the body it was answered with before the body had a type
    /// ([`ErrorBody`]): the same bytes, and every kind of the table is here.
    #[tokio::test]
    async fn an_error_answer_is_the_same_bytes_as_before() {
        let s = String::from;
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
                ApiError::BodyTooSlow,
                r#"{"error":{"code":408,"message":"the request's body did not arrive in time: nothing was done","status":"DEADLINE_EXCEEDED"}}"#,
            ),
            (
                ApiError::NotFound(s("x")),
                r#"{"error":{"code":404,"message":"x not found","status":"NOT_FOUND"}}"#,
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
                ApiError::Unavailable,
                r#"{"error":{"code":503,"message":"service unavailable, retry","status":"UNAVAILABLE"}}"#,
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
                ApiError::PermissionDenied {
                    permission: torngat_iam::Permission::ComputeInstancesGet,
                    resource: s("orgs/acme"),
                    roles: vec![torngat_api::iam::RoleName::new("viewer").unwrap()],
                },
                r#"{"error":{"code":403,"details":[{"@type":"api.torngat/PermissionDenied","decided_by":[],"permission":"compute.instances.get","resource":"orgs/acme","roles":["viewer"]}],"message":"compute.instances.get is not granted on orgs/acme","status":"PERMISSION_DENIED"}}"#,
            ),
            (
                ApiError::PermissionUnchecked,
                r#"{"error":{"code":503,"message":"the permission this request needs cannot be checked now: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::NotCleared(s("project")),
                r#"{"error":{"code":503,"message":"what the deleted project left is still being removed: retry","status":"UNAVAILABLE"}}"#,
            ),
            (
                ApiError::Internal(s("not said")),
                r#"{"error":{"code":500,"message":"internal error","status":"INTERNAL"}}"#,
            ),
        ];
        let kinds: Vec<_> = answers.iter().map(|(e, _)| e.kind()).collect();
        assert_eq!(kinds, ApiError::kinds());
        for (e, text) in answers {
            let kind = e.kind();
            let resp = e.into_response();
            assert_eq!(resp.status(), kind.code, "{kind:?}");
            let retry = resp.headers().get(axum::http::header::RETRY_AFTER);
            let wait = if kind.name == "TooSoon" { "7" } else { "1" };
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
                "NoLeader",
                "NotCaughtUp",
                "KeyUnchecked",
                "PermissionUnchecked",
                "NotCleared",
            ]
        );
        assert_eq!(ApiError::kinds().len(), 21);
    }

    /// What an open console waits for: a store that does not answer, in each form that a check of a
    /// caller may give it, and no other answer, though it is a `503` too.
    #[test]
    fn only_what_the_store_did_not_answer_is_unanswered() {
        for e in [
            ApiError::from(StoreError::Unavailable),
            ApiError::KeyUnchecked,
            ApiError::SignInUnchecked,
            ApiError::PermissionUnread,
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
            },
        };
        let answer = async |e: ApiError| {
            let (head, body) = e.into_response().into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let mut body: Value = serde_json::from_slice(&body).unwrap();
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
