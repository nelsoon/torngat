//! The API's routes, each registered with its group (spec "follow the leader", 5.2: what the
//! group needs and where it is served) and what it asks of its caller ([`Access`]: a permission and
//! the scope it is asked on, or nothing more than to be authenticated). A route is added only
//! through [`Routes::add`] or, for the custom methods that share a path, [`Routes::add_methods`],
//! which take both, so that no route exists without them (`every_route_has_a_group`,
//! `every_route_names_its_permission`). What it takes and answers is read from its handler's type:
//! whether a tenant may read it or it is a stored object ([`Answer`]), and the types ([`Shape`]).
//!
//! Where a request is served is decided per group ([`Group::served`]), after its caller is
//! authenticated ([`crate::auth::gate`]). In this version every group but the server's
//! version is served by the controller that leads: a controller that does not lead sends the
//! administrator there ([`Place::Redirect`], [`place`]); reads served from a controller's own copy come later,
//! group by group, from this table.
//!
//! The credential a route takes follows from the scope it declares ([`Route::credential`]): every route takes
//! the administrator's key; an organization's and a project's take a person's session and a service
//! account's key too, on the customers' network listener ([`crate::customers_router`]).
//!
//! Each route is on a side of the API, the customers' or the operators' ([`Side`]), which its path
//! says ([`sides_of`]); each side has a router and listeners, later a program, of its own (#571). An
//! organization's routes are on both, and the organization in the path of a request says which side
//! has it (#553): the operators' the platform's own, the customers' every other
//! ([`crate::auth::gate`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::handler::Handler;
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use torngat_api::iam::NodeKind;
use torngat_iam::{Permission, Scope};
use torngat_members::leader::{Known, Leading};

pub use crate::answer::Answer;
use crate::shape::Typed;
pub use crate::shape::{Form, Shape};
use crate::{ApiError, AppState};

/// What a route does, and so where it may be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Writes to resources (a project's, or the platform's: networks, pools, volume types,
    /// images): the leader's checks and conditional writes. Only ever the leader.
    Writes,
    /// Gets and lists of resources: current by default, later `local` or `min_revision` on
    /// request (8d); then any controller.
    Reads,
    /// Gets and lists of operations: as reads, current or behind the write's revision.
    Operations,
    /// An instance's console and console output: the node's request stream, held by the
    /// controller the node is connected to (the leader).
    Console,
    /// An image's upload: its parts are files on the controller that received them, the leader
    /// until the storage release.
    Upload,
    /// Node and member status, node changes, roles: reads could later be served from any
    /// controller's copy.
    Nodes,
    /// Security settings, administrator keys, join and renewal tokens, what makes and
    /// resumes a suspension: current, and written under the leader's checks. Only ever the leader.
    Security,
    /// A backup: the platform key, one at a time. Only ever the leader.
    Backup,
    /// `GET /v1/version`: this server's own version, answered by the controller asked.
    Version,
}

/// Where a group is served now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    /// By the controller that leads; any other sends the caller there.
    Leader,
    /// By the controller asked.
    Here,
}

impl Group {
    /// Where this group is served in this version: everything by the leader, but the version.
    pub fn served(self) -> Served {
        match self {
            Group::Version => Served::Here,
            Group::Writes
            | Group::Reads
            | Group::Operations
            | Group::Console
            | Group::Upload
            | Group::Nodes
            | Group::Security
            | Group::Backup => Served::Leader,
        }
    }
}

/// Whether a request for `route`, served here, takes a place among those served at once
/// ([`crate::places`]): every one but the version, which stays the health check of a controller
/// whose places are all taken. A request that matched no route takes one.
pub fn takes_a_place(route: Option<&Route>) -> bool {
    match route.map(|r| r.group) {
        Some(Group::Version) => false,
        None
        | Some(
            Group::Writes
            | Group::Reads
            | Group::Operations
            | Group::Console
            | Group::Upload
            | Group::Nodes
            | Group::Security
            | Group::Backup,
        ) => true,
    }
}

/// Who may call a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// The administrator's key only.
    Administrator,
    /// The administrator's key, and a person of the organization the path names: with their session,
    /// and at the exchange with their provider's token ([`crate::tokens`]); but at the exchange, a
    /// service account of that organization too.
    TenantOrAdministrator,
}

/// A side of the API: whose routes they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The customers': an organization, and what is in it.
    Tenant,
    /// The operators': the platform (`/v1/platform/...`), and its own organization.
    Platform,
}

impl Side {
    /// The side that serves the organization `name` and what is in it.
    pub fn of_organization(name: &str) -> Self {
        if torngat_api::tenancy::is_on_operators_side(name) {
            Self::Platform
        } else {
            Self::Tenant
        }
    }
}

/// The sides that have the route on `path` (axum's form): both for what is in an organization, of which
/// each serves its own ([`Side::of_organization`]); the version and the platform's roles are the
/// operators', as nobody but an administrator may ask them. The one
/// place that says it. A path it does not know is on none, and no side's router serves it.
pub fn sides_of(path: &str) -> &'static [Side] {
    let one_or_below = |of: &str| {
        path.strip_prefix(of)
            .is_some_and(|below| below.is_empty() || below.starts_with('/'))
    };
    if path == "/v1/version" || one_or_below("/v1/roles") || path.starts_with("/v1/platform/") {
        &[Side::Platform]
    } else if one_or_below("/v1/orgs/{org}") {
        &[Side::Tenant, Side::Platform]
    } else {
        &[]
    }
}

/// The HTTP methods routes use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Verb {
    fn filter(self) -> MethodFilter {
        match self {
            Verb::Get => MethodFilter::GET,
            Verb::Post => MethodFilter::POST,
            Verb::Put => MethodFilter::PUT,
            Verb::Patch => MethodFilter::PATCH,
            Verb::Delete => MethodFilter::DELETE,
        }
    }

    pub fn method(self) -> Method {
        match self {
            Verb::Get => Method::GET,
            Verb::Post => Method::POST,
            Verb::Put => Method::PUT,
            Verb::Patch => Method::PATCH,
            Verb::Delete => Method::DELETE,
        }
    }
}

/// What a route asks of its caller, once authenticated. Every route says it: there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Nothing more: any authenticated caller, with no permission to hold.
    AnyCaller,
    /// No permission: any caller who belongs to what the path names ([`torngat_iam::belongs`]), so
    /// that people without a role can ask what is for everyone there; `None`: any caller who is
    /// authenticated at all, but a person, whose token is read only where the path names an
    /// organization. For reads alone.
    SignedIn { scope: Option<ScopeFrom> },
    /// No permission: whoever belongs to what the path names, as [`Access::SignedIn`], and whom a record
    /// names for it, which the handler asks. The only access without a permission for changes of what an
    /// organization has.
    Named(Named),
    /// No permission: a person of the organization in the path, with a token of their provider, which
    /// is exchanged for a session. An administrator's key needs none, and is told so. A page of the sign-in
    /// that has a provider's code comes without a token, and is let in as [`Access::Stranger`] is.
    Exchange,
    /// No permission: a person of the organization in the path, about the session they came with. An
    /// administrator's key has none, and is told so.
    Session,
    /// Nobody known: the sign-in of an organization's super admin, in a browser and of a program,
    /// and which providers its people sign in with ([`crate::auth::passkey`]). It looks at no credential. No other route takes a caller that is
    /// not authenticated but the exchange, of a code. And what a browser asks by itself for a session that
    /// it binds, which has a way of its own to say who asks ([`crate::auth::browser`]).
    Stranger,
    /// A permission, on the scope the path names.
    Needs(Needs),
}

/// What the gate asks of a route whose handler finds the caller named in a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    pub scope: ScopeFrom,
    /// The custom methods that share the route, all of them, as of [`Needs::methods`].
    pub methods: &'static [&'static str],
    /// As [`Needs::past_a_suspension`]. The gate refuses every other while a suspension is on the scope, whatever
    /// it changes; of what is in it, a project, the handler asks.
    pub past_a_suspension: &'static [&'static str],
}

impl Named {
    /// Whether a suspension does not refuse the request.
    pub(crate) fn passes_a_suspension(&self, params: &[(String, String)]) -> bool {
        let last = params.last().map_or("", |(_, last)| last.as_str());
        let mut methods = self.methods.iter();
        let suffix = methods.find(|suffix| last.ends_with(**suffix));
        self.past_a_suspension.contains(suffix.unwrap_or(&""))
    }
}

/// The permission a route needs, and how its scope is read from the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Needs {
    pub scope: ScopeFrom,
    pub permission: Permission,
    /// The custom methods that share the route (`POST {node}:<method>` is one path to axum), each
    /// by its suffix, and its own permission. A request for none of them needs
    /// [`Needs::permission`], and its suffix is taken for part of the name. So every method of the
    /// route is listed, one that needs [`Needs::permission`] too, or its scope would be wrong
    /// (`every_route_names_its_permission`). `:renewalToken` and `:renew` are not: they are on the
    /// platform's routes, whose scope has no name.
    pub methods: &'static [(&'static str, Permission)],
    /// The suffixes of those `methods` that go through on what the operator suspended (#552), though a
    /// suspension refuses their permission, and `""` for the route without a method: they only read, or
    /// only take access away (`what_passes_a_suspension_known_answer`). Where that depends on the body, the
    /// handler asks the suspension about the rest ([`crate::auth::Authorized::unless_suspended`]).
    pub past_a_suspension: &'static [&'static str],
}

/// The parameter of a query that names the folder a route is about ([`Route::takes_a_parent`]).
pub(crate) const PARENT: &str = "parent";

/// Where a route's scope is in its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFrom {
    /// Nowhere: the platform.
    Platform,
    /// `{org}`.
    Organization,
    /// `{org}` and `{folder}`.
    Folder,
    /// `{org}` and `{project}`.
    Project,
}

impl ScopeFrom {
    fn kind(self) -> NodeKind {
        match self {
            Self::Platform => NodeKind::Platform,
            Self::Organization => NodeKind::Organization,
            Self::Folder => NodeKind::Folder,
            Self::Project => NodeKind::Project,
        }
    }

    /// The scope that a path with the parameters `param` names; `None`: it lacks one.
    pub(crate) fn of<'a>(self, param: impl Fn(&str) -> Option<&'a str>) -> Option<Scope<'a>> {
        Some(match self {
            Self::Platform => Scope::Platform,
            Self::Organization => Scope::Organization { org: param("org")? },
            Self::Folder => Scope::Folder {
                org: param("org")?,
                folder: param("folder")?,
            },
            Self::Project => Scope::Project {
                org: param("org")?,
                project: param("project")?,
            },
        })
    }
}

impl Access {
    /// As [`Route::credential`].
    pub(crate) fn credential(&self) -> Credential {
        match self {
            Self::Needs(Needs {
                scope: ScopeFrom::Organization | ScopeFrom::Folder | ScopeFrom::Project,
                ..
            })
            | Self::SignedIn {
                scope: Some(ScopeFrom::Organization | ScopeFrom::Folder | ScopeFrom::Project),
            }
            | Self::Named(Named {
                scope: ScopeFrom::Organization | ScopeFrom::Project,
                ..
            })
            | Self::Exchange
            | Self::Session
            | Self::Stranger => Credential::TenantOrAdministrator,
            Self::Needs(_) | Self::SignedIn { .. } | Self::Named(_) | Self::AnyCaller => {
                Credential::Administrator
            }
        }
    }

    const fn needs(scope: ScopeFrom, permission: Permission) -> Self {
        Self::Needs(Needs {
            scope,
            permission,
            methods: &[],
            past_a_suspension: &[],
        })
    }

    const fn platform(permission: Permission) -> Self {
        Self::needs(ScopeFrom::Platform, permission)
    }

    const fn organization(permission: Permission) -> Self {
        Self::needs(ScopeFrom::Organization, permission)
    }

    const fn folder(permission: Permission) -> Self {
        Self::needs(ScopeFrom::Folder, permission)
    }

    const fn project(permission: Permission) -> Self {
        Self::needs(ScopeFrom::Project, permission)
    }

    /// The same for one call alone: a custom method with `permission` of its own (`None`: the
    /// route's), or a route without them. `suffix`: the method's, or empty.
    fn alone(self, suffix: &str, permission: Option<Permission>) -> Self {
        match self {
            Self::AnyCaller
            | Self::SignedIn { .. }
            | Self::Exchange
            | Self::Session
            | Self::Stranger => self,
            Self::Named(named) => Self::Named(Named {
                methods: &[],
                past_a_suspension: if named.past_a_suspension.contains(&suffix) {
                    &[""]
                } else {
                    &[]
                },
                ..named
            }),
            Self::Needs(needs) => Self::Needs(Needs {
                permission: permission.unwrap_or(needs.permission),
                methods: &[],
                past_a_suspension: if needs.past_a_suspension.contains(&suffix) {
                    &[""]
                } else {
                    &[]
                },
                ..needs
            }),
        }
    }

    /// The same, for a path that `methods` share ([`Needs::methods`]).
    const fn with_methods(self, methods: &'static [(&'static str, Permission)]) -> Self {
        match self {
            Self::AnyCaller
            | Self::SignedIn { .. }
            | Self::Named(_)
            | Self::Exchange
            | Self::Session
            | Self::Stranger => self,
            Self::Needs(needs) => Self::Needs(Needs { methods, ..needs }),
        }
    }

    /// The same, where a suspension does not refuse the methods `past_a_suspension`
    /// ([`Needs::past_a_suspension`]).
    const fn with_past_a_suspension(self, past_a_suspension: &'static [&'static str]) -> Self {
        match self {
            Self::AnyCaller
            | Self::SignedIn { .. }
            | Self::Named(_)
            | Self::Exchange
            | Self::Session
            | Self::Stranger => self,
            Self::Needs(needs) => Self::Needs(Needs {
                past_a_suspension,
                ..needs
            }),
        }
    }
}

impl Needs {
    /// What a request whose path has the parameters `params` (decoded, in the path's order, as the
    /// handler gets them) needs, and on what. `None`: the path lacks a parameter its scope is read
    /// from, which no route of the table does (`every_route_names_its_permission`).
    pub(crate) fn of<'a>(&self, params: &'a [(String, String)]) -> Option<(Permission, Scope<'a>)> {
        let method = self.method(params);
        let param = |name: &str| {
            let mut named = params.iter().enumerate();
            let (at, (_, value)) = named.find(|(_, (n, _))| n == name)?;
            match method {
                Some((cut, ..)) if at + 1 == params.len() => Some(cut),
                _ => Some(value.as_str()),
            }
        };
        let scope = self.scope.of(param)?;
        Some((method.map_or(self.permission, |(.., p)| p), scope))
    }

    /// The custom method that a request asks for: the name before its suffix, which is in the last
    /// parameter, the suffix, and its permission.
    fn method<'a>(
        &self,
        params: &'a [(String, String)],
    ) -> Option<(&'a str, &'static str, Permission)> {
        let (_, last) = params.last()?;
        let mut methods = self.methods.iter();
        methods.find_map(|(suffix, p)| Some((last.strip_suffix(suffix)?, *suffix, *p)))
    }

    /// Whether a suspension does not refuse the request ([`Needs::past_a_suspension`]).
    pub(crate) fn passes_a_suspension(&self, params: &[(String, String)]) -> bool {
        let suffix = self.method(params).map_or("", |(_, suffix, _)| suffix);
        self.past_a_suspension.contains(&suffix)
    }

    /// Whether the request is the stop of an organization's identity provider: the one that goes
    /// through while the record of another provider cannot be read (Q762 a).
    pub(crate) fn stops_a_provider(&self, params: &[(String, String)]) -> bool {
        let stop = (
            crate::identity_providers::DISABLE,
            Permission::IamIdentityProvidersUpdate,
        );
        let asked = self.method(params);
        asked.is_some_and(|(_, suffix, permission)| (suffix, permission) == stop)
    }
}

/// One route: a method on a path (axum's form, `{name}` for a segment), its group, what it asks of
/// its caller, and what it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub verb: Verb,
    pub path: &'static str,
    pub group: Group,
    pub access: Access,
    /// Of its handler: only a route under a permission on the platform may answer a stored object
    /// (`a_tenant_route_never_answers_a_stored_object`).
    pub answer: Answer,
    /// The parameters of the query that its handler reads. Every route takes those of
    /// [`torngat_api::read`] too, and no other ([`crate::query`]).
    pub query: &'static [&'static str],
    /// The handler, by its full path in the code; only the tests ask, as of the next.
    pub handler: &'static str,
    /// Whether the type of its query refuses other parameters itself ([`crate::query::Takes`]).
    pub refuses_others: bool,
}

impl Route {
    /// Whether it asks for a permission on the platform, which no role of a tenant holds.
    pub fn needs_the_platform(&self) -> bool {
        matches!(self.access, Access::Needs(n) if n.scope == ScopeFrom::Platform)
    }

    /// The sides that serve it ([`sides_of`]).
    pub fn sides(&self) -> &'static [Side] {
        sides_of(self.path)
    }

    /// Whether the folder that its query names in [`PARENT`] is what it is about, and not the
    /// organization of its path: it lists what is in that folder, or makes something there. The gate asks
    /// its permission on that folder (`the_routes_that_take_a_parent_known_answer`).
    pub(crate) fn takes_a_parent(&self) -> bool {
        let on = match self.access {
            Access::Needs(needs) => Some(needs.scope),
            _ => None,
        };
        on == Some(ScopeFrom::Organization) && self.query.contains(&PARENT)
    }

    /// Who may call it: an organization's, a folder's and a project's routes take a person's session
    /// too, every other the administrator's key only (the predefined roles', whose paths
    /// name no organization). The gate asks it of every person.
    pub fn credential(&self) -> Credential {
        self.access.credential()
    }

    /// How far it may be served from a member's own copy ([`CopyRead`]), which the API gate
    /// follows ([`wants_on`]). [`CopyRead::Never`] for every route in this version; R3 sets it
    /// from the verb and the group (a group can hold reads and writes: `Nodes`), and changes
    /// `no_route_accepts_a_slightly_old_read_yet` and SECURITY-NOTES with it.
    pub fn copy_read(&self) -> CopyRead {
        match self.group {
            Group::Writes
            | Group::Reads
            | Group::Operations
            | Group::Console
            | Group::Upload
            | Group::Nodes
            | Group::Security
            | Group::Backup
            | Group::Version => CopyRead::Never,
        }
    }
}

/// One call of the API: a route, or one of the custom methods that share a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    pub verb: Verb,
    pub path: &'static str,
    /// The custom method's suffix (`:renew`); empty for a route without them.
    pub suffix: &'static str,
    /// What the gate asks of its caller, for it alone: a custom method has its own permission, and
    /// lists no other.
    pub access: Access,
    /// As [`Route::answer`].
    pub answer: Answer,
    /// The types it takes and answers.
    pub shape: Shape,
    /// Its handler refuses everyone but an administrator's key, also with the permission
    /// ([`ApiError::AdminKeyOnly`]). The gate does not ask it: this is for who reads the table. Not
    /// every call for the key alone: the gate itself refuses everyone else where no role holds the
    /// permission (`Class::KeyOnly`), as on a read of the keys.
    pub key_alone: bool,
    /// As [`Route::handler`].
    pub handler: &'static str,
}

/// Every route of the API, with its group, what it asks of its caller and what it answers; and
/// every call, with its types.
#[derive(Debug, Clone, Default)]
pub struct Table {
    routes: Vec<Route>,
    calls: Vec<Call>,
    unserved: Vec<(&'static str, &'static str)>,
}

impl Table {
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The calls: one for each route, but for a path that custom methods share, which has one for
    /// each of them and none for itself.
    pub fn calls(&self) -> &[Call] {
        &self.calls
    }

    /// The custom methods, path and suffix, that were given a handler and are not served, as their
    /// route does not list them: a mistake in the table, so none
    /// (`every_custom_method_given_is_served`).
    pub fn unserved(&self) -> &[(&'static str, &'static str)] {
        &self.unserved
    }

    /// The route of `method` on the matched `path` (axum's form); `HEAD` is answered as `GET`,
    /// as axum does.
    pub fn find(&self, method: &Method, path: &str) -> Option<&Route> {
        let method = if method == Method::HEAD {
            &Method::GET
        } else {
            method
        };
        self.routes
            .iter()
            .find(|r| r.path == path && r.verb.method() == method)
    }
}

/// Where a request for `route` is served, as this replica sees who leads (`leading`). A
/// request that matched no route (`None`: an unknown path or method) goes where any route but
/// the version does: only a group's row lets a controller that does not lead answer.
pub fn place(route: Option<&Route>, leading: &Leading) -> Place {
    let served = route.map_or(Served::Leader, |r| r.group.served());
    match (served, leading) {
        (Served::Here, _) | (Served::Leader, Leading::Me) => Place::Here,
        (Served::Leader, Leading::Other(Known { api: Some(api), .. })) => Place::Redirect(*api),
        // Another leader whose address this replica's records do not hold, or none known.
        (Served::Leader, Leading::Other(_) | Leading::Nobody) => Place::NoLeader,
    }
}

/// [`place`] on a member that `runs`: a member without the controller's services
/// ([`crate::Runs::NoServices`]) never serves anything but the version, also when its replica takes
/// itself for the leader (Raft's voters could list it): it answers [`Place::NoLeader`] where
/// [`place`] answers [`Place::Here`] for [`Leading::Me`].
pub fn place_on(runs: crate::Runs, route: Option<&Route>, leading: &Leading) -> Place {
    match (runs, leading) {
        (crate::Runs::NoServices, Leading::Me) => place(route, &Leading::Nobody),
        _ => place(route, leading),
    }
}

/// Where an authenticated request is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Here.
    Here,
    /// By the leader, whose API is at this address: the caller is sent there.
    Redirect(SocketAddr),
    /// By a leader that is not known now: the caller tries again.
    NoLeader,
}

/// The position a member must have applied before it serves a read asked with a `min_revision`
/// at `position` ([`crate::revision::min_position`]; #144 8d): none on the leader, whose reads
/// are behind its own read index, so hold every write acknowledged and every position given
/// out; elsewhere `position` itself (the store's bounded wait for an applied position, then the
/// copy), whatever the read's [`ReadMode`]. Pure.
pub fn applied_first(leading: &Leading, position: Option<u64>) -> Option<u64> {
    match leading {
        Leading::Me => None,
        Leading::Other(_) | Leading::Nobody => position,
    }
}

/// Who presented a request's credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The administrator's key: served by the leader only (Q92 a).
    Administrator,
    /// A tenant's token (R3).
    Tenant,
}

/// How far a read may be served from a member's own copy: what its route is built for
/// ([`Route::copy_read`]). In this version no route is built for either (every read is the
/// leader's); R3 sets it group by group. The API gate follows it too ([`wants_on`]): on a route
/// built for a semi-stale read the key may be checked on a fresh copy while no leader is known,
/// on any other it may not (Q121). Today the gate uses the route's static rule, not the request's
/// [`ReadMode`]: the caller and the read parameters are known only after the check. Whether a
/// request with `consistency=leader` on a route built for a semi-stale read is held to the strict
/// rule while no leader is known is decided at R3, with the first such route (Q138 c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyRead {
    /// The leader's current state only (writes, security, every route until R3).
    Never,
    /// The copy as it is while it follows the leader closely (semi-stale, Q89/Q95 mode 1).
    SemiStale,
    /// The copy once it has applied a read index of the leader asked for this read (mode 2).
    CurrentHere,
}

/// How a read is served (#144 8d, Q89/Q95), from [`read_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    /// The leader's current state: here on the leader, sent there ([`place`]) elsewhere.
    Leader,
    /// This member's copy as it is: it follows the leader closely.
    Copy,
    /// A bounded read index of the leader applied here, then this member's copy; `503` with
    /// `Retry-After` when it cannot be applied in time, at once when no leader is known (the read
    /// index fails then, also with a fresh copy: Q130 a), never the copy instead.
    ReadIndexThenCopy,
}

/// How a read by `caller` of a route built for `allows`, asked with `consistency`, is served on a
/// member that `runs`, sees `leading` and whose copy is in the state `follow`:
///
/// - the leader serves every read itself, current;
/// - a member without the controller's services ([`crate::Runs::NoServices`], 8c) serves nothing
///   from its copy: the leader's ([`place_on`] then sends the caller there or answers `503`);
/// - the administrator ([`Caller::Administrator`], Q92 a), `consistency=leader`, and a route
///   built for the leader only ([`CopyRead::Never`]) get the leader;
/// - a route built for the current state here reads behind a read index of the leader;
/// - a semi-stale read is served from the copy while it is [`Follow::Fresh`], and otherwise first
///   tries a read index (the owner's decision on a copy more than 3 s behind).
///
/// A write never comes here: its route is built for the leader only. Pure: nothing is read. The
/// semi-stale row is the rule of [`torngat_members::leader::Follow::under`] for
/// [`torngat_members::leader::Wants::SlightlyOld`]: a fresh copy serves also when no leader is
/// known. Every other answer needs a leader (Q130 a): with no leader known a
/// [`ReadMode::Leader`] read is `503` ([`place`]), and a [`ReadMode::ReadIndexThenCopy`] read is
/// `503` because its read index fails at once, however fresh the copy
/// (`a_read_behind_a_read_index_fails_at_once_with_no_leader_known`, `crates/peer`). R3, which
/// wires routes to this, keeps that: no shortcut that serves the copy instead of the read index.
/// The API gate's key check follows the route's [`CopyRead`] ([`wants_on`]), not this.
pub fn read_mode(
    runs: crate::Runs,
    caller: Caller,
    allows: CopyRead,
    consistency: Option<torngat_api::read::Consistency>,
    leading: &Leading,
    follow: torngat_members::leader::Follow,
) -> ReadMode {
    use torngat_api::read::Consistency;
    use torngat_members::leader::Follow;
    if matches!(leading, Leading::Me)
        || runs == crate::Runs::NoServices
        || caller == Caller::Administrator
        || consistency == Some(Consistency::Leader)
    {
        return ReadMode::Leader;
    }
    match (allows, follow) {
        (CopyRead::Never, _) => ReadMode::Leader,
        (CopyRead::SemiStale, Follow::Fresh) => ReadMode::Copy,
        (CopyRead::SemiStale, Follow::Behind | Follow::Lost) | (CopyRead::CurrentHere, _) => {
            ReadMode::ReadIndexThenCopy
        }
    }
}

/// What the API gate's key check accepts from this member's copy for a request whose route is
/// built for `allows` (`None`: the request matched no route), on a member that `runs` (Q121): a
/// slightly-old copy only on a route built for a semi-stale read, on a controller with its
/// services; the current state everywhere else (a member without the services serves nothing
/// from its copy). Pure.
pub fn wants_on(runs: crate::Runs, allows: Option<CopyRead>) -> torngat_members::leader::Wants {
    use torngat_members::leader::Wants;
    match (runs, allows) {
        (crate::Runs::Services, Some(CopyRead::SemiStale)) => Wants::SlightlyOld,
        (crate::Runs::NoServices, _)
        | (_, None | Some(CopyRead::Never | CopyRead::CurrentHere)) => Wants::Current,
    }
}

/// What `handler` takes and answers. Only a handler whose types are all known has it: with one that
/// takes or answers free JSON this does not compile ([`crate::shape`]).
pub fn shape_of<H, T>(_handler: &H) -> Shape
where
    H: Handler<T, AppState> + Typed<T>,
{
    H::shape()
}

/// The object a custom method is called on: the path's parameter without the method's suffix, not
/// yet checked as a name. The table's code gives it to the method's handler.
#[derive(Debug, Clone)]
pub(crate) struct Target(pub(crate) String);

type Serve =
    Arc<dyn Fn(Request, AppState) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync>;

/// A custom method and its handler.
struct Custom {
    suffix: &'static str,
    answer: Answer,
    query: &'static [&'static str],
    refuses_others: bool,
    shape: Shape,
    handler: &'static str,
    serve: Serve,
}

/// The custom method `suffix`, served by `handler`, which gets its object as [`Target`].
fn custom<H, T>(suffix: &'static str, handler: H) -> Custom
where
    H: Handler<T, AppState> + Typed<T>,
{
    Custom {
        suffix,
        answer: H::ANSWER,
        query: H::query(),
        refuses_others: H::refuses_others(),
        shape: shape_of(&handler),
        handler: std::any::type_name::<H>(),
        serve: Arc::new(move |req, st| Box::pin(handler.clone().call(req, st))),
    }
}

/// The API's routes as they are added: the router, and their table.
struct Routes {
    router: Router<AppState>,
    table: Table,
    /// The side whose routes alone are taken; `None`: every route.
    only: Option<Side>,
}

impl Routes {
    /// Adds `handler` for `verb` on `path`, in `group`, for the callers `access` says; not a route
    /// of the other side alone.
    fn add<H, T>(
        self,
        verb: Verb,
        path: &'static str,
        group: Group,
        access: Access,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState> + Typed<T>,
        T: 'static,
    {
        let route = Route {
            verb,
            path,
            group,
            access,
            answer: H::ANSWER,
            query: H::query(),
            handler: std::any::type_name::<H>(),
            refuses_others: H::refuses_others(),
        };
        let call = Call {
            verb,
            path,
            suffix: "",
            access: access.alone("", None),
            answer: route.answer,
            shape: shape_of(&handler),
            key_alone: false,
            handler: route.handler,
        };
        self.enter(route, vec![call], handler)
    }

    /// Adds the custom methods of `path`, whose last parameter is the object they are called on:
    /// `own` and `others`, each under the permission that `access` lists for it
    /// ([`Needs::methods`]). `own` may be left out of the list, and is then under the permission of
    /// `access`; not where the object is the one the scope is read from, whose name would keep the
    /// suffix (`a_custom_method_is_asked_on_its_object`). Another one that is not listed is not
    /// served ([`Table::unserved`]): the gate would ask the permission of `own` for it. Any other
    /// suffix, or none, is `404`, before a body is read. The gate lets every one of them have the
    /// parameters of the query that `own` reads, and no other.
    fn add_methods(
        mut self,
        verb: Verb,
        path: &'static str,
        group: Group,
        access: Access,
        own: Custom,
        others: Vec<Custom>,
    ) -> Self {
        let route = Route {
            verb,
            path,
            group,
            access,
            answer: own.answer,
            query: own.query,
            handler: own.handler,
            refuses_others: own.refuses_others,
        };
        // Whether the route lists it, and the permission that it lists for it.
        let listed = |m: &Custom| match access {
            Access::AnyCaller
            | Access::SignedIn { .. }
            | Access::Exchange
            | Access::Session
            | Access::Stranger => None,
            Access::Named(named) => named.methods.contains(&m.suffix).then_some(None),
            Access::Needs(needs) => {
                let mut methods = needs.methods.iter();
                methods.find(|(s, _)| *s == m.suffix).map(|(_, p)| Some(*p))
            }
        };
        let (others, unserved): (Vec<_>, Vec<_>) =
            others.into_iter().partition(|m| listed(m).is_some());
        let others = others.into_iter().map(|m| (listed(&m), m));
        let (calls, served): (Vec<_>, Vec<_>) = std::iter::once((listed(&own), own))
            .chain(others)
            .map(|(permission, m)| {
                let call = Call {
                    verb,
                    path,
                    suffix: m.suffix,
                    access: access.alone(m.suffix, permission.flatten()),
                    answer: m.answer,
                    shape: m.shape,
                    key_alone: false,
                    handler: m.handler,
                };
                (call, (m.suffix, m.serve))
            })
            .unzip();
        let unserved = unserved.iter().map(|m| (path, m.suffix));
        self.table.unserved.extend(unserved);
        let served = Arc::new(served);
        let pick = async move |State(st): State<AppState>,
                               Path(params): Path<Vec<(String, String)>>,
                               mut req: Request| {
            let object = params.last().map_or("", |(_, last)| last.as_str());
            let mut served = served.iter();
            let found = served.find_map(|(suffix, f)| Some((object.strip_suffix(suffix)?, f)));
            let Some((object, serve)) = found else {
                return ApiError::NotFound("resource".into()).into_response();
            };
            req.extensions_mut().insert(Target(object.to_owned()));
            serve(req, st).await
        };
        self.enter(route, calls, pick)
    }

    /// Says of a call that was just added that it is for an administrator's key alone
    /// ([`Call::key_alone`]).
    fn for_a_key_alone(mut self, verb: Verb, path: &str, suffix: &str) -> Self {
        let called = |c: &&mut Call| (c.verb, c.path, c.suffix) == (verb, path, suffix);
        for call in self.table.calls.iter_mut().filter(called) {
            call.key_alone = true;
        }
        self
    }

    /// Adds `route`, served by `handler`, and its `calls`, unless it is of the other side alone.
    fn enter<H, T>(mut self, route: Route, calls: Vec<Call>, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        if self.only.is_none_or(|side| route.sides().contains(&side)) {
            let on = on(route.verb.filter(), handler);
            self.router = self.router.route(route.path, on);
            self.table.routes.push(route);
            self.table.calls.extend(calls);
        }
        self
    }
}

/// Who the caller is.
pub(crate) const WHOAMI: &str = "/v1/orgs/{org}/whoami";
/// Who may ask for a role for a time, and one of them ([`crate::eligibilities`]).
pub(crate) const ELIGIBILITIES: &str = "/v1/orgs/{org}/eligibilities";
pub(crate) const ELIGIBILITY: &str = "/v1/orgs/{org}/eligibilities/{eligibility}";
/// The requests for a role for a time, and one of them ([`crate::access_requests`]).
pub(crate) const ACCESS_REQUESTS: &str = "/v1/orgs/{org}/accessRequests";
pub(crate) const ACCESS_REQUEST: &str = "/v1/orgs/{org}/accessRequests/{request}";
/// What is done to a request. The first gives something; the others only take away, so they go through a
/// suspension.
const ON_A_REQUEST: &[&str] = &[
    crate::access_requests::APPROVE,
    crate::access_requests::DENY,
    crate::access_requests::CANCEL,
    crate::access_requests::REVOKE,
];
/// The exchange ([`crate::auth::exchange`]).
pub(crate) const SESSIONS: &str = "/v1/orgs/{org}/sessions";

/// Every route of the API, or those of the side `only`, without the layers ([`crate::router`] adds
/// them), and their table.
pub(crate) fn all(only: Option<Side>) -> (Router<AppState>, Table) {
    use crate::handlers::*;
    use crate::platform::{
        self, access_requests as support, admin_keys, backup, host_networks,
        identity_providers as operators, join_tokens, members, nodes, operations, organizations,
        placement, pools, provider_networks, quotas, registrations, removals, renewal_tokens,
        roles, settings, super_admin_codes, super_admin_status,
        suspensions as platform_suspensions, version::get_version, volume_types,
    };
    use crate::{
        access_requests, allowed,
        auth::browser,
        auth::passkey::{enrolment, program, providers},
        catalog, console, constraints, custom_constraints, custom_roles, deny_rules, eligibilities,
        external, groups, identity_providers, images, networks, power, quotas as customers_quotas,
        role_bindings, service_accounts, storage, super_admin, suspensions, tag_bindings, tags,
        tenancy, tokens, troubleshoot, trusts, users,
    };
    use Group::*;
    use Verb::*;
    use torngat_iam::Permission::*;
    let (platform, organization) = (Access::platform, Access::organization);
    let (folder, project) = (Access::folder, Access::project);
    let signed_in = Access::SignedIn { scope: None };
    let signed_in_to_it = Access::SignedIn {
        scope: Some(ScopeFrom::Organization),
    };
    // Whom a record of the organization names, with those of `methods` that a suspension lets through.
    let named = |methods, past_a_suspension| {
        Access::Named(Named {
            scope: ScopeFrom::Organization,
            methods,
            past_a_suspension,
        })
    };
    // The methods that share `POST {node}:<method>`: any other is `404`.
    let node_methods = platform(PlatformNodesCreateRenewalToken).with_methods(&[
        (removals::WITHDRAW, PlatformNodesCancelForceRemoveRole),
        (removals::FORCE, PlatformNodesForceRemoveRole),
    ]);
    let member_methods =
        platform(PlatformMembersRenew).with_methods(&[(removals::FORGET, PlatformMembersRemove)]);
    const INSTANCES: &str = "/v1/orgs/{org}/projects/{project}/instances";
    const INSTANCE: &str = "/v1/orgs/{org}/projects/{project}/instances/{instance}";
    const NODE: &str = "/v1/platform/nodes/{node}";
    const JOIN_TOKEN: &str = "/v1/platform/joinTokens/{id}";
    const REGISTRATIONS: &str = "/v1/platform/nodeRegistrations";
    const REGISTRATION: &str = "/v1/platform/nodeRegistrations/{node}";
    const POOLS: &str = "/v1/platform/storagePools";
    const POOL: &str = "/v1/platform/storagePools/{pool}";
    const TYPES: &str = "/v1/platform/volumeTypes";
    const TYPE: &str = "/v1/platform/volumeTypes/{type}";
    const VOLUMES: &str = "/v1/orgs/{org}/projects/{project}/volumes";
    const VOLUME: &str = "/v1/orgs/{org}/projects/{project}/volumes/{volume}";
    const PLATFORM_IMAGES: &str = "/v1/platform/images";
    const PLATFORM_IMAGE: &str = "/v1/platform/images/{image}";
    const IMAGES: &str = "/v1/orgs/{org}/projects/{project}/images";
    const IMAGE: &str = "/v1/orgs/{org}/projects/{project}/images/{image}";
    const HOST_NETWORKS: &str = "/v1/platform/hostNetworks";
    const HOST_NETWORK: &str = "/v1/platform/hostNetworks/{network}";
    const PROVIDER_NETWORKS: &str = "/v1/platform/providerNetworks";
    const PROVIDER_NETWORK: &str = "/v1/platform/providerNetworks/{network}";
    const NETWORKS: &str = "/v1/orgs/{org}/projects/{project}/networks";
    const NETWORK: &str = "/v1/orgs/{org}/projects/{project}/networks/{network}";
    const ORGANIZATIONS: &str = "/v1/platform/organizations";
    const PLATFORM_ORGANIZATION: &str = "/v1/platform/organizations/{org}";
    const ORGANIZATION: &str = "/v1/orgs/{org}";
    const PLATFORM_PROVIDERS: &str = "/v1/platform/identityProviders";
    const PLATFORM_PROVIDER: &str = "/v1/platform/identityProviders/{provider}";
    const OWN_SESSION: &str = "/v1/orgs/{org}/sessions/current";
    const SESSIONS_SWITCH: &str = "/v1/orgs/{org}/sessions:switch";
    const SESSIONS_IMPERSONATE: &str = "/v1/orgs/{org}/sessions:impersonate";
    const PASSKEYS_CHALLENGE: &str = "/v1/orgs/{org}/passkeys:challenge";
    const PASSKEYS_SIGN_IN: &str = "/v1/orgs/{org}/passkeys:signIn";
    const SUPER_ADMIN_ACCOUNT: &str = "/v1/orgs/{org}/superAdmin";
    const SUPER_ADMIN_STATUS: &str = "/v1/platform/organizations/{org}/superAdmin";
    const SUPPORT_REQUESTS: &str = "/v1/platform/organizations/{org}/accessRequests";
    const SUPPORT_REQUEST: &str = "/v1/platform/organizations/{org}/accessRequests/{request}";
    const IDENTITY_PROVIDERS: &str = "/v1/orgs/{org}/identityProviders";
    const IDENTITY_PROVIDER: &str = "/v1/orgs/{org}/identityProviders/{provider}";
    const SUSPENSIONS: &str = "/v1/platform/suspensions";
    const SUSPENSION: &str = "/v1/platform/suspensions/{id}";
    const QUOTAS: &str = "/v1/platform/quotas";
    const QUOTA: &str = "/v1/platform/quotas/{org}";
    const PROJECT_QUOTA: &str = "/v1/orgs/{org}/projects/{project}/quota";
    const ORGANIZATION_BINDINGS: &str = "/v1/orgs/{org}/roleBindings";
    const ORGANIZATION_BINDING: &str = "/v1/orgs/{org}/roleBindings/{binding}";
    const PROJECT_BINDINGS: &str = "/v1/orgs/{org}/projects/{project}/roleBindings";
    const PROJECT_BINDING: &str = "/v1/orgs/{org}/projects/{project}/roleBindings/{binding}";
    const CONSTRAINTS: &str = "/v1/orgs/{org}/constraints";
    const CUSTOM_CONSTRAINTS: &str = "/v1/orgs/{org}/constraints/custom";
    const CUSTOM_CONSTRAINT: &str = "/v1/orgs/{org}/constraints/custom/{constraint}";
    const CUSTOM_ROLES: &str = "/v1/orgs/{org}/roles";
    const CUSTOM_ROLE: &str = "/v1/orgs/{org}/roles/{role}";
    const DENY_RULES: &str = "/v1/orgs/{org}/denyRules";
    const DENY_RULE: &str = "/v1/orgs/{org}/denyRules/{rule}";
    const TAG_KEYS: &str = "/v1/orgs/{org}/tagKeys";
    const TAG_KEY: &str = "/v1/orgs/{org}/tagKeys/{key}";
    const TAG_VALUES: &str = "/v1/orgs/{org}/tagKeys/{key}/values";
    const TAG_VALUE: &str = "/v1/orgs/{org}/tagKeys/{key}/values/{value}";
    const ORGANIZATION_TAGS: &str = "/v1/orgs/{org}/tagBindings";
    const ORGANIZATION_TAG: &str = "/v1/orgs/{org}/tagBindings/{key}";
    const PROJECT_TAGS: &str = "/v1/orgs/{org}/projects/{project}/tagBindings";
    const PROJECT_TAG: &str = "/v1/orgs/{org}/projects/{project}/tagBindings/{key}";
    const ORGANIZATION_POLICY: &str = "/v1/orgs/{org}/policy";
    const PROJECT_POLICY: &str = "/v1/orgs/{org}/projects/{project}/policy";
    const USERS: &str = "/v1/orgs/{org}/users";
    const USER: &str = "/v1/orgs/{org}/users/{user}";
    const GROUPS: &str = "/v1/orgs/{org}/groups";
    const GROUP: &str = "/v1/orgs/{org}/groups/{group}";
    const GROUP_MEMBERS: &str = "/v1/orgs/{org}/groups/{group}/members";
    const ACCOUNTS: &str = "/v1/orgs/{org}/serviceAccounts";
    const ACCOUNT: &str = "/v1/orgs/{org}/serviceAccounts/{account}";
    const ACCOUNT_KEYS: &str = "/v1/orgs/{org}/serviceAccounts/{account}/keys";
    const ACCOUNT_KEY: &str = "/v1/orgs/{org}/serviceAccounts/{account}/keys/{key}";
    const ALLOWED_ORGANIZATIONS: &str =
        "/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations";
    const ALLOWED_ORGANIZATION: &str =
        "/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}";
    const ACCOUNT_TRUST: &str = "/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}";
    const EXTERNAL_ORGANIZATIONS: &str = "/v1/orgs/{org}/externalOrganizations";
    const EXTERNAL_ORGANIZATION: &str = "/v1/orgs/{org}/externalOrganizations/{other}";
    const PROJECTS: &str = "/v1/orgs/{org}/projects";
    const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
    const FOLDERS: &str = "/v1/orgs/{org}/folders";
    const FOLDER: &str = "/v1/orgs/{org}/folders/{folder}";
    const FOLDER_BINDINGS: &str = "/v1/orgs/{org}/folders/{folder}/roleBindings";
    const FOLDER_BINDING: &str = "/v1/orgs/{org}/folders/{folder}/roleBindings/{binding}";
    const FOLDER_POLICY: &str = "/v1/orgs/{org}/folders/{folder}/policy";
    let r = Routes {
        router: Router::new(),
        table: Table::default(),
        only,
    }
    .add(
        Get,
        INSTANCES,
        Reads,
        project(ComputeInstancesList),
        list_instances,
    )
    .add(
        Post,
        INSTANCES,
        Writes,
        project(ComputeInstancesCreate),
        create_instance,
    )
    .add(
        Get,
        INSTANCE,
        Reads,
        project(ComputeInstancesGet),
        get_instance,
    )
    .add(
        Patch,
        INSTANCE,
        Writes,
        project(ComputeInstancesUpdate),
        update_instance,
    )
    .add(
        Delete,
        INSTANCE,
        Writes,
        project(ComputeInstancesDelete),
        delete_instance,
    )
    .add_methods(
        Post,
        INSTANCE,
        Writes,
        project(ComputeInstancesUpdate).with_methods(&[
            (power::START, ComputeInstancesUpdate),
            (power::STOP, ComputeInstancesUpdate),
        ]),
        custom(power::START, power::start_instance),
        vec![custom(power::STOP, power::stop_instance)],
    )
    .add(
        Get,
        "/v1/orgs/{org}/projects/{project}/instances/{instance}/console",
        Console,
        project(ComputeInstancesOpenConsole),
        console::console_session,
    )
    .add(
        Get,
        "/v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput",
        Console,
        project(ComputeInstancesReadConsoleOutput),
        console::get_console_output,
    )
    .add(Get, "/v1/version", Version, Access::AnyCaller, get_version)
    .add(Get, "/v1/roles", Reads, signed_in, roles::list_roles)
    .add(Get, "/v1/roles/{role}", Reads, signed_in, roles::get_role)
    .add(
        Get,
        "/v1/orgs/{org}/projects/{project}/operations",
        Operations,
        project(OpsOperationsList),
        list_operations,
    )
    .add(
        Get,
        "/v1/orgs/{org}/projects/{project}/operations/{operation}",
        Operations,
        project(OpsOperationsGet),
        get_operation,
    )
    .add(
        Get,
        "/v1/platform/operations/{operation}",
        Operations,
        platform(PlatformOperationsGet),
        operations::get_platform_operation,
    )
    .add(
        Get,
        "/v1/platform/nodes",
        Nodes,
        platform(PlatformNodesList),
        nodes::list_nodes,
    )
    .add(
        Get,
        NODE,
        Nodes,
        platform(PlatformNodesGet),
        nodes::get_node,
    )
    .add(
        Patch,
        NODE,
        Nodes,
        platform(PlatformNodesUpdate),
        nodes::update_node,
    )
    .add(
        Delete,
        NODE,
        Nodes,
        platform(PlatformNodesDelete),
        nodes::delete_node,
    )
    .add_methods(
        Post,
        NODE,
        Security,
        node_methods,
        custom(
            renewal_tokens::RENEWAL_TOKEN,
            renewal_tokens::create_renewal_token,
        ),
        vec![
            custom(removals::WITHDRAW, removals::cancel_force_remove),
            custom(removals::FORCE, removals::force_remove_role),
        ],
    )
    .add(
        Get,
        "/v1/platform/members",
        Nodes,
        platform(PlatformMembersList),
        members::list,
    )
    // `{node}:renew`, `{node}:remove`: writes (a forget writes a cleared mark). If `Nodes` reads
    // are ever served from any controller's copy (8d), these stay with the leader, as
    // `{node}:forceRemoveRole` does (`Security`).
    .add_methods(
        Post,
        "/v1/platform/members/{node}",
        Nodes,
        member_methods,
        custom(members::RENEW, members::renew),
        vec![custom(removals::FORGET, removals::forget)],
    )
    .for_a_key_alone(Post, "/v1/platform/members/{node}", removals::FORGET)
    .add(
        Get,
        "/v1/platform/roleRemovals",
        Nodes,
        platform(PlatformRoleRemovalsList),
        removals::list,
    )
    .add(
        Get,
        "/v1/platform/joinTokens",
        Security,
        platform(PlatformJoinTokensList),
        join_tokens::list_join_tokens,
    )
    .add(
        Post,
        "/v1/platform/joinTokens",
        Security,
        platform(PlatformJoinTokensCreate),
        join_tokens::create_join_token,
    )
    .add(
        Get,
        JOIN_TOKEN,
        Security,
        platform(PlatformJoinTokensGet),
        join_tokens::get_join_token,
    )
    .add(
        Delete,
        JOIN_TOKEN,
        Security,
        platform(PlatformJoinTokensDelete),
        join_tokens::delete_join_token,
    )
    .add(
        Get,
        REGISTRATIONS,
        Security,
        platform(PlatformNodeRegistrationsList),
        registrations::list_node_registrations,
    )
    .add(
        Post,
        REGISTRATIONS,
        Security,
        platform(PlatformNodeRegistrationsCreate),
        registrations::create_node_registration,
    )
    .add(
        Get,
        REGISTRATION,
        Security,
        platform(PlatformNodeRegistrationsGet),
        registrations::get_node_registration,
    )
    .add(
        Delete,
        REGISTRATION,
        Security,
        platform(PlatformNodeRegistrationsDelete),
        registrations::delete_node_registration,
    )
    .add(
        Get,
        "/v1/platform/settings/tpm",
        Security,
        platform(PlatformTpmSettingsGet),
        settings::get_tpm,
    )
    .add(
        Put,
        "/v1/platform/settings/tpm",
        Security,
        platform(PlatformTpmSettingsUpdate),
        settings::put_tpm,
    )
    .add(
        Get,
        "/v1/platform/settings/level",
        Security,
        platform(PlatformLevelSettingsGet),
        settings::get_level,
    )
    .add(
        Put,
        "/v1/platform/settings/level",
        Security,
        platform(PlatformLevelSettingsUpdate),
        settings::put_level,
    )
    .add(
        Get,
        "/v1/platform/settings/boot",
        Security,
        platform(PlatformBootSettingsGet),
        settings::get_boot,
    )
    .add(
        Put,
        "/v1/platform/settings/boot",
        Security,
        platform(PlatformBootSettingsUpdate),
        settings::put_boot,
    )
    .add(
        Get,
        "/v1/platform/settings/nodestreams",
        Security,
        platform(PlatformNodeStreamsSettingsGet),
        settings::get_node_streams,
    )
    .add(
        Put,
        "/v1/platform/settings/nodestreams",
        Security,
        platform(PlatformNodeStreamsSettingsUpdate),
        settings::put_node_streams,
    )
    .add(
        Get,
        "/v1/platform/settings/defaultnoderoles",
        Security,
        platform(PlatformDefaultNodeRolesSettingsGet),
        settings::get_new_nodes,
    )
    .add(
        Put,
        "/v1/platform/settings/defaultnoderoles",
        Security,
        platform(PlatformDefaultNodeRolesSettingsUpdate),
        settings::put_new_nodes,
    )
    .add(
        Get,
        "/v1/platform/settings/nodewrites",
        Security,
        platform(PlatformNodeWritesSettingsGet),
        settings::get_node_writes,
    )
    .add(
        Put,
        "/v1/platform/settings/nodewrites",
        Security,
        platform(PlatformNodeWritesSettingsUpdate),
        settings::put_node_writes,
    )
    .add(
        Get,
        "/v1/platform/settings/images",
        Security,
        platform(PlatformImageSettingsGet),
        settings::get_images,
    )
    .add(
        Put,
        "/v1/platform/settings/images",
        Security,
        platform(PlatformImageSettingsUpdate),
        settings::put_images,
    )
    .add(
        Get,
        "/v1/platform/settings/quotas",
        Security,
        platform(PlatformQuotaSettingsGet),
        quotas::get_settings,
    )
    .add(
        Put,
        "/v1/platform/settings/quotas",
        Security,
        platform(PlatformQuotaSettingsUpdate),
        quotas::put_settings,
    )
    .add(
        Get,
        "/v1/platform/backup",
        Backup,
        platform(PlatformBackupDownload),
        backup::get_backup,
    )
    .add(
        Get,
        "/v1/platform/adminKeys",
        Security,
        platform(PlatformAdminKeysList),
        admin_keys::get_keys,
    )
    .add(
        Post,
        "/v1/platform/adminKeys",
        Security,
        platform(PlatformAdminKeysCreate),
        admin_keys::add_key,
    )
    .for_a_key_alone(Post, "/v1/platform/adminKeys", "")
    .add(
        Delete,
        "/v1/platform/adminKeys/{name}",
        Security,
        platform(PlatformAdminKeysDelete),
        admin_keys::remove_key,
    )
    .for_a_key_alone(Delete, "/v1/platform/adminKeys/{name}", "")
    .add(
        Get,
        POOLS,
        Reads,
        platform(PlatformStoragePoolsList),
        pools::list_pools,
    )
    .add(
        Post,
        POOLS,
        Writes,
        platform(PlatformStoragePoolsCreate),
        pools::create_pool,
    )
    .add(
        Get,
        POOL,
        Reads,
        platform(PlatformStoragePoolsGet),
        pools::get_pool,
    )
    .add(
        Patch,
        POOL,
        Writes,
        platform(PlatformStoragePoolsUpdate),
        pools::update_pool,
    )
    .add(
        Delete,
        POOL,
        Writes,
        platform(PlatformStoragePoolsDelete),
        pools::delete_pool,
    )
    .add(
        Get,
        TYPES,
        Reads,
        platform(PlatformVolumeTypesList),
        volume_types::list_types,
    )
    .add(
        Post,
        TYPES,
        Writes,
        platform(PlatformVolumeTypesCreate),
        volume_types::create_type,
    )
    .add(
        Get,
        TYPE,
        Reads,
        platform(PlatformVolumeTypesGet),
        volume_types::get_type,
    )
    .add(
        Patch,
        TYPE,
        Writes,
        platform(PlatformVolumeTypesUpdate),
        volume_types::update_type,
    )
    .add(
        Delete,
        TYPE,
        Writes,
        platform(PlatformVolumeTypesDelete),
        volume_types::delete_type,
    )
    .add(
        Get,
        VOLUMES,
        Reads,
        project(StorageVolumesList),
        storage::list_volumes,
    )
    .add(
        Post,
        VOLUMES,
        Writes,
        project(StorageVolumesCreate),
        storage::create_volume,
    )
    .add(
        Get,
        VOLUME,
        Reads,
        project(StorageVolumesGet),
        storage::get_volume,
    )
    .add(
        Patch,
        VOLUME,
        Writes,
        project(StorageVolumesUpdate),
        storage::update_volume,
    )
    .add(
        Delete,
        VOLUME,
        Writes,
        project(StorageVolumesDelete),
        storage::delete_volume,
    )
    .add(
        Get,
        PLATFORM_IMAGES,
        Reads,
        platform(PlatformImagesList),
        platform::images::list_platform_images,
    )
    .add(
        Post,
        PLATFORM_IMAGES,
        Writes,
        platform(PlatformImagesCreate),
        platform::images::create_platform_image,
    )
    .add(
        Get,
        PLATFORM_IMAGE,
        Reads,
        platform(PlatformImagesGet),
        platform::images::get_platform_image,
    )
    .add(
        Patch,
        PLATFORM_IMAGE,
        Writes,
        platform(PlatformImagesUpdate),
        platform::images::update_platform_image,
    )
    .add(
        Delete,
        PLATFORM_IMAGE,
        Writes,
        platform(PlatformImagesDelete),
        platform::images::delete_platform_image,
    )
    .add(
        Put,
        "/v1/platform/images/{image}/upload/parts/{part}",
        Upload,
        platform(PlatformImagesUpload),
        platform::images::put_platform_part,
    )
    .add(
        Get,
        "/v1/platform/images/{image}/upload",
        Upload,
        platform(PlatformImagesUpload),
        platform::images::get_platform_upload,
    )
    .add(
        Post,
        "/v1/platform/images/{image}/upload:finish",
        Upload,
        platform(PlatformImagesUpload),
        platform::images::finish_platform_upload,
    )
    .add(
        Put,
        "/v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}",
        Upload,
        project(ComputeImagesUpload),
        images::put_part,
    )
    .add(
        Get,
        "/v1/orgs/{org}/projects/{project}/images/{image}/upload",
        Upload,
        project(ComputeImagesUpload).with_past_a_suspension(&[""]),
        images::get_upload,
    )
    .add(
        Post,
        "/v1/orgs/{org}/projects/{project}/images/{image}/upload:finish",
        Upload,
        project(ComputeImagesUpload),
        images::finish_upload,
    )
    .add(
        Get,
        IMAGES,
        Reads,
        project(ComputeImagesList),
        images::list_images,
    )
    .add(
        Post,
        IMAGES,
        Writes,
        project(ComputeImagesCreate),
        images::create_image,
    )
    .add(
        Get,
        IMAGE,
        Reads,
        project(ComputeImagesGet),
        images::get_image,
    )
    .add(
        Patch,
        IMAGE,
        Writes,
        project(ComputeImagesUpdate),
        images::update_image,
    )
    .add(
        Delete,
        IMAGE,
        Writes,
        project(ComputeImagesDelete),
        images::delete_image,
    )
    .add(
        Get,
        HOST_NETWORKS,
        Reads,
        platform(PlatformHostNetworksList),
        host_networks::list_host_networks,
    )
    .add(
        Post,
        HOST_NETWORKS,
        Writes,
        platform(PlatformHostNetworksCreate),
        host_networks::create_host_network,
    )
    .add(
        Get,
        HOST_NETWORK,
        Reads,
        platform(PlatformHostNetworksGet),
        host_networks::get_host_network,
    )
    .add(
        Patch,
        HOST_NETWORK,
        Writes,
        platform(PlatformHostNetworksUpdate),
        host_networks::update_host_network,
    )
    .add(
        Delete,
        HOST_NETWORK,
        Writes,
        platform(PlatformHostNetworksDelete),
        host_networks::delete_host_network,
    )
    .add(
        Get,
        PROVIDER_NETWORKS,
        Reads,
        platform(PlatformProviderNetworksList),
        provider_networks::list_provider_networks,
    )
    .add(
        Post,
        PROVIDER_NETWORKS,
        Writes,
        platform(PlatformProviderNetworksCreate),
        provider_networks::create_provider_network,
    )
    .add(
        Get,
        PROVIDER_NETWORK,
        Reads,
        platform(PlatformProviderNetworksGet),
        provider_networks::get_provider_network,
    )
    .add(
        Patch,
        PROVIDER_NETWORK,
        Writes,
        platform(PlatformProviderNetworksUpdate),
        provider_networks::update_provider_network,
    )
    .add(
        Delete,
        PROVIDER_NETWORK,
        Writes,
        platform(PlatformProviderNetworksDelete),
        provider_networks::delete_provider_network,
    )
    .add(
        Get,
        NETWORKS,
        Reads,
        project(NetworkNetworksList),
        networks::list_networks,
    )
    .add(
        Post,
        NETWORKS,
        Writes,
        project(NetworkNetworksCreate),
        networks::create_network,
    )
    .add(
        Get,
        NETWORK,
        Reads,
        project(NetworkNetworksGet),
        networks::get_network,
    )
    .add(
        Patch,
        NETWORK,
        Writes,
        project(NetworkNetworksUpdate),
        networks::update_network,
    )
    .add(
        Delete,
        NETWORK,
        Writes,
        project(NetworkNetworksDelete),
        networks::delete_network,
    )
    .add(
        Get,
        ORGANIZATIONS,
        Reads,
        platform(PlatformOrganizationsList),
        organizations::list_organizations,
    )
    .add(
        Post,
        ORGANIZATIONS,
        Writes,
        platform(PlatformOrganizationsCreate),
        organizations::create_organization,
    )
    .add(
        Get,
        PLATFORM_ORGANIZATION,
        Reads,
        platform(PlatformOrganizationsGet),
        organizations::get_platform_organization,
    )
    .add(
        Delete,
        PLATFORM_ORGANIZATION,
        Writes,
        platform(PlatformOrganizationsDelete),
        organizations::delete_organization,
    )
    .add_methods(
        Post,
        PLATFORM_ORGANIZATION,
        Security,
        platform(PlatformOrganizationsNewSetupCode).with_methods(&[
            (super_admin_codes::FIRST, PlatformOrganizationsNewSetupCode),
            (
                super_admin_codes::RECOVERY,
                PlatformOrganizationsRecoverSuperAdmin,
            ),
        ]),
        custom(super_admin_codes::FIRST, super_admin_codes::new_setup_code),
        vec![custom(
            super_admin_codes::RECOVERY,
            super_admin_codes::recover_super_admin,
        )],
    )
    .add(
        Get,
        SUPER_ADMIN_STATUS,
        Reads,
        platform(PlatformOrganizationsGetSuperAdmin),
        super_admin_status::get_super_admin_status,
    )
    // What support asks an organization for: it is approved on the customers' side.
    .add(
        Get,
        SUPPORT_REQUESTS,
        Reads,
        platform(PlatformAccessRequestsList),
        support::list_support_requests,
    )
    .add(
        Post,
        SUPPORT_REQUESTS,
        Writes,
        platform(PlatformAccessRequestsCreate),
        support::create_support_request,
    )
    .add(
        Get,
        SUPPORT_REQUEST,
        Reads,
        platform(PlatformAccessRequestsGet),
        support::get_support_request,
    )
    .add_methods(
        Post,
        SUPPORT_REQUEST,
        Writes,
        platform(PlatformAccessRequestsCancel).with_methods(&[
            (crate::access_requests::CANCEL, PlatformAccessRequestsCancel),
            (crate::access_requests::REVOKE, PlatformAccessRequestsRevoke),
        ]),
        custom(
            crate::access_requests::CANCEL,
            support::cancel_support_request,
        ),
        vec![custom(
            crate::access_requests::REVOKE,
            support::revoke_support_request,
        )],
    )
    .add(
        Get,
        QUOTAS,
        Reads,
        platform(PlatformQuotasList),
        quotas::list_quotas,
    )
    .add(
        Get,
        QUOTA,
        Reads,
        platform(PlatformQuotasGet),
        quotas::get_quota,
    )
    .add(
        Put,
        QUOTA,
        Writes,
        platform(PlatformQuotasUpdate),
        quotas::put_quota,
    )
    .add(
        Delete,
        QUOTA,
        Writes,
        platform(PlatformQuotasUpdate),
        quotas::delete_quota,
    )
    .add(
        Get,
        PLATFORM_PROVIDERS,
        Reads,
        platform(PlatformIdentityProvidersList),
        operators::list_platform_identity_providers,
    )
    .add(
        Post,
        PLATFORM_PROVIDERS,
        Writes,
        platform(PlatformIdentityProvidersCreate),
        operators::create_platform_identity_provider,
    )
    .add(
        Get,
        PLATFORM_PROVIDER,
        Reads,
        platform(PlatformIdentityProvidersGet),
        operators::get_platform_identity_provider,
    )
    .add(
        Patch,
        PLATFORM_PROVIDER,
        Writes,
        platform(PlatformIdentityProvidersUpdate),
        operators::update_platform_identity_provider,
    )
    .add_methods(
        Post,
        PLATFORM_PROVIDER,
        Writes,
        platform(PlatformIdentityProvidersUpdate).with_methods(&[
            (identity_providers::DISABLE, PlatformIdentityProvidersUpdate),
            (identity_providers::ENABLE, PlatformIdentityProvidersUpdate),
        ]),
        custom(
            identity_providers::DISABLE,
            operators::disable_platform_identity_provider,
        ),
        vec![custom(
            identity_providers::ENABLE,
            operators::enable_platform_identity_provider,
        )],
    )
    .add(
        Delete,
        PLATFORM_PROVIDER,
        Writes,
        platform(PlatformIdentityProvidersDelete),
        operators::delete_platform_identity_provider,
    )
    .add(
        Get,
        SUSPENSIONS,
        Reads,
        platform(PlatformSuspensionsList),
        platform_suspensions::list_suspensions,
    )
    .add(
        Post,
        SUSPENSIONS,
        Security,
        platform(PlatformSuspensionsCreate),
        platform_suspensions::create_suspension,
    )
    // By the organization's and project's names, which the body has.
    .add(
        Post,
        "/v1/platform/suspensions:resume",
        Security,
        platform(PlatformSuspensionsResume),
        platform_suspensions::resume_suspension_of,
    )
    .add(
        Get,
        SUSPENSION,
        Reads,
        platform(PlatformSuspensionsGet),
        platform_suspensions::get_suspension,
    )
    .add(
        Patch,
        SUSPENSION,
        Security,
        platform(PlatformSuspensionsUpdate),
        platform_suspensions::change_suspension,
    )
    .add_methods(
        Post,
        SUSPENSION,
        Security,
        platform(PlatformSuspensionsResume)
            .with_methods(&[(platform_suspensions::LIFT, PlatformSuspensionsResume)]),
        custom(
            platform_suspensions::LIFT,
            platform_suspensions::resume_suspension,
        ),
        vec![],
    )
    .add(
        Get,
        "/v1/orgs/{org}/suspensions",
        Reads,
        organization(TenancySuspensionsList),
        suspensions::list_suspensions,
    )
    .add(
        Get,
        ORGANIZATION,
        Reads,
        organization(TenancyOrganizationsGet),
        tenancy::get_organization,
    )
    .add(
        Get,
        "/v1/orgs/{org}/quota",
        Reads,
        organization(TenancyOrganizationQuotasGet),
        customers_quotas::get_organization_quota,
    )
    .add(
        Patch,
        ORGANIZATION,
        Writes,
        organization(TenancyOrganizationsUpdate),
        tenancy::update_organization,
    )
    .add(Get, WHOAMI, Reads, signed_in_to_it, tokens::whoami)
    .add(
        Post,
        SESSIONS,
        Writes,
        Access::Exchange,
        crate::auth::exchange::create_session,
    )
    .add(
        Get,
        OWN_SESSION,
        Reads,
        Access::Session,
        crate::auth::session::get_current,
    )
    .add(
        Delete,
        OWN_SESSION,
        Writes,
        Access::Session,
        crate::auth::session::end_current,
    )
    .add(
        Post,
        browser::REGISTER,
        Writes,
        Access::Stranger,
        browser::register,
    )
    .add(
        Post,
        browser::REFRESH,
        Writes,
        Access::Stranger,
        browser::refresh,
    )
    .add(
        Get,
        providers::PATH,
        Reads,
        Access::Stranger,
        providers::list,
    )
    .add(
        Post,
        SESSIONS_SWITCH,
        Writes,
        Access::Session,
        crate::auth::switch::create_switch,
    )
    .add(
        Post,
        SESSIONS_IMPERSONATE,
        Writes,
        Access::Session,
        crate::auth::switch::create_impersonation,
    )
    .add(
        Post,
        PASSKEYS_CHALLENGE,
        Writes,
        Access::Stranger,
        crate::auth::passkey::challenge,
    )
    .add(
        Post,
        PASSKEYS_SIGN_IN,
        Writes,
        Access::Stranger,
        crate::auth::passkey::login,
    )
    .add(
        Post,
        program::SIGN_IN,
        Writes,
        Access::Stranger,
        program::give_code,
    )
    .add(
        Post,
        program::REDEEM,
        Writes,
        Access::Stranger,
        program::redeem,
    )
    .add(
        Post,
        enrolment::BEGIN,
        Writes,
        Access::Stranger,
        enrolment::begin,
    )
    .add(
        Post,
        enrolment::ENROL,
        Writes,
        Access::Stranger,
        enrolment::enrol,
    )
    .add(
        Post,
        enrolment::CONFIRM,
        Writes,
        Access::Stranger,
        enrolment::confirm,
    )
    .add(
        Get,
        SUPER_ADMIN_ACCOUNT,
        Reads,
        organization(IamSuperAdminGet),
        super_admin::get_super_admin,
    )
    .add(
        Post,
        super_admin::REMOVE,
        Writes,
        organization(IamSuperAdminRemovePasskey).with_past_a_suspension(&[""]),
        super_admin::remove_super_admin_passkey,
    )
    .add(
        Get,
        IDENTITY_PROVIDERS,
        Reads,
        organization(IamIdentityProvidersList),
        identity_providers::list_identity_providers,
    )
    .add(
        Post,
        IDENTITY_PROVIDERS,
        Writes,
        organization(IamIdentityProvidersCreate),
        identity_providers::create_identity_provider,
    )
    .add(
        Get,
        IDENTITY_PROVIDER,
        Reads,
        organization(IamIdentityProvidersGet),
        identity_providers::get_identity_provider,
    )
    .add(
        Patch,
        IDENTITY_PROVIDER,
        Writes,
        organization(IamIdentityProvidersUpdate),
        identity_providers::update_identity_provider,
    )
    .add_methods(
        Post,
        IDENTITY_PROVIDER,
        Writes,
        organization(IamIdentityProvidersUpdate)
            .with_methods(&[
                (identity_providers::DISABLE, IamIdentityProvidersUpdate),
                (identity_providers::ENABLE, IamIdentityProvidersUpdate),
                (identity_providers::SET_SECRET, IamIdentityProvidersUpdate),
                (
                    identity_providers::REMOVE_SECRET,
                    IamIdentityProvidersUpdate,
                ),
            ])
            .with_past_a_suspension(&[
                identity_providers::DISABLE,
                identity_providers::REMOVE_SECRET,
            ]),
        custom(
            identity_providers::DISABLE,
            identity_providers::disable_identity_provider,
        ),
        vec![
            custom(
                identity_providers::ENABLE,
                identity_providers::enable_identity_provider,
            ),
            custom(
                identity_providers::SET_SECRET,
                identity_providers::set_web_client_secret,
            ),
            custom(
                identity_providers::REMOVE_SECRET,
                identity_providers::remove_web_client_secret,
            ),
        ],
    )
    .add(
        Delete,
        IDENTITY_PROVIDER,
        Writes,
        organization(IamIdentityProvidersDelete),
        identity_providers::delete_identity_provider,
    )
    .add(
        Get,
        CONSTRAINTS,
        Reads,
        organization(TenancyConstraintsGet),
        constraints::get_constraints,
    )
    .add(
        Put,
        CONSTRAINTS,
        Writes,
        organization(TenancyConstraintsUpdate),
        constraints::put_constraints,
    )
    .add(
        Get,
        CUSTOM_CONSTRAINTS,
        Reads,
        organization(TenancyConstraintsGet),
        custom_constraints::list_custom_constraints,
    )
    .add(
        Post,
        CUSTOM_CONSTRAINTS,
        Writes,
        organization(TenancyConstraintsUpdate),
        custom_constraints::create_custom_constraint,
    )
    .add(
        Delete,
        CUSTOM_CONSTRAINTS,
        Writes,
        organization(TenancyConstraintsUpdate),
        custom_constraints::delete_custom_constraints,
    )
    .add(
        Post,
        "/v1/orgs/{org}/constraints/custom:test",
        Writes,
        organization(TenancyConstraintsUpdate),
        custom_constraints::test_custom_constraint,
    )
    .add(
        Get,
        CUSTOM_CONSTRAINT,
        Reads,
        organization(TenancyConstraintsGet),
        custom_constraints::get_custom_constraint,
    )
    .add(
        Patch,
        CUSTOM_CONSTRAINT,
        Writes,
        organization(TenancyConstraintsUpdate),
        custom_constraints::update_custom_constraint,
    )
    .add(
        Delete,
        CUSTOM_CONSTRAINT,
        Writes,
        organization(TenancyConstraintsUpdate),
        custom_constraints::delete_custom_constraint,
    )
    .add(
        Get,
        CUSTOM_ROLES,
        Reads,
        signed_in_to_it,
        custom_roles::list_custom_roles,
    )
    .add(
        Post,
        CUSTOM_ROLES,
        Writes,
        organization(IamRolesCreate),
        custom_roles::create_custom_role,
    )
    .add(
        Get,
        CUSTOM_ROLE,
        Reads,
        signed_in_to_it,
        custom_roles::get_custom_role,
    )
    .add(
        Patch,
        CUSTOM_ROLE,
        Writes,
        organization(IamRolesUpdate),
        custom_roles::update_custom_role,
    )
    .add(
        Delete,
        CUSTOM_ROLE,
        Writes,
        organization(IamRolesDelete),
        custom_roles::delete_custom_role,
    )
    .add(
        Get,
        DENY_RULES,
        Reads,
        organization(IamDenyRulesList),
        deny_rules::list_deny_rules,
    )
    .add(
        Post,
        DENY_RULES,
        Writes,
        organization(IamDenyRulesCreate),
        deny_rules::create_deny_rule,
    )
    .add(
        Get,
        DENY_RULE,
        Reads,
        organization(IamDenyRulesGet),
        deny_rules::get_deny_rule,
    )
    .add(
        Delete,
        DENY_RULE,
        Writes,
        organization(IamDenyRulesDelete),
        deny_rules::delete_deny_rule,
    )
    // Who has no permission for all of them reads those that name them.
    .add(
        Get,
        ELIGIBILITIES,
        Reads,
        signed_in_to_it,
        eligibilities::list_eligibilities,
    )
    .add(
        Post,
        ELIGIBILITIES,
        Writes,
        organization(IamEligibilitiesCreate),
        eligibilities::create_eligibility,
    )
    .add(
        Get,
        ELIGIBILITY,
        Reads,
        signed_in_to_it,
        eligibilities::get_eligibility,
    )
    .add(
        Delete,
        ELIGIBILITY,
        Writes,
        organization(IamEligibilitiesDelete).with_past_a_suspension(&[""]),
        eligibilities::delete_eligibility,
    )
    // As of the eligibilities, and an eligibility names who asks.
    .add(
        Get,
        ACCESS_REQUESTS,
        Reads,
        signed_in_to_it,
        access_requests::list_access_requests,
    )
    .add(
        Post,
        ACCESS_REQUESTS,
        Writes,
        named(&[], &[]),
        access_requests::create_access_request,
    )
    .add(
        Get,
        ACCESS_REQUEST,
        Reads,
        signed_in_to_it,
        access_requests::get_access_request,
    )
    .add_methods(
        Post,
        ACCESS_REQUEST,
        Writes,
        named(ON_A_REQUEST, &ON_A_REQUEST[1..]),
        custom(
            access_requests::APPROVE,
            access_requests::approve_access_request,
        ),
        vec![
            custom(access_requests::DENY, access_requests::deny_access_request),
            custom(
                access_requests::CANCEL,
                access_requests::cancel_access_request,
            ),
            custom(
                access_requests::REVOKE,
                access_requests::revoke_access_request,
            ),
        ],
    )
    .add(
        Get,
        TAG_KEYS,
        Reads,
        organization(IamTagKeysList),
        tags::list_tag_keys,
    )
    .add(
        Post,
        TAG_KEYS,
        Writes,
        organization(IamTagKeysCreate),
        tags::create_tag_key,
    )
    .add(
        Get,
        TAG_KEY,
        Reads,
        organization(IamTagKeysList),
        tags::get_tag_key,
    )
    .add(
        Delete,
        TAG_KEY,
        Writes,
        organization(IamTagKeysDelete),
        tags::delete_tag_key,
    )
    .add(
        Post,
        TAG_VALUES,
        Writes,
        organization(IamTagKeysCreate),
        tags::create_tag_value,
    )
    .add(
        Delete,
        TAG_VALUE,
        Writes,
        organization(IamTagKeysDelete),
        tags::delete_tag_value,
    )
    .add(
        Get,
        ORGANIZATION_TAGS,
        Reads,
        organization(IamTagKeysList),
        tag_bindings::list_tag_bindings,
    )
    .add(
        Post,
        ORGANIZATION_TAGS,
        Writes,
        organization(IamTagBindingsCreate),
        tag_bindings::create_tag_binding,
    )
    .add(
        Delete,
        ORGANIZATION_TAGS,
        Writes,
        organization(IamTagBindingsDelete),
        tag_bindings::delete_tag_bindings,
    )
    .add(
        Delete,
        ORGANIZATION_TAG,
        Writes,
        organization(IamTagBindingsDelete),
        tag_bindings::delete_tag_binding,
    )
    .add(
        Get,
        PROJECT_TAGS,
        Reads,
        project(IamTagKeysList),
        tag_bindings::list_tag_bindings,
    )
    .add(
        Post,
        PROJECT_TAGS,
        Writes,
        organization(IamTagBindingsCreate),
        tag_bindings::create_tag_binding,
    )
    .add(
        Delete,
        PROJECT_TAGS,
        Writes,
        organization(IamTagBindingsDelete),
        tag_bindings::delete_tag_bindings,
    )
    .add(
        Delete,
        PROJECT_TAG,
        Writes,
        organization(IamTagBindingsDelete),
        tag_bindings::delete_tag_binding,
    )
    .add(
        Get,
        ORGANIZATION_POLICY,
        Reads,
        organization(IamPolicyGet),
        role_bindings::get_policy,
    )
    .add(
        Post,
        "/v1/orgs/{org}/policy:troubleshoot",
        Reads,
        organization(IamPolicyTroubleshooterGet),
        troubleshoot::troubleshoot_policy,
    )
    .add(
        Get,
        PROJECT_POLICY,
        Reads,
        project(IamPolicyGet),
        role_bindings::get_policy,
    )
    .add(
        Get,
        FOLDER_POLICY,
        Reads,
        folder(IamPolicyGet),
        role_bindings::get_policy,
    )
    .add(
        Get,
        ORGANIZATION_BINDINGS,
        Reads,
        organization(IamRoleBindingsList),
        role_bindings::list_role_bindings,
    )
    .add(
        Post,
        ORGANIZATION_BINDINGS,
        Writes,
        organization(IamRoleBindingsCreate),
        role_bindings::create_role_binding,
    )
    .add(
        Get,
        ORGANIZATION_BINDING,
        Reads,
        organization(IamRoleBindingsGet),
        role_bindings::get_role_binding,
    )
    .add(
        Delete,
        ORGANIZATION_BINDING,
        Writes,
        organization(IamRoleBindingsDelete),
        role_bindings::delete_role_binding,
    )
    .add(
        Get,
        PROJECT_BINDINGS,
        Reads,
        project(IamRoleBindingsList),
        role_bindings::list_role_bindings,
    )
    .add(
        Post,
        PROJECT_BINDINGS,
        Writes,
        project(IamRoleBindingsCreate),
        role_bindings::create_role_binding,
    )
    .add(
        Get,
        PROJECT_BINDING,
        Reads,
        project(IamRoleBindingsGet),
        role_bindings::get_role_binding,
    )
    .add(
        Delete,
        PROJECT_BINDING,
        Writes,
        project(IamRoleBindingsDelete),
        role_bindings::delete_role_binding,
    )
    .add(
        Get,
        FOLDER_BINDINGS,
        Reads,
        folder(IamRoleBindingsList),
        role_bindings::list_role_bindings,
    )
    .add(
        Post,
        FOLDER_BINDINGS,
        Writes,
        folder(IamRoleBindingsCreate),
        role_bindings::create_role_binding,
    )
    .add(
        Get,
        FOLDER_BINDING,
        Reads,
        folder(IamRoleBindingsGet),
        role_bindings::get_role_binding,
    )
    .add(
        Delete,
        FOLDER_BINDING,
        Writes,
        folder(IamRoleBindingsDelete),
        role_bindings::delete_role_binding,
    )
    .add(
        Get,
        USERS,
        Reads,
        organization(IamUsersList),
        users::list_users,
    )
    .add(
        Post,
        USERS,
        Writes,
        organization(IamUsersCreate),
        users::create_user,
    )
    .add(Get, USER, Reads, organization(IamUsersGet), users::get_user)
    .add_methods(
        Post,
        USER,
        Writes,
        organization(IamUsersUpdate)
            .with_methods(&[
                (users::DISABLE, IamUsersDisable),
                (users::ENABLE, IamUsersUpdate),
                // Not under a suspension: each call moves the organization's state key, on which the recovery of
                // its super admin is written.
                (users::REVOKE_SESSIONS, IamUsersDisable),
                (users::RENAME, IamUsersUpdate),
                (users::RESET_PASSKEYS, IamUsersResetPasskeys),
                (users::REMOVE_PASSKEY, IamUsersRemovePasskey),
            ])
            .with_past_a_suspension(&[users::DISABLE, users::REMOVE_PASSKEY]),
        custom(users::DISABLE, users::disable_user),
        vec![
            custom(users::ENABLE, users::enable_user),
            custom(users::REVOKE_SESSIONS, users::revoke_user_sessions),
            custom(users::RENAME, users::rename_user),
            custom(users::RESET_PASSKEYS, users::reset_user_passkeys),
            custom(users::REMOVE_PASSKEY, users::remove_user_passkey),
        ],
    )
    .add(
        Patch,
        USER,
        Writes,
        organization(IamUsersUpdate),
        users::update_user,
    )
    .add(
        Delete,
        USER,
        Writes,
        organization(IamUsersDelete),
        users::delete_user,
    )
    .add(
        Get,
        GROUPS,
        Reads,
        organization(IamGroupsList),
        groups::list_groups,
    )
    .add(
        Post,
        GROUPS,
        Writes,
        organization(IamGroupsCreate),
        groups::create_group,
    )
    .add(
        Get,
        GROUP,
        Reads,
        organization(IamGroupsGet),
        groups::get_group,
    )
    .add_methods(
        Post,
        GROUP,
        Writes,
        organization(IamGroupsUpdate).with_methods(&[
            (groups::RENAME, IamGroupsUpdate),
            (groups::ADD_MEMBER, IamGroupsAddMember),
            (groups::REMOVE_MEMBER, IamGroupsRemoveMember),
        ]),
        custom(groups::RENAME, groups::rename_group),
        vec![
            custom(groups::ADD_MEMBER, groups::add_group_member),
            custom(groups::REMOVE_MEMBER, groups::remove_group_member),
        ],
    )
    .add(
        Patch,
        GROUP,
        Writes,
        organization(IamGroupsUpdate),
        groups::update_group,
    )
    .add(
        Delete,
        GROUP,
        Writes,
        organization(IamGroupsDelete),
        groups::delete_group,
    )
    .add(
        Get,
        GROUP_MEMBERS,
        Reads,
        organization(IamGroupsGet),
        groups::list_group_members,
    )
    .add(
        Get,
        ACCOUNTS,
        Reads,
        organization(IamServiceAccountsList),
        service_accounts::list_service_accounts,
    )
    .add(
        Post,
        ACCOUNTS,
        Writes,
        organization(IamServiceAccountsCreate),
        service_accounts::create_service_account,
    )
    .add(
        Get,
        ACCOUNT,
        Reads,
        organization(IamServiceAccountsGet),
        service_accounts::get_service_account,
    )
    .add(
        Patch,
        ACCOUNT,
        Writes,
        organization(IamServiceAccountsUpdate).with_past_a_suspension(&[""]),
        service_accounts::update_service_account,
    )
    .add(
        Delete,
        ACCOUNT,
        Writes,
        organization(IamServiceAccountsDelete),
        service_accounts::delete_service_account,
    )
    .add(
        Post,
        ACCOUNT_KEYS,
        Writes,
        organization(IamServiceAccountKeysCreate),
        service_accounts::create_service_account_key,
    )
    .add(
        Delete,
        ACCOUNT_KEY,
        Writes,
        organization(IamServiceAccountKeysDelete).with_past_a_suspension(&[""]),
        service_accounts::delete_service_account_key,
    )
    .add(
        Get,
        ALLOWED_ORGANIZATIONS,
        Reads,
        organization(IamServiceAccountsGet),
        allowed::list_allowed_organizations,
    )
    .add(
        Get,
        ALLOWED_ORGANIZATION,
        Reads,
        organization(IamServiceAccountsGet),
        allowed::get_allowed_organization,
    )
    .add(
        Put,
        ALLOWED_ORGANIZATION,
        Writes,
        organization(IamServiceAccountsAllowExternal),
        allowed::put_allowed_organization,
    )
    .add_methods(
        Post,
        ALLOWED_ORGANIZATION,
        Writes,
        organization(IamServiceAccountsAllowExternal)
            .with_methods(&[(allowed::NEW_REFERENCE, IamServiceAccountsAllowExternal)]),
        custom(allowed::NEW_REFERENCE, allowed::new_allowed_reference),
        vec![],
    )
    .add(
        Delete,
        ALLOWED_ORGANIZATION,
        Writes,
        organization(IamServiceAccountsAllowExternal).with_past_a_suspension(&[""]),
        allowed::delete_allowed_organization,
    )
    .add(
        Put,
        ACCOUNT_TRUST,
        Writes,
        organization(IamServiceAccountsTrust),
        trusts::put_account_trust,
    )
    .add(
        Delete,
        ACCOUNT_TRUST,
        Writes,
        organization(IamServiceAccountsDeleteTrust).with_past_a_suspension(&[""]),
        trusts::delete_account_trust,
    )
    .add(
        Get,
        EXTERNAL_ORGANIZATIONS,
        Reads,
        organization(IamExternalOrganizationsList),
        external::list_external_organizations,
    )
    .add(
        Get,
        EXTERNAL_ORGANIZATION,
        Reads,
        organization(IamExternalOrganizationsGet),
        external::get_external_organization,
    )
    .add(
        Put,
        EXTERNAL_ORGANIZATION,
        Writes,
        organization(IamExternalOrganizationsSet),
        external::put_external_organization,
    )
    .add(
        Delete,
        EXTERNAL_ORGANIZATION,
        Writes,
        organization(IamExternalOrganizationsDelete).with_past_a_suspension(&[""]),
        external::delete_external_organization,
    )
    .add(
        Get,
        FOLDERS,
        Reads,
        organization(TenancyFoldersList),
        tenancy::folders::list_folders,
    )
    .add(
        Post,
        FOLDERS,
        Writes,
        organization(TenancyFoldersCreate),
        tenancy::folders::create_folder,
    )
    .add(
        Get,
        FOLDER,
        Reads,
        folder(TenancyFoldersGet),
        tenancy::folders::get_folder,
    )
    .add(
        Patch,
        FOLDER,
        Writes,
        folder(TenancyFoldersUpdate),
        tenancy::folders::update_folder,
    )
    .add(
        Delete,
        FOLDER,
        Writes,
        folder(TenancyFoldersDelete),
        tenancy::folders::delete_folder,
    )
    .add_methods(
        Post,
        FOLDER,
        Writes,
        folder(TenancyFoldersMove).with_methods(&[(tenancy::moves::MOVE, TenancyFoldersMove)]),
        custom(tenancy::moves::MOVE, tenancy::moves::move_folder),
        vec![],
    )
    .add(
        Get,
        PROJECTS,
        Reads,
        organization(TenancyProjectsList),
        tenancy::list_projects,
    )
    .add(
        Post,
        PROJECTS,
        Writes,
        organization(TenancyProjectsCreate),
        tenancy::create_project,
    )
    .add(
        Get,
        PROJECT,
        Reads,
        project(TenancyProjectsGet),
        tenancy::get_project,
    )
    .add(
        Get,
        PROJECT_QUOTA,
        Reads,
        project(TenancyProjectQuotasGet),
        customers_quotas::get_project_quota,
    )
    // Asked on the organization, and by the handler on the project too.
    .add(
        Put,
        PROJECT_QUOTA,
        Writes,
        organization(TenancyProjectQuotasUpdate),
        customers_quotas::put_project_quota,
    )
    .add(
        Delete,
        PROJECT_QUOTA,
        Writes,
        organization(TenancyProjectQuotasUpdate),
        customers_quotas::delete_project_quota,
    )
    .add(
        Patch,
        PROJECT,
        Writes,
        project(TenancyProjectsUpdate),
        tenancy::update_project,
    )
    .add(
        Delete,
        PROJECT,
        Writes,
        project(TenancyProjectsDelete),
        tenancy::delete::delete_project,
    )
    .add_methods(
        Post,
        PROJECT,
        Writes,
        project(TenancyProjectsMove).with_methods(&[(tenancy::moves::MOVE, TenancyProjectsMove)]),
        custom(tenancy::moves::MOVE, tenancy::moves::move_project),
        vec![],
    )
    .add(
        Get,
        "/v1/platform/placement/instances",
        Reads,
        platform(PlatformPlacementList),
        placement::list_instances,
    )
    .add(
        Get,
        "/v1/platform/placement/volumes",
        Reads,
        platform(PlatformPlacementList),
        placement::list_volumes,
    )
    .add(
        Get,
        "/v1/platform/placement/images",
        Reads,
        platform(PlatformPlacementList),
        placement::list_images,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/images",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::list_images,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/images/{image}",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::get_image,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/volumeTypes",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::list_volume_types,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/volumeTypes/{type}",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::get_volume_type,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/networks",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::list_networks,
    )
    .add(
        Get,
        "/v1/orgs/{org}/catalog/networks/{network}",
        Reads,
        organization(TenancyOrganizationsGet),
        catalog::get_network,
    );
    (r.router, r.table)
}

/// Every route of the API with its group: for tests that go through each one.
pub fn table() -> Table {
    all(None).1
}

/// Where a handler asks a permission that no route asks there
/// (`every_place_that_a_handler_asks_on_is_known`). Not those of [`ASKED_BELOW_TOO`].
const ASKED_BY_HANDLERS: [(Permission, ScopeFrom); 11] = {
    use Permission as P;
    use ScopeFrom::{Folder, Organization, Platform};
    [
        (P::PlatformNodesMakeController, Platform),
        // Whoever is named in one needs none of these.
        (P::IamEligibilitiesList, Organization),
        (P::IamEligibilitiesGet, Organization),
        (P::IamAccessRequestsList, Organization),
        (P::IamAccessRequestsGet, Organization),
        (P::IamAccessRequestsCancel, Organization),
        (P::IamAccessRequestsRevoke, Organization),
        // Of a request of the platform's support, as its record says.
        (P::IamAccessRequestsApproveSupport, Organization),
        // Where something is moved from and to.
        (P::TenancyProjectsMove, Organization),
        (P::TenancyProjectsMove, Folder),
        (P::TenancyFoldersMove, Organization),
    ]
};

/// What a handler asks on a place in the organization too, once the route had it on the organization. To have
/// one on that place alone lets nobody do anything, so [`asked_on`] has the organization alone.
const ASKED_BELOW_TOO: [(Permission, &str); 2] = [
    (Permission::TenancyProjectQuotasUpdate, "the project"),
    (
        Permission::IamEligibilitiesCreate,
        "the folder or the project",
    ),
];

/// Where `permission` is asked too, once it was asked on the organization.
pub(crate) fn asked_below_too(permission: Permission) -> Option<&'static str> {
    let of = ASKED_BELOW_TOO.iter().find(|(p, _)| *p == permission);
    of.map(|(_, place)| *place)
}

/// The kinds of place that a request asks `permission` on. On another a role can hold it and gives nothing.
pub(crate) fn asked_on(permission: Permission) -> &'static BTreeSet<NodeKind> {
    static NOWHERE: BTreeSet<NodeKind> = BTreeSet::new();
    static ASKED_ON: LazyLock<BTreeMap<Permission, BTreeSet<NodeKind>>> = LazyLock::new(|| {
        let mut on: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for route in table().routes() {
            let Access::Needs(needs) = route.access else {
                continue;
            };
            let methods = needs.methods.iter().map(|(_, permission)| *permission);
            for permission in methods.chain([needs.permission]) {
                let on = on.entry(permission).or_default();
                on.insert(needs.scope.kind());
                if route.takes_a_parent() {
                    on.insert(NodeKind::Folder);
                }
            }
        }
        for (permission, scope) in ASKED_BY_HANDLERS {
            on.entry(permission).or_default().insert(scope.kind());
        }
        on
    });
    ASKED_ON.get(&permission).unwrap_or(&NOWHERE)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use serde_json::json;
    use torngat_api::iam::RoleName;
    use torngat_api::tenancy::{State, StateKey};
    use torngat_iam::{
        Catalogue, Facts, NodeFacts, Outcome, Owner, Provider, StoredBinding, UnderSuspension,
        User, Who, decide,
    };

    use super::*;

    /// Every route served here takes a place among the requests served at once, a request that
    /// matched none too; the version, the health check, is the only one that takes none.
    #[test]
    fn every_route_has_a_kind_of_place() {
        let table = table();
        let none: Vec<_> = table
            .routes()
            .iter()
            .filter(|r| !takes_a_place(Some(r)))
            .collect();
        assert_eq!(none.len(), 1, "{none:?}");
        assert_eq!((none[0].verb, none[0].path), (Verb::Get, "/v1/version"));
        assert!(takes_a_place(None));
    }

    /// Every route is added with its group, and so has a credential and a place where it is
    /// served: the router is built only by [`Routes::add`] (no other `.route(` in the crate's
    /// code, and nothing that adds routes or services another way: `.nest(`, `.merge(`,
    /// `.route_service(`, `.nest_service(`, `.fallback_service(`; one `.fallback(`, the unknown
    /// paths' in `lib.rs`, which go through authentication and the leader's place), no method on
    /// a path is there twice, and only the version is served by a controller that does not lead.
    #[test]
    fn every_route_has_a_group() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found: BTreeMap<&str, Vec<std::path::PathBuf>> = BTreeMap::new();
        const BUILDERS: [&str; 7] = [
            ".route(",
            ".nest(",
            ".merge(",
            ".route_service(",
            ".nest_service(",
            ".fallback_service(",
            ".fallback(",
        ];
        let mut dirs = vec![src.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    // A file's own tests may build routers of their own.
                    let code = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
                    for b in BUILDERS {
                        for _ in code.matches(b) {
                            found
                                .entry(b)
                                .or_default()
                                .push(path.strip_prefix(&src).unwrap_or(&path).to_owned());
                        }
                    }
                }
            }
        }
        let p = std::path::PathBuf::from;
        assert_eq!(
            found,
            BTreeMap::from([
                (".route(", vec![p("routes.rs")]),
                (".fallback(", vec![p("lib.rs")]),
            ]),
            "a route is added elsewhere than Routes::add, without a group"
        );

        let table = table();
        let routes = table.routes();
        assert!(routes.len() > 60, "{}", routes.len());
        for (i, r) in routes.iter().enumerate() {
            assert!(
                !routes[..i]
                    .iter()
                    .any(|o| o.path == r.path && o.verb == r.verb),
                "{r:?} twice"
            );
            assert_eq!(table.find(&r.verb.method(), r.path), Some(r));
            assert!(r.path.starts_with("/v1/"), "{r:?}");
            // The platform's routes take the administrator's key alone.
            if r.path.starts_with("/v1/platform/") {
                assert_eq!(r.credential(), Credential::Administrator, "{r:?}");
            }
        }
        // Only the version is served off the leader. `crate::auth::key_check` relies on it as
        // well as on its own rule: a controller that does not lead checks a key against its own
        // copy only for a request it sends on, or for the version. A group served here later
        // (8d) is checked against the store now; change both together.
        let here: Vec<_> = routes
            .iter()
            .filter(|r| r.group.served() == Served::Here)
            .map(|r| (r.verb, r.path))
            .collect();
        assert_eq!(here, [(Verb::Get, "/v1/version")]);
        assert_eq!(
            table.find(&Method::HEAD, "/v1/version").map(|r| r.group),
            Some(Group::Version)
        );
        assert_eq!(table.find(&Method::PUT, "/v1/version"), None);
    }

    /// Whether `r` is a `POST` on the very object its scope is read from, so for custom methods
    /// only, and lists none: their suffix would be part of the scope.
    fn lacks_methods(r: &Route) -> bool {
        let Access::Needs(needs) = r.access else {
            return false;
        };
        let object = match needs.scope {
            ScopeFrom::Platform => return false,
            ScopeFrom::Organization => "/{org}",
            ScopeFrom::Folder => "/{folder}",
            ScopeFrom::Project => "/{project}",
        };
        r.verb == Verb::Post && r.path.ends_with(object) && needs.methods.is_empty()
    }

    /// The table has no `POST` on an organization, a folder or a project yet: what
    /// [`lacks_methods`] refuses, on routes made here.
    #[test]
    fn a_post_on_a_scope_s_own_object_lists_its_methods() {
        const MOVE: Permission = Permission::ComputeInstancesUpdate;
        const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
        let lacks = |verb, path, access| {
            lacks_methods(&Route {
                verb,
                path,
                group: Group::Writes,
                access,
                answer: Answer::Shown,
                query: &[],
                handler: "",
                refuses_others: false,
            })
        };
        let organization = Access::needs(ScopeFrom::Organization, MOVE);
        let folder = Access::needs(ScopeFrom::Folder, MOVE);
        let project = Access::project(MOVE);
        assert!(lacks(Verb::Post, "/v1/orgs/{org}", organization));
        assert!(lacks(Verb::Post, "/v1/orgs/{org}/folders/{folder}", folder));
        assert!(lacks(Verb::Post, PROJECT, project));
        let listed = project.with_methods(&[(":move", MOVE)]);
        assert!(!lacks(Verb::Post, PROJECT, listed));
        // Another verb, and a create in one of the object's collections, have no custom method.
        assert!(!lacks(Verb::Patch, PROJECT, project));
        assert!(!lacks(Verb::Post, "/v1/orgs/{org}/projects", organization));
    }

    /// A person's token is taken on the routes of an organization, of a folder and of a project.
    #[test]
    fn the_credential_of_each_scope_known_answer() {
        for (scope, want) in [
            (ScopeFrom::Platform, Credential::Administrator),
            (ScopeFrom::Organization, Credential::TenantOrAdministrator),
            (ScopeFrom::Folder, Credential::TenantOrAdministrator),
            (ScopeFrom::Project, Credential::TenantOrAdministrator),
        ] {
            let route = Route {
                verb: Verb::Get,
                path: "/v1/x",
                group: Group::Reads,
                access: Access::needs(scope, Permission::ComputeInstancesGet),
                answer: Answer::Shown,
                query: &[],
                handler: "",
                refuses_others: false,
            };
            assert_eq!(route.credential(), want, "{scope:?}");
        }
    }

    /// The routes whose permission is asked on the folder that `?parent=` names and not on the
    /// organization of the path. A route that takes a `parent` for anything else, or one more of these,
    /// fails here until someone has looked at it.
    #[test]
    fn the_routes_that_take_a_parent_known_answer() {
        let table = table();
        let with = table.routes().iter().filter(|r| r.query.contains(&PARENT));
        let with: Vec<_> = with.map(|r| (r.verb, r.path, r.takes_a_parent())).collect();
        let [folders, projects] = ["/v1/orgs/{org}/folders", "/v1/orgs/{org}/projects"];
        assert_eq!(
            with,
            [
                (Verb::Get, folders, true),
                (Verb::Post, folders, true),
                (Verb::Get, projects, true),
                (Verb::Post, projects, true),
            ]
        );
    }

    /// N1 (#554): every route says what it asks of its caller. The routes that ask for no
    /// permission are named here, one by one. The scope each other one declares is the one its path
    /// is under, its path has the parameters that scope is read from, and the custom methods of a
    /// path are told apart as their handler does.
    #[test]
    fn every_route_names_its_permission() {
        let table = table();
        let (mut any_caller, mut signed_in) = (Vec::new(), Vec::new());
        let (mut exchange, mut session) = (Vec::new(), Vec::new());
        let (mut stranger, mut named) = (Vec::new(), Vec::new());
        let mut used = BTreeSet::new();
        for r in table.routes() {
            let needs = match r.access {
                Access::AnyCaller => {
                    any_caller.push((r.verb, r.path));
                    continue;
                }
                Access::Exchange => {
                    exchange.push((r.verb, r.path));
                    continue;
                }
                Access::Session => {
                    session.push((r.verb, r.path));
                    continue;
                }
                Access::Stranger => {
                    stranger.push((r.verb, r.path));
                    continue;
                }
                Access::SignedIn { scope } => {
                    assert_eq!(r.verb, Verb::Get, "{} is for reads", r.path);
                    signed_in.push((r.path, scope));
                    continue;
                }
                Access::Named(by) => {
                    named.push((r.verb, r.path, by.scope, by.methods));
                    continue;
                }
                Access::Needs(needs) => needs,
            };
            used.insert(needs.permission);
            used.extend(needs.methods.iter().map(|(_, p)| *p));
            let params: Vec<(String, String)> = r
                .path
                .split('/')
                .filter_map(|s| s.strip_prefix('{')?.strip_suffix('}'))
                .map(|name| (name.to_owned(), format!("a-{name}")))
                .collect();
            let want = if r.path.starts_with("/v1/platform/") {
                Scope::Platform
            } else if r.path == "/v1/orgs/{org}"
                || r.path == "/v1/orgs/{org}/folders"
                || r.path == "/v1/orgs/{org}/projects"
                || r.path == "/v1/orgs/{org}/suspensions"
                || r.path == "/v1/orgs/{org}/identityProviders"
                || r.path == "/v1/orgs/{org}/identityProviders/{provider}"
                || r.path == "/v1/orgs/{org}/constraints"
                || r.path.starts_with("/v1/orgs/{org}/constraints/custom")
                || r.path == "/v1/orgs/{org}/superAdmin"
                || r.path == "/v1/orgs/{org}/superAdmin:removePasskey"
                || r.path == "/v1/orgs/{org}/policy"
                || r.path == "/v1/orgs/{org}/policy:troubleshoot"
                || r.path == "/v1/orgs/{org}/quota"
                || r.path == "/v1/orgs/{org}/roleBindings"
                || r.path == "/v1/orgs/{org}/roleBindings/{binding}"
                || r.path == "/v1/orgs/{org}/roles"
                || r.path == "/v1/orgs/{org}/roles/{role}"
                || r.path == "/v1/orgs/{org}/denyRules"
                || r.path == "/v1/orgs/{org}/denyRules/{rule}"
                || r.path.starts_with("/v1/orgs/{org}/eligibilities")
                || r.path.starts_with("/v1/orgs/{org}/tagKeys")
                || r.path.starts_with("/v1/orgs/{org}/users")
                || r.path.starts_with("/v1/orgs/{org}/groups")
                || r.path.starts_with("/v1/orgs/{org}/serviceAccounts")
                || r.path == "/v1/orgs/{org}/externalOrganizations"
                || r.path == "/v1/orgs/{org}/externalOrganizations/{other}"
                || r.path.starts_with("/v1/orgs/{org}/catalog/")
                || r.path.starts_with("/v1/orgs/{org}/tagBindings")
                // Who attaches a tag to a project, or takes one off, is asked on the organization:
                // a rule on the project could otherwise be lifted by its own administrator.
                || r.path.contains("/tagBindings") && r.verb != Verb::Get
                // So is who limits a project (#145).
                || r.path == "/v1/orgs/{org}/projects/{project}/quota" && r.verb != Verb::Get
            {
                // The organization itself, the collections of its folders and its projects, the suspensions in it, its
                // identity providers, its limits, its super admin, its own roles, its deny rules and tag keys, the role
                // bindings on it, its local users and their groups, its service accounts, what it says of other organizations, the catalog
                // as it is read in it.
                Scope::Organization { org: "a-org" }
            } else if r.path.starts_with("/v1/orgs/{org}/folders/{folder}") {
                Scope::Folder {
                    org: "a-org",
                    folder: "a-folder",
                }
            } else {
                let below = r.path.strip_prefix("/v1/orgs/{org}/projects/{project}");
                let in_it = below.is_some_and(|b| b.is_empty() || b.starts_with('/'));
                assert!(in_it, "a scope of its own: {r:?}");
                Scope::Project {
                    org: "a-org",
                    project: "a-project",
                }
            };
            assert_eq!(needs.of(&params), Some((needs.permission, want)), "{r:?}");
            // The permission's service agrees: `platform` for the platform's, and no other's.
            let platform = needs.permission.name().starts_with("platform.");
            assert_eq!(platform, want == Scope::Platform, "{r:?}");
            for (suffix, permission) in needs.methods {
                let mut params = params.clone();
                params.last_mut().unwrap().1.push_str(suffix);
                assert_eq!(needs.of(&params), Some((*permission, want)), "{r:?}");
            }
            // A path without the parameters its scope is read from gives no scope.
            assert_eq!(needs.of(&[]).is_none(), want != Scope::Platform, "{r:?}");
            assert!(!lacks_methods(r), "{r:?} lists no custom method");
        }
        assert_eq!(any_caller, [(Verb::Get, "/v1/version")]);
        // What every platform has, the same for everyone.
        // And an organization's own, the same for everyone there, and who somebody is there.
        let there = Some(ScopeFrom::Organization);
        assert_eq!(
            signed_in,
            [
                ("/v1/roles", None),
                ("/v1/roles/{role}", None),
                ("/v1/orgs/{org}/whoami", there),
                ("/v1/orgs/{org}/roles", there),
                ("/v1/orgs/{org}/roles/{role}", there),
                ("/v1/orgs/{org}/eligibilities", there),
                ("/v1/orgs/{org}/eligibilities/{eligibility}", there),
                ("/v1/orgs/{org}/accessRequests", there),
                ("/v1/orgs/{org}/accessRequests/{request}", there),
            ]
        );
        // The whole of what changes something of an organization with no permission: each is asked by whom
        // a record names, and one added here is the owner's decision (docs/SECURITY-NOTES.md). Their
        // handlers' tests: `only_the_eligible_ask`, `only_a_named_approver_approves`,
        // `a_request_is_cancelled_by_whom_it_concerns`, `a_binding_removed_marks_its_request`.
        let on_it = ScopeFrom::Organization;
        let methods: &[&str] = &[":approve", ":deny", ":cancel", ":revoke"];
        let by_a_record: [(_, _, _, &[&str]); 2] = [
            (Verb::Post, "/v1/orgs/{org}/accessRequests", on_it, &[]),
            (
                Verb::Post,
                "/v1/orgs/{org}/accessRequests/{request}",
                on_it,
                methods,
            ),
        ];
        assert_eq!(named, by_a_record);
        assert_eq!(exchange, [(Verb::Post, "/v1/orgs/{org}/sessions")]);
        let own = "/v1/orgs/{org}/sessions/current";
        let switches = (Verb::Post, "/v1/orgs/{org}/sessions:switch");
        let acts_as = (Verb::Post, "/v1/orgs/{org}/sessions:impersonate");
        assert_eq!(
            session,
            [(Verb::Get, own), (Verb::Delete, own), switches, acts_as]
        );
        // The whole of what is asked by nobody known.
        let of_nobody_known = [
            // By a browser itself, for a session whose cookie it sends (`crate::auth::browser`).
            (Verb::Post, "/v1/orgs/{org}/sessions/current:register"),
            (Verb::Post, "/v1/orgs/{org}/sessions/current:refresh"),
            // Where a page can send somebody to sign in.
            (Verb::Get, "/v1/orgs/{org}/signIn"),
            (Verb::Post, "/v1/orgs/{org}/passkeys:challenge"),
            (Verb::Post, "/v1/orgs/{org}/passkeys:signIn"),
            // A program's: the code by a page, the session by the program.
            (Verb::Post, "/v1/orgs/{org}/passkeys:signInProgram"),
            (Verb::Post, "/v1/orgs/{org}/passkeys:redeem"),
            // With a code of the platform's operator, or a passkey of the account.
            (Verb::Post, "/v1/orgs/{org}/passkeys:beginEnrolment"),
            (Verb::Post, "/v1/orgs/{org}/passkeys:enrol"),
            (Verb::Post, "/v1/orgs/{org}/passkeys:confirmEnrolment"),
        ];
        assert_eq!(stranger, of_nobody_known);
        // Asked by a handler once it has read the body (`Authorized::also`), each with a test of
        // its own.
        let after_the_body = [
            // `making_a_controller_is_the_administrator_key_s_alone`
            Permission::PlatformNodesMakeController,
            // Not the body: without them, whoever is named still reads theirs
            // (`who_an_eligibility_names_reads_it`).
            Permission::IamEligibilitiesList,
            Permission::IamEligibilitiesGet,
            // The same (`whom_a_request_concerns_reads_it`, `a_request_is_cancelled_by_whom_it_concerns`).
            Permission::IamAccessRequestsList,
            Permission::IamAccessRequestsGet,
            Permission::IamAccessRequestsCancel,
            // `a_binding_removed_marks_its_request`
            Permission::IamAccessRequestsRevoke,
            // Of a request of the platform's support, which its record says (`who_answers_support`).
            Permission::IamAccessRequestsApproveSupport,
        ];
        for p in after_the_body {
            assert!(used.insert(p), "{p}: a route names it");
        }
        let all: BTreeSet<_> = Permission::ALL.iter().copied().collect();
        assert_eq!(used, all, "a permission that no route needs");
    }

    /// Every permission is asked somewhere, and one of the platform there alone. A known answer for those
    /// that are asked in more than one kind of place, and for each that a handler asks past its route.
    #[test]
    fn where_a_permission_is_asked_known_answer() {
        use NodeKind as K;
        use Permission as P;
        for &p in Permission::ALL {
            let on = asked_on(p);
            assert_eq!(on.contains(&K::Platform), p.is_platform(), "{p}");
            assert!(!on.is_empty() && (!p.is_platform() || on.len() == 1), "{p}");
        }
        for (p, want) in [
            (P::IamTagKeysCreate, &[K::Organization][..]),
            (P::IamPolicyTroubleshooterGet, &[K::Organization]),
            (P::TenancyProjectQuotasUpdate, &[K::Organization]),
            (P::IamEligibilitiesCreate, &[K::Organization]),
            (P::NetworkNetworksCreate, &[K::Project]),
            (P::TenancyProjectsCreate, &[K::Organization, K::Folder]),
            (
                P::IamRoleBindingsCreate,
                &[K::Organization, K::Folder, K::Project],
            ),
            (
                P::TenancyProjectsMove,
                &[K::Organization, K::Folder, K::Project],
            ),
            (P::TenancyFoldersMove, &[K::Organization, K::Folder]),
            (P::IamTagKeysList, &[K::Organization, K::Project]),
        ] {
            assert_eq!(*asked_on(p), want.iter().copied().collect(), "{p}");
        }
        // One that a route asks there by now is taken out of the list.
        let table = table();
        for (p, scope) in ASKED_BY_HANDLERS {
            let mut routes = table.routes().iter();
            let by_a_route = routes.any(|r| match r.access {
                Access::Needs(needs) => {
                    let mut all = needs
                        .methods
                        .iter()
                        .map(|(_, m)| *m)
                        .chain([needs.permission]);
                    let there =
                        needs.scope == scope || r.takes_a_parent() && scope == ScopeFrom::Folder;
                    there && all.any(|asked| asked == p)
                }
                _ => false,
            });
            assert!(!by_a_route, "{p} on {scope:?}");
        }
    }

    /// #571: a route is on the side of what it asks: the operators' alone is asked on the platform,
    /// with a permission of the platform, as are the version and the roles that every platform has; on
    /// both sides is what is asked on an organization or on what is in it (#553), with no permission of
    /// the platform. None is the
    /// customers' alone.
    #[test]
    fn every_route_is_on_the_side_of_what_it_asks() {
        let side = |scope| -> &[Side] {
            match scope {
                ScopeFrom::Platform => &[Side::Platform],
                ScopeFrom::Organization | ScopeFrom::Folder | ScopeFrom::Project => {
                    &[Side::Tenant, Side::Platform]
                }
            }
        };
        for r in table().routes() {
            let want: &[Side] = match r.access {
                Access::AnyCaller => {
                    assert_eq!(r.path, "/v1/version", "{r:?}");
                    &[Side::Platform]
                }
                Access::SignedIn { scope: None } => &[Side::Platform],
                Access::SignedIn { scope: Some(scope) } => side(scope),
                Access::Named(by) => side(by.scope),
                Access::Exchange | Access::Session | Access::Stranger => {
                    side(ScopeFrom::Organization)
                }
                Access::Needs(needs) => {
                    let want = side(needs.scope);
                    let methods = needs.methods.iter().map(|(_, p)| *p);
                    for p in methods.chain([needs.permission]) {
                        let platform = p.name().starts_with("platform.");
                        assert_eq!(platform, want == [Side::Platform], "{p}: {r:?}");
                    }
                    want
                }
            };
            assert_eq!(r.sides(), want, "{r:?}");
        }
    }

    /// The handlers of the operators' routes are in [`crate::platform`], and no other route has one
    /// from there.
    #[test]
    fn an_operators_handler_is_in_platform() {
        let table = table();
        let routes = table.routes().iter().map(|r| (r.path, r.handler));
        let calls = table.calls().iter().map(|c| (c.path, c.handler));
        for (path, handler) in routes.chain(calls) {
            assert!(handler.starts_with("torngat_apiserver::"), "{handler}");
            let there = handler.starts_with("torngat_apiserver::platform::");
            assert_eq!(
                there,
                sides_of(path) == [Side::Platform],
                "{path}: {handler}"
            );
        }
    }

    /// A path that is of no side says so: nothing is taken for the customers' or the operators'
    /// because it is not the other's.
    #[test]
    fn a_path_that_is_not_known_is_on_no_side() {
        for path in [
            "/v1/platform",
            "/v1/platforms/x",
            "/v1/orgs",
            "/v1/orgs/{other}",
            "/v1/orgs/{org}s",
            "/v1/operations",
            "/v1/operations/{id}",
            "/v1/operations/{id}/x",
            "/v1/version/x",
            "/v1/catalog/images",
            "/v1/roless",
            "/v2/orgs/{org}",
            "/",
        ] {
            assert_eq!(sides_of(path), [], "{path}");
        }
        let both = [Side::Tenant, Side::Platform];
        assert_eq!(sides_of("/v1/orgs/{org}/folders"), both);
    }

    /// The paths of each side, all of them (#571). A path added has no line until someone has decided
    /// whose it is.
    #[test]
    fn the_paths_of_each_side_known_answer() {
        const TENANT: &str = "\
/v1/orgs/{org}
/v1/orgs/{org}/catalog/images
/v1/orgs/{org}/catalog/images/{image}
/v1/orgs/{org}/catalog/networks
/v1/orgs/{org}/catalog/networks/{network}
/v1/orgs/{org}/catalog/volumeTypes
/v1/orgs/{org}/catalog/volumeTypes/{type}
/v1/orgs/{org}/constraints
/v1/orgs/{org}/constraints/custom
/v1/orgs/{org}/constraints/custom/{constraint}
/v1/orgs/{org}/constraints/custom:test
/v1/orgs/{org}/suspensions
/v1/orgs/{org}/identityProviders
/v1/orgs/{org}/identityProviders/{provider}
/v1/orgs/{org}/folders
/v1/orgs/{org}/folders/{folder}
/v1/orgs/{org}/folders/{folder}/policy
/v1/orgs/{org}/folders/{folder}/roleBindings
/v1/orgs/{org}/folders/{folder}/roleBindings/{binding}
/v1/orgs/{org}/projects
/v1/orgs/{org}/projects/{project}
/v1/orgs/{org}/projects/{project}/images
/v1/orgs/{org}/projects/{project}/images/{image}
/v1/orgs/{org}/projects/{project}/images/{image}/upload
/v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}
/v1/orgs/{org}/projects/{project}/images/{image}/upload:finish
/v1/orgs/{org}/projects/{project}/instances
/v1/orgs/{org}/projects/{project}/instances/{instance}
/v1/orgs/{org}/projects/{project}/instances/{instance}/console
/v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput
/v1/orgs/{org}/projects/{project}/networks
/v1/orgs/{org}/projects/{project}/networks/{network}
/v1/orgs/{org}/projects/{project}/operations
/v1/orgs/{org}/projects/{project}/operations/{operation}
/v1/orgs/{org}/projects/{project}/policy
/v1/orgs/{org}/projects/{project}/quota
/v1/orgs/{org}/projects/{project}/roleBindings
/v1/orgs/{org}/projects/{project}/roleBindings/{binding}
/v1/orgs/{org}/projects/{project}/volumes
/v1/orgs/{org}/projects/{project}/volumes/{volume}
/v1/orgs/{org}/sessions
/v1/orgs/{org}/sessions/current
/v1/orgs/{org}/sessions/current:register
/v1/orgs/{org}/sessions/current:refresh
/v1/orgs/{org}/sessions:switch
/v1/orgs/{org}/sessions:impersonate
/v1/orgs/{org}/whoami
/v1/orgs/{org}/policy
/v1/orgs/{org}/policy:troubleshoot
/v1/orgs/{org}/quota
/v1/orgs/{org}/roleBindings
/v1/orgs/{org}/roleBindings/{binding}
/v1/orgs/{org}/roles
/v1/orgs/{org}/roles/{role}
/v1/orgs/{org}/denyRules
/v1/orgs/{org}/denyRules/{rule}
/v1/orgs/{org}/eligibilities
/v1/orgs/{org}/eligibilities/{eligibility}
/v1/orgs/{org}/accessRequests
/v1/orgs/{org}/accessRequests/{request}
/v1/orgs/{org}/signIn
/v1/orgs/{org}/passkeys:challenge
/v1/orgs/{org}/passkeys:signIn
/v1/orgs/{org}/passkeys:signInProgram
/v1/orgs/{org}/passkeys:redeem
/v1/orgs/{org}/passkeys:beginEnrolment
/v1/orgs/{org}/passkeys:enrol
/v1/orgs/{org}/passkeys:confirmEnrolment
/v1/orgs/{org}/superAdmin
/v1/orgs/{org}/superAdmin:removePasskey
/v1/orgs/{org}/tagKeys
/v1/orgs/{org}/tagKeys/{key}
/v1/orgs/{org}/tagKeys/{key}/values
/v1/orgs/{org}/tagKeys/{key}/values/{value}
/v1/orgs/{org}/tagBindings
/v1/orgs/{org}/tagBindings/{key}
/v1/orgs/{org}/projects/{project}/tagBindings
/v1/orgs/{org}/projects/{project}/tagBindings/{key}
/v1/orgs/{org}/users
/v1/orgs/{org}/users/{user}
/v1/orgs/{org}/groups
/v1/orgs/{org}/groups/{group}
/v1/orgs/{org}/groups/{group}/members
/v1/orgs/{org}/serviceAccounts
/v1/orgs/{org}/serviceAccounts/{account}
/v1/orgs/{org}/serviceAccounts/{account}/keys
/v1/orgs/{org}/serviceAccounts/{account}/keys/{key}
/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations
/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}
/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}
/v1/orgs/{org}/externalOrganizations
/v1/orgs/{org}/externalOrganizations/{other}
";
        const PLATFORM: &str = "\
/v1/version
/v1/roles
/v1/roles/{role}
/v1/platform/adminKeys
/v1/platform/adminKeys/{name}
/v1/platform/backup
/v1/platform/suspensions
/v1/platform/suspensions/{id}
/v1/platform/suspensions:resume
/v1/platform/hostNetworks
/v1/platform/hostNetworks/{network}
/v1/platform/identityProviders
/v1/platform/identityProviders/{provider}
/v1/platform/images
/v1/platform/images/{image}
/v1/platform/images/{image}/upload
/v1/platform/images/{image}/upload/parts/{part}
/v1/platform/images/{image}/upload:finish
/v1/platform/joinTokens
/v1/platform/joinTokens/{id}
/v1/platform/members
/v1/platform/members/{node}
/v1/platform/nodeRegistrations
/v1/platform/nodeRegistrations/{node}
/v1/platform/nodes
/v1/platform/nodes/{node}
/v1/platform/operations/{operation}
/v1/platform/organizations
/v1/platform/organizations/{org}
/v1/platform/organizations/{org}/accessRequests
/v1/platform/organizations/{org}/accessRequests/{request}
/v1/platform/organizations/{org}/superAdmin
/v1/platform/placement/images
/v1/platform/placement/instances
/v1/platform/placement/volumes
/v1/platform/providerNetworks
/v1/platform/providerNetworks/{network}
/v1/platform/quotas
/v1/platform/quotas/{org}
/v1/platform/roleRemovals
/v1/platform/settings/boot
/v1/platform/settings/images
/v1/platform/settings/level
/v1/platform/settings/defaultnoderoles
/v1/platform/settings/nodestreams
/v1/platform/settings/nodewrites
/v1/platform/settings/quotas
/v1/platform/settings/tpm
/v1/platform/storagePools
/v1/platform/storagePools/{pool}
/v1/platform/volumeTypes
/v1/platform/volumeTypes/{type}
";
        // What is in an organization is on both: each side serves its own.
        let platform = [PLATFORM, TENANT].concat();
        for (side, known) in [(Side::Tenant, TENANT), (Side::Platform, &platform)] {
            let (_, table) = all(Some(side));
            let found: BTreeSet<_> = table.routes().iter().map(|r| r.path).collect();
            assert_eq!(found, known.lines().collect(), "{side:?}");
        }
    }

    /// #145: what a tenant reads is a type `api/` lets a tenant read, or a guest's console. A stored
    /// object, or a type that says nothing of what it holds, is answered only under a permission on
    /// the platform, whatever its path, and by the version, which has no stored object behind it.
    #[test]
    fn a_tenant_route_never_answers_a_stored_object() {
        let table = table();
        let of = |answer| {
            let routes = table.routes().iter().filter(move |r| r.answer == answer);
            let tenants = routes.filter(|r| !r.needs_the_platform());
            tenants.map(|r| (r.verb, r.path)).collect::<Vec<_>>()
        };
        assert_eq!(of(Answer::Whole), [(Verb::Get, "/v1/version")]);
        const INSTANCE: &str = "/v1/orgs/{org}/projects/{project}/instances/{instance}";
        let streams = ["console", "consoleOutput"].map(|s| format!("{INSTANCE}/{s}"));
        let found = of(Answer::Stream);
        assert!(found.iter().map(|(_, p)| *p).eq(&streams), "{found:?}");
        assert!(of(Answer::Shown).len() > 25);
    }

    /// What goes through on what the operator suspended (#552) against the class of its permission, and
    /// every change that goes through, written out. One added is something that a suspended customer
    /// can do from then on, so it is the owner's decision. The rule (Q754): only what takes access
    /// away and nothing else, but for the taking away of a role. Every read goes through. The change of
    /// a service account goes through here, and its handler asks the suspension about all of it but the
    /// turning off (`a_suspended_customer_can_still_turn_an_account_off`).
    #[test]
    fn what_passes_a_suspension_known_answer() {
        const KNOWN: [&str; 16] = [
            "GET /v1/orgs/{org}/projects/{project}/images/{image}/upload",
            "POST /v1/orgs/{org}/superAdmin:removePasskey",
            "POST /v1/orgs/{org}/identityProviders/{provider}:disable",
            "POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret",
            "DELETE /v1/orgs/{org}/eligibilities/{eligibility}",
            // By whom a record names: the end of a request, or of what it gave.
            "POST /v1/orgs/{org}/accessRequests/{request}:deny",
            "POST /v1/orgs/{org}/accessRequests/{request}:cancel",
            "POST /v1/orgs/{org}/accessRequests/{request}:revoke",
            // It changes nothing: a question, whose body is too long for a path.
            "POST /v1/orgs/{org}/policy:troubleshoot",
            // Not `:revokeSessions` beside it: what is disabled writes once.
            "POST /v1/orgs/{org}/users/{user}:disable",
            // Three times at most for a user, as the last passkey stays.
            "POST /v1/orgs/{org}/users/{user}:removePasskey",
            "PATCH /v1/orgs/{org}/serviceAccounts/{account}",
            "DELETE /v1/orgs/{org}/serviceAccounts/{account}/keys/{key}",
            "DELETE /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}",
            "DELETE /v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}",
            "DELETE /v1/orgs/{org}/externalOrganizations/{other}",
        ];
        // Of no permission, so no class says it: the gate looks for no suspension there, and each of them
        // passes. A change that comes here is decided as one of `KNOWN`: those that are here make a
        // session, as a suspended customer's people still sign in and read, its super admin too, also
        // at another organization that agreed, where they change nothing either, and end one's own.
        const NO_PERMISSION: [&str; 25] = [
            "GET /v1/version",
            "GET /v1/roles",
            "GET /v1/roles/{role}",
            "GET /v1/orgs/{org}/whoami",
            "POST /v1/orgs/{org}/sessions",
            "GET /v1/orgs/{org}/sessions/current",
            "DELETE /v1/orgs/{org}/sessions/current",
            // What a browser asks by itself for the session that it binds.
            "POST /v1/orgs/{org}/sessions/current:register",
            "POST /v1/orgs/{org}/sessions/current:refresh",
            "GET /v1/orgs/{org}/signIn",
            "POST /v1/orgs/{org}/sessions:switch",
            "POST /v1/orgs/{org}/sessions:impersonate",
            "POST /v1/orgs/{org}/passkeys:challenge",
            "POST /v1/orgs/{org}/passkeys:signIn",
            "POST /v1/orgs/{org}/passkeys:signInProgram",
            "POST /v1/orgs/{org}/passkeys:redeem",
            // The use of a code of the operator. Its handler refuses a first one while the organization is
            // suspended (`empty_is_asked_again_when_a_first_code_is_used`) and lets a recovery's through, as
            // it resets an account that was there. Without a code, by the account itself, it is refused too
            // (`a_suspended_organization_s_account_gets_no_passkey`).
            "POST /v1/orgs/{org}/passkeys:beginEnrolment",
            "POST /v1/orgs/{org}/passkeys:enrol",
            "POST /v1/orgs/{org}/passkeys:confirmEnrolment",
            "GET /v1/orgs/{org}/roles",
            "GET /v1/orgs/{org}/roles/{role}",
            "GET /v1/orgs/{org}/eligibilities",
            "GET /v1/orgs/{org}/eligibilities/{eligibility}",
            "GET /v1/orgs/{org}/accessRequests",
            "GET /v1/orgs/{org}/accessRequests/{request}",
        ];
        // Asked by whom a record names, with no permission, and refused by the gate all the same.
        const NAMED_REFUSED: [&str; 2] = [
            "POST /v1/orgs/{org}/accessRequests",
            "POST /v1/orgs/{org}/accessRequests/{request}:approve",
        ];
        let (mut found, mut refused) = (Vec::new(), 0);
        let (mut no_permission, mut named_refused) = (Vec::new(), Vec::new());
        for r in table().routes() {
            if let Access::Named(by) = r.access {
                let own: &[&str] = if by.methods.is_empty() { &[""] } else { &[] };
                for suffix in own.iter().chain(by.methods) {
                    let sent = [("last".to_owned(), format!("x{suffix}"))];
                    let call = format!("{} {}{suffix}", r.verb.method(), r.path);
                    let passes = by.passes_a_suspension(&sent);
                    [&mut named_refused, &mut found][usize::from(passes)].push(call);
                }
                let mut listed = by.past_a_suspension.iter();
                assert!(
                    listed.all(|s| own.contains(s) || by.methods.contains(s)),
                    "{r:?}"
                );
                // A method that there is not passes none.
                let other = [("last".to_owned(), "x:other".to_owned())];
                assert!(!by.passes_a_suspension(&other), "{r:?}");
                continue;
            }
            let Access::Needs(needs) = r.access else {
                no_permission.push(format!("{} {}", r.verb.method(), r.path));
                continue;
            };
            for suffix in needs.past_a_suspension {
                let listed = suffix.is_empty() || needs.methods.iter().any(|(s, _)| s == suffix);
                assert!(listed, "{r:?}: {suffix} is no method of it");
            }
            if !r.sides().contains(&Side::Tenant) {
                continue;
            }
            let read = r.verb == Verb::Get;
            let methods = needs.methods.iter().copied();
            for (suffix, permission) in [("", needs.permission)].into_iter().chain(methods) {
                let sent = [("last".to_owned(), format!("x{suffix}"))];
                let stays = permission.under_a_suspension() == UnderSuspension::Stays;
                let passes = needs.passes_a_suspension(&sent);
                assert!(!read || stays || passes, "a read refused: {r:?}");
                if passes || (stays && !read) {
                    found.push(format!("{} {}{suffix}", r.verb.method(), r.path));
                } else if !read {
                    refused += 1;
                }
            }
        }
        assert_eq!(found, KNOWN);
        assert_eq!(no_permission, NO_PERMISSION);
        assert_eq!(named_refused, NAMED_REFUSED);
        assert!(refused > 20, "{refused}");
    }

    /// Q762 a: the one request that goes through while the record of an identity provider cannot be read,
    /// on either side. It only takes access away; another here is a decision of its own.
    #[test]
    fn what_passes_a_damaged_provider_known_answer() {
        let mut found = Vec::new();
        for r in table().routes() {
            let Access::Needs(needs) = r.access else {
                continue;
            };
            for suffix in [""]
                .into_iter()
                .chain(needs.methods.iter().map(|(s, _)| *s))
            {
                let sent = [("last".to_owned(), format!("x{suffix}"))];
                if needs.stops_a_provider(&sent) {
                    assert!(needs.passes_a_suspension(&sent), "{r:?}");
                    found.push(format!("{} {}{suffix}", r.verb.method(), r.path));
                }
            }
        }
        let stop = "POST /v1/orgs/{org}/identityProviders/{provider}:disable";
        assert_eq!(found, [stop]);
    }

    /// #562: every route has its calls with their types: one, or one for each of its custom methods,
    /// under the permission the gate asks for it. Free JSON does not compile ([`crate::shape`]), so
    /// what is left to say here is what is not JSON, and what takes no body.
    #[test]
    fn every_route_knows_its_types() {
        let table = table();
        let mut calls = table.calls().iter();
        for r in table.routes() {
            let methods = match r.access {
                Access::Needs(needs) => needs.methods.to_vec(),
                Access::Named(by) => {
                    // No permission of its own.
                    let any = Permission::IamAccessRequestsCancel;
                    by.methods.iter().map(|suffix| (*suffix, any)).collect()
                }
                Access::AnyCaller
                | Access::SignedIn { .. }
                | Access::Exchange
                | Access::Session
                | Access::Stranger => Vec::new(),
            };
            let own = calls.next().unwrap();
            assert_eq!((own.verb, own.path), (r.verb, r.path));
            assert_eq!(own.suffix.is_empty(), methods.is_empty(), "{own:?}");
            let its = methods.iter().find(|(suffix, _)| *suffix == own.suffix);
            let access = |suffix: &str, permission: Option<Permission>| match r.access {
                Access::Needs(needs) => Access::Needs(Needs {
                    permission: permission.unwrap_or(needs.permission),
                    methods: &[],
                    past_a_suspension: if needs.past_a_suspension.contains(&suffix) {
                        &[""]
                    } else {
                        &[]
                    },
                    ..needs
                }),
                Access::Named(by) => Access::Named(Named {
                    methods: &[],
                    past_a_suspension: if by.past_a_suspension.contains(&suffix) {
                        &[""]
                    } else {
                        &[]
                    },
                    ..by
                }),
                any => any,
            };
            let own_access = access(own.suffix, its.map(|(_, p)| *p));
            assert_eq!(own.access, own_access, "{own:?}");
            assert_eq!((own.handler, own.answer), (r.handler, r.answer));
            for (suffix, permission) in methods.iter().filter(|(s, _)| *s != own.suffix) {
                let call = calls.next().unwrap();
                assert_eq!((call.verb, call.path), (r.verb, r.path));
                assert_eq!(
                    (call.suffix, call.access),
                    (*suffix, access(suffix, Some(*permission)))
                );
                assert!(r.needs_the_platform() || call.answer != Answer::Whole);
            }
        }
        assert_eq!(calls.next(), None);
        // A caller who is only signed in is said so, never as any caller.
        let signed_in = |c: &&Call| matches!(c.access, Access::SignedIn { .. });
        assert_eq!(table.calls().iter().filter(signed_in).count(), 9);

        let named = |of: &dyn Fn(&&Call) -> bool| {
            let found = table.calls().iter().filter(of);
            let found = found.map(|c| format!("{} {}{}", c.verb.method(), c.path, c.suffix));
            found.collect::<BTreeSet<_>>()
        };
        let known = |lines: &str| lines.lines().map(str::to_owned).collect::<BTreeSet<_>>();
        assert_eq!(
            named(&|c| c.shape.form == Form::Bytes),
            known(
                "GET /v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput\n\
                 GET /v1/platform/backup"
            )
        );
        assert_eq!(
            named(&|c| c.shape.form == Form::Upgrade),
            known("GET /v1/orgs/{org}/projects/{project}/instances/{instance}/console")
        );
        let bytes = Some(crate::shape::BYTES);
        assert_eq!(
            named(&|c| c.shape.body == bytes),
            known(
                "PUT /v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}\n\
                 PUT /v1/platform/images/{image}/upload/parts/{part}"
            )
        );
        // A change is a merge patch, but a custom constraint's, a custom role's and a suspension's, whose body
        // is flat.
        let merged = |c: &Call| c.shape.media == Some(crate::shape::MERGE_PATCH);
        let patches = |c: &Call| c.verb == Verb::Patch;
        assert!(table.calls().iter().any(merged));
        assert_eq!(
            named(&|c| patches(c) != merged(c)),
            known(
                "PATCH /v1/orgs/{org}/constraints/custom/{constraint}\n\
                 PATCH /v1/orgs/{org}/roles/{role}\n\
                 PATCH /v1/platform/suspensions/{id}"
            )
        );
        assert_eq!(
            named(&|c| c.shape.may_be_empty),
            known(
                "POST /v1/orgs/{org}/identityProviders/{provider}:disable\n\
                 POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}:newExternalId\n\
                 POST /v1/orgs/{org}/users/{user}:disable\n\
                 POST /v1/orgs/{org}/users/{user}:resetPasskeys\n\
                 POST /v1/orgs/{org}/users/{user}:revokeSessions\n\
                 POST /v1/platform/identityProviders/{provider}:disable"
            )
        );
        let reads = |c: &Call| matches!(c.verb, Verb::Get | Verb::Delete);
        assert_eq!(named(&|c| reads(c) && c.shape.body.is_some()), known(""));
        assert_eq!(
            named(&|c| !reads(c) && c.shape.body.is_none()),
            known(
                "POST /v1/orgs/{org}/accessRequests/{request}:cancel\n\
                 POST /v1/orgs/{org}/accessRequests/{request}:deny\n\
                 POST /v1/orgs/{org}/accessRequests/{request}:revoke\n\
                 POST /v1/orgs/{org}/passkeys:challenge\n\
                 POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret\n\
                 POST /v1/orgs/{org}/projects/{project}/images/{image}/upload:finish\n\
                 POST /v1/orgs/{org}/projects/{project}/instances/{instance}:start\n\
                 POST /v1/orgs/{org}/projects/{project}/instances/{instance}:stop\n\
                 POST /v1/orgs/{org}/sessions/current:refresh\n\
                 POST /v1/orgs/{org}/sessions/current:register\n\
                 POST /v1/platform/images/{image}/upload:finish\n\
                 POST /v1/platform/members/{node}:renew\n\
                 POST /v1/platform/organizations/{org}/accessRequests/{request}:cancel\n\
                 POST /v1/platform/organizations/{org}/accessRequests/{request}:revoke"
            )
        );
    }

    /// Each custom method with its handler and its types, all of them. That a request reaches that
    /// handler is `a_custom_method_reaches_its_handler_and_any_other_is_404`.
    #[test]
    fn a_custom_method_has_a_handler_of_its_own() {
        let table = table();
        let last = |name: &'static str| name.rsplit("::").next().unwrap_or(name);
        let found: Vec<_> = table
            .calls()
            .iter()
            .filter(|c| !c.suffix.is_empty())
            .map(|c| {
                let body = c.shape.body.map_or("-", last);
                (c.suffix, last(c.handler), body, last(c.shape.answer))
            })
            .collect();
        let renewal = "CreateRenewalTokenRequest";
        // `IdentityProviderView` is a `View<_, IdentityProviderStatusView>`.
        let provider = "IdentityProviderStatusView>";
        let want = [
            (":start", "start_instance", "-", "Operation"),
            (":stop", "stop_instance", "-", "Operation"),
            (
                ":renewalToken",
                "create_renewal_token",
                renewal,
                "RenewalTokenInfo",
            ),
            (
                ":cancelForceRemoveRole",
                "cancel_force_remove",
                "CancelForceRemoveRole",
                "RoleRemoval",
            ),
            (
                ":forceRemoveRole",
                "force_remove_role",
                "ForceRemoveRole",
                "RoleRemoval",
            ),
            (":renew", "renew", "-", "MemberStatus"),
            (":remove", "forget", "RemoveMember", "RoleRemoval"),
            (
                ":newSetupCode",
                "new_setup_code",
                "NewSuperAdminCode",
                "SuperAdminCode",
            ),
            (
                ":recoverSuperAdmin",
                "recover_super_admin",
                "NewSuperAdminCode",
                "SuperAdminCode",
            ),
            (":cancel", "cancel_support_request", "-", "SupportRequest"),
            (":revoke", "revoke_support_request", "-", "SupportRequest"),
            (
                ":disable",
                "disable_platform_identity_provider",
                "DisableIdentityProvider",
                provider,
            ),
            (
                ":enable",
                "enable_platform_identity_provider",
                "EnableIdentityProvider",
                provider,
            ),
            (
                ":resume",
                "resume_suspension",
                "ResumeRequest",
                "Suspension",
            ),
            (
                ":disable",
                "disable_identity_provider",
                "DisableIdentityProvider",
                provider,
            ),
            (
                ":enable",
                "enable_identity_provider",
                "EnableIdentityProvider",
                provider,
            ),
            (
                ":setWebClientSecret",
                "set_web_client_secret",
                "SetWebClientSecret",
                provider,
            ),
            (
                ":removeWebClientSecret",
                "remove_web_client_secret",
                "-",
                provider,
            ),
            (
                ":approve",
                "approve_access_request",
                "ApproveAccessRequest",
                "AccessRequestView",
            ),
            (":deny", "deny_access_request", "-", "AccessRequestView"),
            (":cancel", "cancel_access_request", "-", "AccessRequestView"),
            (":revoke", "revoke_access_request", "-", "AccessRequestView"),
            (":disable", "disable_user", "DisableUserRequest", "User"),
            (":enable", "enable_user", "EnableUserRequest", "User"),
            (
                ":revokeSessions",
                "revoke_user_sessions",
                "RevokeUserSessionsRequest",
                "User",
            ),
            (":rename", "rename_user", "RenameUserRequest", "User"),
            (
                ":resetPasskeys",
                "reset_user_passkeys",
                "ResetUserPasskeysRequest",
                "ResetUserPasskeysResponse",
            ),
            (
                ":removePasskey",
                "remove_user_passkey",
                "RemoveUserPasskeyRequest",
                "User",
            ),
            (":rename", "rename_group", "RenameGroupRequest", "Group"),
            (
                ":addMember",
                "add_group_member",
                "AddGroupMemberRequest",
                "Group",
            ),
            (
                ":removeMember",
                "remove_group_member",
                "RemoveGroupMemberRequest",
                "Group",
            ),
            (
                ":newExternalId",
                "new_allowed_reference",
                "NewExternalIdRequest",
                "AllowedExternal",
            ),
            (":move", "move_folder", "MoveRequest", "FolderStatusView>"),
            (":move", "move_project", "MoveRequest", "ProjectStatusView>"),
        ];
        assert_eq!(found, want);
    }

    /// The files of the crate, each by its module, but for those of tests alone.
    fn sources() -> Vec<(String, String)> {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut dirs, mut all) = (vec![src.clone()], Vec::new());
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let module = path.strip_prefix(&src).unwrap().with_extension("");
                let module = module.to_str().unwrap().replace('/', "::");
                if !module.split("::").any(|m| m == "tests") {
                    all.push((module, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        all
    }

    /// The top-level functions of the crate, tests aside, each by its full path, with its text.
    fn functions() -> Vec<(String, String)> {
        const BEFORE: [&str; 6] = [
            "",
            "async ",
            "pub ",
            "pub async ",
            "pub(crate) ",
            "pub(crate) async ",
        ];
        let mut all = Vec::new();
        for (module, code) in sources() {
            let code = code.split("\n#[cfg(test)]").next().unwrap();
            let starts = code.match_indices("fn ").map(|(at, _)| at);
            let before = |at: &usize| code[..*at].rsplit('\n').next().unwrap();
            let mut starts: Vec<_> = starts.filter(|at| BEFORE.contains(&before(at))).collect();
            starts.push(code.len());
            for w in starts.windows(2) {
                let text = &code[w[0] + "fn ".len()..w[1]];
                let name = text.split(['(', '<']).next().unwrap();
                let path = format!("torngat_apiserver::{module}::{name}");
                all.push((path, text.to_owned()));
            }
        }
        all
    }

    /// Where the refusal of everyone but an administrator's key is made. A new place is a call, or a
    /// case of one, that the description must tell of: by the mark ([`Call::key_alone`]) or in a text.
    #[test]
    fn the_refusal_for_the_key_alone_is_made_in_three_places() {
        // In two parts, or this line would be found. The second lets the super admin in beside it.
        let refusals = ["AdminKey", "KeyOrSuperAdmin"].map(|who| format!("{who}Only"));
        let mut found = Vec::new();
        // `error` defines it.
        for (module, code) in sources().iter().filter(|(module, _)| module != "error") {
            let lines = code.lines().map(str::trim);
            let made =
                lines.filter(|l| refusals.iter().any(|r| l.contains(r)) && !l.starts_with("//"));
            // A test that looks at an answer.
            let made = made.filter(|l| !l.starts_with("assert!(matches!("));
            found.extend(made.map(|_| module.clone()));
        }
        found.sort();
        // The gate, of a role that holds nothing yet and is given by someone else; and `author`,
        // which the calls with the mark ask; and the removal of all the tags of a node, whose
        // parameter `all` says it, and which is the super admin's too.
        assert_eq!(found, ["auth", "platform::admin_keys", "tag_bindings"]);
    }

    /// The mark in the table and the code say the same: a call is marked when its handler asks for
    /// the administrator's key itself (`admin_keys::author`, or a function that asks it), and no
    /// other is. The removal of a role by force lets a person in beside the key, by a function that
    /// is left out by its path. That such a handler refuses everyone else is
    /// `a_service_account_is_no_administrator_key` and `a_service_account_is_the_author_of_no_removal`.
    #[test]
    fn a_call_for_a_key_alone_is_marked_so() {
        // A method (`by.author()`) is another.
        let calls = |text: &str, name: &str| {
            text.match_indices(&format!("{name}(")).any(|(at, _)| {
                let before = text[..at].chars().next_back();
                before.is_some_and(|c| !c.is_alphanumeric() && !"._".contains(c))
            })
        };
        let (table, functions) = (table(), functions());
        const LETS_A_PERSON_IN: &str = "torngat_apiserver::platform::removals::asked";
        let mut left_out = functions.iter().filter(|(p, _)| p == LETS_A_PERSON_IN);
        let (_, text) = left_out.next().unwrap();
        assert!(text.contains("Principal::User(person) =>"), "{text}");
        assert!(left_out.next().is_none());
        let is_handler = |path: &str| table.calls().iter().any(|c| c.handler == path);
        let (mut asks, mut found) = (vec!["author"], BTreeSet::new());
        while let Some(asked) = asks.pop() {
            let alone = |path: &str, text: &str| path != LETS_A_PERSON_IN && calls(text, asked);
            for (path, _) in functions.iter().filter(|(path, text)| alone(path, text)) {
                if found.insert(path.as_str()) && !is_handler(path) {
                    asks.push(path.rsplit("::").next().unwrap());
                }
            }
        }
        let named = |of: &dyn Fn(&&Call) -> bool| {
            let found = table.calls().iter().filter(of);
            let found = found.map(|c| format!("{} {}{}", c.verb.method(), c.path, c.suffix));
            found.collect::<Vec<_>>()
        };
        let marked = named(&|c| c.key_alone);
        assert_eq!(named(&|c| found.contains(c.handler)), marked);
        assert_eq!(
            marked,
            [
                "POST /v1/platform/members/{node}:remove",
                "POST /v1/platform/adminKeys",
                "DELETE /v1/platform/adminKeys/{name}",
            ]
        );
    }

    fn no_routes() -> Routes {
        Routes {
            router: Router::new(),
            table: Table::default(),
            only: None,
        }
    }

    /// What the gate asks for each custom method of `table`, and on what, is what its call says: its
    /// own permission, on the object without the suffix. Else the path and the suffix.
    fn asked_wrongly(table: &Table) -> Vec<(&'static str, &'static str)> {
        let wrong = |c: &&Call| {
            let of = table.find(&c.verb.method(), c.path).unwrap();
            let (needs, own) = match (of.access, c.access) {
                (Access::Needs(needs), Access::Needs(own)) => (needs, own),
                (Access::Named(by), Access::Named(own)) => {
                    return by.scope != own.scope || !by.methods.contains(&c.suffix);
                }
                _ => return true,
            };
            let params = |suffix: &str| {
                let names = c.path.split('/').filter_map(|s| s.strip_prefix('{'));
                let mut params: Vec<_> = names
                    .map(|n| (n.trim_end_matches('}').to_owned(), "x".to_owned()))
                    .collect();
                params.last_mut().unwrap().1.push_str(suffix);
                params
            };
            let (asked, plain) = (params(c.suffix), params(""));
            let want = needs.of(&plain).map(|(_, scope)| (own.permission, scope));
            needs.of(&asked) != want
        };
        let methods = table.calls().iter().filter(|c| !c.suffix.is_empty());
        methods.filter(wrong).map(|c| (c.path, c.suffix)).collect()
    }

    /// Also on a project's own object, on which the table has no method yet: one that is not listed
    /// is found.
    #[test]
    fn a_custom_method_is_asked_on_its_object() {
        use crate::platform::members::renew;
        const MOVE: Permission = Permission::TenancyProjectsUpdate;
        const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
        assert_eq!(asked_wrongly(&table()), []);
        let made = |access| {
            let (own, other) = (custom(":move", renew), custom(":stop", renew));
            let r = no_routes();
            r.add_methods(Verb::Post, PROJECT, Group::Writes, access, own, vec![other])
        };
        let project = Access::project(MOVE);
        const STOP: (&str, Permission) = (":stop", Permission::TenancyProjectsDelete);
        let all = made(project.with_methods(&[(":move", MOVE), STOP]));
        assert_eq!(asked_wrongly(&all.table), []);
        let without = made(project.with_methods(&[STOP]));
        assert_eq!(asked_wrongly(&without.table), [(PROJECT, ":move")]);
    }

    #[test]
    fn every_custom_method_given_is_served() {
        assert_eq!(table().unserved(), []);
    }

    /// The object is the last of a path's parameters, and a route may list every method it has,
    /// each with its permission.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn custom_methods_below_an_organization_are_served() {
        use axum::Extension;
        use torngat_api::view::Empty;
        use tower::ServiceExt as _;
        type Said = Result<axum::Json<Empty>, ApiError>;
        async fn stop(
            Path((org, last)): Path<(String, String)>,
            Extension(Target(x)): Extension<Target>,
        ) -> Said {
            Err(ApiError::NotFound(format!("stop {x} ({org}, {last})")))
        }
        async fn start(Extension(Target(x)): Extension<Target>) -> Said {
            Err(ApiError::NotFound(format!("start {x}")))
        }
        const PATH: &str = "/v1/orgs/{org}/identityProviders/{provider}";
        const STOP: Permission = Permission::IamIdentityProvidersDelete;
        const START: Permission = Permission::IamIdentityProvidersUpdate;
        let access = Access::organization(Permission::IamIdentityProvidersGet)
            .with_methods(&[(":start", START), (":stop", STOP)]);
        let r = no_routes().add_methods(
            Verb::Post,
            PATH,
            Group::Writes,
            access,
            custom(":stop", stop),
            vec![custom(":start", start)],
        );
        let calls = r.table.calls().iter().map(|c| (c.suffix, c.access));
        let calls: Vec<_> = calls.collect();
        let (stops, starts) = (Access::organization(STOP), Access::organization(START));
        assert_eq!(calls, [(":stop", stops), (":start", starts)]);
        assert_eq!(
            (r.table.unserved(), asked_wrongly(&r.table)),
            (&[][..], vec![])
        );

        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let app = r
            .router
            .with_state(crate::testing::state(&store, dir.path()));
        for (last, want) in [
            ("corp:stop", "stop corp (acme, corp:stop) not found"),
            ("corp:start", "start corp not found"),
            ("corp:stop:start", "start corp:stop not found"),
            ("corp", "resource not found"),
            ("corp:other", "resource not found"),
        ] {
            let uri = format!("/v1/orgs/acme/identityProviders/{last}");
            let request = Request::post(uri).body(axum::body::Body::empty()).unwrap();
            let answer = app.clone().oneshot(request).await.unwrap();
            let body = axum::body::to_bytes(answer.into_body(), 4096)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["message"], want, "{last}");
        }
        store.shutdown().await.unwrap();
    }

    /// A custom method that the route's access does not list, so that the gate would ask another
    /// permission for it, is not served, and the table says so.
    #[test]
    fn a_custom_method_without_its_permission_is_not_served() {
        use crate::platform::members::renew;
        const P: Permission = Permission::PlatformNodesUpdate;
        let r = no_routes().add_methods(
            Verb::Post,
            "/v1/platform/x/{x}",
            Group::Writes,
            Access::platform(P).with_methods(&[(":b", P)]),
            custom(":a", renew),
            vec![custom(":b", renew), custom(":c", renew)],
        );
        let served: Vec<_> = r.table.calls().iter().map(|c| c.suffix).collect();
        assert_eq!(served, [":a", ":b"]);
        assert_eq!(r.table.unserved(), [("/v1/platform/x/{x}", ":c")]);
    }

    /// A custom method's suffix is in the path's last parameter, which can be the one its scope is
    /// read from: the scope is the object's, never one named with the suffix, and the permission is
    /// the method's. Only the last parameter is cut, once, and only a method of the route: anything
    /// else stays in the name, for the handler to refuse.
    #[test]
    fn a_custom_method_is_not_part_of_its_scope() {
        const GET: Permission = Permission::ComputeInstancesGet;
        const MOVE: Permission = Permission::ComputeInstancesUpdate;
        let of = |scope, path: &[(&str, &str)]| {
            let needs = Needs {
                scope,
                permission: GET,
                methods: &[(":move", MOVE)],
                past_a_suspension: &[],
            };
            let params: Vec<_> = path
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            needs.of(&params).map(|(p, s)| (p, s.to_string()))
        };
        use ScopeFrom::{Folder, Organization, Project};
        for (scope, last, permission, want) in [
            (Organization, ("org", "acme"), GET, "orgs/acme"),
            (Organization, ("org", "acme:move"), MOVE, "orgs/acme"),
            (
                Folder,
                ("folder", "eng:move"),
                MOVE,
                "orgs/acme/folders/eng",
            ),
            (Project, ("project", "web"), GET, "orgs/acme/projects/web"),
            (
                Project,
                ("project", "web:move"),
                MOVE,
                "orgs/acme/projects/web",
            ),
            (
                Project,
                ("project", "web:other"),
                GET,
                "orgs/acme/projects/web:other",
            ),
            (
                Project,
                ("project", "web:move:move"),
                MOVE,
                "orgs/acme/projects/web:move",
            ),
        ] {
            let path = [("org", "acme"), last];
            let path = if last.0 == "org" {
                &path[1..]
            } else {
                &path[..]
            };
            assert_eq!(
                of(scope, path),
                Some((permission, want.to_owned())),
                "{path:?}"
            );
        }
        // The scope is read from a parameter before the last: it is not cut.
        let path = [
            ("org", "acme"),
            ("project", "web:move"),
            ("instance", "vm:move"),
        ];
        let want = "orgs/acme/projects/web:move".to_owned();
        assert_eq!(of(Project, &path), Some((MOVE, want)));
        // A path without the parameters its scope is read from gives no scope.
        assert_eq!(of(Organization, &[("folder", "eng")]), None);
        assert_eq!(of(Folder, &[("org", "acme")]), None);
        assert_eq!(of(Folder, &[("folder", "eng")]), None);
    }

    /// The routes and what each asks, all of them: the method, the path (a custom method's own
    /// suffix after it) and the permission. A route added, taken away, or given another permission
    /// changes this list.
    #[test]
    fn the_routes_permissions_known_answer() {
        const KNOWN: &str = "\
GET /v1/orgs/{org}/projects/{project}/instances compute.instances.list
POST /v1/orgs/{org}/projects/{project}/instances compute.instances.create
GET /v1/orgs/{org}/projects/{project}/instances/{instance} compute.instances.get
PATCH /v1/orgs/{org}/projects/{project}/instances/{instance} compute.instances.update
DELETE /v1/orgs/{org}/projects/{project}/instances/{instance} compute.instances.delete
POST /v1/orgs/{org}/projects/{project}/instances/{instance} compute.instances.update
POST /v1/orgs/{org}/projects/{project}/instances/{instance}:start compute.instances.update
POST /v1/orgs/{org}/projects/{project}/instances/{instance}:stop compute.instances.update
GET /v1/orgs/{org}/projects/{project}/instances/{instance}/console compute.instances.openConsole
GET /v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput compute.instances.readConsoleOutput
GET /v1/orgs/{org}/projects/{project}/images compute.images.list
POST /v1/orgs/{org}/projects/{project}/images compute.images.create
GET /v1/orgs/{org}/projects/{project}/images/{image} compute.images.get
PATCH /v1/orgs/{org}/projects/{project}/images/{image} compute.images.update
DELETE /v1/orgs/{org}/projects/{project}/images/{image} compute.images.delete
GET /v1/orgs/{org}/projects/{project}/images/{image}/upload compute.images.upload
PUT /v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part} compute.images.upload
POST /v1/orgs/{org}/projects/{project}/images/{image}/upload:finish compute.images.upload
GET /v1/orgs/{org}/projects/{project}/volumes storage.volumes.list
POST /v1/orgs/{org}/projects/{project}/volumes storage.volumes.create
GET /v1/orgs/{org}/projects/{project}/volumes/{volume} storage.volumes.get
PATCH /v1/orgs/{org}/projects/{project}/volumes/{volume} storage.volumes.update
DELETE /v1/orgs/{org}/projects/{project}/volumes/{volume} storage.volumes.delete
GET /v1/orgs/{org}/projects/{project}/networks network.networks.list
POST /v1/orgs/{org}/projects/{project}/networks network.networks.create
GET /v1/orgs/{org}/projects/{project}/networks/{network} network.networks.get
PATCH /v1/orgs/{org}/projects/{project}/networks/{network} network.networks.update
DELETE /v1/orgs/{org}/projects/{project}/networks/{network} network.networks.delete
GET /v1/platform/organizations platform.organizations.list
POST /v1/platform/organizations platform.organizations.create
GET /v1/platform/organizations/{org} platform.organizations.get
DELETE /v1/platform/organizations/{org} platform.organizations.delete
POST /v1/platform/organizations/{org} platform.organizations.newSetupCode
POST /v1/platform/organizations/{org}:newSetupCode platform.organizations.newSetupCode
POST /v1/platform/organizations/{org}:recoverSuperAdmin platform.organizations.recoverSuperAdmin
GET /v1/platform/organizations/{org}/superAdmin platform.organizations.getSuperAdmin
GET /v1/platform/organizations/{org}/accessRequests platform.accessRequests.list
POST /v1/platform/organizations/{org}/accessRequests platform.accessRequests.create
GET /v1/platform/organizations/{org}/accessRequests/{request} platform.accessRequests.get
POST /v1/platform/organizations/{org}/accessRequests/{request} platform.accessRequests.cancel
POST /v1/platform/organizations/{org}/accessRequests/{request}:cancel platform.accessRequests.cancel
POST /v1/platform/organizations/{org}/accessRequests/{request}:revoke platform.accessRequests.revoke
GET /v1/platform/quotas platform.quotas.list
GET /v1/platform/quotas/{org} platform.quotas.get
PUT /v1/platform/quotas/{org} platform.quotas.update
DELETE /v1/platform/quotas/{org} platform.quotas.update
GET /v1/platform/identityProviders platform.identityProviders.list
POST /v1/platform/identityProviders platform.identityProviders.create
GET /v1/platform/identityProviders/{provider} platform.identityProviders.get
PATCH /v1/platform/identityProviders/{provider} platform.identityProviders.update
POST /v1/platform/identityProviders/{provider} platform.identityProviders.update
POST /v1/platform/identityProviders/{provider}:disable platform.identityProviders.update
POST /v1/platform/identityProviders/{provider}:enable platform.identityProviders.update
DELETE /v1/platform/identityProviders/{provider} platform.identityProviders.delete
GET /v1/orgs/{org} tenancy.organizations.get
GET /v1/orgs/{org}/quota tenancy.organizationQuotas.get
PATCH /v1/orgs/{org} tenancy.organizations.update
GET /v1/platform/suspensions platform.suspensions.list
POST /v1/platform/suspensions platform.suspensions.create
POST /v1/platform/suspensions:resume platform.suspensions.resume
GET /v1/platform/suspensions/{id} platform.suspensions.get
PATCH /v1/platform/suspensions/{id} platform.suspensions.update
POST /v1/platform/suspensions/{id} platform.suspensions.resume
POST /v1/platform/suspensions/{id}:resume platform.suspensions.resume
GET /v1/orgs/{org}/suspensions tenancy.suspensions.list
GET /v1/orgs/{org}/identityProviders iam.identityProviders.list
POST /v1/orgs/{org}/identityProviders iam.identityProviders.create
GET /v1/orgs/{org}/identityProviders/{provider} iam.identityProviders.get
PATCH /v1/orgs/{org}/identityProviders/{provider} iam.identityProviders.update
POST /v1/orgs/{org}/identityProviders/{provider} iam.identityProviders.update
POST /v1/orgs/{org}/identityProviders/{provider}:disable iam.identityProviders.update
POST /v1/orgs/{org}/identityProviders/{provider}:enable iam.identityProviders.update
POST /v1/orgs/{org}/identityProviders/{provider}:setWebClientSecret iam.identityProviders.update
POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret iam.identityProviders.update
DELETE /v1/orgs/{org}/identityProviders/{provider} iam.identityProviders.delete
GET /v1/orgs/{org}/constraints tenancy.constraints.get
PUT /v1/orgs/{org}/constraints tenancy.constraints.update
GET /v1/orgs/{org}/constraints/custom tenancy.constraints.get
POST /v1/orgs/{org}/constraints/custom tenancy.constraints.update
DELETE /v1/orgs/{org}/constraints/custom tenancy.constraints.update
POST /v1/orgs/{org}/constraints/custom:test tenancy.constraints.update
GET /v1/orgs/{org}/constraints/custom/{constraint} tenancy.constraints.get
PATCH /v1/orgs/{org}/constraints/custom/{constraint} tenancy.constraints.update
DELETE /v1/orgs/{org}/constraints/custom/{constraint} tenancy.constraints.update
GET /v1/orgs/{org}/policy iam.policy.get
POST /v1/orgs/{org}/policy:troubleshoot iam.policyTroubleshooter.get
GET /v1/orgs/{org}/folders/{folder}/policy iam.policy.get
GET /v1/orgs/{org}/projects/{project}/policy iam.policy.get
GET /v1/orgs/{org}/roles signed-in
POST /v1/orgs/{org}/roles iam.roles.create
GET /v1/orgs/{org}/roles/{role} signed-in
PATCH /v1/orgs/{org}/roles/{role} iam.roles.update
DELETE /v1/orgs/{org}/roles/{role} iam.roles.delete
GET /v1/orgs/{org}/denyRules iam.denyRules.list
POST /v1/orgs/{org}/denyRules iam.denyRules.create
GET /v1/orgs/{org}/denyRules/{rule} iam.denyRules.get
DELETE /v1/orgs/{org}/denyRules/{rule} iam.denyRules.delete
GET /v1/orgs/{org}/eligibilities signed-in
POST /v1/orgs/{org}/eligibilities iam.eligibilities.create
GET /v1/orgs/{org}/eligibilities/{eligibility} signed-in
DELETE /v1/orgs/{org}/eligibilities/{eligibility} iam.eligibilities.delete
GET /v1/orgs/{org}/accessRequests signed-in
POST /v1/orgs/{org}/accessRequests named
GET /v1/orgs/{org}/accessRequests/{request} signed-in
POST /v1/orgs/{org}/accessRequests/{request}:approve named
POST /v1/orgs/{org}/accessRequests/{request}:deny named
POST /v1/orgs/{org}/accessRequests/{request}:cancel named
POST /v1/orgs/{org}/accessRequests/{request}:revoke named
GET /v1/orgs/{org}/tagKeys iam.tagKeys.list
POST /v1/orgs/{org}/tagKeys iam.tagKeys.create
GET /v1/orgs/{org}/tagKeys/{key} iam.tagKeys.list
DELETE /v1/orgs/{org}/tagKeys/{key} iam.tagKeys.delete
POST /v1/orgs/{org}/tagKeys/{key}/values iam.tagKeys.create
DELETE /v1/orgs/{org}/tagKeys/{key}/values/{value} iam.tagKeys.delete
GET /v1/orgs/{org}/tagBindings iam.tagKeys.list
POST /v1/orgs/{org}/tagBindings iam.tagBindings.create
DELETE /v1/orgs/{org}/tagBindings iam.tagBindings.delete
DELETE /v1/orgs/{org}/tagBindings/{key} iam.tagBindings.delete
GET /v1/orgs/{org}/projects/{project}/tagBindings iam.tagKeys.list
POST /v1/orgs/{org}/projects/{project}/tagBindings iam.tagBindings.create
DELETE /v1/orgs/{org}/projects/{project}/tagBindings iam.tagBindings.delete
DELETE /v1/orgs/{org}/projects/{project}/tagBindings/{key} iam.tagBindings.delete
GET /v1/orgs/{org}/roleBindings iam.roleBindings.list
POST /v1/orgs/{org}/roleBindings iam.roleBindings.create
GET /v1/orgs/{org}/roleBindings/{binding} iam.roleBindings.get
DELETE /v1/orgs/{org}/roleBindings/{binding} iam.roleBindings.delete
GET /v1/orgs/{org}/folders/{folder}/roleBindings iam.roleBindings.list
POST /v1/orgs/{org}/folders/{folder}/roleBindings iam.roleBindings.create
GET /v1/orgs/{org}/folders/{folder}/roleBindings/{binding} iam.roleBindings.get
DELETE /v1/orgs/{org}/folders/{folder}/roleBindings/{binding} iam.roleBindings.delete
GET /v1/orgs/{org}/projects/{project}/roleBindings iam.roleBindings.list
POST /v1/orgs/{org}/projects/{project}/roleBindings iam.roleBindings.create
GET /v1/orgs/{org}/projects/{project}/roleBindings/{binding} iam.roleBindings.get
DELETE /v1/orgs/{org}/projects/{project}/roleBindings/{binding} iam.roleBindings.delete
GET /v1/orgs/{org}/users iam.users.list
POST /v1/orgs/{org}/users iam.users.create
GET /v1/orgs/{org}/users/{user} iam.users.get
POST /v1/orgs/{org}/users/{user} iam.users.update
POST /v1/orgs/{org}/users/{user}:disable iam.users.disable
POST /v1/orgs/{org}/users/{user}:enable iam.users.update
POST /v1/orgs/{org}/users/{user}:revokeSessions iam.users.disable
POST /v1/orgs/{org}/users/{user}:rename iam.users.update
POST /v1/orgs/{org}/users/{user}:resetPasskeys iam.users.resetPasskeys
POST /v1/orgs/{org}/users/{user}:removePasskey iam.users.removePasskey
PATCH /v1/orgs/{org}/users/{user} iam.users.update
DELETE /v1/orgs/{org}/users/{user} iam.users.delete
GET /v1/orgs/{org}/groups iam.groups.list
POST /v1/orgs/{org}/groups iam.groups.create
GET /v1/orgs/{org}/groups/{group} iam.groups.get
POST /v1/orgs/{org}/groups/{group} iam.groups.update
POST /v1/orgs/{org}/groups/{group}:rename iam.groups.update
POST /v1/orgs/{org}/groups/{group}:addMember iam.groups.addMember
POST /v1/orgs/{org}/groups/{group}:removeMember iam.groups.removeMember
PATCH /v1/orgs/{org}/groups/{group} iam.groups.update
DELETE /v1/orgs/{org}/groups/{group} iam.groups.delete
GET /v1/orgs/{org}/groups/{group}/members iam.groups.get
GET /v1/orgs/{org}/serviceAccounts iam.serviceAccounts.list
POST /v1/orgs/{org}/serviceAccounts iam.serviceAccounts.create
GET /v1/orgs/{org}/serviceAccounts/{account} iam.serviceAccounts.get
PATCH /v1/orgs/{org}/serviceAccounts/{account} iam.serviceAccounts.update
DELETE /v1/orgs/{org}/serviceAccounts/{account} iam.serviceAccounts.delete
POST /v1/orgs/{org}/serviceAccounts/{account}/keys iam.serviceAccountKeys.create
DELETE /v1/orgs/{org}/serviceAccounts/{account}/keys/{key} iam.serviceAccountKeys.delete
GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations iam.serviceAccounts.get
GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other} iam.serviceAccounts.get
PUT /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other} iam.serviceAccounts.allowExternal
POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other} iam.serviceAccounts.allowExternal
POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}:newExternalId iam.serviceAccounts.allowExternal
DELETE /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other} iam.serviceAccounts.allowExternal
PUT /v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted} iam.serviceAccounts.trust
DELETE /v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted} iam.serviceAccounts.deleteTrust
GET /v1/orgs/{org}/externalOrganizations iam.externalOrganizations.list
GET /v1/orgs/{org}/externalOrganizations/{other} iam.externalOrganizations.get
PUT /v1/orgs/{org}/externalOrganizations/{other} iam.externalOrganizations.set
DELETE /v1/orgs/{org}/externalOrganizations/{other} iam.externalOrganizations.delete
GET /v1/orgs/{org}/folders tenancy.folders.list
POST /v1/orgs/{org}/folders tenancy.folders.create
GET /v1/orgs/{org}/folders/{folder} tenancy.folders.get
PATCH /v1/orgs/{org}/folders/{folder} tenancy.folders.update
DELETE /v1/orgs/{org}/folders/{folder} tenancy.folders.delete
POST /v1/orgs/{org}/folders/{folder} tenancy.folders.move
POST /v1/orgs/{org}/folders/{folder}:move tenancy.folders.move
GET /v1/orgs/{org}/projects tenancy.projects.list
POST /v1/orgs/{org}/projects tenancy.projects.create
GET /v1/orgs/{org}/projects/{project} tenancy.projects.get
GET /v1/orgs/{org}/projects/{project}/quota tenancy.projectQuotas.get
PUT /v1/orgs/{org}/projects/{project}/quota tenancy.projectQuotas.update
DELETE /v1/orgs/{org}/projects/{project}/quota tenancy.projectQuotas.update
PATCH /v1/orgs/{org}/projects/{project} tenancy.projects.update
DELETE /v1/orgs/{org}/projects/{project} tenancy.projects.delete
POST /v1/orgs/{org}/projects/{project} tenancy.projects.move
POST /v1/orgs/{org}/projects/{project}:move tenancy.projects.move
GET /v1/version any-caller
GET /v1/orgs/{org}/whoami signed-in
POST /v1/orgs/{org}/sessions exchange
GET /v1/orgs/{org}/sessions/current own-session
DELETE /v1/orgs/{org}/sessions/current own-session
POST /v1/orgs/{org}/sessions/current:register nobody-known
POST /v1/orgs/{org}/sessions/current:refresh nobody-known
GET /v1/orgs/{org}/signIn nobody-known
POST /v1/orgs/{org}/sessions:switch own-session
POST /v1/orgs/{org}/sessions:impersonate own-session
POST /v1/orgs/{org}/passkeys:challenge nobody-known
POST /v1/orgs/{org}/passkeys:signIn nobody-known
POST /v1/orgs/{org}/passkeys:signInProgram nobody-known
POST /v1/orgs/{org}/passkeys:redeem nobody-known
POST /v1/orgs/{org}/passkeys:beginEnrolment nobody-known
POST /v1/orgs/{org}/passkeys:enrol nobody-known
POST /v1/orgs/{org}/passkeys:confirmEnrolment nobody-known
GET /v1/orgs/{org}/superAdmin iam.superAdmin.get
POST /v1/orgs/{org}/superAdmin:removePasskey iam.superAdmin.removePasskey
GET /v1/roles signed-in
GET /v1/roles/{role} signed-in
GET /v1/orgs/{org}/projects/{project}/operations ops.operations.list
GET /v1/orgs/{org}/projects/{project}/operations/{operation} ops.operations.get
GET /v1/platform/operations/{operation} platform.operations.get
GET /v1/platform/nodes platform.nodes.list
GET /v1/platform/nodes/{node} platform.nodes.get
PATCH /v1/platform/nodes/{node} platform.nodes.update
DELETE /v1/platform/nodes/{node} platform.nodes.delete
POST /v1/platform/nodes/{node} platform.nodes.createRenewalToken
POST /v1/platform/nodes/{node}:cancelForceRemoveRole platform.nodes.cancelForceRemoveRole
POST /v1/platform/nodes/{node}:forceRemoveRole platform.nodes.forceRemoveRole
GET /v1/platform/members platform.members.list
POST /v1/platform/members/{node} platform.members.renew
POST /v1/platform/members/{node}:remove platform.members.remove
GET /v1/platform/roleRemovals platform.roleRemovals.list
GET /v1/platform/joinTokens platform.joinTokens.list
POST /v1/platform/joinTokens platform.joinTokens.create
GET /v1/platform/joinTokens/{id} platform.joinTokens.get
DELETE /v1/platform/joinTokens/{id} platform.joinTokens.delete
GET /v1/platform/nodeRegistrations platform.nodeRegistrations.list
POST /v1/platform/nodeRegistrations platform.nodeRegistrations.create
GET /v1/platform/nodeRegistrations/{node} platform.nodeRegistrations.get
DELETE /v1/platform/nodeRegistrations/{node} platform.nodeRegistrations.delete
GET /v1/platform/settings/tpm platform.tpmSettings.get
PUT /v1/platform/settings/tpm platform.tpmSettings.update
GET /v1/platform/settings/level platform.levelSettings.get
PUT /v1/platform/settings/level platform.levelSettings.update
GET /v1/platform/settings/boot platform.bootSettings.get
PUT /v1/platform/settings/boot platform.bootSettings.update
GET /v1/platform/settings/nodestreams platform.nodeStreamsSettings.get
PUT /v1/platform/settings/nodestreams platform.nodeStreamsSettings.update
GET /v1/platform/settings/defaultnoderoles platform.defaultNodeRolesSettings.get
PUT /v1/platform/settings/defaultnoderoles platform.defaultNodeRolesSettings.update
GET /v1/platform/settings/nodewrites platform.nodeWritesSettings.get
PUT /v1/platform/settings/nodewrites platform.nodeWritesSettings.update
GET /v1/platform/settings/images platform.imageSettings.get
PUT /v1/platform/settings/images platform.imageSettings.update
GET /v1/platform/settings/quotas platform.quotaSettings.get
PUT /v1/platform/settings/quotas platform.quotaSettings.update
GET /v1/platform/backup platform.backup.download
GET /v1/platform/adminKeys platform.adminKeys.list
POST /v1/platform/adminKeys platform.adminKeys.create
DELETE /v1/platform/adminKeys/{name} platform.adminKeys.delete
GET /v1/platform/storagePools platform.storagePools.list
POST /v1/platform/storagePools platform.storagePools.create
GET /v1/platform/storagePools/{pool} platform.storagePools.get
PATCH /v1/platform/storagePools/{pool} platform.storagePools.update
DELETE /v1/platform/storagePools/{pool} platform.storagePools.delete
GET /v1/platform/volumeTypes platform.volumeTypes.list
POST /v1/platform/volumeTypes platform.volumeTypes.create
GET /v1/platform/volumeTypes/{type} platform.volumeTypes.get
PATCH /v1/platform/volumeTypes/{type} platform.volumeTypes.update
DELETE /v1/platform/volumeTypes/{type} platform.volumeTypes.delete
GET /v1/platform/hostNetworks platform.hostNetworks.list
POST /v1/platform/hostNetworks platform.hostNetworks.create
GET /v1/platform/hostNetworks/{network} platform.hostNetworks.get
PATCH /v1/platform/hostNetworks/{network} platform.hostNetworks.update
DELETE /v1/platform/hostNetworks/{network} platform.hostNetworks.delete
GET /v1/platform/providerNetworks platform.providerNetworks.list
POST /v1/platform/providerNetworks platform.providerNetworks.create
GET /v1/platform/providerNetworks/{network} platform.providerNetworks.get
PATCH /v1/platform/providerNetworks/{network} platform.providerNetworks.update
DELETE /v1/platform/providerNetworks/{network} platform.providerNetworks.delete
GET /v1/platform/images platform.images.list
POST /v1/platform/images platform.images.create
GET /v1/platform/images/{image} platform.images.get
PATCH /v1/platform/images/{image} platform.images.update
DELETE /v1/platform/images/{image} platform.images.delete
GET /v1/platform/images/{image}/upload platform.images.upload
PUT /v1/platform/images/{image}/upload/parts/{part} platform.images.upload
POST /v1/platform/images/{image}/upload:finish platform.images.upload
GET /v1/platform/placement/instances platform.placement.list
GET /v1/platform/placement/volumes platform.placement.list
GET /v1/platform/placement/images platform.placement.list
GET /v1/orgs/{org}/catalog/images tenancy.organizations.get
GET /v1/orgs/{org}/catalog/images/{image} tenancy.organizations.get
GET /v1/orgs/{org}/catalog/volumeTypes tenancy.organizations.get
GET /v1/orgs/{org}/catalog/volumeTypes/{type} tenancy.organizations.get
GET /v1/orgs/{org}/catalog/networks tenancy.organizations.get
GET /v1/orgs/{org}/catalog/networks/{network} tenancy.organizations.get
";
        let mut found = Vec::new();
        for r in table().routes() {
            let (verb, path) = (r.verb.method(), r.path);
            match r.access {
                Access::AnyCaller => found.push(format!("{verb} {path} any-caller")),
                Access::SignedIn { .. } => found.push(format!("{verb} {path} signed-in")),
                Access::Exchange => found.push(format!("{verb} {path} exchange")),
                Access::Session => found.push(format!("{verb} {path} own-session")),
                Access::Stranger => found.push(format!("{verb} {path} nobody-known")),
                Access::Named(named) => {
                    found.extend(
                        named
                            .methods
                            .iter()
                            .map(|m| format!("{verb} {path}{m} named")),
                    );
                    if named.methods.is_empty() {
                        found.push(format!("{verb} {path} named"));
                    }
                }
                Access::Needs(needs) => {
                    found.push(format!("{verb} {path} {}", needs.permission));
                    for (suffix, permission) in needs.methods {
                        found.push(format!("{verb} {path}{suffix} {permission}"));
                    }
                }
            }
        }
        found.sort();
        let mut known: Vec<_> = KNOWN.lines().collect();
        known.sort_unstable();
        assert_eq!(found, known);
    }

    /// Who is allowed `permission` on a node of `scope`, by one grant of each role on that very
    /// node: the names of the roles, or that only the administrator's key is.
    fn who_may(scope: ScopeFrom, permission: Permission) -> String {
        let (home, own) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        let organization = json!({"kind": "organization", "org": "o"});
        let folder = json!({"kind": "folder", "org": "o", "folder": "f"});
        let project = json!({"kind": "project", "org": "o", "project": "p"});
        let (on, chain) = match scope {
            ScopeFrom::Platform => (Scope::Platform, vec![(json!({"kind": "platform"}), None)]),
            ScopeFrom::Organization => (
                Scope::Organization { org: "o" },
                vec![(organization, Some(home))],
            ),
            ScopeFrom::Folder => (
                Scope::Folder {
                    org: "o",
                    folder: "f",
                },
                vec![(organization, Some(home)), (folder, Some(own))],
            ),
            ScopeFrom::Project => (
                Scope::Project {
                    org: "o",
                    project: "p",
                },
                vec![(organization, Some(home)), (project, Some(own))],
            ),
        };
        let facts = |role: &RoleName| {
            let mut chain: Vec<_> = chain
                .iter()
                .map(|(node, uid)| NodeFacts {
                    node: serde_json::from_value(node.clone()).unwrap(),
                    parent: None,
                    state: uid.map(|uid| StateKey {
                        uid,
                        state: State::Active,
                    }),
                    bindings: Vec::new(),
                    tags: None,
                })
                .collect();
            if let Some(on) = chain.last_mut() {
                let mut binding = json!({
                    "v": 1,
                    "uid": own,
                    "node": on.node,
                    "role": role,
                    "principal": {
                        "kind": "user", "provider": "corp", "provider_uid": own, "id": "ann",
                    },
                    "create_time": "2026-12-14T10:00:00Z",
                    "created_by": "laptop",
                    "origin": "direct",
                });
                if let Some(state) = on.state {
                    binding["node_uid"] = json!(state.uid);
                }
                on.bindings.push(StoredBinding {
                    id: own.to_string(),
                    binding: Some(serde_json::from_value(binding).unwrap()),
                });
            }
            let providers = vec![Provider {
                uid: own,
                disabled: false,
            }];
            Facts {
                chain,
                providers,
                suspended: torngat_iam::Suspended::No,
                outside: Vec::new(),
                rules: Some(Vec::new()),
                now: None,
                answers: Default::default(),
            }
        };
        let ann = Who::User(User {
            owner: match scope {
                ScopeFrom::Platform => Owner::Platform,
                _ => Owner::Organization(home),
            },
            provider_uid: own,
            id: "ann".to_owned(),
            groups: torngat_api::identity::Groups::NotStated,
            super_admin: false,
        });
        let catalogue = Catalogue::predefined();
        let mut may = Vec::new();
        for role in catalogue.roles() {
            let decided = decide(&catalogue, &facts(&role.name), &ann, permission, on);
            if let Outcome::Allow { .. } = decided.unwrap() {
                may.push(role.name.as_str());
            }
        }
        if may.is_empty() {
            return "the administrator's key only".to_owned();
        }
        may.join(", ")
    }

    /// Who may call each route, one line a route, a custom method's with its suffix. The
    /// administrator's key always may. A route added has no line until someone has decided who may call
    /// it.
    ///
    /// An operation is the key's alone until its path says which project it is of.
    #[test]
    fn the_route_role_matrix_known_answer() {
        const KNOWN: &str = "\
GET /v1/platform/organizations: platform.viewer, platform.admin
POST /v1/platform/organizations: platform.admin
GET /v1/platform/organizations/{org}: platform.viewer, platform.admin
DELETE /v1/platform/organizations/{org}: platform.admin
POST /v1/platform/organizations/{org}: platform.admin
POST /v1/platform/organizations/{org}:newSetupCode: platform.admin
POST /v1/platform/organizations/{org}:recoverSuperAdmin: the administrator's key only
GET /v1/platform/organizations/{org}/superAdmin: platform.admin
GET /v1/platform/organizations/{org}/accessRequests: platform.viewer, platform.admin
POST /v1/platform/organizations/{org}/accessRequests: the administrator's key only
GET /v1/platform/organizations/{org}/accessRequests/{request}: platform.viewer, platform.admin
POST /v1/platform/organizations/{org}/accessRequests/{request}: the administrator's key only
POST /v1/platform/organizations/{org}/accessRequests/{request}:cancel: the administrator's key only
POST /v1/platform/organizations/{org}/accessRequests/{request}:revoke: the administrator's key only
GET /v1/platform/quotas: platform.viewer, platform.admin
GET /v1/platform/quotas/{org}: platform.viewer, platform.admin
PUT /v1/platform/quotas/{org}: platform.admin
DELETE /v1/platform/quotas/{org}: platform.admin
GET /v1/platform/identityProviders: platform.viewer, platform.admin
POST /v1/platform/identityProviders: platform.admin
GET /v1/platform/identityProviders/{provider}: platform.viewer, platform.admin
PATCH /v1/platform/identityProviders/{provider}: platform.admin
POST /v1/platform/identityProviders/{provider}: platform.admin
POST /v1/platform/identityProviders/{provider}:disable: platform.admin
POST /v1/platform/identityProviders/{provider}:enable: platform.admin
DELETE /v1/platform/identityProviders/{provider}: platform.admin
GET /v1/orgs/{org}: viewer, editor, admin, auditor
GET /v1/orgs/{org}/quota: viewer, editor, admin, auditor
PATCH /v1/orgs/{org}: admin
GET /v1/platform/suspensions: platform.viewer, platform.admin
POST /v1/platform/suspensions: platform.admin
POST /v1/platform/suspensions:resume: platform.admin
GET /v1/platform/suspensions/{id}: platform.viewer, platform.admin
PATCH /v1/platform/suspensions/{id}: platform.admin
POST /v1/platform/suspensions/{id}: platform.admin
POST /v1/platform/suspensions/{id}:resume: platform.admin
GET /v1/orgs/{org}/suspensions: viewer, editor, admin, auditor
GET /v1/orgs/{org}/identityProviders: admin, auditor
POST /v1/orgs/{org}/identityProviders: admin
GET /v1/orgs/{org}/identityProviders/{provider}: admin, auditor
PATCH /v1/orgs/{org}/identityProviders/{provider}: admin
POST /v1/orgs/{org}/identityProviders/{provider}: admin
POST /v1/orgs/{org}/identityProviders/{provider}:disable: admin
POST /v1/orgs/{org}/identityProviders/{provider}:enable: admin
POST /v1/orgs/{org}/identityProviders/{provider}:setWebClientSecret: admin
POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret: admin
DELETE /v1/orgs/{org}/identityProviders/{provider}: admin
GET /v1/orgs/{org}/superAdmin: admin, auditor
POST /v1/orgs/{org}/superAdmin:removePasskey: admin
GET /v1/orgs/{org}/constraints: viewer, editor, admin, auditor
PUT /v1/orgs/{org}/constraints: admin
GET /v1/orgs/{org}/constraints/custom: viewer, editor, admin, auditor
POST /v1/orgs/{org}/constraints/custom: admin
DELETE /v1/orgs/{org}/constraints/custom: admin
POST /v1/orgs/{org}/constraints/custom:test: admin
GET /v1/orgs/{org}/constraints/custom/{constraint}: viewer, editor, admin, auditor
PATCH /v1/orgs/{org}/constraints/custom/{constraint}: admin
DELETE /v1/orgs/{org}/constraints/custom/{constraint}: admin
GET /v1/orgs/{org}/policy: admin, auditor
POST /v1/orgs/{org}/policy:troubleshoot: admin, auditor
GET /v1/orgs/{org}/folders/{folder}/policy: admin, auditor
GET /v1/orgs/{org}/projects/{project}/policy: admin, auditor
GET /v1/orgs/{org}/roles: who belongs
POST /v1/orgs/{org}/roles: admin
GET /v1/orgs/{org}/roles/{role}: who belongs
PATCH /v1/orgs/{org}/roles/{role}: admin
DELETE /v1/orgs/{org}/roles/{role}: admin
GET /v1/orgs/{org}/denyRules: admin, auditor
POST /v1/orgs/{org}/denyRules: admin
GET /v1/orgs/{org}/denyRules/{rule}: admin, auditor
DELETE /v1/orgs/{org}/denyRules/{rule}: admin
GET /v1/orgs/{org}/eligibilities: who belongs
POST /v1/orgs/{org}/eligibilities: admin
GET /v1/orgs/{org}/eligibilities/{eligibility}: who belongs
DELETE /v1/orgs/{org}/eligibilities/{eligibility}: admin
GET /v1/orgs/{org}/accessRequests: who belongs
POST /v1/orgs/{org}/accessRequests: whom a record names
GET /v1/orgs/{org}/accessRequests/{request}: who belongs
POST /v1/orgs/{org}/accessRequests/{request}:approve: whom a record names
POST /v1/orgs/{org}/accessRequests/{request}:deny: whom a record names
POST /v1/orgs/{org}/accessRequests/{request}:cancel: whom a record names
POST /v1/orgs/{org}/accessRequests/{request}:revoke: whom a record names
GET /v1/orgs/{org}/tagKeys: viewer, editor, admin, auditor
POST /v1/orgs/{org}/tagKeys: admin
GET /v1/orgs/{org}/tagKeys/{key}: viewer, editor, admin, auditor
DELETE /v1/orgs/{org}/tagKeys/{key}: admin
POST /v1/orgs/{org}/tagKeys/{key}/values: admin
DELETE /v1/orgs/{org}/tagKeys/{key}/values/{value}: admin
GET /v1/orgs/{org}/tagBindings: viewer, editor, admin, auditor
POST /v1/orgs/{org}/tagBindings: admin
DELETE /v1/orgs/{org}/tagBindings: admin
DELETE /v1/orgs/{org}/tagBindings/{key}: admin
GET /v1/orgs/{org}/projects/{project}/tagBindings: viewer, editor, admin, auditor
POST /v1/orgs/{org}/projects/{project}/tagBindings: admin
DELETE /v1/orgs/{org}/projects/{project}/tagBindings: admin
DELETE /v1/orgs/{org}/projects/{project}/tagBindings/{key}: admin
GET /v1/orgs/{org}/roleBindings: admin, auditor
POST /v1/orgs/{org}/roleBindings: admin
GET /v1/orgs/{org}/roleBindings/{binding}: admin, auditor
DELETE /v1/orgs/{org}/roleBindings/{binding}: admin
GET /v1/orgs/{org}/folders/{folder}/roleBindings: admin, auditor
POST /v1/orgs/{org}/folders/{folder}/roleBindings: admin
GET /v1/orgs/{org}/folders/{folder}/roleBindings/{binding}: admin, auditor
DELETE /v1/orgs/{org}/folders/{folder}/roleBindings/{binding}: admin
GET /v1/orgs/{org}/projects/{project}/roleBindings: admin, auditor
POST /v1/orgs/{org}/projects/{project}/roleBindings: admin
GET /v1/orgs/{org}/projects/{project}/roleBindings/{binding}: admin, auditor
DELETE /v1/orgs/{org}/projects/{project}/roleBindings/{binding}: admin
GET /v1/orgs/{org}/users: admin, auditor
POST /v1/orgs/{org}/users: admin
GET /v1/orgs/{org}/users/{user}: admin, auditor
POST /v1/orgs/{org}/users/{user}: admin
POST /v1/orgs/{org}/users/{user}:disable: admin
POST /v1/orgs/{org}/users/{user}:enable: admin
POST /v1/orgs/{org}/users/{user}:revokeSessions: admin
POST /v1/orgs/{org}/users/{user}:rename: admin
POST /v1/orgs/{org}/users/{user}:resetPasskeys: admin
POST /v1/orgs/{org}/users/{user}:removePasskey: admin
PATCH /v1/orgs/{org}/users/{user}: admin
DELETE /v1/orgs/{org}/users/{user}: admin
GET /v1/orgs/{org}/groups: admin, auditor
POST /v1/orgs/{org}/groups: admin
GET /v1/orgs/{org}/groups/{group}: admin, auditor
POST /v1/orgs/{org}/groups/{group}: admin
POST /v1/orgs/{org}/groups/{group}:rename: admin
POST /v1/orgs/{org}/groups/{group}:addMember: admin
POST /v1/orgs/{org}/groups/{group}:removeMember: admin
PATCH /v1/orgs/{org}/groups/{group}: admin
DELETE /v1/orgs/{org}/groups/{group}: admin
GET /v1/orgs/{org}/groups/{group}/members: admin, auditor
GET /v1/orgs/{org}/serviceAccounts: admin, auditor, service-account-key-admin
POST /v1/orgs/{org}/serviceAccounts: admin
GET /v1/orgs/{org}/serviceAccounts/{account}: admin, auditor, service-account-key-admin
PATCH /v1/orgs/{org}/serviceAccounts/{account}: admin
DELETE /v1/orgs/{org}/serviceAccounts/{account}: admin
POST /v1/orgs/{org}/serviceAccounts/{account}/keys: admin, service-account-key-admin
DELETE /v1/orgs/{org}/serviceAccounts/{account}/keys/{key}: admin, service-account-key-admin
GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations: admin, auditor, service-account-key-admin
GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}: admin, auditor, service-account-key-admin
PUT /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}: admin
POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}: admin
POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}:newExternalId: admin
DELETE /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}: admin
PUT /v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}: admin
DELETE /v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}: admin
GET /v1/orgs/{org}/externalOrganizations: admin, auditor
GET /v1/orgs/{org}/externalOrganizations/{other}: admin, auditor
PUT /v1/orgs/{org}/externalOrganizations/{other}: admin
DELETE /v1/orgs/{org}/externalOrganizations/{other}: admin
GET /v1/orgs/{org}/folders: viewer, editor, admin, auditor
POST /v1/orgs/{org}/folders: editor, admin
GET /v1/orgs/{org}/folders/{folder}: viewer, editor, admin, auditor
PATCH /v1/orgs/{org}/folders/{folder}: editor, admin
DELETE /v1/orgs/{org}/folders/{folder}: admin
POST /v1/orgs/{org}/folders/{folder}: admin
POST /v1/orgs/{org}/folders/{folder}:move: admin
GET /v1/orgs/{org}/projects: viewer, editor, admin, auditor
POST /v1/orgs/{org}/projects: editor, admin
GET /v1/orgs/{org}/projects/{project}: viewer, editor, admin, auditor
GET /v1/orgs/{org}/projects/{project}/quota: viewer, editor, admin, auditor
PUT /v1/orgs/{org}/projects/{project}/quota: admin
DELETE /v1/orgs/{org}/projects/{project}/quota: admin
PATCH /v1/orgs/{org}/projects/{project}: admin
DELETE /v1/orgs/{org}/projects/{project}: admin
POST /v1/orgs/{org}/projects/{project}: admin
POST /v1/orgs/{org}/projects/{project}:move: admin
GET /v1/orgs/{org}/projects/{project}/instances: viewer, editor, admin
POST /v1/orgs/{org}/projects/{project}/instances: editor, admin
GET /v1/orgs/{org}/projects/{project}/instances/{instance}: viewer, editor, admin
PATCH /v1/orgs/{org}/projects/{project}/instances/{instance}: editor, admin
DELETE /v1/orgs/{org}/projects/{project}/instances/{instance}: editor, admin
POST /v1/orgs/{org}/projects/{project}/instances/{instance}: editor, admin
POST /v1/orgs/{org}/projects/{project}/instances/{instance}:start: editor, admin
POST /v1/orgs/{org}/projects/{project}/instances/{instance}:stop: editor, admin
GET /v1/orgs/{org}/projects/{project}/instances/{instance}/console: editor, admin
GET /v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput: editor, admin
GET /v1/orgs/{org}/projects/{project}/images: viewer, editor, admin
POST /v1/orgs/{org}/projects/{project}/images: editor, admin
GET /v1/orgs/{org}/projects/{project}/images/{image}: viewer, editor, admin
PATCH /v1/orgs/{org}/projects/{project}/images/{image}: editor, admin
DELETE /v1/orgs/{org}/projects/{project}/images/{image}: editor, admin
GET /v1/orgs/{org}/projects/{project}/images/{image}/upload: editor, admin
PUT /v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}: editor, admin
POST /v1/orgs/{org}/projects/{project}/images/{image}/upload:finish: editor, admin
GET /v1/orgs/{org}/projects/{project}/volumes: viewer, editor, admin
POST /v1/orgs/{org}/projects/{project}/volumes: editor, admin
GET /v1/orgs/{org}/projects/{project}/volumes/{volume}: viewer, editor, admin
PATCH /v1/orgs/{org}/projects/{project}/volumes/{volume}: editor, admin
DELETE /v1/orgs/{org}/projects/{project}/volumes/{volume}: editor, admin
GET /v1/orgs/{org}/projects/{project}/networks: viewer, editor, admin
POST /v1/orgs/{org}/projects/{project}/networks: editor, admin
GET /v1/orgs/{org}/projects/{project}/networks/{network}: viewer, editor, admin
PATCH /v1/orgs/{org}/projects/{project}/networks/{network}: editor, admin
DELETE /v1/orgs/{org}/projects/{project}/networks/{network}: editor, admin
GET /v1/version: any authenticated caller
GET /v1/orgs/{org}/whoami: who belongs
POST /v1/orgs/{org}/sessions: a provider's token
GET /v1/orgs/{org}/sessions/current: whose session it is
DELETE /v1/orgs/{org}/sessions/current: whose session it is
POST /v1/orgs/{org}/sessions/current:register: nobody known
POST /v1/orgs/{org}/sessions/current:refresh: nobody known
GET /v1/orgs/{org}/signIn: nobody known
POST /v1/orgs/{org}/sessions:switch: whose session it is
POST /v1/orgs/{org}/sessions:impersonate: whose session it is
POST /v1/orgs/{org}/passkeys:challenge: nobody known
POST /v1/orgs/{org}/passkeys:signIn: nobody known
POST /v1/orgs/{org}/passkeys:signInProgram: nobody known
POST /v1/orgs/{org}/passkeys:redeem: nobody known
POST /v1/orgs/{org}/passkeys:beginEnrolment: nobody known
POST /v1/orgs/{org}/passkeys:enrol: nobody known
POST /v1/orgs/{org}/passkeys:confirmEnrolment: nobody known
GET /v1/roles: who signed in
GET /v1/roles/{role}: who signed in
GET /v1/orgs/{org}/projects/{project}/operations: viewer, editor, admin
GET /v1/orgs/{org}/projects/{project}/operations/{operation}: viewer, editor, admin
GET /v1/platform/operations/{operation}: platform.viewer, platform.admin
GET /v1/platform/nodes: platform.viewer, platform.admin
GET /v1/platform/nodes/{node}: platform.viewer, platform.admin
PATCH /v1/platform/nodes/{node}: platform.admin
DELETE /v1/platform/nodes/{node}: platform.admin
POST /v1/platform/nodes/{node}: platform.admin
POST /v1/platform/nodes/{node}:cancelForceRemoveRole: platform.admin
POST /v1/platform/nodes/{node}:forceRemoveRole: platform.admin
GET /v1/platform/members: platform.viewer, platform.admin
POST /v1/platform/members/{node}: platform.admin
POST /v1/platform/members/{node}:remove: the administrator's key only
GET /v1/platform/roleRemovals: platform.viewer, platform.admin
GET /v1/platform/joinTokens: platform.admin
POST /v1/platform/joinTokens: platform.admin
GET /v1/platform/joinTokens/{id}: platform.admin
DELETE /v1/platform/joinTokens/{id}: platform.admin
GET /v1/platform/nodeRegistrations: platform.admin
POST /v1/platform/nodeRegistrations: platform.admin
GET /v1/platform/nodeRegistrations/{node}: platform.admin
DELETE /v1/platform/nodeRegistrations/{node}: platform.admin
GET /v1/platform/settings/tpm: platform.admin
PUT /v1/platform/settings/tpm: platform.admin
GET /v1/platform/settings/level: platform.admin
PUT /v1/platform/settings/level: platform.admin
GET /v1/platform/settings/boot: platform.admin
PUT /v1/platform/settings/boot: platform.admin
GET /v1/platform/settings/nodestreams: platform.admin
PUT /v1/platform/settings/nodestreams: platform.admin
GET /v1/platform/settings/defaultnoderoles: platform.admin
PUT /v1/platform/settings/defaultnoderoles: platform.admin
GET /v1/platform/settings/nodewrites: platform.admin
PUT /v1/platform/settings/nodewrites: platform.admin
GET /v1/platform/settings/images: platform.admin
PUT /v1/platform/settings/images: platform.admin
GET /v1/platform/settings/quotas: platform.admin
PUT /v1/platform/settings/quotas: platform.admin
GET /v1/platform/backup: the administrator's key only
GET /v1/platform/adminKeys: the administrator's key only
POST /v1/platform/adminKeys: the administrator's key only
DELETE /v1/platform/adminKeys/{name}: the administrator's key only
GET /v1/platform/storagePools: platform.viewer, platform.admin
POST /v1/platform/storagePools: platform.admin
GET /v1/platform/storagePools/{pool}: platform.viewer, platform.admin
PATCH /v1/platform/storagePools/{pool}: platform.admin
DELETE /v1/platform/storagePools/{pool}: platform.admin
GET /v1/platform/volumeTypes: platform.viewer, platform.admin
POST /v1/platform/volumeTypes: platform.admin
GET /v1/platform/volumeTypes/{type}: platform.viewer, platform.admin
PATCH /v1/platform/volumeTypes/{type}: platform.admin
DELETE /v1/platform/volumeTypes/{type}: platform.admin
GET /v1/platform/hostNetworks: platform.viewer, platform.admin
POST /v1/platform/hostNetworks: platform.admin
GET /v1/platform/hostNetworks/{network}: platform.viewer, platform.admin
PATCH /v1/platform/hostNetworks/{network}: platform.admin
DELETE /v1/platform/hostNetworks/{network}: platform.admin
GET /v1/platform/providerNetworks: platform.viewer, platform.admin
POST /v1/platform/providerNetworks: platform.admin
GET /v1/platform/providerNetworks/{network}: platform.viewer, platform.admin
PATCH /v1/platform/providerNetworks/{network}: platform.admin
DELETE /v1/platform/providerNetworks/{network}: platform.admin
GET /v1/platform/images: platform.viewer, platform.admin
POST /v1/platform/images: platform.admin
GET /v1/platform/images/{image}: platform.viewer, platform.admin
PATCH /v1/platform/images/{image}: platform.admin
DELETE /v1/platform/images/{image}: platform.admin
GET /v1/platform/images/{image}/upload: platform.admin
PUT /v1/platform/images/{image}/upload/parts/{part}: platform.admin
POST /v1/platform/images/{image}/upload:finish: platform.admin
GET /v1/platform/placement/instances: platform.admin
GET /v1/platform/placement/volumes: platform.admin
GET /v1/platform/placement/images: platform.admin
GET /v1/orgs/{org}/catalog/images: viewer, editor, admin, auditor
GET /v1/orgs/{org}/catalog/images/{image}: viewer, editor, admin, auditor
GET /v1/orgs/{org}/catalog/volumeTypes: viewer, editor, admin, auditor
GET /v1/orgs/{org}/catalog/volumeTypes/{type}: viewer, editor, admin, auditor
GET /v1/orgs/{org}/catalog/networks: viewer, editor, admin, auditor
GET /v1/orgs/{org}/catalog/networks/{network}: viewer, editor, admin, auditor
";
        let mut found = Vec::new();
        for r in table().routes() {
            let (verb, path) = (r.verb.method(), r.path);
            match r.access {
                Access::AnyCaller => found.push(format!("{verb} {path}: any authenticated caller")),
                Access::SignedIn { scope: None } => {
                    found.push(format!("{verb} {path}: who signed in"));
                }
                Access::SignedIn { scope: Some(_) } => {
                    found.push(format!("{verb} {path}: who belongs"));
                }
                Access::Exchange => found.push(format!("{verb} {path}: a provider's token")),
                Access::Session => found.push(format!("{verb} {path}: whose session it is")),
                Access::Stranger => found.push(format!("{verb} {path}: nobody known")),
                Access::Named(named) => {
                    let named = named.methods.iter().copied();
                    let each = named.map(|m| format!("{verb} {path}{m}: whom a record names"));
                    let before = found.len();
                    found.extend(each);
                    if found.len() == before {
                        found.push(format!("{verb} {path}: whom a record names"));
                    }
                }
                Access::Needs(needs) => {
                    let may = who_may(needs.scope, needs.permission);
                    found.push(format!("{verb} {path}: {may}"));
                    for (suffix, permission) in needs.methods {
                        let may = who_may(needs.scope, *permission);
                        found.push(format!("{verb} {path}{suffix}: {may}"));
                    }
                }
            }
        }
        found.sort();
        let mut known: Vec<_> = KNOWN.lines().collect();
        known.sort_unstable();
        assert_eq!(found, known);
    }

    /// `platform.viewer` holds what lists or gets on the platform outside the security settings,
    /// keys and tokens and the backup: all of it, and nothing else, but for where the projects'
    /// objects are (owner's decision Q652 a).
    #[test]
    fn the_platform_viewer_rule_holds_both_ways() {
        let catalogue = Catalogue::predefined();
        let viewer = RoleName::new("platform.viewer").unwrap();
        let held = &catalogue.role(&viewer).unwrap().permissions;
        let mut by_rule = BTreeSet::new();
        for r in table().routes() {
            let Access::Needs(needs) = r.access else {
                continue;
            };
            let name = needs.permission.name();
            let reads = name.ends_with(".get") || name.ends_with(".list");
            let guarded = matches!(r.group, Group::Security | Group::Backup)
                || needs.permission == Permission::PlatformPlacementList;
            if needs.scope == ScopeFrom::Platform && reads && !guarded {
                by_rule.insert(needs.permission);
            }
        }
        assert_eq!(*held, by_rule);
    }

    /// Where a request is served: here when this controller leads or the route is the version;
    /// else sent to the leader's API when its address is known, or "no leader" (also for a
    /// request that matched no route).
    #[test]
    fn a_request_is_served_here_sent_to_the_leader_or_told_there_is_none() {
        let table = table();
        let version = table.find(&Method::GET, "/v1/version");
        let nodes = table.find(&Method::GET, "/v1/platform/nodes");
        assert!(nodes.is_some());
        let api: SocketAddr = "192.0.2.7:8443".parse().unwrap();
        let other = |api| {
            Leading::Other(Known {
                id: 2,
                node: None,
                control: None,
                api,
                join: None,
            })
        };
        for leading in [Leading::Me, Leading::Nobody, other(None), other(Some(api))] {
            assert_eq!(place(version, &leading), Place::Here, "{leading:?}");
        }
        for route in [nodes, None] {
            assert_eq!(place(route, &Leading::Me), Place::Here);
            assert_eq!(place(route, &Leading::Nobody), Place::NoLeader);
            assert_eq!(place(route, &other(None)), Place::NoLeader);
            assert_eq!(place(route, &other(Some(api))), Place::Redirect(api));
        }
    }

    /// #144 8c, case 10: a member without the controller's services serves only its version, for
    /// every route of every group and an unknown one, whatever it takes itself for: the leader
    /// (`NoLeader`, never `Here`), another member (sent there when its address is known) or none.
    /// A controller with them places every request as [`place`] does.
    #[test]
    fn a_member_without_the_services_serves_only_its_version() {
        use crate::Runs;
        let table = table();
        let api: SocketAddr = "192.0.2.7:8443".parse().unwrap();
        let other = |api| {
            Leading::Other(Known {
                id: 2,
                node: None,
                control: None,
                api,
                join: None,
            })
        };
        let leadings = [Leading::Me, Leading::Nobody, other(None), other(Some(api))];
        let routes: Vec<Option<&Route>> = table.routes().iter().map(Some).chain([None]).collect();
        for route in routes {
            let version = route.is_some_and(|r| r.group == Group::Version);
            for leading in &leadings {
                let got = place_on(Runs::NoServices, route, leading);
                let want = match (version, leading) {
                    (true, _) => Place::Here,
                    (false, Leading::Other(Known { api: Some(a), .. })) => Place::Redirect(*a),
                    (false, _) => Place::NoLeader,
                };
                assert_eq!(got, want, "{route:?} {leading:?}");
                assert_eq!(
                    place_on(Runs::Services, route, leading),
                    place(route, leading),
                    "{route:?} {leading:?}"
                );
            }
        }
    }

    /// #144 8d: a `min_revision` is always met on the leader; any other member applies its
    /// position first.
    #[test]
    fn a_min_revision_is_met_on_the_leader_and_waited_for_elsewhere() {
        let other = Leading::Other(Known {
            id: 2,
            node: None,
            control: None,
            api: None,
            join: None,
        });
        for position in [None, Some(0), Some(7), Some(u64::MAX)] {
            assert_eq!(applied_first(&Leading::Me, position), None, "{position:?}");
            assert_eq!(applied_first(&other, position), position);
            assert_eq!(applied_first(&Leading::Nobody, position), position);
        }
    }

    /// #144 8d, Q89/Q95/Q92 a: how a read is served. A hand-written table of the cases served off
    /// the leader (a tenant's read without `consistency=leader`, on a controller with its
    /// services, that does not lead), then properties over every combination: the leader, a member
    /// without the services, the administrator and `consistency=leader` always get the leader, as
    /// does a route built for the leader only; the copy as it is only for a fresh semi-stale read.
    #[test]
    fn a_read_is_served_by_the_leader_its_copy_or_behind_a_read_index() {
        use crate::Runs;
        use CopyRead::{CurrentHere, Never, SemiStale};
        use ReadMode::{Copy, Leader, ReadIndexThenCopy};
        use torngat_api::read::Consistency;
        use torngat_members::leader::Follow::{Behind, Fresh, Lost};
        let other = Leading::Other(Known {
            id: 2,
            node: None,
            control: None,
            api: Some("192.0.2.7:8443".parse().unwrap()),
            join: None,
        });
        let tenant = |allows, leading: &Leading, follow| {
            read_mode(
                Runs::Services,
                Caller::Tenant,
                allows,
                None,
                leading,
                follow,
            )
        };
        for (allows, leading, follow, want) in [
            (SemiStale, &Leading::Nobody, Fresh, Copy),
            (SemiStale, &Leading::Nobody, Behind, ReadIndexThenCopy),
            (SemiStale, &Leading::Nobody, Lost, ReadIndexThenCopy),
            (SemiStale, &other, Fresh, Copy),
            (SemiStale, &other, Behind, ReadIndexThenCopy),
            (SemiStale, &other, Lost, ReadIndexThenCopy),
            (CurrentHere, &Leading::Nobody, Fresh, ReadIndexThenCopy),
            (CurrentHere, &Leading::Nobody, Behind, ReadIndexThenCopy),
            (CurrentHere, &Leading::Nobody, Lost, ReadIndexThenCopy),
            (CurrentHere, &other, Fresh, ReadIndexThenCopy),
            (CurrentHere, &other, Behind, ReadIndexThenCopy),
            (CurrentHere, &other, Lost, ReadIndexThenCopy),
        ] {
            assert_eq!(
                tenant(allows, leading, follow),
                want,
                "{allows:?} {leading:?} {follow:?}"
            );
        }
        let mut cases = 0;
        for runs in [Runs::Services, Runs::NoServices] {
            for caller in [Caller::Administrator, Caller::Tenant] {
                for allows in [Never, SemiStale, CurrentHere] {
                    for consistency in [None, Some(Consistency::Leader)] {
                        for leading in [Leading::Me, Leading::Nobody, other.clone()] {
                            for follow in [Fresh, Behind, Lost] {
                                cases += 1;
                                let got =
                                    read_mode(runs, caller, allows, consistency, &leading, follow);
                                let case = format!(
                                    "{runs:?} {caller:?} {allows:?} {consistency:?} \
                                     {leading:?} {follow:?}"
                                );
                                if matches!(leading, Leading::Me)
                                    || runs == Runs::NoServices
                                    || caller == Caller::Administrator
                                    || consistency.is_some()
                                    || allows == Never
                                {
                                    assert_eq!(got, Leader, "{case}");
                                }
                                if got == Copy {
                                    assert!(
                                        allows == SemiStale
                                            && follow == Fresh
                                            && caller == Caller::Tenant
                                            && runs == Runs::Services
                                            && !matches!(leading, Leading::Me)
                                            && consistency.is_none(),
                                        "{case}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 216);
        // Q121: the semi-stale row is `Follow::under`'s rule for a slightly-old answer: a
        // tenant's read is served from the copy exactly when the copy would do for one, on a
        // member that does not lead.
        use torngat_members::leader::Wants;
        for leading in [Leading::Me, Leading::Nobody, other.clone()] {
            for follow in [Fresh, Behind, Lost] {
                assert_eq!(
                    tenant(SemiStale, &leading, follow) == Copy,
                    follow.under(&leading, Wants::SlightlyOld) == Fresh
                        && !matches!(leading, Leading::Me),
                    "{leading:?} {follow:?}"
                );
            }
        }
    }

    /// Q121, Q139 b: no route accepts a slightly-old read in this version, so the API gate checks
    /// no key on any route while no leader is known. R3 changes this list together with
    /// SECURITY-NOTES (the entry on the copy's key check). What the gate accepts from a route
    /// ([`wants_on`]): a slightly-old copy only on a route built for a semi-stale read, on a
    /// controller with its services; the current state for every other rule, a request that
    /// matched no route, and on a member without the services.
    #[test]
    fn no_route_accepts_a_slightly_old_read_yet() {
        use crate::Runs;
        use torngat_members::leader::Wants;
        let from_copy: Vec<_> = table()
            .routes()
            .iter()
            .filter(|r| r.copy_read() != CopyRead::Never)
            .map(|r| (r.verb, r.path, r.copy_read()))
            .collect();
        assert_eq!(from_copy, []);
        for runs in [Runs::Services, Runs::NoServices] {
            for allows in [
                None,
                Some(CopyRead::Never),
                Some(CopyRead::SemiStale),
                Some(CopyRead::CurrentHere),
            ] {
                let want = if (runs, allows) == (Runs::Services, Some(CopyRead::SemiStale)) {
                    Wants::SlightlyOld
                } else {
                    Wants::Current
                };
                assert_eq!(wants_on(runs, allows), want, "{runs:?} {allows:?}");
            }
        }
    }
}
