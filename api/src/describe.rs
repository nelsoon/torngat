//! The texts of the API's description that no type has: parameters, answers, titles (#562). Here
//! because the published files are Apache-2.0, as all of this crate; the generator is the API
//! server's. Built only with the feature `schema`, which no release build has.

/// The version of the API that is described, as its paths have it. Not that of a release.
pub const VERSION: &str = "v1";

pub const CUSTOMER: &str = "Torngat API";
pub const OPERATOR: &str = "Torngat operator API";

pub const ACCOUNT_KEY: &str = "The key of a service account, for the calls of its organization. Proved by the \
    client's certificate in the TLS handshake.";
pub const ADMIN_KEY: &str = "The key of an administrator of the platform. Proved by the client's certificate \
    in the TLS handshake.";

pub const PROVIDER_TOKEN: &str = "The token that an identity provider of the organization gave to a \
    person. Only the customers' API takes one, for a session.";
pub const SESSION: &str = "The session of a person who signed in, as its token was given when it was \
    made. For the calls of one organization alone: the person's own, or the other one that it was made \
    for. Or that of a service account, made for it at another organization: it works only on a \
    connection that proves the same key of that account by the client's certificate, both on each \
    request. Only the customers' API takes one.";
/// Of a call that asks no permission, whoever the caller is.
pub const SIGNED_IN: &str = "Asks no permission: for every caller who is known.";
/// Of the one that gives a session.
pub const EXCHANGE: &str = "Asks no permission: for people of this organization, with a token of \
    their identity provider. The grant `provider_code` alone comes without one, from the sign-in pages of \
    the web interface. An administrator's key needs no session.";
/// Of those about the caller's own session.
pub const OWN_SESSION: &str = "Asks no permission: about the session that the request is made with. \
    An administrator's key has none.";
/// Of the one that gives a session at another organization.
pub const SWITCH: &str = "Asks no permission: for a person of this organization, with their session \
    here, and for a service account of it, with its key. The answer has a session at the other \
    organization. An administrator's key gets none.";
/// Of a call that nobody has to be known for.
pub const STRANGER: &str = "Asks for no credential, and looks at none: for the sign-in \
    pages of the web interface, which alone may ask it.";
/// Of the two that a browser asks by itself.
pub const BROWSER: &str = "Asked by a browser alone, never by a client: one that binds the session to a \
    key of its own (Device Bound Session Credentials) sends it by itself, with the session's cookie. A `403` \
    has a challenge for the browser to sign, in the header `Secure-Session-Challenge`, and no body.";
/// Of the one that a program asks.
pub const REDEEM: &str = "Asks for no credential, and looks at none: for a program, with the code that \
    the sign-in's page handed to it. Not answered on the address for browsers.";
/// Of one that also asks that they belong to the organization in the path.
pub const BELONGS: &str = "Asks no permission: for people who are signed in to this organization, \
    whatever their roles, and in `system` for an administrator's key.";
/// Of the reads of who may ask for a role for a time, whose handler asks for the permission.
pub const ELIGIBILITIES: &str = "For people who are signed in to this organization, whatever their \
    roles, and in `system` for an administrator's key. Without the permission `iam.eligibilities.list`, or \
    `iam.eligibilities.get` for one, it answers only those that name the caller, as who may ask or as \
    an approver, and `403` for any other, whether it is there or not. Somebody of another organization \
    needs the permission.";
/// Of the reads of the requests for a role for a time, whose handler asks for the permission.
pub const ACCESS_REQUESTS: &str = "For people who are signed in to this organization, whatever \
    their roles, and for an administrator's key. Without the permission `iam.accessRequests.list`, or \
    `iam.accessRequests.get` for one, it answers only those that concern the caller: what they asked for \
    or answered, and what was asked by an eligibility that names them as an approver. For any other it is \
    `403`, whether it is there or not. Somebody of another organization needs the permission. What the \
    platform's support asks for is among them, of the kind `support`.";
/// Of the request for a role for a time.
pub const ASK_FOR_ACCESS: &str = "For the people whom the eligibility names as who may ask, whatever \
    their roles: no permission lets anyone else ask, and an administrator's key cannot. It gives nothing \
    until one of the approvers approves it. Refused while the organization, or the project, is suspended.";
/// Of the answer yes to one.
pub const APPROVE_ACCESS_REQUEST: &str = "For the approvers whom the eligibility names, whatever their \
    roles, and never for the person who asked: no permission lets anyone else approve, and an \
    administrator's key cannot. It gives what was asked, or the less that the body says, as a role binding \
    that ends at its time. A request of the platform's support is approved with the permission \
    `iam.accessRequests.approveSupport` on the organization, by one of its people or its super admin, \
    who hold all of what they approve. Refused while the organization, or the project, is suspended.";
/// Of the denial.
pub const DENY_ACCESS_REQUEST: &str = "For the approvers whom the eligibility names, and never for the \
    person who asked; of a request of the platform's support, for one of the organization's people or its \
    super admin with the permission `iam.accessRequests.approveSupport`. It gives nothing, so it is \
    answered while the organization is suspended too.";
/// Of the end of what was approved.
pub const REVOKE_ACCESS_REQUEST: &str = "For whoever asked, for the approvers whom the eligibility names \
    and for whoever has the permission `iam.accessRequests.revoke`. It removes the role binding of an \
    active request. It only takes away, so it is answered while the organization is suspended too.";
/// Of the cancelling of one.
pub const CANCEL_ACCESS_REQUEST: &str = "For whoever asked, for the approvers whom the eligibility names \
    and for whoever has the permission `iam.accessRequests.cancel`, which one that cannot be read needs. It \
    only takes away, so it is answered while the organization is suspended too.";
/// Of a call for an administrator's key alone: no role holds its permission, or its handler refuses
/// everyone else.
pub const KEY_ALONE: &str = "Only an administrator's key can make this call: anyone else is \
    refused, whatever their roles.";

/// Of the body of a change.
pub const MERGE_PATCH: &str = "A JSON merge patch (RFC 7396): what is sent changes, the rest \
    stays. An object is merged field by field, a list is replaced whole. `null` clears a field \
    that can be without a value, and is refused for any other. A field that is not known is \
    refused. What only the platform sets may be sent as it was read. The same body is taken as \
    `application/json` too.";
/// Of `metadata` and `status` in it.
pub const AS_READ: &str = "Set by the platform. May be sent as it was read: it changes nothing, and \
    the change is refused if the object has another value now.";
/// Of the labels in it.
pub const LABELS: &str = "Merged by key: `null` takes that label away. `null` in place of them all \
    takes every label away.";

pub const DONE: &str = "The answer.";
pub const DATA: &str = "The data, as it is.";
pub const DIGEST: &str = "The SHA-256 of the data, as RFC 9530 writes it.";
pub const CONSOLE: &str = "The connection becomes a WebSocket. What it sends is what the instance \
    writes on its serial console; what is sent to it is typed there.";

pub const RETRY_AFTER: &str = "Seconds to wait before the request is sent again. With it, nothing \
    was done.";
pub const LOCATION: &str = "Where to send the same request.";

/// What a parameter is, by its name, which says the same in every path and query; or, before that, by
/// the part of the path before it and its name, where two paths mean another thing by one.
pub const PARAMETERS: &[(&str, &str)] = &[
    ("account", "The service account's name."),
    (
        "all",
        "`true`: all the tags are taken off, also those that cannot be read. In place of `key_uid`, \
         and only for the organization's super admin, or in `system` an administrator's key.",
    ),
    ("binding", "The role binding's id: its `metadata.uid`."),
    (
        "bytes",
        "How much of the output's end is answered, in bytes: 1 to 1048576, 65536 if absent.",
    ),
    (
        "consistency",
        "`leader`: a read is answered from the newest state, never from a copy that may be some \
         seconds old.",
    ),
    ("constraint", "The custom constraint's name."),
    (
        "custom_constraint_id",
        "The name of the new custom constraint.",
    ),
    ("deny_rule_id", "The name of the new deny rule."),
    ("eligibility", "The eligibility's id: its `metadata.uid`."),
    (
        "etag",
        "The object's `metadata.etag` as it was read: refused if the object has changed since.",
    ),
    (
        "fingerprint",
        "The fingerprint that the key must have: another key of the same name stays.",
    ),
    ("folder", "The folder's name."),
    ("folder_id", "The name of the new folder."),
    ("group", "The name of the group of local users."),
    ("group_id", "The name of the new group of local users."),
    ("host_network_id", "The name of the new host network."),
    ("id", "The id."),
    (
        "identity_provider_id",
        "The name of the new identity provider.",
    ),
    ("image", "The image's name."),
    ("image_id", "The name of the new image."),
    ("instance", "The instance's name."),
    ("instance_id", "The name of the new instance."),
    (
        "key_uid",
        "The `key_uid` of the tag to take off, for one whose key has no name any more.",
    ),
    ("keys/{key}", "The name of the service account's key."),
    (
        "min_revision",
        "A state at least as new as this one is read: an etag that the server gave, without its \
         quotes.",
    ),
    (
        "mode",
        "`interactive`, also if absent: may type, one session at a time. `watch`: sees the output \
         only.",
    ),
    ("name", "The object's name."),
    ("network", "The network's name."),
    ("network_id", "The name of the new network."),
    ("node", "The node's name."),
    ("node_registration_id", "The name of the node to register."),
    ("operation", "The operation's id."),
    ("org", "The organization's name."),
    ("organization_id", "The name of the new organization."),
    ("other", "The other organization's name."),
    (
        "page_size",
        "Most objects in a page: 100 if absent, never more than 1000. A page has fewer when more \
         would be over 4 MiB: only a page without `next_page_token` is the last.",
    ),
    (
        "page_token",
        "The `next_page_token` of the page before; absent for the first page.",
    ),
    (
        "parent",
        "The folder that the new object is created in, or whose own objects are listed: only what is \
         directly in it. The permission is asked on that folder. If absent, a new object is directly \
         under the organization, and a list has all of the organization's.",
    ),
    ("part", "The part's number."),
    (
        "permission",
        "A permission's name: only the roles that give it are listed.",
    ),
    ("pool", "The storage pool's name."),
    (
        "program",
        "With the purpose `program`, and only then: the SHA-256 of the secret that the program made for this \
         sign-in, of its 43 characters, in base64url without padding.",
    ),
    ("project", "The project's name."),
    ("project_id", "The name of the new project."),
    ("provider", "The identity provider's name."),
    (
        "provider_network_id",
        "The name of the new provider network.",
    ),
    (
        "purpose",
        "What the answer to the challenge is for: `sign_in`, also if absent; `enrolment`, to begin the \
         enrolment of another passkey; `program`, to sign a program in.",
    ),
    (
        "recount",
        "`true`: the organization's records are read and counted again, not only what changed since they \
         were.",
    ),
    ("request", "The access request's id: its `uid`."),
    (
        "request_id",
        "A UUID of the client's own for this create: sent again with the same one, the create is \
         not done twice.",
    ),
    (
        "role",
        "The role's name. For a list of role bindings: only those that give this role are listed.",
    ),
    ("role_id", "The name of the new role."),
    (
        "role_owner",
        "With `role`, whose role is meant: if absent, the predefined one of that name.",
    ),
    ("rule", "The deny rule's name."),
    ("service_account_id", "The name of the new service account."),
    (
        "state",
        "Of role removals: `running`, also if absent, those that are not over; `ended`, those that \
         are. Of suspensions: `in_force`, also if absent; `resumed`, those of before.",
    ),
    ("storage_pool_id", "The name of the new storage pool."),
    ("tagBindings/{key}", "The name of the tag's key."),
    ("tagKeys/{key}", "The tag key's name."),
    (
        "trusted",
        "The name of the other organization's service account.",
    ),
    ("type", "The volume type's name."),
    (
        "uid",
        "The object's `metadata.uid`: another object of the same name is not meant.",
    ),
    ("user", "The local user's name."),
    ("user_id", "The name of the new local user."),
    ("value", "The tag value's name."),
    ("volume", "The volume's name."),
    ("volume_id", "The name of the new volume."),
    ("volume_type_id", "The name of the new volume type."),
];

/// What each status means that any call may answer.
pub const ANSWERS: &[(u16, &str)] = &[
    (
        307,
        "Another server answers this: send the same request to `Location`.",
    ),
    (400, "The request is not valid."),
    (401, "The caller is not known."),
    (403, "The caller may not do this."),
    (
        404,
        "There is no such object, or the caller may not know of it.",
    ),
    (405, "The path has no such method."),
    (
        408,
        "The request's body did not arrive in time. Nothing was done.",
    ),
    (
        409,
        "The object exists already, or is not as the request says it is.",
    ),
    (429, "Too many requests at once. Nothing was done."),
    (431, "The request's path and headers are too large."),
    (500, "The server failed."),
    (
        503,
        "The server cannot answer now. Without `Retry-After`, a change may have been made: read \
         the object first.",
    ),
];

/// A doc comment of this crate as the public reads it: its first paragraph, without the marks of
/// Rust's links and without what is in parentheses with the number of an issue or a decision. What
/// follows it is for who changes the code, but for the known values that [`crate::schema::open`]
/// puts at the end.
pub fn public(doc: &str) -> String {
    let mut paragraphs = doc.split("\n\n");
    let first = paragraphs.next().unwrap_or_default();
    let known = paragraphs.find(|p| p.starts_with("Known values: "));
    let words = first.split_whitespace().chain(known);
    let text = words.collect::<Vec<_>>().join(" ");
    let text = text.replace("[`", "`").replace("`]", "`");
    let mut parts = text.split('(');
    let mut kept = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.split_once(')') {
            Some((inside, after)) if numbered(inside) => {
                kept.truncate(kept.trim_end().len());
                kept += after;
            }
            _ => {
                kept += "(";
                kept += part;
            }
        }
    }
    kept
}

/// Whether a text names an issue (`#12`) or a decision (`Q12`) of this project.
pub fn numbered(text: &str) -> bool {
    let digit = |s: &str| s.starts_with(|c: char| c.is_ascii_digit());
    ["#", "Q"]
        .iter()
        .any(|mark| text.split(mark).skip(1).any(digit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_reads_the_first_paragraph() {
        let doc = "Of a [`Node`]\n(#167, owner's\ndecision Q2 a), its (own) name.\n\nNever stored.\n\n\
                   Known values: `a`. A later release may add others.";
        let text =
            "Of a `Node`, its (own) name. Known values: `a`. A later release may add others.";
        assert_eq!(public(doc), text);
        assert_eq!(public("One."), "One.");
        assert!(numbered("see Q12") && numbered("#1") && !numbered("Quota # 1"));
    }
}
