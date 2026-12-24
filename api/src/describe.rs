//! The texts of the API's description that no type has: parameters, answers, titles (#562). Here
//! because the published files are Apache-2.0, as all of this crate; the generator is the API
//! server's. Built only with the feature `schema`, which no release build has.

/// The version of the API that is described, as its paths have it. Not that of a release.
pub const VERSION: &str = "v1";

pub const CUSTOMER: &str = "Torngat API";
pub const OPERATOR: &str = "Torngat operator API";

pub const ADMIN_KEY: &str = "The key of an administrator, proved by the client's certificate in \
    the TLS handshake.";

/// Of a call that asks no permission, but only who signed in.
pub const SIGNED_IN: &str = "Asks no permission: for people who are signed in, and for an \
    administrator's key.";
/// Of one that also asks that they belong to the organization in the path.
pub const BELONGS: &str = "Asks no permission: for people who are signed in to this organization, \
    whatever their roles, and for an administrator's key.";
/// Of a call for an administrator's key alone: no role holds its permission, or its handler refuses
/// everyone else.
pub const KEY_ALONE: &str = "Only an administrator's key can make this call: anyone else is \
    refused, whatever their roles.";

/// Of the body of a change.
pub const MERGE_PATCH: &str = "A JSON merge patch (RFC 7396): what is sent changes, the rest \
    stays. An object is merged field by field, a list is replaced whole. `null` clears a field \
    that can be without a value, and is refused for any other. A field that is not known is \
    refused. The same body is taken as `application/json` too.";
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

/// What a parameter is, by its name; one name says the same in every path and query.
pub const PARAMETERS: &[(&str, &str)] = &[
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
    (
        "etag",
        "The object's `metadata.etag` as it was read: refused if the object has changed since.",
    ),
    (
        "fingerprint",
        "The fingerprint that the key must have: another key of the same name stays.",
    ),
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
    ("org", "The organization's name."),
    ("organization_id", "The name of the new organization."),
    (
        "page_size",
        "Most objects in a page: 100 if absent, never more than 1000.",
    ),
    (
        "page_token",
        "The `next_page_token` of the page before; absent for the first page.",
    ),
    ("part", "The part's number."),
    (
        "permission",
        "A permission's name: only the roles that give it are listed.",
    ),
    ("pool", "The storage pool's name."),
    ("project", "The project's name."),
    ("project_id", "The name of the new project."),
    ("provider", "The identity provider's name."),
    (
        "provider_network_id",
        "The name of the new provider network.",
    ),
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
    (
        "state",
        "`running`, also if absent: the removals that are not over. `ended`: those that are.",
    ),
    ("storage_pool_id", "The name of the new storage pool."),
    ("type", "The volume type's name."),
    (
        "uid",
        "The object's `metadata.uid`: another object of the same name is not meant.",
    ),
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
