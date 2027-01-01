#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::path::Path as File;

use super::*;

/// What of `source` runs: without its tests, its comments and its white space.
fn code(source: &str) -> String {
    let end = ["#[cfg(test)]\nmod", "#[cfg(all(test", "#[cfg(test)]\npub"];
    let end = end.iter().filter_map(|at| source.find(at)).min();
    let code = &source[..end.unwrap_or(source.len())];
    let lines = code.lines().map(|l| l.split("//").next().unwrap_or(l));
    lines
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Calls `f` with each file of the crate's source, by its path, and what of it runs. What only
/// tests use is left out.
fn each_file(mut f: impl FnMut(&str, &str)) {
    let src = File::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut dirs = vec![src.clone()];
    let mut files = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(&src).unwrap().to_string_lossy();
            let of_tests = name.contains("tests") || name == "testing.rs";
            if path.is_dir() {
                dirs.push(path);
            } else if !of_tests {
                files += 1;
                f(&name, &code(&std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    assert!(files > 20, "{files}");
}

/// The function that byte `at` of `code` is in.
pub(crate) fn function(code: &str, at: usize) -> &str {
    let (_, named) = code[..at].rsplit_once("fn ").unwrap();
    named.split(['(', '<']).next().unwrap()
}

/// What each file of the crate does with the store's handle, but for reading: the function, and what
/// is called on the handle, or what it is handed to (for one that is given a name, whatever call is
/// open there).
fn uses_of_the_store() -> BTreeSet<String> {
    const READS: [&str; 7] = [
        "get",
        "list",
        "list_within",
        "read_prefixes",
        "read_set",
        "node",
        "view",
    ];
    let mut uses = BTreeSet::new();
    each_file(|file, code| {
        // A line that breaks before the dot is one call.
        let code = code.replace(" .", ".").replace("( ", "(");
        for (at, _) in code.match_indices(".seam") {
            let (before, after) = (&code[..at], &code[at + ".seam".len()..]);
            if after.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let called = after.strip_prefix('.').and_then(|a| a.split_once('('));
            let what = match called {
                Some((method, _)) if READS.contains(&method) => continue,
                Some((method, _)) => method.to_owned(),
                None => {
                    let open = before.rsplit_once('(').map_or(before, |(call, _)| call);
                    let name = |c: char| !c.is_alphanumeric() && c != '_';
                    format!("to {}", open.rsplit(name).next().unwrap())
                }
            };
            uses.insert(format!("{file} {}: {what}", function(&code, at)));
        }
        // Taken out of the state by a pattern, which the above does not see.
        for (at, open) in code.match_indices("AppState {") {
            let fields = code[at + open.len()..].split('}').next().unwrap();
            let named = |f: &str| f.trim().trim_start_matches("ref ").starts_with("seam");
            if fields.split(',').any(named) {
                uses.insert(format!("{file} {}: by a pattern", function(&code, at)));
            }
        }
    });
    uses
}

/// I8: every handler writes with its request's [`Authorized`], whose first commit is proved. What is
/// written past it is named here: what puts back or follows a commit that the request made, and the
/// named operations of the controller program. Most of these are given the request's proof, some
/// only until the request made a commit, and the ends of a project and of a node's removal none, as
/// each line says (docs/SECURITY-NOTES.md). A new line here is a write that a role taken away may not
/// stop: say why. A second write of the same kind in a function named here is not seen, nor is a handle
/// that a function is given under another name.
#[test]
fn no_handler_writes_without_its_proof() {
    let known: BTreeSet<String> = KNOWN.iter().map(|&k| k.to_owned()).collect();
    assert_eq!(uses_of_the_store(), known);
}

/// The questions that `code` asks an evaluator, or `crates/iam` itself.
fn decisions(code: &str) -> Vec<&str> {
    let asks = [
        "decide",
        "may_give",
        "may_give_role",
        "may_give_this",
        "first_lacking",
        "decide_for_giving",
        "formulas_asked",
    ];
    let is_asked = |at: usize, name: &str| {
        // Called on something, or named in a `use`: the gate has a function `decide` too.
        let before = code[..at].trim_end();
        let is_called = [".", "::", "{", ","].iter().any(|b| before.ends_with(b));
        let goes_on = |c: char| c.is_alphanumeric() || c == '_' || c == ':';
        is_called && !code[at + name.len()..].starts_with(goes_on)
    };
    let asks = asks.into_iter().flat_map(|name| code.match_indices(name));
    asks.filter(|(at, name)| is_asked(*at, name))
        .map(|(_, name)| name)
        .collect()
}

/// #559: every decision goes through `conditions.rs`, which has the conditions judged first. One asked
/// past it would find no answer where somebody has a role under a condition, or a rule has one.
#[test]
fn nothing_decides_but_where_conditions_are_judged() {
    let mut found = BTreeSet::new();
    each_file(|file, code| {
        if !decisions(code).is_empty() {
            found.insert(file.to_owned());
        }
    });
    assert_eq!(found, BTreeSet::from(["conditions.rs".to_owned()]));
    for planted in [
        "let o = evaluator.decide(&read.facts, &who, p, scope);",
        "let o = evaluator .decide(&facts);",
        "let o = Evaluator::decide(&*evaluator, &facts);",
        "let f = evaluator.may_give(facts, who, role, None, scope);",
        "use torngat_iam::{Facts, first_lacking, Who};",
        "use torngat_iam::{decide_for_giving};",
        "torngat_iam::formulas_asked(&c, facts)",
    ] {
        assert!(!decisions(planted).is_empty(), "{planted}");
    }
    assert!(decisions("decide(state, evaluator, caller)").is_empty());
}

/// Each place where a handler asks a permission past its route's: the permission and where it is asked are in
/// `routes::ASKED_BY_HANDLERS`, unless a route asks the same there, or the route's own had to be there
/// first. A new line here, or another call in one, is one to look at for that: without it the troubleshooter
/// refuses a question that has an answer.
#[test]
fn every_place_that_a_handler_asks_on_is_known() {
    let mut found = std::collections::BTreeMap::new();
    each_file(|file, code| {
        if file == "auth/proof.rs" {
            return;
        }
        let code = code.replace(" .", ".");
        for asks in [
            ".also(",
            ".also_now(",
            ".asking(",
            ".moving(",
            ".lacks(",
            ".lacks_past_a_suspension(",
            ".giving_in(",
            "Sees::of(",
            " named_to(",
        ] {
            for (at, _) in code.match_indices(asks) {
                // Where it is made, and not called.
                if code[..at].ends_with("fn") {
                    continue;
                }
                let line = format!("{file} {}: {asks}", function(&code, at));
                *found.entry(line).or_insert(0) += 1;
            }
        }
    });
    let known = [
        ("access_requests.rs end_in: .lacks_past_a_suspension(", 2),
        ("access_requests.rs get_access_request: Sees::of(", 1),
        ("access_requests.rs is_to_answer: .lacks(", 1),
        (
            "access_requests.rs is_to_answer: .lacks_past_a_suspension(",
            1,
        ),
        ("access_requests.rs list_access_requests: Sees::of(", 1),
        ("access_requests/approve.rs approve_in: .giving_in(", 1),
        (
            "custom_constraints/trial.rs test_custom_constraint: .also_now(",
            1,
        ),
        ("deny_rules.rs that_name:  named_to(", 1),
        ("eligibilities.rs create_in: .giving_in(", 2),
        ("eligibilities.rs get_eligibility: Sees::of(", 1),
        ("eligibilities.rs list_eligibilities: Sees::of(", 1),
        ("eligibilities.rs of: .lacks(", 1),
        ("eligibilities.rs that_name:  named_to(", 1),
        ("eligibilities.rs twice: .lacks(", 1),
        ("platform/members.rs make: .asking(", 1),
        ("platform/nodes.rs update_node: .also(", 1),
        ("quotas.rs change: .also(", 1),
        ("quotas.rs change: .also_now(", 1),
        ("role_bindings.rs create_in: .also(", 1),
        ("role_bindings.rs get_policy: .also(", 1),
        ("role_bindings.rs named_to: .also_now(", 1),
        ("role_bindings.rs none_gives:  named_to(", 1),
        ("role_bindings.rs that_name:  named_to(", 1),
        ("tag_bindings.rs edited: .also_now(", 1),
        ("tags.rs none_has:  named_to(", 1),
        ("tags.rs none_reads:  named_to(", 1),
        ("tenancy/moves.rs asked: .moving(", 1),
    ];
    let known = known.map(|(line, calls)| (line.to_owned(), calls));
    assert_eq!(found, known.into());
}

const KNOWN: &[&str] = &[
    // The proof itself, and who leads.
    "auth/proof.rs confirm_leader: confirm_leader",
    "auth/proof.rs id: to id",
    "auth/proof.rs known_leader: to known_leader",
    "auth/proof.rs transact: transact",
    // Reads by a function of its own: the caller's key, the state for a decision, the list of keys,
    // the level, the members, whether something is on a node, where an organization's people sign in,
    // whether a provider still vouches for a browser that asks for its next pass, the folders above a
    // project for its policy, and where the place is that somebody asks for a role on.
    "role_bindings.rs get_policy: to above",
    "access_requests.rs place: to placed",
    "auth.rs administrator: to ",
    "auth.rs belongs: to read",
    "auth.rs decide: to read",
    "auth.rs signed_in: to check",
    "auth/browser.rs let_in: to read",
    "auth/exchange.rs has_a_role: to read",
    // Of a sign-in with a provider's code: the providers, and the controller program's opening of the
    // client's secret, which writes nothing.
    "auth/exchange/code.rs session_by: to finishing",
    "auth/exchange/code.rs made: to by_code",
    "auth/passkey/providers.rs list: to providers_of",
    "platform/admin_keys.rs add_key: to read",
    "platform/admin_keys.rs get_keys: to read",
    "platform/admin_keys.rs remove_key: to read",
    "platform/members.rs joins: to admissible",
    "platform/members.rs read: to read_view",
    "platform/members.rs renew: to renewable",
    "platform/nodes.rs on_node: to on_node",
    "platform/settings.rs get_level: to read",
    // What the gate would decide about somebody else, who is asked about.
    "troubleshoot.rs explained: to read",
    // A new session, by somebody who needs no permission, and the count of an organization's
    // sessions: on conditions of their own, the provider's record and the organization's state as the
    // token was checked against (`a_stop_during_an_exchange_wins`).
    "auth/exchange.rs commit: transact",
    // The same session once its provider vouched again, by whoever has its secret: on those conditions
    // and its own record's (`what_ends_a_session_during_its_renewal_wins`).
    "auth/exchange.rs replace: transact",
    // The same session once its browser answered with a key, and once it showed its first pass, by whoever has
    // its secret: on its own record as it was read, which only the binding of it changes, and for a switch on
    // what the two organizations say of each other (`passes_that_come_together_bind_once`,
    // `a_session_that_goes_is_not_written_back`, `an_agreement_that_ends_while_a_switch_is_bound_wins`).
    "auth/browser.rs replace: transact",
    // The session of an organization's super admin, by whoever holds its passkey or has that session,
    // with what is recorded of the passkey: on the records that the passkey was checked against, or on the
    // session's (`a_sign_in_is_written_only_over_the_records_it_was_checked_against`).
    "auth/passkey.rs commit: transact",
    // The uid of what a create makes (#571): asking for one writes nothing.
    "creates.rs with_new_uid: fresh_uid",
    "creates.rs with_new_uid: new_uid",
    // A node's removal, begun by a proved write (`remove_node`): its end, in the controller program,
    // and the mark taken back when that fails (`undecommission`).
    "platform/nodes.rs finish_removal: clone",
    "platform/nodes.rs finish_removal: remove_node",
    "platform/nodes.rs remove_node: clone",
    // The end of a project's delete, begun by a proved write (its mark), on that mark's revision.
    "tenancy/delete.rs end: end_project",
    // What an object that is gone left, on the condition that it is gone.
    "tenancy/delete.rs clear: to write_at",
    "tenancy/delete.rs clear_request: to write_at",
    // On the revision of the list at which the caller's own key was still on it (`still_held`).
    "platform/admin_keys.rs replace: replace_admin_keys",
    // Writes nothing: what an organization holds, summed in the controller program's memory.
    "platform/quotas.rs counted: quota_use",
    "platform/quotas.rs get_quota: quota_use",
    "platform/quotas.rs change: quota_use",
    "quotas.rs quota: quota_use",
    // Writes nothing: what the scheduler says of itself, from the controller program's memory.
    "platform/nodes.rs with_server_status: scheduler_state",
    // Named operations of the controller program that write only while the proof they are given
    // holds (`Authorized::operate`; the proof is made nowhere else, below).
    "platform/renewal_tokens.rs create_renewal_token: renewal_token",
    "platform/settings.rs put_level: set_level_hold",
    "platform/members.rs renew: member_renew",
    "platform/removals.rs end: member_end_wait",
    "identity_providers.rs set_secret: seal_provider_secret",
    // The same, but without the proof once the request made a commit with it: the update of the node
    // that they follow, or the first of them (`Authorized::operate_in_turn`).
    "platform/members.rs follow_roles: member_create",
    "platform/members.rs follow_roles: member_make_controller",
    "platform/members.rs follow_roles: member_set_address",
    "platform/members.rs mark_removing: member_mark_removing",
];

/// The proof that a named operation of the controller program is given is the request's own: no
/// handler makes one, which could be empty, and each call passes on the one `operate` gives it.
#[test]
fn a_proof_for_an_operation_is_made_from_the_decision_only() {
    let mut found = Vec::new();
    let mut asked = 0;
    let mut in_turn = Vec::new();
    each_file(|file, code| {
        for (at, _) in code.match_indices("Proof::") {
            found.push(format!("{file} {}", function(code, at)));
        }
        for (at, _) in code.match_indices(".operate_in_turn(") {
            in_turn.push(format!("{file} {}", function(code, at)));
        }
        // By another name.
        let mut taken = code.split(';').filter(|s| s.contains("use torngat_seam"));
        assert!(!taken.any(|s| s.contains("Proof")), "{file}");
        for call in [
            "renewal_token",
            "set_level_hold",
            "member_renew",
            "member_end_wait",
            "member_create",
            "member_mark_removing",
            "member_set_address",
            "member_make_controller",
            "seal_provider_secret",
        ] {
            let call = &format!("seam.{call}(");
            for (at, _) in code.match_indices(call) {
                let before = code[..at].trim_end_matches("st.").trim_end();
                let given = code[at..].split(';').next().unwrap();
                assert!(before.ends_with("|proof|"), "{file}: {given}");
                assert!(given.ends_with(", proof)"), "{file}: {given}");
                asked += 1;
            }
        }
    });
    found.sort();
    assert_eq!(
        found,
        ["auth/proof.rs operate", "auth/proof.rs operate_in_turn"]
    );
    in_turn.sort();
    in_turn.dedup();
    let members =
        ["follow_roles", "make", "mark_removing"].map(|f| format!("platform/members.rs {f}"));
    assert_eq!(in_turn, members);
    assert_eq!(asked, 9);
}

/// What a request writes without the proof follows its first commit: in each function that goes on
/// without it, that is said right after a write with it was made, and nowhere else. The one that may
/// have made none is a delete of a project or an organization that goes on from the mark of an earlier
/// one, which was proved (`tenancy/delete.rs`).
#[test]
fn a_second_write_follows_its_first_commit() {
    let mut found = Vec::new();
    each_file(|file, code| {
        for (at, _) in code.match_indices(".finishing()") {
            let name = function(code, at);
            let body = &code[code[..at].rfind("fn ").unwrap()..at];
            // The latest write before it, with the request's own handle.
            let writes = [
                "by.put(",
                "by .put(",
                "authorized .put(",
                "self.operate(ask)",
                "VOLUMES.create_in(",
                "write_at(by, of, Some(at)",
                "end_some(&proved, &on.of, read",
            ];
            let first = writes.iter().filter_map(|w| body.rfind(w)).max();
            assert!(first.is_some(), "{file} {name}: nothing was written before");
            found.push(format!("{file} {name}"));
        }
    });
    found.sort();
    assert_eq!(
        found,
        [
            "allowed.rs end_most",
            "auth/proof.rs operate_in_turn",
            "platform/nodes.rs remove_node",
            "platform/nodes.rs update_node",
            "platform/volume_types.rs delete_type_then",
            "storage.rs create_or_find",
            "tenancy/delete.rs delete",
        ]
    );
}

/// `Node.Remove` takes no proof, for good (#556): it ends what a commit that had it began. Nothing
/// else asks for it, and that commit is made first: the node decommissioned, or, where only the
/// identity is left, the delete of the absent record. When it fails nothing goes on.
#[test]
fn nothing_removes_a_node_before_a_proved_commit() {
    let mut asked = Vec::new();
    each_file(|file, code| {
        for call in [".remove_node(", "finish_removal("] {
            for (at, _) in code.match_indices(call) {
                if code[..at].ends_with("fn ") {
                    continue;
                }
                let by = function(code, at);
                asked.push(format!("{file} {by}: {call}"));
                if by != "remove_node" {
                    continue;
                }
                let mut rest = &code[code[..at].rfind("fn ").unwrap()..at];
                for step in [
                    "let first = if let Some(c) = &cur {",
                    "by.put(",
                    "} else {",
                    "by.delete(key.clone(), Precondition::Absent)",
                    "first.map_err(",
                    "})?;",
                    "by.finishing()",
                ] {
                    let found = rest.split_once(step);
                    assert!(found.is_some(), "no {step:?} in its place");
                    rest = found.unwrap().1;
                }
            }
        }
    });
    asked.sort();
    assert_eq!(
        asked,
        [
            "platform/nodes.rs finish_removal: .remove_node(",
            "platform/nodes.rs remove_node: finish_removal(",
        ]
    );
}

/// Every way there is to change an object, named with who takes it: the constraints of the organization
/// are asked (`held`) of every create (`creates::make`) and of what [`crate::crud::Kind::update`] and
/// `put_held` write (#561), and each write that goes past them is here with what it writes. A new
/// line in the second list makes or changes something without them: say why. It does not see a write
/// of another crate that is handed `by` (today `torngat_seam::remove_instance` and
/// `removal::change`, neither raises a limit), nor a new caller of `create_on_node`. Nor a call by
/// its path (`Authorized::put(..)`, `Authorized::transact(..)`), one with its types written out
/// (`put::<T>(..)`), or a second call of the same name in a function that is listed.
#[test]
fn every_create_and_resize_is_checked() {
    const CHECKED: [&str; 15] = [
        // The fixed limits and the organization's own, for whatever `held` is asked.
        "constraints.rs held: judged",
        "creates.rs create_in: make",
        "creates.rs make: held",
        "crud.rs create_on_platform: make",
        "crud.rs put_held: held",
        "crud.rs update: put_held",
        "crud.rs update: update_object",
        "handlers.rs update_then: put_held",
        "handlers.rs update_then: update_object",
        "platform/provider_networks.rs update_provider_network: put_held",
        "platform/provider_networks.rs update_provider_network: update_object",
        // A start, held as the instance that runs.
        "power.rs change: held",
        // The records of an organization or a project, a provider and a node: no limit is on them.
        "identity_providers.rs update_in: update_object",
        "platform/nodes.rs update_node: update_object",
        "tenancy.rs update: update_object",
    ];
    const DIRECT: [&str; 89] = [
        // What the ways above write with.
        "auth/proof.rs transact: .transact",
        "auth/proof.rs write_one: .transact",
        "creates.rs create_in: transact_within",
        "crud.rs create_on_platform: .transact",
        "crud.rs put_held: .transact",
        "tenancy.rs put_within: transact_within",
        "tenancy.rs transact_within: .transact",
        "tenancy.rs write_at: .transact",
        // Of what is in a project: a mark or a removal by a delete, that an upload is whole, and when
        // the volume of a request id was made.
        "crud.rs delete_later: .put",
        "crud.rs delete_followed: .transact",
        "handlers.rs delete_then: .transact",
        "images.rs finish: .put",
        "storage.rs create_or_find: .put",
        // A start that is asked, on the condition that the limits are as `held` read them; and a stop.
        "power.rs change: .transact",
        // The limits themselves, the organizations, the projects, their providers, role bindings, custom
        // roles, deny rules and tags.
        "constraints.rs put_constraints: transact_within",
        "custom_constraints.rs change: transact_within",
        "custom_constraints.rs delete_custom_constraints: transact_within",
        "custom_roles.rs write: write_on",
        "deny_rules.rs create_in: write_on",
        "deny_rules.rs delete_in: write_on",
        "access_requests.rs ask_in: write_on",
        "access_requests.rs ask_for_support: write_on",
        "access_requests.rs end_in: write_on",
        "access_requests/approve.rs approve_in: write_on",
        "eligibilities.rs delete_in: write_on",
        "external.rs change: write_on",
        "identity_providers.rs create_in: write_in",
        "identity_providers.rs delete_in: write_in",
        "identity_providers.rs put: write_in",
        // The delete of a client's secret.
        "identity_providers.rs remove_web_client_secret: transact_within",
        "identity_providers.rs set_disabled: put",
        "identity_providers.rs turn: put",
        "identity_providers.rs update_in: put",
        "identity_providers.rs write_in: state::write",
        "identity_providers.rs write_in: transact_within",
        // The code for an organization's super admin, made by the operator.
        "platform/super_admin_codes.rs make: write_at",
        "platform/super_admin_codes.rs new_setup_code: make",
        "platform/super_admin_codes.rs recover_super_admin: make",
        "platform/organizations.rs create_organization_as: .transact",
        "role_bindings.rs write: write_on",
        "role_bindings.rs write_on: write_at",
        "tag_bindings.rs change: write_on",
        "tags.rs change: write_on",
        "tags.rs create_in: write_on",
        "tenancy.rs create_project_in: transact_within",
        "tenancy.rs update: put_within",
        // A folder, which is no resource: how many there are is bounded by their tree.
        "tenancy/folders.rs create_folder_in: transact_within",
        "tenancy/folders.rs end: write_at",
        // A folder or a project, to another place.
        "tenancy/moves.rs write: transact_within",
        "tenancy/delete.rs clear: write_at",
        "tenancy/delete.rs clear_request: write_at",
        "tenancy/delete.rs delete: write_at",
        "tenancy/delete.rs end: write_at",
        "tenancy/delete.rs put_back: write_at",
        // A person's session, what it takes the place of, and how many there are: no limit is on them.
        "auth/exchange.rs commit: .transact",
        "auth/exchange.rs replace: .transact",
        "auth/browser.rs replace: .transact",
        // The super admin's one session, which is no resource either, and its own record.
        "auth/passkey.rs commit: .transact",
        // It takes a passkey away from that account.
        "super_admin.rs remove_super_admin_passkey: transact_within",
        // An organization's service accounts and their keys: their numbers are bounded where they are
        // made, and none of the organization's limits is on them.
        "service_accounts.rs write: write_in",
        "service_accounts.rs write_in: write_at",
        // Its local users, whose number is bounded where they are made too.
        "users.rs act_in: write_at",
        "users.rs create_in: write_at",
        "users.rs delete_in: write_at",
        // And its groups of them, bounded in the same way.
        "groups.rs act_in: write_at",
        // What other organizations they may act in, bounded in the same way.
        "allowed.rs change: write_on",
        "allowed.rs end_some: write_on",
        // The platform's own organization, which no request makes: an organization is under no limit.
        "tenancy/platform.rs ensure_platform_organization: .transact",
        // The operator's suspensions: a record of its own, which makes nothing in a project.
        "platform/suspensions.rs change: write_at",
        "platform/suspensions.rs create: write_at",
        "platform/suspensions.rs resume: write_at",
        // The limits of the quotas, which the operator sets, and those of a project, which its
        // organization does: records of their own, as the suspensions.
        "platform/quotas.rs made: .transact",
        // The platform's own.
        "crud.rs create_on_node_from: .transact",
        "platform/join_tokens.rs create_bound: .transact",
        "platform/join_tokens.rs create_join_token: .put",
        "platform/members.rs write_spec: .put",
        "platform/nodes.rs remove_node: .put",
        "platform/nodes.rs role_write: .transact",
        "platform/nodes.rs undecommission: .put",
        "platform/nodes.rs update_node: .put",
        "platform/provider_networks.rs delete_provider_network_read: .transact",
        "platform/registrations.rs create_node_registration: .transact",
        "platform/settings.rs put_boot: .put",
        "platform/settings.rs put_images: .put",
        "platform/settings.rs put_new_nodes: .put",
        "platform/settings.rs put_node_streams: .put",
        "platform/settings.rs put_node_writes: .put",
        "platform/settings.rs put_tpm: .put",
        "platform/state.rs write: .transact",
    ];
    const OTHER: [&str; 9] = [
        // A volume type's delete: its mark, and that taken back.
        "platform/volume_types.rs delete_type_then: .put",
        // A `make` of its own, which makes a backup.
        "platform/backup.rs new: make",
        // Of its own too: it asks the controller program for a node's member record, on which no limit is.
        "platform/members.rs follow_roles: make",
        // Of its own too, a session's: written by the `commit` above.
        "auth/exchange.rs create_session: make",
        "auth/exchange.rs add_one: make",
        "auth/exchange/code.rs made: make",
        // Of its own too, an offer to a browser: it is in that session.
        "auth/browser.rs offered: make",
        // A session too, at another organization (#559), by the same `commit`.
        "auth/switch.rs create_impersonation: make",
        "auth/switch.rs create_switch: make",
    ];
    let known = [&CHECKED[..], &DIRECT, &OTHER];
    let calls = [
        "update_object(",
        "put_held(",
        "make(",
        "held(",
        "judged(",
        ".put(",
        ".transact(",
        "put_within(",
        "transact_within(",
        "write_at(",
        "write_on(",
        // Of the identity providers, an organization's and the platform's.
        "put(&within",
        "put(within",
        "write_in(",
        "state::write(",
    ];
    let mut found = BTreeSet::new();
    each_file(|file, code| {
        // A line that breaks before the dot is one call.
        let code = code.replace(" .", ".");
        for call in calls {
            for (at, _) in code.match_indices(call) {
                let before = &code[..at];
                let name = |c: char| c.is_alphanumeric() || c == '_';
                let part = call.starts_with(name) && before.ends_with(name);
                if !part && !before.ends_with("fn ") {
                    let call = call.split('(').next().unwrap();
                    found.insert(format!("{file} {}: {call}", function(&code, at)));
                }
            }
        }
    });
    assert_eq!(
        found,
        known.concat().into_iter().map(str::to_owned).collect()
    );
}

#[cfg(feature = "test-util")]
mod stored {
    use super::*;

    /// How many conditions the proof is, each key once: the organization's and the project's state
    /// keys and what the caller was checked against, and for a person those of the folders above the
    /// project. With four of them it is seven, which `the_largest_create_leaves_room_for_a_quota`
    /// counts with, and what a guest adds beside it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_proof_takes_at_most_seven_conditions() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let project = torngat_api::Name::new("web").unwrap();
        let web = Scope::Project {
            org: org.clone(),
            project,
        };
        let acme = Scope::Organization { org };
        let keys = async |on: &Scope| {
            let by = let_in(&st, on).await.unwrap();
            // A second question about what was read already takes no more.
            by.also(Permission::TenancyProjectsUpdate, on)
                .await
                .unwrap();
            let conditions = by.proof.conditions();
            let keys: Vec<String> = conditions.iter().map(|c| c.key().to_string()).collect();
            assert!(by.finishing().proof.conditions().is_empty());
            keys
        };
        let state = [
            "tenancy/state/organizations/acme",
            "tenancy/state/orgs/acme/projects/web",
        ];
        let list = "platform/settings/adminkeys";
        assert_eq!(keys(&web).await, [state[0], state[1], list]);
        assert_eq!(keys(&acme).await, [state[0], list]);
        assert_eq!(keys(&Scope::Platform).await, [list]);
        // Let in on the organization and then asked on the project (`crate::quotas`): no more than what
        // was let in on the project.
        let by = let_in(&st, &acme).await.unwrap();
        by.also(Permission::TenancyProjectQuotasUpdate, &web)
            .await
            .unwrap();
        let conditions = by.proof.conditions();
        let mut both: Vec<_> = conditions.iter().map(|c| c.key().as_str()).collect();
        both.sort_unstable();
        assert_eq!(both, [list, state[0], state[1]]);

        // For a person the folders above are in it too: here the most there can be.
        use torngat_api::Name;
        use torngat_api::tenancy::{State, StateKey};
        let four = ["eng", "core", "team", "apps"].map(|n| Name::new(n).unwrap());
        let put = async |key: Key, value: Vec<u8>| {
            let put = store.put(key, value, Precondition::None);
            put.await.unwrap()
        };
        let mut tree = torngat_iam::FolderTree::default();
        let mut parent = None;
        for (n, folder) in (1..).zip(&four) {
            let uid = uuid::Uuid::from_u128(n);
            tree.add(folder.clone(), uid, parent.replace(folder.clone()))
                .unwrap();
            let of = Node::Folder {
                org: Name::new("acme").unwrap(),
                folder: folder.clone(),
            };
            let state = State::Active;
            let state = StateKey { uid, state }.encode().unwrap();
            put(crate::tenancy::state_key(&of).unwrap(), state).await;
        }
        let at_tree = Key::new("tenancy", ["orgs", "acme", "tree"]).unwrap();
        put(at_tree, tree.encode().unwrap().unwrap()).await;
        let record = crate::tenancy::record_key(Node::from(&web)).unwrap();
        let project = store.get(&record).await.unwrap().unwrap().value;
        let mut project: serde_json::Value = serde_json::from_slice(&project).unwrap();
        project["spec"]["parent"] = serde_json::json!("apps");
        put(record, project.to_string().into_bytes()).await;

        let by = let_in(&st, &web).await.unwrap();
        let mut principal = crate::testing::person(1, "vera");
        if let Principal::User(vera) = &mut principal {
            vera.owner = torngat_iam::PersonOwner::Organization {
                name: Name::new("acme").unwrap(),
                uid: by.nodes[0].state.unwrap().uid,
            };
        }
        let who = Who::from(&principal);
        let read = st.loads.read(&st.seam, &who, &web, None, false, None);
        by.proof.now().decided.nodes = read.await.unwrap().nodes;
        let conditions = by.proof.conditions();
        let keys: Vec<_> = conditions.iter().map(|c| c.key().to_string()).collect();
        let folders = four.map(|n| format!("tenancy/state/orgs/acme/folders/{n}"));
        let [eng, core, team, apps] = folders.each_ref().map(String::as_str);
        assert_eq!(keys, [state[0], eng, core, team, apps, state[1], list]);

        // The same person, let in on the organization and then asked on the project: the same seven.
        let by = let_in(&st, &acme).await.unwrap();
        by.also(Permission::TenancyProjectQuotasUpdate, &web)
            .await
            .unwrap();
        let on_the_organization = st.loads.read(&st.seam, &who, &acme, None, false, None);
        let on_the_project = st.loads.read(&st.seam, &who, &web, None, false, None);
        let on_the_project = on_the_project.await.unwrap().nodes;
        by.proof.now().decided.nodes = on_the_organization.await.unwrap().nodes;
        by.proof.now().also[0].decided.as_mut().unwrap().nodes = on_the_project;
        let conditions = by.proof.conditions();
        let mut both: Vec<_> = conditions.iter().map(|c| c.key().as_str()).collect();
        both.sort_unstable();
        let mut seven = [state[0], eng, core, team, apps, state[1], list];
        seven.sort_unstable();
        assert_eq!(both, seven);
        store.shutdown().await.unwrap();
    }

    /// A second question about something else is part of the proof: what it read, changed before the
    /// write, decides it again too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_was_also_asked_is_part_of_the_proof() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let acme = Scope::Organization { org };
        let by = let_in(&st, &Scope::Platform).await.unwrap();
        by.also(Permission::TenancyOrganizationsGet, &acme)
            .await
            .unwrap();
        let state = crate::tenancy::state_key(&acme).unwrap();
        let value = store.get(&state).await.unwrap().unwrap().value;
        let move_it = store.put(state, value, Precondition::None);
        let moved = move_it.await.unwrap();
        let key = Key::new("platform", ["settings", "images"]).unwrap();
        by.put(key, b"{}".to_vec(), Precondition::None)
            .await
            .unwrap();
        let read = {
            let now = by.proof.now();
            let too = now.also[0].decided.as_ref().unwrap();
            (now.times, too.nodes[0].stamp.revision)
        };
        assert_eq!(read, (2, Some(moved)));
        store.shutdown().await.unwrap();
    }

    /// What a request gives in a place stays asked when the permission alone is asked there too: each is
    /// decided again before the write. Asked first, the permission alone is in it and goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_is_given_is_not_taken_for_the_permission_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let project = torngat_api::Name::new("web").unwrap();
        let acme = Scope::Organization { org: org.clone() };
        let web = Scope::Project { org, project };
        let by = let_in(&st, &acme).await.unwrap();
        let give = Permission::IamRoleBindingsCreate;
        let gives = || {
            Gives::Role(
                torngat_api::iam::RoleName::new("editor").unwrap(),
                None,
                torngat_iam::Reach::Others,
            )
        };
        let asked = || {
            let now = by.proof.now();
            let also = now
                .also
                .iter()
                .map(|a| (a.gives.clone(), a.decided.clone()));
            also.map(|(gives, decided)| (gives, decided.unwrap().nodes))
                .collect::<Vec<_>>()
        };
        by.also(give, &web).await.unwrap();
        by.giving_in(give, &web, gives()).await.unwrap();
        by.also(give, &web).await.unwrap();
        by.also(give, &web).await.unwrap();
        let before = asked();
        let what: Vec<_> = before.iter().map(|(gives, _)| gives.clone()).collect();
        assert_eq!(what, [Some(gives()), None]);

        let state = crate::tenancy::state_key(&web).unwrap();
        let value = store.get(&state).await.unwrap().unwrap().value;
        let moves = store.put(state, value, Precondition::None);
        moves.await.unwrap();
        let key = Key::new("platform", ["settings", "images"]).unwrap();
        by.put(key, b"{}".to_vec(), Precondition::None)
            .await
            .unwrap();
        for ((gave, was), (gives, now)) in before.iter().zip(asked()) {
            assert_eq!(*gave, gives);
            let stamp = |nodes: &[NodeRead]| nodes.last().unwrap().stamp.revision;
            assert!(stamp(&now) > stamp(was));
        }
        store.shutdown().await.unwrap();
    }

    /// The same for a write that asks one more permission: what is given there stays asked, and the
    /// permission alone is asked once, however often.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn asking_for_a_permission_leaves_what_is_given_there_asked() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let project = torngat_api::Name::new("web").unwrap();
        let acme = Scope::Organization { org: org.clone() };
        let web = Scope::Project { org, project };
        let by = let_in(&st, &acme).await.unwrap();
        let give = Permission::IamRoleBindingsCreate;
        let editor = torngat_api::iam::RoleName::new("editor").unwrap();
        let gives = || Gives::Role(editor.clone(), None, torngat_iam::Reach::Others);
        by.giving_in(give, &web, gives()).await.unwrap();
        for _ in 0..2 {
            let asking = by.asking(give, &web).await.unwrap();
            let now = asking.proof.now();
            assert!(now.also.iter().all(|a| a.decided.is_some()));
            let what: Vec<_> = now.also.iter().map(|a| a.gives.clone()).collect();
            assert_eq!(what, [Some(gives()), None]);
        }
        store.shutdown().await.unwrap();
    }

    /// A request that asks whether its caller has more is not refused because they have not: what the
    /// platform's support is told of that is another refusal than anybody else's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_support_has_not_refuses_no_request_that_only_asks() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let acme = Scope::Organization { org };
        let by = let_in(&st, &acme).await.unwrap();
        let get = Permission::TenancyOrganizationsGet;
        assert!(by.may_read().await.unwrap());
        assert!(by.lacks(get, &acme).await.unwrap().is_none());

        let by = let_in(&st, &acme).await.unwrap();
        by.proof.now().decided.caller.principal = Principal::Support {
            name: torngat_api::Name::new("test").unwrap(),
            fingerprint: crate::testing::admin_key().1,
        };
        assert!(!by.may_read().await.unwrap());
        let lacks = by.lacks(get, &acme).await.unwrap();
        assert!(
            matches!(lacks, Some(ApiError::AdminKeyRefused)),
            "{lacks:?}"
        );
        store.shutdown().await.unwrap();
    }

    /// A condition of the handler's own on a key of the proof (a delete of a project has one on its
    /// state key) is written once. When it is older than what was decided on it fails; when it is
    /// newer the request is decided again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_condition_on_a_key_of_the_proof_is_told_apart_from_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let org = torngat_api::Name::new("acme").unwrap();
        let acme = Scope::Organization { org };
        let state = crate::tenancy::state_key(&acme).unwrap();
        let read = store.get(&state).await.unwrap().unwrap();
        let again = async |by: &Authorized, revision: u64| {
            let at = Precondition::Revision(revision);
            by.put(state.clone(), read.value.clone(), at).await
        };
        let failed_at = |r: Result<u64, StoreError>| match r {
            Err(StoreError::PreconditionFailed { current }) => current,
            r => unreachable!("{r:?}"),
        };
        let by = let_in(&st, &acme).await.unwrap();
        let first = again(&by, read.revision).await.unwrap();
        assert_eq!(by.proof.now().times, 1);
        // Both are out of date now, then only the decision is.
        assert_eq!(failed_at(again(&by, read.revision).await), Some(first));
        let by = let_in(&st, &acme).await.unwrap();
        let value = read.value.clone();
        let moved = store.put(state.clone(), value, Precondition::None);
        let moved = moved.await.unwrap();
        let last = again(&by, moved).await.unwrap();
        assert_eq!(by.proof.now().times, 2);
        assert_eq!(failed_at(again(&by, moved).await), Some(last));
        store.shutdown().await.unwrap();
    }

    /// An operation is asked once when its outcome is not known or its own condition failed, and that
    /// is the answer: only a proof that moved asks again. It is not asked at all without a proof.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_is_asked_again_only_when_its_proof_moved() {
        use torngat_seam::OpError;
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = let_in(&st, &Scope::Platform).await.unwrap();
        let ask = async |by: &Authorized, answers: Vec<Result<(), OpError>>| {
            let count = answers.len();
            let left = std::sync::Mutex::new(answers.into_iter());
            let next = |_| std::future::ready(left.lock().unwrap().next().unwrap());
            let done = by
                .operate(next)
                .await
                .and_then(|r| r.map_err(ApiError::from));
            (done, count - left.into_inner().unwrap().len())
        };
        let lost = Err(OpError::Store(StoreError::Unavailable));
        let (done, times) = ask(&by, vec![lost, Ok(())]).await;
        assert!(matches!(done, Err(ApiError::Unavailable)), "{done:?}");
        assert_eq!(times, 1);
        let conflict = Err(OpError::Conflict("changed".into()));
        let (done, times) = ask(&by, vec![conflict, Ok(())]).await;
        assert!(matches!(done, Err(ApiError::Aborted(m)) if m == "changed"));
        assert_eq!(times, 1);
        let (done, times) = ask(&by, vec![Err(OpError::ProofMoved), Ok(())]).await;
        assert!(done.is_ok(), "{done:?}");
        assert_eq!(times, 2);
        let (done, times) = ask(&by.finishing(), vec![Ok(())]).await;
        assert!(matches!(done, Err(ApiError::Internal(_))), "{done:?}");
        assert_eq!(times, 0);
        store.shutdown().await.unwrap();
    }

    /// Of the operations that a request asks one after another the first that is done has the proof,
    /// and those after it none; one that was not done, or whose outcome is not known, leaves the proof
    /// to the next. A handle that goes on after a commit gives none from the start.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_operation_done_takes_the_proof_and_those_after_it_none() {
        use torngat_seam::OpError;
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let mut by = let_in(&st, &Scope::Platform).await.unwrap();
        let mut after = by.finishing();
        let asked = std::sync::Mutex::new(Vec::new());
        let answering = |answer: fn() -> Result<(), OpError>| {
            let asked = &asked;
            move |proof: torngat_seam::Proof| {
                asked.lock().unwrap().push(proof.conditions().len());
                std::future::ready(answer())
            }
        };
        let lost = || Err(OpError::Store(StoreError::Unavailable));
        let conflict = || Err(OpError::Conflict("changed".into()));
        for answer in [lost, conflict, || Ok(()), conflict, || Ok(())] {
            let done = by.operate_in_turn(answering(answer)).await.unwrap();
            assert_eq!(done.is_ok(), answer().is_ok());
        }
        let done = after.operate_in_turn(answering(|| Ok(()))).await;
        assert!(done.unwrap().is_ok());
        assert_eq!(asked.into_inner().unwrap(), [1, 1, 1, 0, 0, 0]);
        store.shutdown().await.unwrap();
    }

    /// A failure of the handler's own condition is the handler's, as the store gives it, once the
    /// proof holds; a plain put and delete answer as the store's own do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failure_of_the_handler_s_own_condition_is_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let by = let_in(&st, &Scope::Platform).await.unwrap();
        let key = Key::new("platform", ["settings", "images"]).unwrap();
        let put = |p| by.put(key.clone(), b"{}".to_vec(), p);
        let made = put(Precondition::Absent).await.unwrap();
        let current = |r: Result<u64, StoreError>| match r {
            Err(StoreError::PreconditionFailed { current }) => current,
            r => unreachable!("{r:?}"),
        };
        assert_eq!(current(put(Precondition::Absent).await), Some(made));
        let at = |revision| Precondition::Revision(revision);
        assert_eq!(
            current(by.delete(key.clone(), at(made + 1)).await),
            Some(made)
        );
        by.delete(key.clone(), at(made)).await.unwrap();
        assert_eq!(current(by.delete(key.clone(), at(made)).await), None);
        assert_eq!(by.proof.now().times, 1, "not decided again");
        store.shutdown().await.unwrap();
    }

    /// An operation of the controller program is asked for a person as a write of theirs is made: once
    /// the time of their token is over it is checked again before, and when that refuses them nothing
    /// is asked. After an operation was asked the same refusal says no more that nothing was done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_is_not_asked_for_a_person_whose_token_ended() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let long = crate::handlers::now() + time::Duration::HOUR;
        // Until when their token is, whether it is accepted when checked again, how often the
        // operation is asked of two, and whether the second says that nothing was done.
        for (until, accepted, asks) in [
            (time::OffsetDateTime::UNIX_EPOCH, false, 0),
            (time::OffsetDateTime::UNIX_EPOCH, true, 2),
            (long, false, 2),
        ] {
            let Principal::User(mut ann) = crate::testing::operator(7, "ann") else {
                unreachable!()
            };
            ann.until = until;
            let mut by = Authorized::of(&st, Principal::User(ann));
            let same = Arc::clone(&by.proof.now);
            by.proof.again = Again::answering(move || match accepted {
                true => Ok(same.lock().unwrap().decided.caller.clone()),
                false => Err(ApiError::Unauthenticated),
            });
            let asked = std::sync::atomic::AtomicUsize::new(0);
            let ask = |_| {
                asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::ready(Ok::<_, torngat_seam::OpError>(()))
            };
            for _ in 0..2 {
                let done = by.operate(ask).await.map(Result::unwrap);
                let told = done.map_err(|e| e.says_nothing_was_done());
                assert_eq!(told, if asks == 0 { Err(true) } else { Ok(()) });
            }
            assert_eq!(asked.into_inner(), asks, "{until}, {accepted}");
            assert_eq!(by.refused(), asks == 0);
            by.proof.again = Again::answering(|| Err(ApiError::Unauthenticated));
            let told = by.decide_again().await.unwrap_err();
            assert_eq!(told.says_nothing_was_done(), asks == 0);
        }
        store.shutdown().await.unwrap();
    }

    /// A decision that rests on what a formula said is made again before a write and before an operation
    /// once that is too old, and so is one that was asked besides: with a new proof, for none of the
    /// request's tries, and a refusal then is final. What ends what a first commit began is not held to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_decision_on_an_old_answer_is_made_again_before_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let acme = Scope::Organization {
            org: torngat_api::Name::new("acme").unwrap(),
        };
        let key = Key::new("platform", ["settings", "images"]).unwrap();
        let old = tokio::time::Instant::now().checked_sub(ANSWERS_HOLD);
        assert!(old.is_some());
        let new = Some(tokio::time::Instant::now() + Duration::from_secs(60));
        let times_and_refused = |by: &Authorized| {
            let now = by.proof.now();
            (now.times, now.refused)
        };
        for (is_also, asked_at, again) in [
            (false, old, true),
            (true, old, true),
            (false, new, false),
            (true, new, false),
            (false, None, false),
        ] {
            let let_in = async |accepted: bool| {
                let mut by = let_in(&st, &Scope::Platform).await.unwrap();
                let list = Permission::TenancyOrganizationsGet;
                by.also(list, &acme).await.unwrap();
                {
                    let mut now = by.proof.now();
                    match is_also {
                        true => now.also[0].decided.as_mut().unwrap().asked_at = asked_at,
                        false => now.decided.asked_at = asked_at,
                    }
                }
                if !accepted {
                    by.proof.again = Again::answering(|| Err(ApiError::ConditionUnanswered));
                }
                by
            };
            let put = async |by: &Authorized| {
                let put = by.put(key.clone(), b"{}".to_vec(), Precondition::None);
                put.await.map_err(ApiError::from)
            };
            let told = format!("{is_also} {asked_at:?}");
            let by = let_in(true).await;
            put(&by).await.unwrap();
            assert!(!by.proof.now().is_stale(), "{told}");
            assert_eq!(times_and_refused(&by), (1, false), "{told}");

            let by = let_in(false).await;
            let done = put(&by).await;
            assert_eq!(done.is_err(), again, "{told}: {done:?}");
            assert_eq!(times_and_refused(&by), (1, again), "{told}");
            if let Err(e) = done {
                assert!(matches!(e, ApiError::ConditionUnanswered), "{e:?}");
            }
            let by = let_in(false).await;
            let ask = |_| std::future::ready(Ok::<_, torngat_seam::OpError>(()));
            assert_eq!(by.operate(ask).await.is_err(), again, "{told}");
            put(&let_in(false).await.finishing()).await.unwrap();
        }
        store.shutdown().await.unwrap();
    }

    /// A client that is answered `401` signs in again and repeats the request, and one answered `503`
    /// with `Retry-After` repeats it: so a refusal by a new check says so only while nothing was
    /// written for the request. After a write, it is the `503` whose outcome is not known.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_done_is_said_only_when_it_is_so() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state(&store, dir.path());
        let acme = Scope::Organization {
            org: torngat_api::Name::new("acme").unwrap(),
        };
        let state = crate::tenancy::state_key(&acme).unwrap();
        let moves = async || {
            let now = store.get(&state).await.unwrap().unwrap();
            let put = store.put(state.clone(), now.value, Precondition::None);
            put.await.unwrap();
        };
        let refusals: [fn() -> ApiError; 8] = [
            || ApiError::Unauthenticated,
            || ApiError::TokenRefused(torngat_oidc::Refusal::SignedOut),
            || ApiError::KeyUnchecked,
            || ApiError::SignInUnchecked,
            || ApiError::SignInUnreadable,
            || ApiError::PermissionUnchecked,
            || ApiError::PermissionUnread,
            || ApiError::DenyRulesUnreadable,
        ];
        let key = Key::new("platform", ["settings", "images"]).unwrap();
        let stored = async || store.get(&key).await.unwrap();
        for refusal in refusals {
            let let_in = async || {
                let mut by = let_in(&st, &acme).await.unwrap();
                by.proof.again = Again(Arc::new(move || {
                    Box::pin(std::future::ready(Err(refusal())))
                }));
                by
            };
            let put = async |by: &Authorized| {
                let done = by.put(key.clone(), b"{}".to_vec(), Precondition::None);
                answered(done.await).map(Result::unwrap)
            };
            let was = stored().await;
            let by = let_in().await;
            moves().await;
            let told = put(&by).await.unwrap_err();
            assert_eq!(told.to_string(), refusal().to_string());
            assert!(told.says_nothing_was_done());
            assert_eq!(stored().await, was);

            let by = let_in().await;
            put(&by).await.unwrap();
            let once = stored().await;
            moves().await;
            let told = put(&by).await.unwrap_err();
            assert!(matches!(told, ApiError::Unavailable), "{told:?}");
            assert!(!told.says_nothing_was_done());
            assert_eq!(stored().await, once);
        }
        // Nor by one more permission asked for the request, when the store moved since its decision.
        for wrote in [false, true] {
            let by = let_in(&st, &acme).await.unwrap();
            if wrote {
                let put = by.put(key.clone(), b"{}".to_vec(), Precondition::None);
                put.await.unwrap();
            }
            moves().await;
            let asked = by.also(Permission::TenancyOrganizationsGet, &acme).await;
            assert_eq!(asked.unwrap_err().says_nothing_was_done(), !wrote);
        }
        store.shutdown().await.unwrap();
    }

    /// Nor after a create whose uid the controller program does not know: it is made again with a new one,
    /// and a refusal then is told as it is, as nothing was written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_create_whose_uid_is_not_known_wrote_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_project(&store, "acme", "web").await;
        let st = crate::testing::state_of(Side::Tenant, &store, dir.path());
        let name = |n: &str| torngat_api::Name::new(n).unwrap();
        let web = Scope::Project {
            org: name("acme"),
            project: name("web"),
        };
        let state = crate::tenancy::state_key(&web).unwrap();
        for refusal in [
            || ApiError::Unauthenticated,
            || ApiError::PermissionUnchecked,
        ] {
            let mut by = let_in(&st, &web).await.unwrap();
            by.proof.again = Again(Arc::new(move || {
                Box::pin(std::future::ready(Err(refusal())))
            }));
            let create = async |uid: uuid::Uuid| {
                let network = serde_json::json!({
                    "metadata": {"name": "lan", "scope": web, "uid": uid, "generation": 1},
                    "spec": {"private": {"cidr": "10.0.0.0/24"}},
                });
                let key = torngat_seam::record::network_key(&web, &name("lan")).unwrap();
                let value = network.to_string().into_bytes();
                by.put(key, value, Precondition::Absent).await
            };
            let unknown = create(uuid::Uuid::now_v7()).await;
            assert!(
                matches!(unknown, Err(StoreError::UidNotIssued)),
                "{unknown:?}"
            );
            let now = store.get(&state).await.unwrap().unwrap();
            let moved = store.put(state.clone(), now.value, Precondition::None);
            moved.await.unwrap();
            let new = st.seam.fresh_uid().await.unwrap().uid();
            let told = answered(create(new).await).map(Result::unwrap).unwrap_err();
            assert_eq!(told.to_string(), refusal().to_string());
            assert!(told.says_nothing_was_done());
        }
        store.shutdown().await.unwrap();
    }
}
