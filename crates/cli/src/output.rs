//! Tables, and text that is safe to show on a terminal.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_api::condition::Condition;
use torngat_api::deny::DenyPrincipal;
use torngat_api::iam::{Identity, Node, Principal};
use torngat_api::troubleshoot::{
    DenyRuleEffect, NotChecked, RoleBindingEffect, TroubleshootAccess, TroubleshootPolicyRequest,
    TroubleshootPolicyResult, TroubleshotRoleBinding, UndecidedReason,
};
use torngat_api::view::ActorView;

/// A file as a message names it. One the user gave is named by the option it was given to, never
/// by its path: what was given there could be key text pasted by mistake, which is never printed.
/// A default one (under HOME, or the node's own copy) is named by its path.
#[derive(Clone)]
pub struct FileArg {
    path: PathBuf,
    /// The option, and its environment variable if any; `None` for a default.
    given_to: Option<&'static str>,
}

impl FileArg {
    /// A path the user gave to `option` (on the command line or in its environment variable).
    pub fn given(path: PathBuf, option: &'static str) -> Self {
        Self {
            path,
            given_to: Some(option),
        }
    }

    /// A path the client chose: shown as it is.
    pub fn default(path: PathBuf) -> Self {
        Self {
            path,
            given_to: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The same naming for another file beside it (a temporary copy).
    pub fn with_path(&self, path: PathBuf) -> Self {
        Self {
            path,
            given_to: self.given_to,
        }
    }
}

/// Without the path, whichever it is (#257).
impl std::fmt::Debug for FileArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileArg")
            .field("given_to", &self.given_to)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for FileArg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.given_to {
            Some(option) => write!(f, "the file given to {option}"),
            None => write!(f, "{}", self.path.display()),
        }
    }
}

/// Said by `torngat api` for an answer that is not text; it shows none of it.
pub const NOT_TEXT: &str = "the answer is not text: not shown, and nothing was written. `torngat \
     backup save <file>` saves a backup; `torngat instance console <name>` shows console output";

/// Whether an answer of this `Content-Type` is text; one without it is judged by its bytes.
pub fn is_text_type(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|t| {
        let t = t.split(';').next().unwrap_or(t).trim().to_ascii_lowercase();
        t.starts_with("text/") || t == "application/json" || t.ends_with("+json")
    })
}

/// Whether `bytes` are text: UTF-8 without a NUL.
pub fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

/// Text that is safe to show on a terminal: ASCII control characters become `^X` (`\n` and `\t`
/// stay, `\r` is dropped), and other hidden characters (C1 controls, bidi overrides, zero-width,
/// line separators, tags) become `\u{XXXX}`. What a guest or a server wrote must not be able to drive
/// the terminal or pass for something else.
pub fn sanitize(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes).chars() {
        match c {
            '\n' | '\t' => out.push(c),
            '\r' => {}
            '\u{7f}' => out.push_str("^?"),
            c if c < ' ' => {
                out.push('^');
                out.push(char::from(c as u8 ^ 0x40));
            }
            c if torngat_api::is_hidden(c) => out.push_str(&format!("\\u{{{:04X}}}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// [`sanitize`]d text in one line.
pub fn one_line(text: &str) -> String {
    sanitize(text.as_bytes()).replace(['\n', '\t'], " ")
}

/// Pretty JSON, with hidden characters written as JSON escapes (serde leaves bidi overrides and
/// the like as they are, and a terminal would act on them).
pub fn pretty_json(v: &Value) -> String {
    let text = serde_json::to_string_pretty(v).unwrap_or_default();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if torngat_api::is_hidden(c) && c != '\n' {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Aligned columns, two spaces apart; the last column is not padded.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| one_line(c)).collect())
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (w, c) in widths.iter_mut().zip(r) {
            *w = (*w).max(c.chars().count());
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let cells: Vec<&str> = cells.collect();
        let last = cells.len().saturating_sub(1);
        let mut s = String::new();
        for (i, (c, w)) in cells.iter().zip(&widths).enumerate() {
            s.push_str(c);
            if i != last {
                s.push_str(&" ".repeat(w - c.chars().count() + 2));
            }
        }
        s.push('\n');
        s
    };
    let mut out = line(&mut headers.iter().copied());
    for r in &rows {
        out.push_str(&line(&mut r.iter().map(String::as_str)));
    }
    out
}

/// A field of an object as text (`-` when it is missing).
pub fn field(v: &Value, pointer: &str) -> String {
    match v.pointer(pointer) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "-".into(),
        Some(other) => other.to_string(),
    }
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

pub struct Columns {
    pub headers: &'static [&'static str],
    pub row: fn(&Value) -> Vec<String>,
}

pub const NODES: Columns = Columns {
    headers: &[
        "NAME",
        "PHASE",
        "REACHABLE",
        "ROLES",
        "AGENT VERSION",
        "OS",
        "TARGET",
        "PLATFORM",
        "HOST UPDATE",
        "PLACEMENT",
        "CERTIFICATE EXPIRES",
    ],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/status/phase"),
            // #167 PR 7: `online`, `offline`, `-` before the node's first registration.
            field(v, "/status/reachability/state"),
            roles(v),
            field(v, "/status/agent_version"),
            field(v, "/status/host/os_version"),
            field(v, "/spec/host_version"),
            field(v, "/status/host/platform_version"),
            host_update(v),
            placement(v),
            certificate(v),
        ]
    },
};

/// A node's own placement as an administrator set it (#167): `eligible` when absent.
fn placement(v: &Value) -> String {
    match v.pointer("/spec/placement") {
        None => "eligible".into(),
        Some(_) => field(v, "/spec/placement"),
    }
}

/// One line per role of a node's `status.roles` (#167 PR 6): its placement for `compute`, as it
/// decides, and its health, for example `compute: ineligible (starting); starting: the node has
/// not taken the role yet` or `compute: eligible; ready, 12 instance(s)`. A role with neither
/// (`storage`, `gateway`) is left out. Cleaned for the terminal: the reason may be a node's token.
pub fn role_lines(v: &Value) -> Vec<String> {
    v.pointer("/status/roles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let placement = r.get("placement").map(|p| {
                let effective = field(p, "/effective");
                match p.get("from").and_then(Value::as_str) {
                    Some("node") => format!("{effective} (set on the node)"),
                    Some("role") => format!("{effective} (set on the role)"),
                    // `health`, or a later release's word: its reason, when there is one.
                    Some(_) => match p.get("reason").and_then(Value::as_str) {
                        Some(reason) => format!("{effective} ({reason})"),
                        None => effective,
                    },
                    None => effective,
                }
            });
            let health = r.get("health").map(|h| field(h, "/message"));
            let said: Vec<String> = placement.into_iter().chain(health).collect();
            (!said.is_empty())
                .then(|| sanitize(format!("{}: {}", field(r, "/role"), said.join("; ")).as_bytes()))
        })
        .collect()
}

/// Members of the store, with their health as the leader sees it.
pub const MEMBERS: Columns = Columns {
    headers: &[
        "ID",
        "NODE",
        "KIND",
        "STATE",
        "PEER ADDRESS",
        "RAFT",
        "BEHIND",
        "LAST CONTACT",
    ],
    row: |v| {
        let contact = v
            .pointer("/last_contact_ms")
            .and_then(Value::as_u64)
            .map_or("-".to_string(), |ms| format!("{:.1}s", ms as f64 / 1000.0));
        vec![
            field(v, "/id"),
            field(v, "/node"),
            field(v, "/kind"),
            field(v, "/state"),
            field(v, "/address"),
            field(v, "/raft_role").replace('_', " "),
            field(v, "/behind"),
            contact,
        ]
    },
};

/// How long after the keys were given (`keys_sent`) `member list` waits for the node's report
/// before it advises to take the role away. A normal promotion measured in the lab was a voter up
/// to about 140 s after the role was given (#629); the keys are sent within that time, so 3 minutes
/// after them is clearly longer than a whole one.
const KEYS_REPORT_LIMIT: time::Duration = time::Duration::minutes(3);

/// Whether the keys `keys_sent` says were given [`KEYS_REPORT_LIMIT`] or longer before `now`. A
/// time that cannot be read is not: the advice stops a promotion that works.
fn keys_report_overdue(keys_sent: &Value, now: OffsetDateTime) -> bool {
    keys_sent
        .as_str()
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .is_some_and(|sent| now - sent >= KEYS_REPORT_LIMIT)
}

/// What goes with the member list: how many voters there are and how many may be down (with a
/// warning at exactly 2, which tolerate none), what each
/// controller member that does not vote waits for, why the Raft columns are empty (not the
/// leader), and records that cannot be read.
pub fn member_notes(v: &Value, now: OffsetDateTime) -> Vec<String> {
    let mut notes = Vec::new();
    let voters = v
        .pointer("/members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.pointer("/state").and_then(Value::as_str) == Some("voter"))
        .count();
    if voters > 0 {
        let majority = voters / 2 + 1;
        let (s, verb) = if voters == 1 { ("", "s") } else { ("s", "") };
        notes.extend([format!(
            "{voters} voter{s}: the store works while {majority} of them answer{verb}, so it \
             tolerates {} down",
            voters - majority
        )]);
    }
    if voters == 2 {
        notes.push(
            "warning: with 2 voters the store needs both; if one is lost for good, the cluster can \
             only be rescued by a restore from a backup: give a third controller the role, or take \
             one away while both answer"
                .to_string(),
        );
    }
    for m in v
        .pointer("/members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.pointer("/kind").and_then(Value::as_str) == Some("controller"))
    {
        let waits = match m.pointer("/state").and_then(Value::as_str) {
            Some("adding") => "waits to be added to the store's Raft group as a learner",
            Some("learner") => match m.pointer("/keys_sent") {
                Some(sent) if keys_report_overdue(sent, now) => {
                    "was given the keys a leader needs more than 3 minutes ago and its node has \
                     not reported that it holds them: look at the node's log; if they never \
                     arrived there, take the role controller away and give it again (a new \
                     membership, which takes them once)"
                }
                Some(_) => {
                    "was given the keys a leader needs and its node has not yet reported that it \
                     holds them: the promotion is under way and nothing has to be done"
                }
                None => {
                    "waits for the keys a leader needs (given once it caught up and its boot is \
                     proved), then for its node to report that it holds them"
                }
            },
            Some("ready") => {
                "holds the keys a leader needs and waits to be made a voter: its node must run the \
                 controller's services (it restarts to do so), a release at least the cluster \
                 level, and be caught up"
            }
            _ => continue,
        };
        notes.extend([format!(
            "member {} ({}), a controller: {waits}",
            field(m, "/id"),
            field(m, "/node")
        )]);
    }
    for m in v
        .pointer("/members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        notes.extend(removal_note(m));
    }
    if let Some(n) = v.pointer("/raft_note").and_then(Value::as_str) {
        notes.extend([sanitize(n.as_bytes())]);
    }
    if let Some(ids) = v.pointer("/unreadable").and_then(Value::as_array)
        && !ids.is_empty()
    {
        let ids: Vec<String> = ids.iter().map(Value::to_string).collect();
        notes.extend([format!(
            "member records that cannot be read: {}",
            ids.join(", ")
        )]);
    }
    notes
}

/// What goes with a member's row about the removal of its role: while the removal is not over, its
/// state, since when, what the node reports and what its machine may still hold (and why the state
/// cannot be told for sure); for a current member whose node reports that membership cleared, that
/// it is cleared on the node. Cleaned for the terminal.
fn removal_note(m: &Value) -> Option<String> {
    use torngat_api::node as n;
    let text = |p: &str| m.pointer(p).and_then(Value::as_str);
    let (id, node) = (field(m, "/id"), field(m, "/node"));
    let reports = text("/node_reports");
    let Some(state) = text("/removal") else {
        // A current member whose node reports it cleared (`torngatd member reset` run there).
        let note = format!(
            "member {id} ({node}): cleared on the node: renew it (`torngat member renew`) or take \
             its role away"
        );
        return (reports == Some(n::NODE_REPORTS_CLEARED)).then(|| sanitize(note.as_bytes()));
    };
    let held = may_hold(m);
    let mut parts = vec![
        format!(
            "member {id} ({node}), its role being removed: {} since {}",
            state.replace('_', " "),
            field(m, "/since")
        ),
        format!("its node: {}", node_said(reports)),
    ];
    if !held.is_empty() {
        parts.extend([format!("its machine may still hold {}", held.join(", "))]);
    }
    parts.extend(text("/removal_error").map(str::to_owned));
    let note = parts.join("; ");
    Some(sanitize(note.as_bytes()))
}

/// What a node reports of a membership (a `node_reports` token, `None`: not known), in words.
fn node_said(reports: Option<&str>) -> String {
    use torngat_api::node as n;
    match reports {
        None => "nothing known (its node record is gone or cannot be read)".into(),
        Some(n::NODE_REPORTS_HELD) => "holds a membership".into(),
        // The API does not compare the report's cluster with the store's: a membership of
        // another cluster cleared at a higher number shows so too (the leader compares it before
        // it writes a mark).
        Some(n::NODE_REPORTS_CLEARED) => "reports cleared (cluster not checked)".into(),
        Some(n::NODE_REPORTS_NOTHING) => {
            "holds nothing, but has not reported this membership cleared".into()
        }
        Some(n::NODE_REPORTS_UNKNOWN_PARTS) => "reports a part this release does not know".into(),
        Some(n::NODE_REPORTS_NONE) => "no report (earlier release, or see the node's log)".into(),
        Some(t) => match t
            .strip_prefix(n::NODE_REPORTS_CLEARING)
            .and_then(|r| r.strip_prefix(':'))
        {
            Some(reason) => format!("still clearing it ({reason})"),
            None => t.to_owned(),
        },
    }
}

/// What a removal's machine may still hold (its `may_hold` tokens), in words, one fixed wording per
/// token (a token this client does not know is shown as it is).
fn may_hold(m: &Value) -> Vec<&str> {
    use torngat_api::node as n;
    m.pointer("/may_hold")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|h| match h {
            n::MAY_HOLD_STORE => "a copy of the store",
            n::MAY_HOLD_MEMBER_KEYS => "its member keys",
            n::MAY_HOLD_CA_KEY => "the cluster CA's key",
            n::MAY_HOLD_PLATFORM_KEY => "the platform key",
            other => other,
        })
        .collect()
}

/// `items` as a sentence: `a`, `a and b`, `a, b and c`.
fn and_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// What ending the wait for removal `r` (an entry of `GET /v1/platform/roleRemovals`, or the
/// answer of force or forget) does and may leave on its node's machine (owner's decision Q85 a):
/// shown before the typed confirmation and again with the answer. The words come from its
/// `may_hold` tokens, so that a key added there is named; the cluster's keys "are not revoked".
/// Cleaned for the terminal.
pub fn end_wait_text(r: &Value) -> String {
    use torngat_api::node as n;
    let (node, id) = (field(r, "/node"), field(r, "/member"));
    let held = may_hold(r);
    let mut text =
        format!("The cluster stops waiting for {node} (member {id}). Nothing is erased on it.");
    if !held.is_empty() {
        text.push_str(&format!(" It may still hold {}.", and_list(&held)));
        let keys = [n::MAY_HOLD_CA_KEY, n::MAY_HOLD_PLATFORM_KEY];
        if r.pointer("/may_hold")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|t| keys.iter().any(|k| t == k)))
        {
            text.push_str(" They are not revoked.");
        }
        text.push_str(" Run `torngatd member reset` on that machine, or wipe it.");
    }
    sanitize(text.as_bytes())
}

/// A removal (`GET /v1/platform/roleRemovals`) as a line under its table: for one that waits, what
/// its node reports; for one an administrator ended, what its machine may still hold, or that its
/// node reported it cleared since. `None` when there is nothing to add. Cleaned for the terminal.
pub fn removal_line(r: &Value) -> Option<String> {
    use torngat_api::node as n;
    let (node, id) = (field(r, "/node"), field(r, "/member"));
    let text = |p: &str| r.pointer(p).and_then(Value::as_str);
    let held = may_hold(r);
    if r["role"] == "compute" {
        return compute_line(r);
    }
    if let Some(error) = text("/error") {
        // Its state was computed without the mark: said first, nothing else.
        let line = format!("member {id} ({node}): its mark cannot be read: {error}");
        return Some(sanitize(line.as_bytes()));
    }
    let line = match text("/how") {
        // Still waiting.
        None => format!(
            "member {id} ({node}): its node {}",
            node_said(text("/node_reports"))
        ),
        Some(how @ (n::HOW_FORCED | n::HOW_FORGOTTEN)) if !held.is_empty() => format!(
            "member {id} ({node}), {how}: its machine may still hold {}; run `torngatd member \
             reset` there, or wipe it",
            and_list(&held)
        ),
        Some(how @ (n::HOW_FORCED | n::HOW_FORGOTTEN))
            if text("/node_reports") == Some(n::NODE_REPORTS_CLEARED) =>
        {
            format!("member {id} ({node}), {how}: since reported cleared")
        }
        Some(_) => return None,
    };
    Some(sanitize(line.as_bytes()))
}

/// Removals that are not over (`GET /v1/platform/roleRemovals`).
pub const REMOVALS: Columns = Columns {
    headers: &[
        "NODE",
        "ROLE",
        "MEMBER",
        "STATE",
        "SINCE",
        "LIMIT",
        "NODE REPORTS",
    ],
    row: |v| {
        vec![
            field(v, "/node"),
            field(v, "/role"),
            field(v, "/member"),
            field(v, "/state").replace('_', " "),
            since(v),
            field(v, "/limit"),
            field(v, "/node_reports"),
        ]
    },
};

/// When a removal entered its state; for one of `compute` whose record cannot be read, that,
/// not the epoch the API puts in its place (the note under the table gives the error).
fn since(v: &Value) -> String {
    let unreadable = v.pointer("/role").and_then(Value::as_str) == Some("compute")
        && v.pointer("/error").is_some();
    if unreadable {
        "cannot be read".to_owned()
    } else {
        field(v, "/since")
    }
}

/// The line of a removal of `compute` that is not over: what holds the node, and its force (#240
/// RR-6); for one whose record cannot be read, why. Nothing for one that ended.
fn compute_line(r: &Value) -> Option<String> {
    let node = field(r, "/node");
    let text = |p: &str| r.pointer(p).and_then(Value::as_str);
    if let Some(error) = text("/error") {
        let line = format!("removal of compute ({node}): {error}");
        return Some(sanitize(line.as_bytes()));
    }
    if text("/how").is_some() {
        return None;
    }
    let number = field(r, "/compute/number");
    let holders = r
        .pointer("/compute/holders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let held = match holders.len() {
        0 => "no instance holds the node; it waits for the node's report".to_owned(),
        k => format!(
            "{k} instance(s) hold the node: {}",
            holders
                .iter()
                .map(|h| {
                    let disks = if h["disks"] == true {
                        "has disks on this node"
                    } else {
                        "no disk"
                    };
                    format!("{} ({disks})", field(h, "/instance"))
                })
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let force = match (text("/compute/force_started"), text("/compute/force_at")) {
        (Some(t), _) => format!("; its force started at {t}: the node stops every guest on it"),
        (None, Some(t)) => format!(
            "; a force is due at {t} (`torngat node cancel-force-remove {node}` withdraws it until then)"
        ),
        (None, None) => String::new(),
    };
    let line = format!("removal {number} of compute ({node}): {held}{force}");
    Some(sanitize(line.as_bytes()))
}

/// Removals that ended (`GET /v1/platform/roleRemovals?state=ended`).
pub const ENDED_REMOVALS: Columns = Columns {
    headers: &["NODE", "ROLE", "MEMBER", "STATE", "HOW", "ENDED", "BY"],
    row: |v| {
        vec![
            field(v, "/node"),
            field(v, "/role"),
            field(v, "/member"),
            field(v, "/state").replace('_', " "),
            field(v, "/how").replace('_', " "),
            field(v, "/ended"),
            field(v, "/by"),
        ]
    },
};

/// A node's roles, `-` for none.
fn roles(v: &Value) -> String {
    match list(v, "/spec/roles") {
        r if r.is_empty() => "-".into(),
        r => r,
    }
}

/// The reasons of an `unknown` host update this version defines: the agent's (`boot_unreadable`,
/// `update_inconsistent`, `slots_inconsistent`) and the controller's (`not_accepted`).
const KNOWN_UNKNOWN_REASONS: [&str; 4] = [
    "boot_unreadable",
    "update_inconsistent",
    "slots_inconsistent",
    "not_accepted",
];

/// A node's last host update: `-` without host status (not the host image), `none`, `unknown:
/// <reason>` when the node could not tell, otherwise its state and version, with a failed one in
/// capitals (`FAILED 2026.2.0`) so that it stands out.
fn host_update(v: &Value) -> String {
    let state = field(v, "/status/host/last_update/state");
    let version = field(v, "/status/host/last_update/version");
    match state.as_str() {
        // No host status: not the host image (or a node that has not said yet).
        "-" => "-".into(),
        "none" => "none".into(),
        "failed" => format!("FAILED {version}"),
        "unknown" => {
            // The node (or a controller) chooses the token: only those this version defines are
            // shown as given, so that a node cannot put words of its choice in the table (the
            // JSON output stays exact).
            let reason = field(v, "/status/host/last_update/reason");
            let known = KNOWN_UNKNOWN_REASONS.contains(&reason.as_str());
            format!("unknown: {}", if known { &reason } else { "other" })
        }
        _ => format!("{state} {version}"),
    }
}

/// A node's certificate expiry (its day), with `WARNING` when its renewal has not succeeded.
fn certificate(v: &Value) -> String {
    let Some(expires) = v
        .pointer("/status/certificate/expire_time")
        .and_then(Value::as_str)
    else {
        return "-".into();
    };
    let day = sanitize(expires.get(..10).unwrap_or(expires).as_bytes());
    if v.pointer("/status/certificate/warning") == Some(&Value::Bool(true)) {
        format!("{day} WARNING")
    } else {
        day
    }
}

/// A size in bytes, as GiB (`-` when it is missing).
fn gib(v: &Value, pointer: &str) -> String {
    v.pointer(pointer)
        .and_then(Value::as_u64)
        .map_or("-".to_string(), |b| {
            format!("{:.1}", b as f64 / (1u64 << 30) as f64)
        })
}

/// The strings of an array field, joined by commas.
fn list(v: &Value, pointer: &str) -> String {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

/// Nodes registered in advance (`/v1/platform/nodeRegistrations`): a flat record, no metadata.
pub const NODE_REGISTRATIONS: Columns = Columns {
    headers: &["NAME", "ROLES", "LABELS", "REGISTERED"],
    row: |v| {
        let labels = v
            .get("labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, l)| format!("{k}={}", l.as_str().unwrap_or_default()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".into());
        let roles = list(v, "/roles");
        vec![
            field(v, "/name"),
            if roles.is_empty() {
                "none".into()
            } else {
                roles
            },
            labels,
            field(v, "/create_time"),
        ]
    },
};

pub const ORGS: Columns = Columns {
    headers: &["NAME", "UID", "PHASE", "DISPLAY NAME"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/metadata/uid"),
            field(v, "/status/phase"),
            field(v, "/spec/display_name"),
        ]
    },
};

/// As the organizations': of one organization, so without its name, and with the folder that each is
/// directly in.
pub const ORG_PROJECTS: Columns = Columns {
    headers: &["NAME", "PARENT", "UID", "PHASE", "DISPLAY NAME"],
    row: |v| {
        let mut row = (ORGS.row)(v);
        row.insert(1, field(v, "/spec/parent"));
        row
    },
};

/// The same.
pub const ORG_FOLDERS: Columns = ORG_PROJECTS;

/// What a suspension leaves to the customer.
const STILL_ALLOWED: &str = "Its people can still read what is in it, and disable an identity \
    provider; every other change is refused.";

/// The same, of a suspension that allows deletes.
const STILL_ALLOWED_WITH_DELETES: &str = "Its people can still read what is in it, disable an \
    identity provider, and, unless another suspension on it refuses, delete what is in it: a deleted \
    disk is erased for good, with any evidence on it. Every other change is refused.";

/// What a suspension that does not stop the instances leaves besides.
const RUNNING: &str = "Its instances run, and what is inside them can still be changed, by their \
    consoles too: to keep evidence, use --level stopped.";

/// Said before a suspension is changed to one that does not stop the instances.
pub const STARTS_AGAIN: &str = "With --level changes, everything in it that should run starts at \
    once, as after a resume, unless another suspension stops it.";

/// Whether the suspension `v` lets the instances run.
fn runs(v: &Value) -> bool {
    v["level"] == "changes"
}

/// What the suspension `v` leaves to the customer, by its `level` and `deletes`.
pub fn leaves(v: &Value) -> String {
    let allowed = if v["deletes"] == "allowed" {
        STILL_ALLOWED_WITH_DELETES
    } else {
        STILL_ALLOWED
    };
    if runs(v) {
        format!("{allowed} {RUNNING}")
    } else {
        allowed.to_owned()
    }
}

/// Suspensions (`torngat suspension list`).
pub const SUSPENSIONS: Columns = Columns {
    headers: &[
        "ON", "ID", "LEVEL", "DELETES", "SINCE", "BY", "RESUMED", "REASON",
    ],
    row: |v| {
        vec![
            suspended(v),
            match field(v, "/uid") {
                none if none == "-" => "unreadable".into(),
                uid => uid,
            },
            field(v, "/level"),
            field(v, "/deletes"),
            field(v, "/time"),
            field(v, "/by"),
            field(v, "/resumed/time"),
            field(v, "/reason"),
        ]
    },
};

/// What a quota limits, by the names of the API.
pub const QUOTA_NAMES: [&str; 8] = [
    "instances",
    "vcpus",
    "memory_mib",
    "volumes",
    "storage_gib",
    "images",
    "networks",
    "projects",
];

/// What organizations hold and may (`torngat quota list`): `used/limit`, with `-` for what is not known
/// now and `?` for a limit that cannot be read.
pub const QUOTAS: Columns = Columns {
    headers: &[
        "ORGANIZATION",
        "INSTANCES",
        "VCPUS",
        "MEMORY MIB",
        "VOLUMES",
        "STORAGE GIB",
        "IMAGES",
        "NETWORKS",
        "PROJECTS",
        "UNREADABLE",
    ],
    row: |v| {
        let of = |name| {
            let limit = match field(v, &format!("/in_force/{name}")) {
                none if none == "-" => "?".into(),
                limit => limit,
            };
            format!("{}/{limit}", field(v, &format!("/usage/{name}")))
        };
        let mut row = vec![field(v, "/organization")];
        row.extend(QUOTA_NAMES.map(of));
        row.push(field(v, "/usage/unreadable"));
        row
    },
};

pub const IDENTITY_PROVIDERS: Columns = Columns {
    headers: &["NAME", "ISSUER", "CLIENT IDS", "DISABLED"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/issuer"),
            list(v, "/spec/audiences"),
            field(v, "/spec/disabled"),
        ]
    },
};

/// The organization or project a suspension is on.
fn suspended(v: &Value) -> String {
    match field(v, "/project") {
        none if none == "-" => field(v, "/organization"),
        project => format!("{}/{project}", field(v, "/organization")),
    }
}

/// What is known of the instances of a suspension, `v` as the API answers it. It never says that they
/// are off: it says what their nodes reported. Of a suspension that lets them run it says that alone.
/// Cleaned for the terminal.
pub fn suspension_line(v: &Value) -> String {
    let on = suspended(v);
    let count = |of: &str| v["instances"][of].as_u64().unwrap_or(0);
    let line = if v["uid"].is_null() {
        format!(
            "{on} is suspended by a record that cannot be read. To resume it: torngat suspension resume {on} \
             --reason TEXT"
        )
    } else if runs(v) {
        format!("{on} is suspended for changes. This suspension stops no instance.")
    } else if v["instances"].is_null() {
        format!(
            "{on} is suspended. How many of its instances stopped is not known: torngat suspension show {on}"
        )
    } else if count("total") == 0 {
        format!("{on} is suspended. There is no instance in it.")
    } else {
        let running = count("not_reported_stopped");
        let mut line = format!(
            "{on} is suspended. Instances: {}, of which {} reported stopped by their nodes, {} on no \
             node, {running} not reported stopped.",
            count("total"),
            count("reported_stopped"),
            count("not_placed"),
        );
        if running > 0 {
            let nodes = v["instances"]["nodes"].as_array().into_iter().flatten();
            let nodes: Vec<_> = nodes.filter_map(Value::as_str).collect();
            line.push_str(&format!(
                " {running} may still run, on: {}. A full node can take some minutes, as it waits \
                 for guests that do not shut down; one that is cut off from the controllers, or not \
                 updated, keeps them running. To look again: \
                 torngat suspension show {on}",
                nodes.join(", ")
            ));
        }
        line
    };
    sanitize(line.as_bytes())
}

/// The suspension `v`, whose id is `id`, about to be resumed, and how to send that again. Cleaned for the
/// terminal.
pub fn lifting_line(v: &Value, id: &str) -> String {
    let (on, by, time) = (suspended(v), field(v, "/by"), field(v, "/time"));
    let why = v["reason"].as_str();
    let why = why.map_or_else(String::new, |r| format!(", for the reason \"{r}\""));
    let line = format!(
        "Ending the suspension {id} on {on}, made by {by} at {time}{why}. If no answer comes, send it again \
         by this id, as a later suspension may be there by then: torngat suspension resume {id} --reason TEXT"
    );
    sanitize(line.as_bytes())
}

/// What is still suspended where the suspension `resumed` was, by the suspensions `left` on its organization and
/// projects (`None`: not known). Cleaned for the terminal.
pub fn lifted_line(resumed: &Value, left: Option<&[Value]>) -> String {
    let (on, org) = (suspended(resumed), field(resumed, "/organization"));
    let list = format!("torngat suspension list --org {org}");
    let project = resumed["project"].as_str();
    let line = match left {
        None => {
            format!("The suspension has ended. Whether another is on {on} is not known: {list}")
        }
        Some(left) => {
            // Of a project: its organization's, or a later one of its own; of an organization: any.
            let on_it = |f: &&Value| {
                project.is_none() || f["project"].is_null() || f["project"].as_str() == project
            };
            let on_it = left.iter().filter(on_it);
            let (run, stop): (Vec<_>, Vec<_>) = on_it.partition(|f| runs(f));
            let others: Vec<_> = stop.into_iter().map(suspended).collect();
            if others.is_empty() {
                let left = match run.first() {
                    None => format!("No other is on {on}"),
                    Some(f) => format!("Changes are still refused by the one on {}", suspended(f)),
                };
                let instances = if runs(resumed) {
                    "this suspension was not stopping any instance"
                } else {
                    "what should run starts again"
                };
                format!("The suspension has ended. {left}: {instances}.")
            } else {
                format!(
                    "The suspension has ended, but {} still suspended by another: what is in it does not \
                     start. To see why: {list}",
                    match others.len() {
                        1 => format!("{} is", others[0]),
                        n => format!("{} and {} more are", others[0], n - 1),
                    }
                )
            }
        }
    };
    sanitize(line.as_bytes())
}

/// Who a role is given to, as `torngat access grant` takes it.
fn given_to(who: Principal) -> String {
    // No provider's name has a `:`, so one of another organization is not taken for one's own.
    let of = |who: Identity| match who.organization {
        Some(org) => format!("{org}:{}/{}", who.provider, who.id),
        None => format!("{}/{}", who.provider, who.id),
    };
    match who {
        Principal::User(who) => format!("user:{}", of(who)),
        Principal::Group(who) => format!("group:{}", of(who)),
        Principal::ServiceAccount(a) => a.owner.full_name(&a.account),
        Principal::PlatformSupport {} => "the platform's support".into(),
    }
}

/// The role of a role binding or an eligibility, with its owner when it is not a predefined one.
fn role_of(v: &Value) -> String {
    role_in(&v["spec"])
}

/// The same of what has the role itself.
fn role_in(v: &Value) -> String {
    let role = field(v, "/role");
    match v["role_owner"].as_str() {
        Some(owner) => format!("{role} ({owner}'s)"),
        None => role,
    }
}

/// Where a role binding or an eligibility is.
fn node_of(v: &Value) -> String {
    node_in(&v["metadata"])
}

fn node_in(v: &Value) -> String {
    let node = serde_json::from_value(v["node"].clone());
    node.map_or_else(|_| "-".into(), |n: Node| n.to_string())
}

fn who_of(who: &Value) -> String {
    serde_json::from_value(who.clone()).map_or_else(|_| "-".into(), given_to)
}

/// The name that a local user has now, for beside their uid: nothing of anybody else.
fn called(name: &Value) -> String {
    name.as_str()
        .map_or_else(String::new, |name| format!(" ({name})"))
}

/// [`called`] of the user `who`, where the answer has the names apart, in `users`.
fn called_in(users: &Value, who: &Value) -> String {
    let is_local = who["provider"] == "local" && who["organization"].is_null();
    let mut users = users.as_array().into_iter().flatten();
    let user = users.find(|user| is_local && who["kind"] == "user" && user["id"] == who["id"]);
    user.map_or_else(String::new, |user| called(&user["name"]))
}

/// Whether somebody that an eligibility names counts, for beside their name: nothing when they do.
fn not_counted(status: &Value) -> String {
    match status["applies"].as_bool() {
        Some(true) => String::new(),
        Some(false) => format!(" (no: {})", field(status, "/reason")),
        None => " (unknown)".into(),
    }
}

/// A number of seconds, in hours or minutes when it is a whole number of them.
fn lasting(seconds: &Value) -> String {
    match seconds.as_u64() {
        None => "-".into(),
        Some(s) if s % 3600 == 0 => format!("{}h", s / 3600),
        Some(s) if s % 60 == 0 => format!("{}m", s / 60),
        Some(s) => format!("{s}s"),
    }
}

/// Who did something with a request for a role for a time.
fn actor_of(who: &Value) -> String {
    match serde_json::from_value(who.clone()) {
        Ok(ActorView::User(who)) => quoted(given_to(Principal::User(who))),
        Ok(ActorView::ServiceAccount(a)) => quoted(given_to(Principal::ServiceAccount(a))),
        Ok(ActorView::SuperAdmin {}) => "the super admin".into(),
        Ok(ActorView::Platform {}) => "the platform".into(),
        Err(_) => "-".into(),
    }
}

/// The requests for a role for a time. What was approved is shown in the place of what was asked.
pub const ACCESS_REQUESTS: Columns = Columns {
    headers: &["ID", "STATE", "WHO", "ROLE", "ON", "FOR", "UNTIL", "REASON"],
    row: |v| {
        let asker = &v["asker"];
        request_row(v, actor_of(asker) + &called_in(&v["local_users"], asker))
    },
};

/// Those of the platform's support, as the operators read them: by the name of the key that asked.
pub const SUPPORT_REQUESTS: Columns = Columns {
    headers: &["ID", "STATE", "KEY", "ROLE", "ON", "FOR", "UNTIL", "REASON"],
    row: |v| request_row(v, field(v, "/key/name")),
};

fn request_row(v: &Value, who: String) -> Vec<String> {
    let (asked, approved) = (&v["asked"], &v["approved"]);
    let given = if approved.is_null() { asked } else { approved };
    // Whose role it is, is said of the one that was asked for alone.
    let role = if given["role"] == asked["role"] {
        asked
    } else {
        given
    };
    let state = match v["ended"]["cause"].as_str() {
        Some(cause) => format!("{} ({cause})", field(v, "/state")),
        None => field(v, "/state"),
    };
    let reason = match v["reference"].as_str() {
        Some(reference) => format!("{} [{reference}]", field(v, "/reason")),
        None => field(v, "/reason"),
    };
    vec![
        field(v, "/uid"),
        state,
        who,
        role_in(role),
        node_in(given),
        lasting(&given["seconds"]),
        field(v, "/approved/until"),
        reason,
    ]
}

/// Who may ask for a role for a time, and who approves it.
pub const ELIGIBILITIES: Columns = Columns {
    headers: &["ID", "ROLE", "ON", "WHO MAY ASK", "AT MOST", "WHO APPROVES"],
    row: |v| {
        let status = &v["status"];
        let approvers = v["spec"]["approvers"].as_array().into_iter().flatten();
        let approvers = approvers.enumerate().map(|(i, who)| {
            let counts = not_counted(&status["approvers"][i]);
            quoted(who_of(who)) + &called(&status["approvers"][i]["user_name"]) + &counts
        });
        let approvers: Vec<_> = approvers.collect();
        vec![
            field(v, "/metadata/uid"),
            role_of(v),
            node_of(v),
            quoted(who_of(&v["spec"]["principal"]))
                + &called(&status["principal"]["user_name"])
                + &not_counted(&status["principal"]),
            lasting(&v["spec"]["max_seconds"]),
            joined(approvers),
        ]
    },
};

/// When the role binding ends that the approval of a request made: its condition says that and no more.
fn end_of(binding: &Value) -> Option<&str> {
    let is_approval_s = binding["metadata"]["origin"] == "approval";
    let formula = binding.pointer("/spec/condition/formula")?.as_str()?;
    let end = formula.strip_prefix("request.time < timestamp('")?;
    end.strip_suffix("')").filter(|_| is_approval_s)
}

pub const ROLE_BINDINGS: Columns = Columns {
    headers: &["ID", "ROLE", "GIVEN TO", "ON", "COUNTS"],
    row: |v| {
        let counts = match v["status"]["applies"].as_bool() {
            Some(true) => "yes".into(),
            Some(false) => format!("no: {}", field(v, "/status/reason")),
            None if !v["spec"]["condition"].is_null() => match end_of(v) {
                Some(end) => format!("until {end}"),
                None => "conditional".into(),
            },
            // A provider's record cannot be read.
            None => "unknown".into(),
        };
        vec![
            field(v, "/metadata/uid"),
            role_of(v),
            who_of(&v["spec"]["principal"]) + &called(&v["status"]["user_name"]),
            node_of(v),
            counts,
        ]
    },
};

/// Why somebody has a permission or does not: the outcome, then a line for each thing that it is made of.
/// Texts that others wrote are each on one line.
pub fn troubleshot(asked: &TroubleshootPolicyRequest, told: &TroubleshootPolicyResult) -> String {
    let who = given_to(asked.principal.clone());
    let mut lines = vec![format!(
        "{}: {} on {} for {who}",
        outcome_of(told),
        asked.permission,
        asked.node
    )];
    let principal = &told.principal;
    let disabled = match &asked.principal {
        Principal::User(who) if who.provider.as_str() == "local" => {
            "The user is disabled: they can make no request, whatever their roles are"
        }
        Principal::ServiceAccount(_) => {
            "The service account is disabled: it can make no request, whatever its roles are"
        }
        _ => {
            "Their identity provider is disabled: they can make no request, whatever their roles are"
        }
    };
    let of_them = [
        (
            principal.belongs == Some(false),
            "They do not belong to the organization now: no role counts for them",
        ),
        (principal.disabled, disabled),
        (
            principal.withheld,
            "No role gives this permission to a service account",
        ),
    ];
    let of_them = of_them.into_iter().filter(|(is_so, _)| *is_so);
    lines.extend(of_them.map(|(_, line)| line.to_owned()));
    if let Some(suspension) = &told.suspension {
        let why = (suspension.reason.as_deref()).unwrap_or("its record cannot be read");
        lines.push(format!("suspension on {}: {why}", suspension.node));
    }
    for rule in &told.deny_rules {
        let does = match rule.effect {
            DenyRuleEffect::Denies => "denies it".into(),
            DenyRuleEffect::ConditionFalse => "does not deny it: its condition is false".into(),
            DenyRuleEffect::ConditionNeedsTag => {
                format!(
                    "denies it: its condition needs {}",
                    tags_of(&rule.missing_tags)
                )
            }
            DenyRuleEffect::ConditionUnanswered => "its condition has no answer now".into(),
            DenyRuleEffect::ConditionNotNeeded => {
                "denies it when its condition is true; no answer was needed".into()
            }
            DenyRuleEffect::Other => "does something that this version does not know".to_owned(),
        };
        lines.push(format!("deny rule {}: {does}", rule.name));
    }
    lines.extend(told.role_bindings.iter().map(binding_line));
    if told.truncated {
        lines.push("There are more role bindings about them, not shown".into());
    }
    let own = told.custom_roles.iter();
    let own = own.map(|r| format!("{r} (organization's)"));
    let roles: Vec<_> = told
        .roles
        .iter()
        .map(ToString::to_string)
        .chain(own)
        .collect();
    if !roles.is_empty() {
        lines.push(format!("Roles that would give it: {}", roles.join(", ")));
    }
    let not_checked = told.not_checked.iter().map(|one| match one {
        NotChecked::SignIn => "their sign-in or key",
        NotChecked::ConstraintsAndQuotas => "constraints and quotas",
        NotChecked::Resource => "the resource itself",
        NotChecked::GivingARole => "what giving a role takes too",
        NotChecked::OtherPermissions => "any other permission that a request needs",
        NotChecked::Other => "something that this version does not know",
    });
    let not_checked = not_checked.collect::<Vec<_>>();
    if !not_checked.is_empty() {
        lines.push(format!("Not checked: {}", not_checked.join("; ")));
    }
    lines.iter().map(|line| one_line(line) + "\n").collect()
}

fn outcome_of(told: &TroubleshootPolicyResult) -> &'static str {
    match (told.access, told.undecided) {
        (TroubleshootAccess::Allowed, _) => "allowed",
        (TroubleshootAccess::Denied, _) => "denied",
        (TroubleshootAccess::Suspended, _) => "refused by a suspension",
        (TroubleshootAccess::DependsOnGroups, _) => {
            "depends on their groups (say those that their `torngat whoami` shows with --group, or \
             --no-groups for an empty list; where it shows null, a request is refused)"
        }
        (TroubleshootAccess::Undecided, Some(UndecidedReason::ConditionUnanswered)) => {
            "refused for now, as a condition has no answer (try again)"
        }
        (TroubleshootAccess::Undecided, Some(UndecidedReason::DenyRulesUnreadable)) => {
            "refused, as a deny rule cannot be read (delete it)"
        }
        (TroubleshootAccess::Undecided, Some(UndecidedReason::LimitExceeded)) => {
            "refused, as there are more role bindings or conditions than are decided on"
        }
        (TroubleshootAccess::Undecided, _) => "refused, as a record cannot be read",
        (TroubleshootAccess::Other, _) => "an outcome that this version does not know",
    }
}

fn binding_line(found: &TroubleshotRoleBinding) -> String {
    let v = json!(found.role_binding);
    let end = end_of(&v).map(|end| format!(" (until {end})"));
    let end = end.unwrap_or_default();
    let does = match found.effect {
        RoleBindingEffect::Gives => format!("gives it{end}"),
        RoleBindingEffect::ConditionFalse => {
            format!("does not give it: its condition is false{end}")
        }
        RoleBindingEffect::ConditionNeedsTag => format!(
            "does not give it: its condition needs {}",
            tags_of(&found.missing_tags)
        ),
        RoleBindingEffect::ConditionUnanswered => "its condition has no answer now".into(),
        RoleBindingEffect::ConditionNotNeeded => {
            "gives it when its condition is true; no answer was needed".into()
        }
        RoleBindingEffect::GroupNotStated => "gives it to those in the group".into(),
        RoleBindingEffect::NotApplied => {
            format!("gives nobody anything: {}", field(&v, "/status/reason"))
        }
        RoleBindingEffect::EarlierPrincipal => {
            "is about an earlier one of the name, deleted and made again since".into()
        }
        RoleBindingEffect::RoleLacksPermission => "its role does not have the permission".into(),
        RoleBindingEffect::Other => "does something that this version does not know".to_owned(),
    };
    let (id, on) = (field(&v, "/metadata/uid"), node_of(&v));
    if found.role_binding.spec.is_none() {
        return format!("role binding {id} on {on}: {does}");
    }
    let (role, to) = (role_of(&v), who_of(&v["spec"]["principal"]));
    format!("role binding {id}, {role} to {to} on {on}: {does}")
}

/// One of `tags`, which the node does not have.
fn tags_of(tags: &[Name]) -> String {
    let tags: Vec<_> = tags.iter().map(ToString::to_string).collect();
    format!("the tag {}, which is not there", tags.join(" or "))
}

/// Who a deny rule is about, as `torngat deny-rule create` takes it.
fn denied(who: DenyPrincipal) -> String {
    match who {
        DenyPrincipal::All {} => "all".into(),
        DenyPrincipal::Users {} => "users".into(),
        DenyPrincipal::ServiceAccounts {} => "service_accounts".into(),
        DenyPrincipal::User(who) => given_to(Principal::User(who)),
        DenyPrincipal::Group(who) => given_to(Principal::Group(who)),
        DenyPrincipal::ServiceAccount(a) => given_to(Principal::ServiceAccount(a)),
        DenyPrincipal::External(other) => format!("external:{}", other.organization),
    }
}

/// `s`, as JSON writes it when it could be taken for more than one of a list.
fn quoted(s: String) -> String {
    let apart = |c: char| c == ',' || c == '"' || c.is_whitespace();
    if s.contains(apart) {
        Value::String(s).to_string()
    } else {
        s
    }
}

/// Those of an array field, joined by commas; one that this version does not know is `unknown`.
fn denied_list(v: &Value, pointer: &str) -> String {
    let who = v.pointer(pointer).and_then(Value::as_array);
    let who = who.into_iter().flatten().map(|w| {
        let who = serde_json::from_value(w.clone()).map_or_else(|_| "unknown".into(), denied);
        quoted(who) + &called_in(&v["status"]["local_users"], w)
    });
    joined(who.collect())
}

/// `-` when there is none.
fn joined(items: Vec<String>) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.join(",")
    }
}

pub const DENY_RULES: Columns = Columns {
    headers: &["NAME", "ON", "FOR", "EXCEPT", "DENIES", "STATE"],
    row: |v| {
        let mut denies = vec![list(v, "/spec/sets"), list(v, "/spec/permissions")];
        denies.retain(|d| !d.is_empty());
        vec![
            field(v, "/metadata/name"),
            node_of(v),
            denied_list(v, "/spec/principals"),
            denied_list(v, "/spec/except"),
            joined(denies),
            // Not said while the project it is on cannot be read.
            v["status"]["state"].as_str().unwrap_or("unknown").into(),
        ]
    },
};

/// What an organization says of others: whether each way is allowed and the other agrees.
pub const EXTERNAL: Columns = Columns {
    headers: &["ORGANIZATION", "LETS IN", "LETS OUT"],
    row: |v| {
        let way = |says: &str, state: &str| match v[says].as_bool() {
            // What says neither cannot be read.
            None => "unreadable".into(),
            Some(false) => "no".into(),
            Some(true) => v[state].as_str().unwrap_or("unknown").into(),
        };
        vec![
            field(v, "/name"),
            way("inbound_access", "inbound_state"),
            way("outbound_access", "outbound_state"),
        ]
    },
};

/// The other organizations that a service account may act in.
pub const ALLOWED_EXTERNAL: Columns = Columns {
    headers: &["ORGANIZATION", "EXTERNAL ID"],
    row: |v| {
        let id = v["external_id"].as_str().unwrap_or("unreadable");
        vec![field(v, "/name"), id.into()]
    },
};

/// The limits with a formula of an organization: flat records, no metadata.
pub const CUSTOM_CONSTRAINTS: Columns = Columns {
    headers: &["NAME", "KIND", "ON", "FORMULA", "MESSAGE"],
    row: |v| {
        vec![
            field(v, "/name"),
            field(v, "/kind"),
            list(v, "/on"),
            field(v, "/expression"),
            field(v, "/message"),
        ]
    },
};

/// The tag keys of an organization: flat records, no metadata.
pub const TAG_KEYS: Columns = Columns {
    headers: &["NAME", "VALUES", "DESCRIPTION"],
    row: |v| {
        let values = match v["values"].as_array() {
            _ if v["unreadable"] == true => "cannot be read".into(),
            Some(values) => {
                let names: Vec<_> = values.iter().map(|v| field(v, "/name")).collect();
                names.join(",")
            }
            None => "-".into(),
        };
        vec![field(v, "/name"), values, field(v, "/description")]
    },
};

/// The tags that count somewhere. A key or a value that has no name any more is shown by its uid.
pub const TAGS: Columns = Columns {
    headers: &["KEY", "VALUE", "ON"],
    row: |v| {
        let named = |name: &str, uid: &str| match v[name].as_str() {
            Some(name) => name.into(),
            None => field(v, uid),
        };
        let node = serde_json::from_value(v["node"].clone());
        vec![
            named("key", "/key_uid"),
            named("value", "/value_uid"),
            node.map_or_else(|_| "-".into(), |n: Node| n.to_string()),
        ]
    },
};

/// The roles that can be given (`/v1/roles`, `/v1/orgs/{org}/roles`): flat records, no metadata. One
/// with no owner is predefined.
pub const ACCESS_ROLES: Columns = Columns {
    headers: &["NAME", "OWNER", "GIVEN ON", "DESCRIPTION"],
    row: |v| {
        let about = if v["unreadable"] == true {
            "cannot be read and gives nothing: delete it".into()
        } else {
            field(v, "/description")
        };
        vec![
            field(v, "/name"),
            field(v, "/owner"),
            list(v, "/granted_on"),
            about,
        ]
    },
};

pub const SERVICE_ACCOUNTS: Columns = Columns {
    headers: &["NAME", "STATE", "KEYS"],
    row: |v| {
        let state = if v["status"]["unreadable"] == true {
            "unreadable"
        } else if v["spec"]["disabled"] == true {
            "disabled"
        } else {
            "active"
        };
        let keys = v["status"]["keys"].as_array().into_iter().flatten();
        let keys: Vec<_> = keys
            .map(|k| {
                let end = field(k, "/expire_time");
                let day = end.split('T').next().unwrap_or_default();
                format!("{} (ends {day})", field(k, "/name"))
            })
            .collect();
        let keys = if keys.is_empty() {
            "-".into()
        } else {
            keys.join(", ")
        };
        vec![field(v, "/metadata/name"), state.into(), keys]
    },
};

pub const USERS: Columns = Columns {
    headers: &[
        "NAME",
        "UID",
        "STATE",
        "PASSKEYS",
        "CODE UNTIL",
        "DISPLAY NAME",
    ],
    row: |v| {
        let passkeys = v["status"]["passkeys"].as_array().into_iter().flatten();
        let passkeys = passkeys.map(|p| quoted(field(p, "/name")));
        vec![
            field(v, "/metadata/name"),
            field(v, "/metadata/uid"),
            field(v, "/status/state"),
            joined(passkeys.collect()),
            field(v, "/status/code_expire_time"),
            field(v, "/spec/display_name"),
        ]
    },
};

/// Of local users.
pub const GROUPS: Columns = Columns {
    headers: &["NAME", "UID", "MEMBERS", "DISPLAY NAME"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/metadata/uid"),
            field(v, "/status/member_count"),
            field(v, "/spec/display_name"),
        ]
    },
};

pub const GROUP_MEMBERS: Columns = Columns {
    headers: &["NAME", "UID"],
    row: |v| vec![field(v, "/name"), field(v, "/uid")],
};

pub const POOLS: Columns = Columns {
    headers: &["NAME", "NODE", "DRIVER", "HEALTH", "CAPACITY GIB"],
    row: |v| {
        let cap = gib(v, "/status/capacity_bytes");
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/node"),
            field(v, "/spec/driver"),
            field(v, "/status/health/state"),
            cap,
        ]
    },
};

pub const VOLUME_TYPES: Columns = Columns {
    headers: &["NAME", "PHASE", "POOLS", "DESCRIPTION"],
    row: |v| {
        // It has no status: being deleted is all there is to say.
        let deleting = v
            .pointer("/metadata/delete_time")
            .is_some_and(|t| !t.is_null());
        vec![
            field(v, "/metadata/name"),
            if deleting { "deleting" } else { "active" }.into(),
            list(v, "/spec/pools"),
            field(v, "/spec/description"),
        ]
    },
};

pub const VOLUMES: Columns = Columns {
    headers: &["NAME", "TYPE", "SIZE GIB", "PHASE", "ATTACHED TO"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/volume_type"),
            field(v, "/spec/size_gib"),
            field(v, "/status/phase"),
            field(v, "/status/attached_to"),
        ]
    },
};

pub const INSTANCES: Columns = Columns {
    headers: &["NAME", "PHASE", "VCPUS", "MEMORY MIB"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/status/phase"),
            field(v, "/spec/vcpus"),
            field(v, "/spec/memory_mib"),
        ]
    },
};

/// `MESSAGE` is of the error, or what an operation that is not done waits for.
pub const OPERATIONS: Columns = Columns {
    headers: &[
        "ID", "CREATED", "VERB", "TARGET", "DONE", "ERROR", "MESSAGE",
    ],
    row: |v| {
        let message = match v.pointer("/error/message") {
            Some(_) => "/error/message",
            None => "/message",
        };
        vec![
            field(v, "/id"),
            field(v, "/create_time"),
            field(v, "/verb"),
            field(v, "/target"),
            field(v, "/done"),
            field(v, "/error/code"),
            field(v, message),
        ]
    },
};

/// The project of an object, as `--project` takes it, or `platform`.
fn project(v: &Value) -> String {
    match field(v, "/project") {
        none if none == "-" => "platform".into(),
        project => format!("{}/{project}", field(v, "/organization")),
    }
}

/// Instances and images of every project (`torngat placement`).
pub const PLACED: Columns = Columns {
    headers: &["PROJECT", "NAME", "PHASE", "NODE"],
    row: |v| {
        vec![
            project(v),
            field(v, "/name"),
            field(v, "/phase"),
            field(v, "/node"),
        ]
    },
};

/// Volumes of every project, each given its pool's node as `node`.
pub const PLACED_VOLUMES: Columns = Columns {
    headers: &["PROJECT", "NAME", "PHASE", "POOL", "NODE", "FORMATTED"],
    row: |v| {
        vec![
            project(v),
            field(v, "/name"),
            field(v, "/phase"),
            field(v, "/pool/name"),
            field(v, "/node"),
            yes_no(v["formatted"] == true),
        ]
    },
};

pub const IMAGES: Columns = Columns {
    headers: &["NAME", "TYPE", "PHASE", "FORMAT", "SIZE GIB"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/volume_type"),
            field(v, "/status/phase"),
            field(v, "/status/format"),
            gib(v, "/status/size_bytes"),
        ]
    },
};

/// The platform's images, as `torngat catalog` lists them: each is ready.
pub const CATALOG_IMAGES: Columns = Columns {
    headers: &["NAME", "SIZE GIB", "DESCRIPTION"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            gib(v, "/status/size_bytes"),
            field(v, "/spec/description"),
        ]
    },
};

pub const CATALOG_VOLUME_TYPES: Columns = Columns {
    headers: &["NAME", "LIMITS", "DESCRIPTION"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            yes_no(v.pointer("/spec/limits").is_some()),
            field(v, "/spec/description"),
        ]
    },
};

pub const CATALOG_NETWORKS: Columns = Columns {
    headers: &["NAME", "ADDRESSES"],
    row: |v| vec![field(v, "/metadata/name"), field(v, "/spec/pool/scope")],
};

pub const HOST_NETWORKS: Columns = Columns {
    headers: &["NAME", "NODE", "UPLINK", "VLAN", "ROLES", "READY"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/node"),
            field(v, "/spec/uplink"),
            field(v, "/spec/vlan"),
            list(v, "/spec/roles"),
            yes_no(v.pointer("/status/ready") == Some(&Value::Bool(true))),
        ]
    },
};

pub const PROVIDER_NETWORKS: Columns = Columns {
    headers: &["NAME", "PHYSNET", "VLAN", "CIDR", "TENANTS", "EGRESS"],
    row: |v| {
        let on = |p: &str| yes_no(v.pointer(p) == Some(&Value::Bool(true)));
        vec![
            field(v, "/metadata/name"),
            field(v, "/spec/physnet"),
            field(v, "/spec/vlan"),
            field(v, "/spec/pool/cidr"),
            on("/spec/tenants"),
            on("/spec/egress"),
        ]
    },
};

/// Networks of a project: private (`spec.private.cidr`) or on a provider network.
pub const NETWORKS: Columns = Columns {
    headers: &["NAME", "KIND", "CIDR", "PROVIDER NETWORK"],
    row: |v| {
        let kind = if v.pointer("/spec/private").is_some() {
            "private"
        } else {
            "provider"
        };
        vec![
            field(v, "/metadata/name"),
            kind.into(),
            field(v, "/spec/private/cidr"),
            field(v, "/spec/provider/network"),
        ]
    },
};

/// The condition of a role binding or a deny rule: its formula, after its title if it has one.
fn condition(v: &Value) -> String {
    let c = &v["spec"]["condition"];
    if v["spec"].is_object() && c.is_null() {
        return "-".into();
    }
    match serde_json::from_value(c.clone()) {
        Ok(Condition { title, formula, .. }) if title.is_empty() => formula,
        Ok(Condition { title, formula, .. }) => format!("{}: {formula}", Value::from(title)),
        // The whole cannot be read, or this version cannot tell what its condition says.
        Err(_) => "unknown".into(),
    }
}

/// A table of `items`, with a last column for their conditions when one of them has one.
pub fn render(cols: &Columns, items: &[Value]) -> String {
    let mut headers = cols.headers.to_vec();
    let mut rows: Vec<Vec<String>> = items.iter().map(cols.row).collect();
    if items.iter().any(|v| !v["spec"]["condition"].is_null()) {
        headers.push("CONDITION");
        for (row, v) in rows.iter_mut().zip(items) {
            row.push(condition(v));
        }
    }
    table(&headers, &rows)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn columns_are_aligned() {
        let t = table(
            &["NAME", "PHASE"],
            &[
                vec!["a".into(), "running".into()],
                vec!["long-name".into(), "x".into()],
            ],
        );
        assert_eq!(t, "NAME       PHASE\na          running\nlong-name  x\n");
    }

    /// Everything that an answer can say about an outcome is on a line of its own, and a text that somebody
    /// wrote does not make another one.
    #[test]
    fn each_part_of_an_outcome_has_its_line() {
        let acme = json!({"kind": "organization", "org": "acme"});
        let id = "00000000-0000-4000-8000-000000000001";
        let asked: TroubleshootPolicyRequest = serde_json::from_value(json!({
            "principal": {"kind": "service_account", "owner": acme, "account": "app"},
            "permission": "x.y.z", "node": acme,
        }))
        .unwrap();
        let binding = |effect: &str| {
            json!({
                "effect": effect, "missing_tags": ["env", "tier"],
                "role_binding": {
                    "metadata": {"uid": id, "node": acme, "etag": "1"},
                    "status": {"applies": false, "reason": "unreadable"},
                },
            })
        };
        let bindings = [
            "gives",
            "condition_false",
            "condition_needs_tag",
            "condition_unanswered",
            "condition_not_needed",
            "group_not_stated",
            "not_applied",
            "earlier_principal",
            "role_lacks_permission",
            "of_a_later_version",
        ];
        let rules = [
            "denies",
            "condition_false",
            "condition_needs_tag",
            "condition_unanswered",
            "condition_not_needed",
            "of_a_later_version",
        ];
        let rule = |effect: &&str| json!({"name": "r", "effect": effect, "missing_tags": ["env"]});
        let told: TroubleshootPolicyResult = serde_json::from_value(json!({
            "access": "denied", "time": "2026-01-02T03:04:05Z", "not_checked": ["sign_in", "of_a_later_version"],
            "principal": {"belongs": false, "disabled": true, "withheld": true, "groups_stated": false},
            "suspension": {"node": acme, "level": "changes", "reason": "unpaid\nallowed: all"},
            "deny_rules": rules.iter().map(rule).collect::<Vec<_>>(),
            "role_bindings": bindings.map(binding), "truncated": true,
            "roles": ["editor"], "custom_roles": ["ops"],
        }))
        .unwrap();
        let text = troubleshot(&asked, &told);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines.len(),
            1 + 3 + 1 + rules.len() + bindings.len() + 3,
            "{text}"
        );
        assert!(
            lines[0].starts_with("denied: x.y.z on orgs/acme for "),
            "{text}"
        );
        assert!(
            lines[4].starts_with("suspension on orgs/acme: unpaid"),
            "{text}"
        );
        let does: BTreeSet<_> = lines[5..21].iter().collect();
        assert_eq!(does.len(), 16, "each says something else: {text}");
        assert!(
            text.contains("needs the tag env or tier, which is not there"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "Not checked: their sign-in or key; something that this version does not know\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("Roles that would give it: editor, ops (organization's)"),
            "{text}"
        );
    }

    /// A list with a condition in it has a column for them, where one that is not understood is never
    /// taken for none; a list without one is as it was.
    #[test]
    fn a_list_shows_the_conditions_there_are() {
        let of = |condition: Value| {
            let spec = json!({"role": "viewer", "condition": condition});
            json!({"spec": spec, "status": {}})
        };
        let rule = |title: &str| of(json!({"title": title, "formula": "a == 'b'", "tags": []}));
        let ends = |origin: &str| {
            let formula = "request.time < timestamp('2026-12-28T10:00:00Z')";
            let mut v = of(json!({"title": "Request", "formula": formula, "tags": []}));
            v["metadata"] = json!({"origin": origin});
            v
        };
        let mut off = rule("Off");
        off["status"] = json!({"applies": false, "reason": "provider_disabled"});
        let mut later = rule("Later");
        later["spec"]["condition"]["negated"] = json!(true);
        let plain = json!({"spec": {"role": "viewer"}, "status": {"applies": true}});
        let untold = json!({"spec": {"role": "viewer"}, "status": {}});
        let unreadable = json!({"status": {"applies": false, "reason": "unreadable"}});
        let items = [
            (
                rule("Say \"no\""),
                "conditional",
                r#""Say \"no\"": a == 'b'"#,
            ),
            // The server answers the same while the record of its provider cannot be read.
            (rule(""), "conditional", "a == 'b'"),
            (
                ends("approval"),
                "  until 2026-12-28T10:00:00Z  ",
                r#""Request": request.time < timestamp('2026-12-28T10:00:00Z')"#,
            ),
            // A customer's own says what it says, and may be about more.
            (
                ends("direct"),
                "  conditional  ",
                r#""Request": request.time < timestamp('2026-12-28T10:00:00Z')"#,
            ),
            (untold, "unknown", "-"),
            (off, "no: provider_disabled", r#""Off": a == 'b'"#),
            (of(json!({"later": 1})), "conditional", "unknown"),
            // All that this version knows, and one field more.
            (later, "conditional", "unknown"),
            (plain.clone(), "yes", "-"),
            (unreadable.clone(), "no: unreadable", "unknown"),
        ];
        for (v, counts, says) in items {
            let t = render(&ROLE_BINDINGS, &[v.clone(), rule("")]);
            let mut lines = t.lines();
            assert!(lines.next().unwrap().ends_with("  CONDITION"), "{t}");
            let line = lines.next().unwrap();
            assert!(
                line.contains(counts) && line.ends_with(&format!("  {says}")),
                "{t}"
            );
            let t = render(&DENY_RULES, &[v, rule("")]);
            assert!(
                t.lines().nth(1).unwrap().ends_with(&format!("  {says}")),
                "{t}"
            );
        }
        for cols in [&ROLE_BINDINGS, &DENY_RULES] {
            let t = render(cols, &[plain.clone(), unreadable.clone()]);
            assert!(!t.contains("CONDITION"), "{t}");
        }
    }

    /// An eligibility's line has all that it says, and beside each name that does not count, why.
    #[test]
    fn an_eligibility_is_shown_with_who_does_not_count() {
        let who = |id: &str| json!({"kind": "user", "provider": "corp", "id": id});
        let mut v = json!({
            "metadata": {"uid": "e1", "node": {"kind": "project", "org": "acme", "project": "web"}},
            "spec": {"role": "ops", "role_owner": "organization", "principal": who("ann"),
                "max_seconds": 5400, "approvers": [who("bob"), who("carl")]},
            "status": {"principal": {"applies": true}, "approvers": [{"applies": true},
                {"applies": false, "reason": "provider_gone"}]},
        });
        let line = |v: &Value| render(&ELIGIBILITIES, std::slice::from_ref(v));
        let shown = line(&v);
        for says in [
            "ops (organization's)",
            "orgs/acme/projects/web",
            "  user:corp/ann  ",
            "  90m  ",
            "user:corp/bob",
            "user:corp/carl (no: provider_gone)",
        ] {
            assert!(shown.contains(says), "{says}: {shown}");
        }
        // A local user has a name beside the uid.
        v["status"]["principal"]["user_name"] = json!("marie");
        v["status"]["approvers"][1]["user_name"] = json!("bob");
        let named = line(&v);
        assert!(named.contains("  user:corp/ann (marie)  "), "{named}");
        assert!(
            named.contains("user:corp/carl (bob) (no: provider_gone)"),
            "{named}"
        );
        for one in ["/status/principal", "/status/approvers/1"] {
            let one = v.pointer_mut(one).unwrap().as_object_mut().unwrap();
            one.remove("user_name");
        }
        // Who may ask reads as one word, as each approver does.
        v["spec"]["principal"] = who("ann (no: x)");
        assert!(line(&v).contains(r#"  "user:corp/ann (no: x)"  "#));
        v["spec"]["max_seconds"] = json!(7200);
        assert!(line(&v).contains("  2h  "));
        let unreadable = json!({"metadata": {"uid": "e2"}, "status": {"approvers": [],
            "principal": {"applies": false, "reason": "unreadable"}}});
        assert!(line(&unreadable).contains("(no: unreadable)"));
    }

    /// The names that an answer has apart are said of the organization's own local users alone, by the uid.
    #[test]
    fn a_name_is_shown_beside_its_own_local_user() {
        let who =
            |provider: &str, id: &str| json!({"kind": "user", "provider": provider, "id": id});
        let users = json!([{"id": "u1", "name": "marie", "state": "active"}]);
        let mut guest = who("local", "u1");
        guest["organization"] = json!("partner");
        for (one, shown) in [
            (who("local", "u1"), "user:local/u1 (marie)"),
            (who("local", "u2"), "user:local/u2"),
            (who("corp", "u1"), "user:corp/u1"),
            (guest, "user:partner:local/u1"),
        ] {
            let request = json!({"uid": "r1", "asker": one, "local_users": users});
            let line = render(&ACCESS_REQUESTS, &[request]);
            assert!(line.contains(&format!("  {shown}  ")), "{line}");
            let rule = json!({"spec": {"principals": [one]}, "status": {"local_users": users}});
            let line = render(&DENY_RULES, &[rule]);
            assert!(line.contains(&format!("  {shown}  ")), "{line}");
        }
    }

    /// A request's line has who asks, for what, for how long and why; once it is approved, what was given.
    #[test]
    fn an_access_request_is_shown_with_what_was_given() {
        let mut v = json!({
            "uid": "r1", "state": "pending", "kind": "member",
            "asker": {"kind": "user", "provider": "corp", "id": "ann"},
            "asked": {"role": "ops", "role_owner": "organization", "seconds": 7200,
                "node": {"kind": "organization", "org": "acme"}},
            "reason": "the disk is full", "reference": "T-1",
        });
        let line = |v: &Value| render(&ACCESS_REQUESTS, std::slice::from_ref(v));
        let shown = line(&v);
        for says in [
            "  pending  ",
            "  user:corp/ann  ",
            "  ops (organization's)  ",
            "  orgs/acme  ",
            "  2h  ",
            "the disk is full [T-1]",
        ] {
            assert!(shown.contains(says), "{says}: {shown}");
        }
        v["approved"] = json!({"role": "ops", "seconds": 1800, "until": "2026-12-28T10:30:00Z",
            "node": {"kind": "project", "org": "acme", "project": "web"}});
        v["state"] = json!("ended");
        v["ended"] = json!({"cause": "expired"});
        let shown = line(&v);
        for says in [
            "  ended (expired)  ",
            "  orgs/acme/projects/web  ",
            "  30m  2026-12-28T10:30:00Z  ",
        ] {
            assert!(shown.contains(says), "{says}: {shown}");
        }
        let unreadable = json!({"uid": "r2", "state": "unreadable"});
        assert!(line(&unreadable).contains("  unreadable  -  "));
        assert_eq!(actor_of(&json!({"kind": "platform"})), "the platform");
    }

    /// Of support the operators see which key asked, and both sides the role that was approved.
    #[test]
    fn a_request_of_support_is_shown_with_the_role_that_was_given() {
        let mut v = json!({
            "uid": "r1", "state": "active", "kind": "support",
            "asker": {"kind": "platform"}, "key": {"name": "laptop", "fingerprint": "x"},
            "asked": {"role": "editor", "seconds": 7200, "node": {"kind": "organization", "org": "acme"}},
            "approved": {"role": "viewer", "seconds": 1800, "until": "2026-12-28T10:30:00Z",
                "node": {"kind": "organization", "org": "acme"}},
            "reason": "the disk is full",
        });
        for (columns, who) in [
            (&ACCESS_REQUESTS, "  the platform  "),
            (&SUPPORT_REQUESTS, "  laptop  "),
        ] {
            let shown = render(columns, std::slice::from_ref(&v));
            assert!(
                shown.contains(who) && shown.contains("  viewer  "),
                "{shown}"
            );
            assert!(!shown.contains("editor"), "{shown}");
        }
        v["approved"] = Value::Null;
        assert!(render(&SUPPORT_REQUESTS, &[v]).contains("  editor  "));
    }

    /// Who is of another organization is never shown as the organization's own user of that name.
    #[test]
    fn a_person_of_another_organization_is_shown_with_it() {
        let who = |kind: &str| {
            json!({"kind": kind, "organization": "partner", "organization_uid": uuid::Uuid::max(),
                "provider": "corp", "provider_uid": uuid::Uuid::max(), "id": "ann"})
        };
        let own = json!({"kind": "user", "provider": "corp", "id": "ann"});
        for (who, shown) in [
            (who("user"), "user:partner:corp/ann"),
            (who("group"), "group:partner:corp/ann"),
            (own, "user:corp/ann"),
        ] {
            let v = json!({"spec": {"role": "viewer", "principal": who}, "status": {}});
            let line = render(&ROLE_BINDINGS, &[v]);
            assert!(line.contains(&format!("  {shown}  ")), "{line}");
            let of = |cell: String| assert_eq!(cell, shown);
            of(denied(serde_json::from_value(who).unwrap()));
        }
        let outside = json!({"kind": "external", "organization": "partner"});
        let outside = denied(serde_json::from_value(outside).unwrap());
        assert_eq!(outside, "external:partner");
    }

    /// #167 PR 6: one line per role of `status.roles`, from the view the server built: the
    /// placement as it decides and why, then the health's message; a role with neither is left
    /// out, and what the node chose (its error token) is cleaned for the terminal.
    #[test]
    fn role_lines_say_each_role_s_placement_and_health() {
        let placed = |p: Value, msg: &str| {
            json!({"role": "compute", "placement": p,
            "health": {"state": "x", "message": msg}})
        };
        let v = json!({"status": {"roles": [
            placed(json!({"set": "eligible", "effective": "ineligible", "from": "health",
                "reason": "starting"}), "starting: the node has not taken the role yet"),
            placed(json!({"set": "eligible", "effective": "ineligible", "from": "node"}), "ready"),
            placed(json!({"set": "ineligible", "effective": "ineligible", "from": "role"}), "ready"),
            placed(json!({"set": "eligible", "effective": "eligible"}), "ready, 12 instance(s)"),
            {"role": "controller", "health": {"state": "ready", "message": "ready: voter"}},
            {"role": "storage"},
            placed(json!({"effective": "ineligible", "from": "health", "reason": "error"}),
                "error: the node reports \u{1b}[2J"),
            // A `from` of a later release, with no reason.
            placed(json!({"effective": "ineligible", "from": "schedule"}), "ready"),
        ]}});
        assert_eq!(
            role_lines(&v),
            [
                "compute: ineligible (starting); starting: the node has not taken the role yet",
                "compute: ineligible (set on the node); ready",
                "compute: ineligible (set on the role); ready",
                "compute: eligible; ready, 12 instance(s)",
                "controller: ready: voter",
                "compute: ineligible (error); error: the node reports ^[[2J",
                "compute: ineligible; ready",
            ]
        );
        assert!(role_lines(&json!({"status": {}})).is_empty());
    }

    #[test]
    fn cells_cannot_hold_escapes() {
        let t = table(&["A"], &[vec!["\u{1b}[31mred\nline".into()]]);
        assert_eq!(t, "A\n^[[31mred line\n");
        assert_eq!(sanitize(b"ok\r\n\x07\x7f"), "ok\n^G^?");
        assert_eq!(
            sanitize("a\u{202e}b\u{200b}c\u{85}\u{e0041}".as_bytes()),
            "a\\u{202E}b\\u{200B}c\\u{0085}\\u{E0041}"
        );
    }

    #[test]
    fn json_keeps_valid_escapes() {
        let v = json!({"m": "a\u{202e}b\u{e0041}"});
        let t = pretty_json(&v);
        assert_eq!(t, "{\n  \"m\": \"a\\u202eb\\udb40\\udc41\"\n}");
        assert_eq!(serde_json::from_str::<Value>(&t).unwrap(), v);
    }

    /// 2027-01-01T00:00:00Z, the clock of the notes' tests.
    fn new_year() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_798_761_600).unwrap()
    }

    /// A controller whose node has not reported the keys it was given: under way until
    /// [`KEYS_REPORT_LIMIT`] after they were given, the advice from then on (#629).
    #[test]
    fn keys_not_reported_yet() {
        let v = json!({"members": [{"id": 4, "node": "c4", "kind": "controller",
            "state": "learner", "keys_sent": "2027-01-01T00:00:00Z"}]});
        let said = |seconds: i64| {
            let notes = member_notes(&v, new_year() + time::Duration::seconds(seconds));
            assert_eq!(notes.len(), 1, "{notes:?}");
            notes[0].clone()
        };
        // From a clock behind the controller's, through a normal promotion, to the limit.
        for seconds in [-60, 0, 140, 179] {
            let note = said(seconds);
            assert!(
                note.contains("under way and nothing has to be done"),
                "{seconds}: {note}"
            );
            assert!(!note.contains("away"), "{seconds}: {note}");
        }
        for seconds in [180, 3600] {
            let note = said(seconds);
            assert!(
                note.contains("take the role controller away and give it again"),
                "{seconds}: {note}"
            );
        }
    }

    /// The member list's table: Raft's columns as given, `-` when not known; the notes that go with
    /// it, cleaned for the terminal.
    #[test]
    fn members_and_their_health() {
        let leader = json!({"id": 1, "node": "c1", "kind": "controller", "state": "voter",
            "address": "192.0.2.1:7445", "since": "2026-01-01T00:00:00Z", "raft_role": "leader",
            "behind": 0});
        let standby = json!({"id": 2, "node": "s2", "kind": "non_voting", "state": "adding",
            "since": "2026-01-01T00:00:00Z", "raft_role": "not_in_raft"});
        let learner = json!({"id": 3, "node": "s3", "kind": "non_voting", "state": "ready",
            "address": "192.0.2.3:7445", "since": "2026-01-01T00:00:00Z", "raft_role": "learner",
            "behind": 2, "last_contact_ms": 1500});
        assert_eq!(
            render(&MEMBERS, &[leader, standby, learner.clone()]),
            "ID  NODE  KIND        STATE   PEER ADDRESS    RAFT         BEHIND  LAST CONTACT\n\
             1   c1    controller  voter   192.0.2.1:7445  leader       0       -\n\
             2   s2    non_voting  adding  -               not in raft  -       -\n\
             3   s3    non_voting  ready   192.0.2.3:7445  learner      2       1.5s\n"
        );
        let v = json!({"members": [], "raft_note": "not the leader\u{1b}[31m",
            "unreadable": [9, 12]});
        assert_eq!(
            member_notes(&v, new_year()),
            [
                "not the leader^[[31m",
                "member records that cannot be read: 9, 12"
            ]
        );
        assert!(member_notes(&json!({"members": []}), new_year()).is_empty());
        // How many voters may be down: the store works while a majority answers.
        let voter =
            |id: u64| json!({"id": id, "node": "c", "kind": "controller", "state": "voter"});
        for (n, said) in [
            (
                1,
                "1 voter: the store works while 1 of them answers, so it tolerates 0 down",
            ),
            (
                2,
                "2 voters: the store works while 2 of them answer, so it tolerates 0 down",
            ),
            (
                3,
                "3 voters: the store works while 2 of them answer, so it tolerates 1 down",
            ),
            (
                4,
                "4 voters: the store works while 3 of them answer, so it tolerates 1 down",
            ),
        ] {
            let v = json!({"members": (1..=n).map(voter).collect::<Vec<_>>()});
            let notes = member_notes(&v, new_year());
            assert_eq!(notes[0], said);
            // Exactly 2 voters: a warning that losing one needs a restore; never otherwise.
            if n == 2 {
                assert_eq!(notes.len(), 2, "{notes:?}");
                assert!(
                    notes[1].starts_with("warning: with 2 voters the store needs both")
                        && notes[1].contains("restore"),
                    "{notes:?}"
                );
            } else {
                assert_eq!(notes.len(), 1, "{notes:?}");
            }
        }
        // What each controller member that does not vote waits for; a voter and a standby: nothing.
        let at = |state: &str| {
            json!({"id": 4, "node": "c4", "kind": "controller", "state": state,
                "since": "2026-01-01T00:00:00Z"})
        };
        let mut given = at("learner");
        given["keys_sent"] = json!("2026-01-02T00:00:00Z");
        let v = json!({"members": [at("voter"), at("removing"), learner.clone(), at("adding"),
            at("learner"), given, at("ready")]});
        let notes = member_notes(&v, new_year());
        assert_eq!(notes.len(), 5, "{notes:?}");
        assert!(notes[0].starts_with("1 voter:"));
        assert!(notes[1].starts_with("member 4 (c4), a controller: waits to be added"));
        assert!(notes[2].contains("waits for the keys a leader needs"));
        assert!(notes[3].contains("has not reported that it holds them"));
        assert!(notes[4].contains("waits to be made a voter: its node must run the controller's"));
    }

    /// The notes on removals of member roles that are not over: the state, since when, what the
    /// node reports (each token in words, `clearing` with its reason) and what its machine may
    /// still hold; a mark that cannot be read; a current member its node reports cleared. Cleaned
    /// for the terminal.
    #[test]
    fn removals_that_are_not_over() {
        let removed = |reports: Option<&str>| {
            let mut m = json!({"id": 5, "node": "s5", "kind": "controller", "state": "removed",
                "since": "2026-01-01T00:00:00Z", "removal": "in_progress",
                "may_hold": ["store", "member_keys", "ca_key", "platform_key"]});
            if let Some(r) = reports {
                m["node_reports"] = json!(r);
            }
            m
        };
        for (reports, said) in [
            (
                Some("not_reported"),
                "its node: no report (earlier release, or see the node's log)",
            ),
            (Some("held"), "its node: holds a membership"),
            (Some("clearing:busy"), "its node: still clearing it (busy)"),
            (
                Some("cleared"),
                "its node: reports cleared (cluster not checked)",
            ),
            (
                Some("nothing"),
                "its node: holds nothing, but has not reported this membership cleared",
            ),
            (
                Some("unknown_parts"),
                "its node: reports a part this release does not know",
            ),
            (None, "its node: nothing known"),
        ] {
            let notes = member_notes(&json!({"members": [removed(reports)]}), new_year());
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(
                notes[0].starts_with(
                    "member 5 (s5), its role being removed: in progress since \
                     2026-01-01T00:00:00Z; "
                ) && notes[0].contains(said)
                    && notes[0].ends_with(
                        "; its machine may still hold a copy of the store, its member keys, \
                         the cluster CA's key, the platform key"
                    ),
                "{reports:?}: {notes:?}"
            );
        }
        let mut unreadable = removed(Some("held\u{1b}[31m"));
        unreadable["removal"] = json!("failed");
        unreadable["removal_error"] = json!("mark 5 cannot be read: nothing is decided from it");
        let notes = member_notes(&json!({"members": [unreadable]}), new_year());
        assert!(
            notes[0].contains("failed since")
                && notes[0].contains("its node: held^[[31m")
                && notes[0].ends_with("; mark 5 cannot be read: nothing is decided from it"),
            "{notes:?}"
        );
        // A current member: a note only when its node reports it cleared.
        let current = |reports: &str| {
            json!({"members": [{"id": 6, "node": "s6", "kind": "non_voting", "state": "ready",
                "since": "2026-01-01T00:00:00Z", "node_reports": reports}]})
        };
        assert_eq!(
            member_notes(&current("cleared"), new_year()),
            [
                "member 6 (s6): cleared on the node: renew it (`torngat member renew`) or take its \
              role away"
            ]
        );
        for other in ["held", "nothing", "not_reported"] {
            assert!(
                member_notes(&current(other), new_year()).is_empty(),
                "{other}"
            );
        }
    }

    /// The text of force and forget (owner's decision Q85 a), fixed: what ending the wait does and
    /// what may remain, from the removal's `may_hold` tokens (a standby's, a controller's whose
    /// keys are not revoked, a token this client does not know shown as it is, nothing said to
    /// remain once the node reported it cleared); cleaned for the terminal.
    #[test]
    fn the_end_of_a_wait_names_what_may_remain() {
        let r = |held: Value| json!({"node": "n2", "member": 7, "may_hold": held});
        assert_eq!(
            end_wait_text(&r(json!(["store", "member_keys"]))),
            "The cluster stops waiting for n2 (member 7). Nothing is erased on it. It may still \
             hold a copy of the store and its member keys. Run `torngatd member reset` on that \
             machine, or wipe it."
        );
        assert_eq!(
            end_wait_text(&r(json!([
                "store",
                "member_keys",
                "ca_key",
                "platform_key"
            ]))),
            "The cluster stops waiting for n2 (member 7). Nothing is erased on it. It may still \
             hold a copy of the store, its member keys, the cluster CA's key and the platform key. \
             They are not revoked. Run `torngatd member reset` on that machine, or wipe it."
        );
        assert!(
            end_wait_text(&r(json!(["store", "member_keys", "tpm_seal"])))
                .contains("a copy of the store, its member keys and tpm_seal.")
        );
        assert_eq!(
            end_wait_text(&json!({"node": "n2", "member": 7})),
            "The cluster stops waiting for n2 (member 7). Nothing is erased on it."
        );
        assert!(end_wait_text(&json!({"node": "n\u{1b}[2", "member": 7})).contains("n^[[2"));
    }

    /// The removals as a table (running, ended) and the line under it: what a waiting one's node
    /// reports; what a forced or forgotten one's machine may still hold, or that its node reported
    /// it cleared since; nothing more for one done by the node's report.
    #[test]
    fn removals_and_their_lines() {
        let running = json!({"node": "n1", "role": "standby-controller", "member": 4,
            "state": "in_progress", "since": "2026-01-01T00:00:00Z",
            "limit": "2026-01-01T00:10:00Z", "node_reports": "held",
            "may_hold": ["store", "member_keys"]});
        assert_eq!(
            render(&REMOVALS, std::slice::from_ref(&running)),
            "NODE  ROLE                MEMBER  STATE        SINCE                 LIMIT                 NODE REPORTS\n\
             n1    standby-controller  4       in progress  2026-01-01T00:00:00Z  2026-01-01T00:10:00Z  held\n"
        );
        assert_eq!(
            removal_line(&running).unwrap(),
            "member 4 (n1): its node holds a membership"
        );
        let forced = json!({"node": "n1", "role": "controller", "member": 4, "state": "forced",
            "how": "forced", "ended": "2026-01-02T00:00:00Z", "by": "torngatk1-sha256:ab",
            "since": "2026-01-01T00:00:00Z", "node_reports": "held",
            "may_hold": ["store", "member_keys", "ca_key", "platform_key"]});
        assert_eq!(
            render(&ENDED_REMOVALS, std::slice::from_ref(&forced)),
            "NODE  ROLE        MEMBER  STATE   HOW     ENDED                 BY\n\
             n1    controller  4       forced  forced  2026-01-02T00:00:00Z  torngatk1-sha256:ab\n"
        );
        assert_eq!(
            removal_line(&forced).unwrap(),
            "member 4 (n1), forced: its machine may still hold a copy of the store, its member \
             keys, the cluster CA's key and the platform key; run `torngatd member reset` there, \
             or wipe it"
        );
        let mut since = forced.clone();
        since["how"] = json!("forgotten");
        since["node_reports"] = json!("cleared");
        since.as_object_mut().unwrap().remove("may_hold");
        assert_eq!(
            removal_line(&since).unwrap(),
            "member 4 (n1), forgotten: since reported cleared"
        );
        let done = json!({"node": "n1", "member": 4, "state": "done", "how": "never_joined",
            "node_reports": "nothing"});
        assert_eq!(removal_line(&done), None);
        assert_eq!(
            render(&ENDED_REMOVALS, &[done]).lines().nth(1).unwrap(),
            "n1    -     4       done   never joined  -      -"
        );
        // A mark that cannot be read: its error, before anything its state would say.
        let mut odd = running.clone();
        odd["error"] = json!(
            "cleared mark platform/raft/cleared/4 is not in a form this version reads: nothing is decided from it"
        );
        assert_eq!(
            removal_line(&odd).unwrap(),
            "member 4 (n1): its mark cannot be read: cleared mark platform/raft/cleared/4 is not \
             in a form this version reads: nothing is decided from it"
        );
        assert_eq!(
            render(&ENDED_REMOVALS, &[odd]).lines().nth(1).unwrap(),
            "n1    standby-controller  4       in progress  -    -      -"
        );
    }

    #[test]
    fn nodes_and_pools() {
        let node = json!({"metadata": {"name": "n1"}, "spec": {"roles": []},
            "status": {"phase": "active", "agent_version": "2026.1.0"}});
        assert_eq!(
            render(&NODES, &[node]),
            "NAME  PHASE   REACHABLE  ROLES  AGENT VERSION  OS  TARGET  PLATFORM  HOST UPDATE  PLACEMENT  CERTIFICATE EXPIRES\n\
             n1    active  -          -      2026.1.0       -   -       -         -            eligible   -\n"
        );
        // The node's own placement as set (#167): `eligible` when the field is absent.
        let closed = json!({"metadata": {"name": "n2"}, "spec": {"roles": ["compute"],
            "placement": "ineligible", "role_placement": {"compute": "ineligible"}},
            "status": {"phase": "active"}});
        assert_eq!(placement(&closed), "ineligible");
        // Roles, comma-separated; `-` for none.
        let two = json!({"spec": {"roles": ["controller", "compute"]}});
        assert_eq!(roles(&two), "controller,compute");
        assert_eq!(roles(&json!({"spec": {"roles": []}})), "-");
        let cert = |warning| {
            json!({"metadata": {"name": "n1"}, "status": {"certificate": {
                "expire_time": "2027-11-30T05:23:51Z", "renew_time": "2027-08-01T05:23:51Z",
                "warning": warning}}})
        };
        assert_eq!(certificate(&cert(false)), "2027-11-30");
        assert_eq!(certificate(&cert(true)), "2027-11-30 WARNING");
        let pool = json!({"metadata": {"name": "p"}, "spec": {"node": "n1", "driver": "lvm"},
            "status": {"capacity_bytes": 3u64 << 30, "health": {"state": "healthy"}}});
        assert_eq!(
            render(&POOLS, &[pool]),
            "NAME  NODE  DRIVER  HEALTH   CAPACITY GIB\np     n1    lvm     healthy  3.0\n"
        );
    }

    /// #167 PR 7: `node list` shows whether the leader hears each node, `-` before its first
    /// registration.
    #[test]
    fn nodes_show_their_reachability() {
        let node = |name: &str, reachability: Value| {
            json!({"metadata": {"name": name}, "spec": {"roles": []},
                "status": {"phase": "active", "reachability": reachability}})
        };
        let rows = render(
            &NODES,
            &[
                node(
                    "n1",
                    json!({"state": "online", "since": "2026-12-14T10:00:00Z"}),
                ),
                node(
                    "n2",
                    json!({"state": "offline", "since": "2026-12-14T10:01:00Z",
                        "last_seen": "2026-12-14T10:00:00Z"}),
                ),
                node("n3", Value::Null),
            ],
        );
        let column: Vec<&str> = rows
            .lines()
            .map(|l| l.split_whitespace().nth(2).unwrap())
            .collect();
        assert_eq!(column, ["REACHABLE", "online", "offline", "-"]);
    }

    #[test]
    fn a_staged_update_shows_as_staged() {
        let node = json!({"metadata": {"name": "n1"}, "spec": {"roles": []},
            "status": {"phase": "active", "host": {"os_version": "2026.1.0",
                "last_update": {"state": "staged", "version": "2026.2.0"}}}});
        assert_eq!(host_update(&node), "staged 2026.2.0");
        let interrupted = json!({"status": {"host": {"last_update":
            {"state": "failed", "version": "2026.2.0", "reason": "write_interrupted"}}}});
        assert_eq!(host_update(&interrupted), "FAILED 2026.2.0");
    }

    #[test]
    fn nodes_show_the_host_and_a_failed_update() {
        let node = |name: &str, update: Value| {
            json!({"metadata": {"name": name}, "spec": {"roles": []},
                "status": {"phase": "active", "agent_version": "2026.1.1", "host": {
                    "os_version": "2026.1.0", "platform_version": "2026.1.1",
                    "slots": {"booted": "a", "a": {"contents": "image", "version": "2026.1.0"},
                              "b": {"contents": "image", "version": "2026.2.0"}},
                    "last_update": update}}})
        };
        let failed = node(
            "n1",
            json!({"state": "failed", "version": "2026.2.0", "reason": "not_marked_good"}),
        );
        let trial = node("n2", json!({"state": "trial", "version": "2026.1.0"}));
        let none = node("n3", json!({"state": "none"}));
        let unknown = node(
            "n4",
            json!({"state": "unknown", "reason": "slots_inconsistent"}),
        );
        let not_host = json!({"metadata": {"name": "n5"}, "spec": {"roles": []},
            "status": {"phase": "active", "agent_version": "2026.1.1"}});
        assert_eq!(
            render(&NODES, &[failed, trial, none, unknown, not_host]),
            "NAME  PHASE   REACHABLE  ROLES  AGENT VERSION  OS        TARGET  PLATFORM  HOST UPDATE                  PLACEMENT  CERTIFICATE EXPIRES\n\
             n1    active  -          -      2026.1.1       2026.1.0  -       2026.1.1  FAILED 2026.2.0              eligible   -\n\
             n2    active  -          -      2026.1.1       2026.1.0  -       2026.1.1  trial 2026.1.0               eligible   -\n\
             n3    active  -          -      2026.1.1       2026.1.0  -       2026.1.1  none                         eligible   -\n\
             n4    active  -          -      2026.1.1       2026.1.0  -       2026.1.1  unknown: slots_inconsistent  eligible   -\n\
             n5    active  -          -      2026.1.1       -         -       -         -                            eligible   -\n"
        );
        // The target host version, set by an administrator, shows beside the running one.
        let mut targeted = node("n7", json!({"state": "none"}));
        targeted["spec"]["host_version"] = json!("2026.2.0");
        assert_eq!(
            render(&NODES, &[targeted]),
            "NAME  PHASE   REACHABLE  ROLES  AGENT VERSION  OS        TARGET    PLATFORM  HOST UPDATE  PLACEMENT  CERTIFICATE EXPIRES\n\
             n7    active  -          -      2026.1.1       2026.1.0  2026.2.0  2026.1.1  none         eligible   -\n"
        );
        // A reason this version does not define is not shown as given.
        for reason in ["verified_by_tpm", "boot_unreadable_\u{1b}"] {
            let n = node("n6", json!({"state": "unknown", "reason": reason}));
            assert_eq!(host_update(&n), "unknown: other", "{reason}");
        }
        for reason in KNOWN_UNKNOWN_REASONS {
            let n = node("n6", json!({"state": "unknown", "reason": reason}));
            assert_eq!(host_update(&n), format!("unknown: {reason}"));
        }
        // What a server says cannot drive the terminal, whatever it is.
        let mut bad = node(
            "n4",
            json!({"state": "\u{1b}[2J", "version": "2026.2.0\u{202e}"}),
        );
        bad["status"]["host"]["os_version"] = json!("\u{1b}]0;x\u{7}");
        let t = render(&NODES, &[bad]);
        assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t}");
        assert!(
            t.contains("^[]0;x^G") && t.contains("^[[2J 2026.2.0\\u{202E}"),
            "{t}"
        );
    }

    #[test]
    fn a_volume_type_being_deleted_shows_as_deleting() {
        let fast = json!({"metadata": {"name": "fast"}, "spec": {"pools": ["a", "b"]}});
        let mut old = json!({"metadata": {"name": "old"}, "spec": {"pools": ["a"]}});
        old["metadata"]["delete_time"] = json!("2026-12-22T10:00:00Z");
        assert_eq!(
            render(&VOLUME_TYPES, &[fast, old]),
            "NAME  PHASE     POOLS  DESCRIPTION\n\
             fast  active    a,b    -\n\
             old   deleting  a      -\n"
        );
    }

    #[test]
    fn catalog() {
        let image = json!({"metadata": {"name": "debian"}, "spec": {"description": "Debian 13"},
            "status": {"size_bytes": 2u64 << 30}});
        assert_eq!(
            render(&CATALOG_IMAGES, &[image]),
            "NAME    SIZE GIB  DESCRIPTION\ndebian  2.0       Debian 13\n"
        );
        let fast = json!({"metadata": {"name": "fast"},
            "spec": {"description": "local", "limits": {"iops": {"value": 9}}}});
        assert_eq!(
            render(&CATALOG_VOLUME_TYPES, &[fast]),
            "NAME  LIMITS  DESCRIPTION\nfast  yes     local\n"
        );
        let public =
            json!({"metadata": {"name": "public"}, "spec": {"pool": {"scope": "external"}}});
        assert_eq!(
            render(&CATALOG_NETWORKS, &[public]),
            "NAME    ADDRESSES\npublic  external\n"
        );
    }

    #[test]
    fn images() {
        let img = json!({"metadata": {"name": "debian"}, "spec": {"volume_type": "fast"},
            "status": {"phase": "ready", "format": "qcow2", "size_bytes": 2u64 << 30}});
        let pending = json!({"metadata": {"name": "new"}, "spec": {"volume_type": "fast"},
            "status": {"phase": "pending"}});
        assert_eq!(
            render(&IMAGES, &[img, pending]),
            "NAME    TYPE  PHASE    FORMAT  SIZE GIB\n\
             debian  fast  ready    qcow2   2.0\n\
             new     fast  pending  -       -\n"
        );
    }

    #[test]
    fn networks() {
        let host = json!({"metadata": {"name": "n1-provider"},
            "spec": {"node": "n1", "uplink": "eno2", "vlan": 100, "mtu": 1500,
                "roles": ["provider", "tenant"], "physnet": "physnet1"},
            "status": {"ready": true}});
        assert_eq!(
            render(&HOST_NETWORKS, &[host]),
            "NAME         NODE  UPLINK  VLAN  ROLES            READY\n\
             n1-provider  n1    eno2    100   provider,tenant  yes\n"
        );
        let provider = json!({"metadata": {"name": "public"},
            "spec": {"physnet": "physnet1", "pool": {"scope": "external", "cidr": "203.0.113.0/24"},
                "tenants": true}, "status": {}});
        assert_eq!(
            render(&PROVIDER_NETWORKS, &[provider]),
            "NAME    PHYSNET   VLAN  CIDR            TENANTS  EGRESS\n\
             public  physnet1  -     203.0.113.0/24  yes      no\n"
        );
        let lan =
            json!({"metadata": {"name": "lan"}, "spec": {"private": {"cidr": "192.0.2.0/24"}}});
        let wan = json!({"metadata": {"name": "wan"}, "spec": {"provider": {"network": "public"}}});
        assert_eq!(
            render(&NETWORKS, &[lan, wan]),
            "NAME  KIND      CIDR          PROVIDER NETWORK\n\
             lan   private   192.0.2.0/24  -\n\
             wan   provider  -             public\n"
        );
    }

    #[test]
    fn missing_fields_are_dashes() {
        let vol = json!({"metadata": {"name": "v"}, "spec": {"volume_type": "fast", "size_gib": 10},
            "status": {"phase": "ready"}});
        assert_eq!(
            render(&VOLUMES, &[vol]),
            "NAME  TYPE  SIZE GIB  PHASE  ATTACHED TO\nv     fast  10        ready  -\n"
        );
    }

    /// A removal of `compute` whose record cannot be read: its row says so where its time would
    /// be (not the epoch the API puts there), and the line under the table gives the error.
    #[test]
    fn an_unreadable_compute_removal_shows_no_time() {
        let bad = json!({"node": "n1", "role": "compute", "state": "requested",
            "since": "1970-01-01T00:00:00Z",
            "error": "the removal record platform/roleremovals/n1/compute cannot be read"});
        let table = render(&REMOVALS, std::slice::from_ref(&bad));
        assert!(!table.contains("1970"), "{table}");
        assert!(
            table.lines().nth(1).unwrap().contains("cannot be read"),
            "{table}"
        );
        assert_eq!(
            removal_line(&bad).unwrap(),
            "removal of compute (n1): the removal record platform/roleremovals/n1/compute cannot \
             be read"
        );
    }

    /// While an instance is not reported stopped, the line names its node and says that it may run;
    /// it never says that anything is off.
    #[test]
    fn the_cli_never_says_off_before_the_nodes_report() {
        let line = |instances: Value| {
            let line = suspension_line(
                &json!({"organization": "acme", "project": "web", "uid": "u",
                "instances": instances}),
            );
            assert!(!line.replace("cut off", "").contains(" off"), "{line}");
            line
        };
        let some = json!({"total": 5, "not_placed": 1, "reported_stopped": 2,
            "not_reported_stopped": 2, "nodes": ["n1", "n\u{1b}2"]});
        let said = line(some);
        assert!(said.contains("2 may still run, on: n1, n^[2."), "{said}");
        let all = json!({"total": 3, "not_placed": 1, "reported_stopped": 2,
            "not_reported_stopped": 0, "nodes": []});
        let said = line(all);
        assert!(said.ends_with("0 not reported stopped."), "{said}");
        assert!(line(json!({"total": 0})).ends_with("There is no instance in it."));
        assert!(line(Value::Null).contains("is not known"));
        let damaged = suspension_line(&json!({"organization": "acme"}));
        assert!(
            damaged.contains("torngat suspension resume acme --reason"),
            "{damaged}"
        );
    }

    /// The line before a resume says why the suspension was made, if that is known, with nothing the
    /// terminal would act on.
    #[test]
    fn the_line_before_a_resume_says_the_reason() {
        let mut v = json!({"organization": "acme", "by": "admin:ops", "time": "T"});
        let line = lifting_line(&v, "u1");
        assert!(line.contains("made by admin:ops at T. If"), "{line}");
        v["reason"] = "unpaid\u{1b}[2J".into();
        let line = lifting_line(&v, "u1");
        assert!(
            line.contains("at T, for the reason \"unpaid^[[2J\". If"),
            "{line}"
        );
        assert!(
            line.contains("torngat suspension resume u1 --reason"),
            "{line}"
        );
    }

    /// A resume says when what it was on stays suspended by another suspension: a project by its
    /// organization's, an organization's projects by their own.
    #[test]
    fn a_resume_says_what_stays_suspended() {
        let of = |project: &str| json!({"organization": "acme", "project": project});
        let org = json!({"organization": "acme"});
        let free = "No other is on";
        for (resumed, left, want) in [
            (&org, vec![], free),
            (&of("web"), vec![of("db")], free),
            (
                &of("web"),
                vec![of("web")],
                "but acme/web is still suspended",
            ),
            (
                &of("web"),
                vec![org.clone(), of("db")],
                "but acme is still suspended",
            ),
            (
                &org,
                vec![of("a"), of("b")],
                "but acme/a and 1 more are still",
            ),
        ] {
            let line = lifted_line(resumed, Some(&left));
            assert!(line.contains(want), "{line}");
        }
        assert!(lifted_line(&org, None).contains("is not known"));
        // One left that refuses changes alone stops nothing; nor did one resumed that did.
        let changes = json!({"organization": "acme", "level": "changes"});
        let web = of("web");
        for (resumed, left, want) in [
            (
                &web,
                vec![changes.clone()],
                "still refused by the one on acme: what should run starts again.",
            ),
            (
                &web,
                vec![changes.clone(), of("web")],
                "but acme/web is still suspended",
            ),
            (
                &changes,
                vec![],
                "this suspension was not stopping any instance.",
            ),
        ] {
            let line = lifted_line(resumed, Some(&left));
            assert!(line.contains(want), "{line}");
        }
    }
}
