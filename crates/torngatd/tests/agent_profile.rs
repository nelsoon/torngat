//! The node agent's AppArmor profiles as the platform extension ships them (#144 step 1, S1-9b,
//! docs/SECURITY-NOTES.md N9): `image/sysext/tree/usr/lib/torngat/apparmor.d/`, one file of six
//! profiles (`torngat-agent` and the five tools stacked on it) and their rule files. These hold
//! the files' text to what N9 states; what the kernel does with them was seen on one node in the
//! development loop (docs/lab/2026-12-12-s1-9b-profiles.md; lab scenarios for it are planned for
//! the batched lab run), and that they parse is checked by the extension's build and
//! `scripts/test-image-keys.sh` (the `profile, …` cases).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The five tools, each stacked on `torngat-agent` under a profile of its own (Q75 b), with the
/// programs that run under it.
const TOOLS: [(&str, &[&str]); 5] = [
    ("lvm", &["/usr/sbin/lvm"]),
    ("cryptsetup", &["/usr/sbin/cryptsetup"]),
    ("zfs", &["/usr/sbin/zfs", "/usr/sbin/zpool"]),
    ("ip", &["/usr/bin/ip"]),
    ("nft", &["/usr/sbin/nft"]),
];
/// The programs the code names by a link, and the file the link resolves to on the image (Debian 13,
/// merged `/usr`; seen in the loop). AppArmor matches an exec, and a deny of one, against the
/// resolved file: a rule on the link's name never applies.
const RESOLVED: [(&str, &str); 2] = [
    ("/usr/sbin/ip", "/usr/bin/ip"),
    ("/usr/sbin/modprobe", "/usr/bin/kmod"),
];
/// `program` as AppArmor sees it at exec.
fn resolved(program: &str) -> &str {
    RESOLVED
        .iter()
        .find(|(link, _)| *link == program)
        .map_or(program, |(_, file)| file)
}
/// The rule file the base image writes at each boot (`apparmor-root`), included by its absolute
/// path: the one include that is not under the extension's directory.
const ROOT_DEVICE: &str = "include \"/run/torngat-apparmor/root-device\"";
/// The one flag, on the agent's and `ip`'s profiles only (Q192 a).
const DISCONNECTED: &str = "flags=(attach_disconnected.path=/disconnected/)";

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn profiles_dir() -> PathBuf {
    repo("image/sysext/tree/usr/lib/torngat/apparmor.d")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map_err(|e| format!("{}: {e}", path.display()))
        .unwrap()
}

/// The profile file the loader loads.
fn main_file() -> String {
    read(&profiles_dir().join("torngat-agent"))
}

/// A rule file (`rules/NAME`).
fn rules(name: &str) -> String {
    read(&profiles_dir().join("rules").join(name))
}

/// The rule files of every profile, by profile name (`torngat-agent`, `torngat-agent-lvm`, ...).
fn rule_files() -> Vec<(String, String)> {
    std::iter::once("agent")
        .chain(TOOLS.iter().map(|(t, _)| *t))
        .map(|n| (n.to_owned(), rules(n)))
        .collect()
}

fn profile_name(rules: &str) -> String {
    if rules == "agent" {
        "torngat-agent".to_owned()
    } else {
        format!("torngat-agent-{rules}")
    }
}

/// The statements of a file, comments and blank lines left out, each trimmed.
fn statements(text: &str) -> Vec<&str> {
    text.lines()
        .map(|l| l.split_once('#').map_or(l, |(code, _)| code).trim())
        .filter(|l| !l.is_empty())
        .collect()
}

/// The comment-free statements of a file, also with a quoted `#` left in (an include's path).
fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Expands `{a,b}` alternations (nested or not), as AppArmor reads them.
fn expand(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_owned()];
    };
    let mut depth = 0;
    let mut close = None;
    let mut parts = Vec::new();
    let mut start = open + 1;
    for (i, c) in pattern[open..].char_indices().map(|(i, c)| (i + open, c)) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    parts.push(&pattern[start..i]);
                    close = Some(i);
                    break;
                }
            }
            ',' if depth == 1 => {
                parts.push(&pattern[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    let close = close.expect("an unbalanced alternation");
    let (head, tail) = (&pattern[..open], &pattern[close + 1..]);
    parts
        .iter()
        .flat_map(|p| expand(&format!("{head}{p}{tail}")))
        .collect()
}

/// Whether `path` matches the AppArmor glob `glob` (alternations expanded first): `*` any run of
/// characters but `/`, `**` any run, `?` one character but `/`, `[...]` and `[^...]` one character
/// (ranges `a-z`).
fn matches(glob: &str, path: &str) -> bool {
    fn class(set: &[char], c: char) -> bool {
        let (neg, set) = match set.first() {
            Some('^') => (true, &set[1..]),
            _ => (false, set),
        };
        let mut found = false;
        let mut i = 0;
        while i < set.len() {
            if i + 2 < set.len() && set[i + 1] == '-' {
                found |= set[i] <= c && c <= set[i + 2];
                i += 3;
            } else {
                found |= set[i] == c;
                i += 1;
            }
        }
        found != neg
    }
    fn go(g: &[char], p: &[char]) -> bool {
        match g.first() {
            None => p.is_empty(),
            Some('*') if g.get(1) == Some(&'*') => (0..=p.len()).any(|n| go(&g[2..], &p[n..])),
            Some('*') => (0..=p.len())
                .take_while(|&n| n == 0 || p[n - 1] != '/')
                .any(|n| go(&g[1..], &p[n..])),
            Some('?') => p.first().is_some_and(|&c| c != '/') && go(&g[1..], &p[1..]),
            Some('[') => {
                let end = g.iter().position(|&c| c == ']').expect("an open class");
                p.first().is_some_and(|&c| c != '/' && class(&g[1..end], c))
                    && go(&g[end + 1..], &p[1..])
            }
            Some(&c) => p.first() == Some(&c) && go(&g[1..], &p[1..]),
        }
    }
    let p: Vec<char> = path.chars().collect();
    expand(glob).iter().any(|g| {
        let g: Vec<char> = g.chars().collect();
        go(&g, &p)
    })
}

/// A file rule: its path glob and its permissions; `None` for any other statement.
fn file_rule(statement: &str) -> Option<(bool, &str, &str)> {
    let s = statement.strip_suffix(',')?;
    let (deny, s) = match s.strip_prefix("deny ") {
        Some(rest) => (true, rest.trim()),
        None => (false, s.strip_prefix("owner ").unwrap_or(s).trim()),
    };
    if !s.starts_with('/') {
        return None;
    }
    let (path, perms) = s.split_once(char::is_whitespace)?;
    Some((deny, path, perms.trim()))
}

/// The file rules of a profile: `rules/base` and its own rule file (`agent`, `lvm`, ...), each as
/// (denied, glob, permissions); the permissions are the rule's first word only (an exec rule's
/// target is not a permission).
fn profile_rules(name: &str) -> Vec<(bool, String, String)> {
    [rules("base"), rules(name)]
        .iter()
        .flat_map(|text| {
            statements(text)
                .into_iter()
                .filter_map(file_rule)
                .map(|(deny, glob, perms)| {
                    let perms = perms.split_whitespace().next().unwrap_or_default();
                    (deny, glob.to_owned(), perms.to_owned())
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether profile `name` has an allow rule for `perm` on `path`.
fn allows(name: &str, path: &str, perm: char) -> bool {
    profile_rules(name)
        .iter()
        .any(|(deny, glob, perms)| !deny && perms.contains(perm) && matches(glob, path))
}

/// Whether profile `name` has a deny rule for `perm` on `path`.
fn denies(name: &str, path: &str, perm: char) -> bool {
    profile_rules(name)
        .iter()
        .any(|(deny, glob, perms)| *deny && perms.contains(perm) && matches(glob, path))
}

/// The capabilities a rule file allows (its `capability` rules but the denied ones).
fn capabilities(text: &str) -> BTreeSet<String> {
    statements(text)
        .iter()
        .filter_map(|s| s.strip_prefix("capability "))
        .flat_map(|s| s.trim_end_matches(',').split_whitespace())
        .map(String::from)
        .collect()
}

/// Q75 b: the agent's capabilities are exactly the unit's bound, and each tool's are the ones its
/// work needs, a subset of the agent's (a stack cannot grant: every capability must pass both).
/// `rules/base` allows none.
#[test]
fn the_agent_s_capabilities_are_the_unit_s_bound() {
    let unit = read(&repo(
        "image/sysext/tree/usr/lib/systemd/system/torngatd.service",
    ));
    let bound: BTreeSet<String> = statements(&unit)
        .iter()
        .filter_map(|l| l.strip_prefix("CapabilityBoundingSet="))
        .flat_map(|v| v.split_whitespace())
        .map(|c| c.trim_start_matches("CAP_").to_lowercase())
        .collect();
    assert_eq!(bound.len(), 4, "{bound:?}");
    let agent = capabilities(&rules("agent"));
    assert_eq!(agent, bound);
    for (tool, want) in [
        ("lvm", &["ipc_lock", "sys_admin"][..]),
        ("cryptsetup", &["ipc_lock", "sys_admin"]),
        ("zfs", &["sys_admin"]),
        ("ip", &["net_admin", "sys_admin"]),
        ("nft", &["net_admin"]),
    ] {
        let got = capabilities(&rules(tool));
        let want: BTreeSet<String> = want.iter().map(|c| (*c).to_owned()).collect();
        assert_eq!(got, want, "{tool}");
        assert!(got.is_subset(&agent), "{tool}");
    }
    assert!(capabilities(&rules("base")).is_empty());
}

/// Q166 a, and the loader's contract (the base image's `apparmor-load`, `--base` this directory):
/// six profiles, each with a bare name (no attachment: they are reached only by the unit and by
/// the agent's exec rules) and no flags but one: `attach_disconnected` with the fixed name
/// `/disconnected/` on the agent's and `ip`'s profiles, which `ip netns add` needs for its own
/// `/proc/self/ns/net` and its bind mount's source (owner's decision Q192 a, lab L0 5). No complain
/// mode, no other flag. Those two allow that one name and nothing under it, so a file of a detached
/// mount (`/disconnected/<path>`) stays refused (M6); no other profile names it. Every
/// include in the `<…>` form, naming a file of the extension, but the root device's rule by its
/// absolute path, a plain include (never "if exists") in each profile whose rules name a
/// device-mapper node; nothing from `/etc/apparmor`, no abstraction, tunable or variable. The file
/// starts with the `abi` line naming the feature list captured from the kernel, by version. A
/// quoted relative include does not load under the loader (it resolves against its working
/// directory).
#[test]
fn no_profile_has_a_flag_an_attachment_or_an_include_outside_the_extension() {
    let main = main_file();
    let main_code = code_lines(&main);
    let abi = main_code.first().copied().unwrap_or_default();
    let name = abi
        .strip_prefix("abi <abi/")
        .and_then(|s| s.strip_suffix(">,"));
    assert!(
        name.is_some(),
        "the file does not start with its abi line: {abi:?}"
    );
    let name = name.unwrap();
    assert!(
        name.starts_with("kernel-")
            && name.split('-').nth(1).is_some_and(|v| v
                .split('.')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))),
        "the feature list is named by its kernel's version: {name}"
    );
    assert!(profiles_dir().join("abi").join(name).is_file(), "{name}");
    assert_eq!(
        main_code.iter().filter(|l| l.starts_with("abi ")).count(),
        1
    );

    // The six headers: `profile NAME {`, nothing between the name and the brace.
    let headers: Vec<&str> = main_code
        .iter()
        .filter(|l| l.starts_with("profile "))
        .copied()
        .collect();
    let want: Vec<String> = rule_files()
        .iter()
        .map(|(r, _)| match r.as_str() {
            "agent" | "ip" => format!("profile {} {DISCONNECTED} {{", profile_name(r)),
            _ => format!("profile {} {{", profile_name(r)),
        })
        .collect();
    assert_eq!(headers, want);
    // The one name of a path-less file the two allow, and only them: read it, bind it to a
    // namespace file. Nothing else names it.
    for (r, text) in rule_files() {
        let named: Vec<&str> = statements(&text)
            .into_iter()
            .filter(|s| s.contains("/disconnected"))
            .collect();
        let want: Vec<&str> = match r.as_str() {
            "agent" | "ip" => vec![
                "/disconnected/ r,",
                "mount options=(rw, bind) /disconnected/ -> /run/netns/?*,",
            ],
            _ => vec![],
        };
        assert_eq!(named, want, "{r}");
    }
    // Each block: base, its own rules, and the root device's rule when its rules name dm nodes.
    let mut blocks = main.split("\nprofile ").skip(1);
    for (r, text) in rule_files() {
        let block = blocks.next().unwrap();
        let block = &block[..block.find("\n}").unwrap()];
        let includes: Vec<&str> = code_lines(block)
            .into_iter()
            .filter(|l| l.starts_with("include"))
            .collect();
        let mut want = vec![
            "include <rules/base>".to_owned(),
            format!("include <rules/{r}>"),
        ];
        if text.contains("/dev/dm-") {
            want.push(ROOT_DEVICE.to_owned());
        }
        assert_eq!(includes, want, "{r}");
        assert_eq!(
            code_lines(block).len(),
            1 + want.len(),
            "{r}: a block holds its includes only"
        );
    }

    let mut files = Vec::new();
    walk(&profiles_dir(), &mut files);
    for file in files
        .iter()
        .filter(|f| !f.starts_with(profiles_dir().join("abi")))
    {
        let text = read(file);
        for l in code_lines(&text) {
            if headers.contains(&l) {
                continue;
            }
            for bad in [
                "flags=",
                "<abstractions/",
                "<tunables/",
                "@{",
                "/etc/apparmor",
                "if exists",
            ] {
                assert!(!l.contains(bad), "{}: {l}", file.display());
            }
            if l.starts_with("include") || l.starts_with("#include") || l.starts_with("abi ") {
                if l == ROOT_DEVICE {
                    continue;
                }
                let target = l
                    .split_once('<')
                    .and_then(|(_, t)| t.split_once('>'))
                    .map(|(t, _)| t);
                assert!(
                    target.is_some(),
                    "{}: not the <…> form: {l}",
                    file.display()
                );
                let target = target.unwrap();
                assert!(
                    profiles_dir().join(target).is_file(),
                    "{}: {l}",
                    file.display()
                );
            }
        }
        // A profile is declared in the main file only.
        if *file != profiles_dir().join("torngat-agent") {
            for l in code_lines(&text) {
                for bad in ["profile ", "hat ", "^", "abi "] {
                    assert!(!l.starts_with(bad), "{}: {l}", file.display());
                }
            }
        }
    }
}

/// Every path under `dir`.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// The exec rules of a rule file: the program glob and the rest (mode and target).
fn exec_rules(text: &str) -> Vec<(String, String)> {
    statements(text)
        .iter()
        .filter_map(|s| file_rule(s))
        .filter(|(deny, _, perms)| {
            !deny
                && perms
                    .split_whitespace()
                    .next()
                    .is_some_and(|p| p.contains('x'))
        })
        .map(|(_, path, perms)| (path.to_owned(), perms.to_owned()))
        .collect()
}

/// Q75 b, Q163: every program the agent runs stays in its profile (`ix`) but the five tools,
/// each stacked with its own profile (`pix -> &torngat-agent-<tool>`, once each); no exec rule
/// leaves the agent's profile (no `ux`, `px` or `cx` without the stack), `ip` and `nft` start
/// no program, and no profile may change its own (`change_profile`).
#[test]
fn every_exec_is_inherit_or_one_of_the_five_stacks() {
    let agent = rules("agent");
    let mut stacked = Vec::new();
    for (path, rest) in exec_rules(&agent) {
        if rest == "ix" {
            continue;
        }
        let target = rest.strip_prefix("pix -> &");
        assert!(target.is_some(), "{path} {rest}: neither ix nor a stack");
        let target = target.unwrap();
        stacked.push((target.to_owned(), path));
    }
    stacked.sort();
    let mut want: Vec<(String, String)> = TOOLS
        .iter()
        .map(|(t, programs)| {
            let path = if programs.len() == 1 {
                programs[0].to_owned()
            } else {
                let names: Vec<&str> = programs
                    .iter()
                    .map(|p| p.rsplit('/').next().unwrap())
                    .collect();
                format!("/usr/sbin/{{{}}}", names.join(","))
            };
            (format!("torngat-agent-{t}"), path)
        })
        .collect();
    want.sort();
    assert_eq!(stacked, want);
    let main = main_file();
    for (target, _) in &stacked {
        // ip's carries the one flag (Q192 a), the others none.
        let header = if target == "torngat-agent-ip" {
            format!("\nprofile {target} {DISCONNECTED} {{")
        } else {
            format!("\nprofile {target} {{")
        };
        assert!(main.contains(&header), "{target}");
    }
    for (name, text) in rule_files() {
        let execs = exec_rules(&text);
        if name != "agent" {
            assert!(execs.is_empty(), "{name}: {execs:?}");
        }
        for s in statements(&text) {
            assert!(!s.contains("change_profile"), "{name}: {s}");
            assert!(!s.contains("change_hat"), "{name}: {s}");
        }
    }
    for s in statements(&rules("base")) {
        if let Some((false, path, perms)) = file_rule(s) {
            assert!(!perms.contains('x'), "base: {path} {perms}");
        }
    }
}

/// The mount rules of `ip netns add` and `del`, the only mounts the agent makes since it enters
/// namespaces itself (Q72 a, Q157 a): in the agent's profile and `ip`'s, the same text, and in no
/// other. Their text is what the lab saw (L0 5): `/run/netns` made a mount of its own by an rbind
/// the first time, made shared, a namespace file bound there from the path-less nsfs file (named
/// `/disconnected/` under Q192 a's flag), and unmounted by `del`. None names `/`, `/sys` or a file system type, so that no new sysfs or remount of `/` is
/// allowed; `pivot_root` is denied.
#[test]
fn the_mount_rules_are_the_namespace_ones() {
    let pinned = [
        "mount options=(rw, rshared) -> /run/netns/,",
        "mount options=(rw, rbind) /run/netns/ -> /run/netns/,",
        "mount options=(rw, bind) /disconnected/ -> /run/netns/?*,",
        "umount /run/netns/?*,",
    ];
    let mount_rules = |text: &str| -> Vec<String> {
        statements(text)
            .into_iter()
            .filter(|s| {
                let s = s.strip_prefix("deny ").unwrap_or(s);
                ["mount", "umount", "remount", "pivot_root"]
                    .iter()
                    .any(|m| s.starts_with(m))
            })
            .map(String::from)
            .collect()
    };
    let mut agent = mount_rules(&rules("agent"));
    assert!(agent.contains(&"deny pivot_root,".to_owned()), "{agent:?}");
    agent.retain(|s| s != "deny pivot_root,");
    assert_eq!(agent, pinned);
    assert_eq!(mount_rules(&rules("ip")), pinned);
    for name in ["base", "lvm", "cryptsetup", "zfs", "nft"] {
        assert!(mount_rules(&rules(name)).is_empty(), "{name}");
    }
    for rule in pinned {
        assert!(!rule.contains("fstype"), "{rule}");
        assert!(!rule.contains("/sys"), "{rule}");
        assert!(!rule.contains("-> /,") && !rule.contains(" / "), "{rule}");
    }
}

/// N9: no file rule of the five tools, nor of the shared `rules/base`, names the TPM's device, the
/// agent's state directory, or the system manager's or the system bus's socket, whatever the agent
/// may. For the TPM and the state directory that is the boundary. For the sockets it is not: the
/// image's kernel (6.12) does not mediate unix sockets, so a connect passes whatever the file rules
/// say (seen on the lab; N9 states it as not covered). The rule stays so that the profiles are
/// right on a kernel that does.
#[test]
fn no_tool_s_file_rules_name_the_system_manager_the_tpm_or_the_agent_s_state() {
    for name in ["base", "lvm", "cryptsetup", "zfs", "ip", "nft"] {
        for s in statements(&rules(name)) {
            let Some((false, path, perms)) = file_rule(s) else {
                continue;
            };
            for (probe, what) in [
                ("/run/systemd/private", "the system manager"),
                ("/run/dbus/system_bus_socket", "the system bus"),
                ("/dev/tpmrm0", "the TPM"),
                ("/var/lib/torngat/node.json", "the agent's state"),
                ("/var/lib/torngat/identity/node.key", "the agent's state"),
                ("/var/lib/torngat", "the agent's state"),
            ] {
                assert!(
                    !matches(path, probe),
                    "{name}: {path} {perms} reaches {what}"
                );
            }
        }
    }
    // And the tools that hold an inherited TPM descriptor deny it outright.
    for name in ["lvm", "cryptsetup", "zfs"] {
        assert!(
            statements(&rules(name)).contains(&"deny /dev/tpmrm0 rw,"),
            "{name}"
        );
    }
}

/// N9: the controller's directory, its serving program's (#144 S2-6e), the operators' and the
/// customers' program's (#571) are denied in every
/// profile, whether they exist or not: the rules are in `rules/base`, which every profile includes
/// (checked by the include test).
#[test]
fn the_controller_s_directory_is_denied_in_every_profile() {
    for deny in [
        "deny /var/lib/torngat-controller{,/**} rwklmx,",
        "deny /var/lib/torngat-controller-serve{,/**} rwklmx,",
        "deny /var/lib/torngat-controller-platform{,/**} rwklmx,",
        "deny /var/lib/torngat-controller-tenant{,/**} rwklmx,",
    ] {
        assert!(statements(&rules("base")).contains(&deny), "{deny}");
    }
    for (name, text) in rule_files() {
        for s in statements(&text) {
            if let Some((false, path, _)) = file_rule(s) {
                for probe in [
                    "/var/lib/torngat-controller",
                    "/var/lib/torngat-controller/pki/ca.key",
                    "/var/lib/torngat-controller-serve",
                    "/var/lib/torngat-controller-serve/tls/api.key",
                    "/var/lib/torngat-controller-serve/tls/platform-api.key",
                    "/var/lib/torngat-controller-platform",
                    "/var/lib/torngat-controller-platform/tls/platform-api.key",
                    "/var/lib/torngat-controller-tenant",
                    "/var/lib/torngat-controller-tenant/tls/api.key",
                ] {
                    assert!(!matches(path, probe), "{name}: {s}");
                }
            }
        }
    }
}

/// N9: the agent's profile denies, by explicit rules that hold whatever a later edit allows, what
/// root programs read or what boots the node: the boot partition, root's home, writes to `/usr`,
/// `/sys`, `/etc` (but LVM's metadata copies), `/proc/sys` (but the network keys), the system
/// manager's units, the extension directories, the root device's rule, another process's memory
/// and environment, `pivot_root`, and some programs. Each is also checked on paths: the denied
/// ones match a deny rule, the allowed writes match none.
#[test]
fn nothing_writes_where_root_programs_read() {
    let agent = rules("agent");
    let s = statements(&agent);
    for want in [
        "deny /efi/** rwklmx,",
        "deny /boot/** rwklmx,",
        "deny /root/** rwklmx,",
        "deny /usr/** wl,",
        "deny /sys/** wl,",
        "deny /run/torngat/root-unlock wl,",
        "deny /run/torngat-apparmor/{,**} wl,",
        "deny /run/udev/rules.d/{,**} wl,",
        "deny /run/{sysctl.d,modprobe.d,tmpfiles.d}/{,**} wl,",
        "deny /var/lib/{extensions,confexts}/{,**} wl,",
        "deny /var/lib/systemd/{,**} wl,",
        "deny /var/lib/torngat-seal/** rwklmx,",
        "deny /{var,var/lib}{,/} wl,",
        "deny /run{,/} wl,",
        "deny /proc/[0-9]*/{mem,environ} rw,",
        "deny pivot_root,",
        "deny /usr/bin/kmod x,",
        "deny /usr/bin/systemd-tty-ask-password-agent x,",
        "deny /usr/bin/{less,more,pager} x,",
    ] {
        assert!(s.contains(&want), "{want}");
    }
    let denies: Vec<(&str, &str)> = s
        .iter()
        .filter_map(|l| file_rule(l))
        .filter(|(deny, _, _)| *deny)
        .map(|(_, p, perms)| (p, perms))
        .collect();
    let denied = |path: &str, perm: char| {
        denies
            .iter()
            .any(|(p, perms)| perms.contains(perm) && matches(p, path))
    };
    for path in [
        "/etc/ld.so.preload",
        "/etc/systemd/system/x.service",
        "/etc/lvm/lvm.conf",
        "/etc/lvm/devices/system.devices",
        "/etc/lvm/backupx",
        "/etc/lvm",
        "/etc/sysctl.d/x.conf",
        "/proc/sys/kernel/core_pattern",
        "/proc/sys/vm/overcommit_memory",
        "/proc/sys/net/ipv4/conf/all/route_localnet",
        "/proc/sys/net/core/bpf_jit_harden",
        "/run/systemd/system/x.conf",
        "/run/systemd/transient/x.service",
        "/run/torngat-apparmor/root-device",
        "/run/torngat/root-unlock",
        "/sys/kernel/uevent_helper",
        "/usr/lib/torngat/boot-check",
        "/var/lib/extensions/torngat-platform.raw",
        "/var/lib",
        "/var",
        "/run",
        "/run/",
    ] {
        assert!(denied(path, 'w'), "a write to {path} is not denied");
    }
    for path in [
        "/etc/lvm/backup/data",
        "/etc/lvm/archive/data_00001.vg",
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/ip_unprivileged_port_start",
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "/proc/sys/net/ipv6/conf/tg-dhcp/disable_ipv6",
        "/run/torngat/agent.sock",
        "/var/lib/torngat/node.json",
    ] {
        assert!(
            !denied(path, 'w'),
            "a write the agent needs is denied: {path}"
        );
    }
}

/// Programs the agent's code runs that have no exec rule, and why.
const NOT_RUN_UNDER_THE_PROFILE: [(&str, &str); 7] = [
    (
        "/usr/sbin/sfdisk",
        "torngatd host-update, from a root shell",
    ),
    (
        "/usr/sbin/veritysetup",
        "torngatd host-update, from a root shell",
    ),
    ("/usr/bin/qemu-img", "a unit of its own (systemd-run)"),
    (
        "/usr/bin/qemu-system-x86_64",
        "a unit of its own (systemd-run)",
    ),
    ("/usr/bin/find", "a unit of its own (the forget unit)"),
    ("/usr/bin/sh", "a unit of its own (an instance's init unit)"),
    (
        "/usr/sbin/losetup",
        "--fake-storage only, dev probe profile (Q169 a)",
    ),
];

/// Every program the agent's code names (a path constant, or a bare name given to
/// `Command::new`, outside its tests) has an exec rule in the agent's profile, or is on the short
/// list of programs that do not run under it, with the reason. A program added to the code
/// without a rule fails here instead of on a node.
#[test]
fn every_program_the_agent_runs_has_an_exec_rule() {
    let programs = programs_the_code_names();
    // No rule names a link: it would never apply.
    for (link, _) in RESOLVED {
        for (name, text) in rule_files() {
            for s in statements(&text) {
                assert!(!s.contains(link), "{name} names {link}, a link: {s}");
            }
        }
    }
    for must in [
        "/usr/sbin/lvm",
        "/usr/sbin/cryptsetup",
        "/usr/sbin/ip",
        "/usr/sbin/nft",
        "/usr/sbin/smartctl",
    ] {
        assert!(
            programs.contains(must),
            "the scan missed {must}: {programs:?}"
        );
    }
    let execs = exec_rules(&rules("agent"));
    let mut missing = Vec::new();
    for program in &programs {
        let ruled = execs
            .iter()
            .any(|(glob, _)| matches(glob, resolved(program)));
        let excused = NOT_RUN_UNDER_THE_PROFILE.iter().any(|(p, _)| p == program);
        assert!(
            !(ruled && excused),
            "{program} has an exec rule and is on the list of programs without one"
        );
        if !ruled && !excused {
            missing.push(program.clone());
        }
    }
    assert!(missing.is_empty(), "no exec rule for {missing:?}");
    // losetup is the development probe's only (Q169 a): never in the shipped profile.
    assert!(!rules("agent").contains("losetup") && !rules("agent").contains("/dev/loop"));
}

/// The programs the agent's code names: a path constant, or a bare name given to `Command::new`,
/// outside its tests; the two boot helpers it runs by name; and itself (the TPM helper, started
/// through /proc/self/exe).
fn programs_the_code_names() -> BTreeSet<String> {
    let mut sources = Vec::new();
    walk(&repo("crates/agent/src"), &mut sources);
    sources.push(repo("crates/torngatd/src/agent_side.rs"));
    let mut programs = BTreeSet::new();
    for file in sources
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "rs"))
    {
        if file.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let text = read(file);
        let code = text.split("#[cfg(test)]").next().unwrap();
        for piece in code.split('"').skip(1).step_by(2) {
            for prefix in [
                "/usr/bin/",
                "/usr/sbin/",
                "/bin/",
                "/sbin/",
                "/usr/lib/torngat/",
            ] {
                if let Some(name) = piece.strip_prefix(prefix)
                    && !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    let dir = match prefix {
                        "/bin/" => "/usr/bin/",
                        "/sbin/" => "/usr/sbin/",
                        p => p,
                    };
                    programs.insert(format!("{dir}{name}"));
                }
            }
        }
        // Bare names given to Command::new: each tool with a profile, and losetup.
        let tools = TOOLS
            .iter()
            .flat_map(|(_, programs)| programs.iter().copied());
        for path in tools.chain(["/usr/sbin/losetup"]) {
            let name = path.rsplit('/').next().unwrap();
            if code.contains(&format!("Command::new(\"{name}\")")) {
                programs.insert(path.to_owned());
            }
        }
        // The two scripts run by name (host.rs: program("trial-boot"), program("loader-var")).
        for name in ["trial-boot", "loader-var"] {
            if code.contains(&format!("program(\"{name}\")")) {
                programs.insert(format!("/usr/lib/torngat/{name}"));
            }
        }
    }
    // The TPM helper is the agent's own program, started through /proc/self/exe.
    programs.insert("/usr/bin/torngatd".to_owned());
    programs
}

/// The two boot helpers the agent runs by name (`host.rs`), under its profile.
const HELPERS: [&str; 2] = ["trial-boot", "loader-var"];

/// The programs a boot helper runs: its interpreter (`#!`), and the first word of each command, a
/// path or a name under `/usr/bin` (Debian's merged `/usr`). A small reader of the two scripts'
/// own forms (commands at a line's start, after `$(`, `|`, `&&`, `||`, `;` or a keyword), not of
/// shell in general: it skips assignments, tests (`[`, `[[`, `((`) and builtins.
fn programs_a_helper_runs(name: &str) -> BTreeSet<String> {
    let text = read(&repo(&format!("image/mkosi.extra/usr/lib/torngat/{name}")));
    let mut programs = BTreeSet::new();
    let interpreter = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("#!"))
        .expect("a #! line");
    programs.insert(format!("/usr{}", interpreter.trim()));
    // The keywords are dropped before a command's first word (below).
    let builtins = [
        "exit", "printf", "echo", "local", "return", "test", "true", "false", "read", "set",
        "break", "continue", "fi", "done", "esac", "case",
    ];
    for line in code_lines(&text) {
        if line.starts_with("((") {
            continue;
        }
        let mut pieces = vec![line.to_owned()];
        for sep in ["$(", "&&", "||", "|", ";"] {
            pieces = pieces
                .iter()
                .flat_map(|p| p.split(sep).map(str::to_owned).collect::<Vec<_>>())
                .collect();
        }
        for piece in pieces {
            let mut words = piece.split_whitespace().skip_while(|w| {
                ["if", "then", "else", "elif", "while", "until", "do", "!"].contains(w)
            });
            let Some(word) = words.next() else { continue };
            // A program's name or path only: not an assignment, a test, an expression's operand
            // (`16#...` inside `(( ))` split at `&&`) or a builtin.
            let named = word.starts_with(|c: char| c == '/' || c.is_ascii_alphabetic())
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
            if !named || builtins.contains(&word) {
                continue;
            }
            programs.insert(if word.starts_with('/') {
                word.to_owned()
            } else {
                format!("/usr/bin/{word}")
            });
        }
    }
    programs
}

/// Senior review S2 (the allow side): every exec rule names its programs without a wildcard, and
/// every program an `ix` rule names is one the agent runs: found by the code scan, or run by one of
/// the two boot helpers (each of whose programs has an exec rule: a command added to a helper
/// without one fails here, as `tr` did). The interpreters of the instance units' commands
/// (`/bin/sh`) run in those units, not here.
#[test]
fn every_exec_rule_names_a_program_the_agent_runs() {
    let code = programs_the_code_names();
    let helpers: BTreeSet<String> = HELPERS
        .into_iter()
        .flat_map(programs_a_helper_runs)
        .collect();
    for must in [
        "/usr/bin/bash",
        "/usr/bin/od",
        "/usr/bin/tr",
        "/usr/lib/torngat/loader-var",
    ] {
        assert!(
            helpers.contains(must),
            "the reader missed {must}: {helpers:?}"
        );
    }
    let execs = exec_rules(&rules("agent"));
    for program in &helpers {
        assert!(
            execs
                .iter()
                .any(|(glob, _)| matches(glob, resolved(program))),
            "a boot helper runs {program}, which has no exec rule"
        );
    }
    let justified: BTreeSet<&str> = code.iter().chain(&helpers).map(|p| resolved(p)).collect();
    for (glob, rest) in &execs {
        assert!(
            !glob.contains(['*', '?', '[']),
            "an exec rule with a wildcard: {glob} {rest}"
        );
        for program in expand(glob) {
            assert!(
                justified.contains(program.as_str()),
                "{program} has an exec rule ({rest}) and the agent does not run it"
            );
        }
    }
}

/// Senior review S2: each profile's network rules, exactly. `unix` (in `rules/base`) is the
/// journal's and the system manager's; the kernel of the image (6.12) does not mediate it (N9).
#[test]
fn each_profile_s_network_rules_are_these() {
    let network = |text: &str| -> Vec<String> {
        statements(text)
            .into_iter()
            .filter(|s| s.strip_prefix("deny ").unwrap_or(s).starts_with("network"))
            .map(String::from)
            .collect()
    };
    for (name, want) in [
        ("base", &["network unix stream,", "network unix dgram,"][..]),
        (
            "agent",
            &[
                "network inet stream,",
                "network inet6 stream,",
                "network inet dgram,",
                "network inet6 dgram,",
                "network netlink raw,",
            ],
        ),
        ("lvm", &[]),
        ("cryptsetup", &[]),
        ("zfs", &["network netlink raw,"]),
        (
            "ip",
            &[
                "network netlink raw,",
                "network inet dgram,",
                "network inet6 dgram,",
            ],
        ),
        ("nft", &["network netlink raw,"]),
    ] {
        assert_eq!(network(&rules(name)), want, "{name}");
    }
}

/// Each profile's signal rules, exactly (peers are matched against the whole label, the stack
/// included). The agent signals itself and its tools; every profile takes the unit's stop and the
/// agent's kill (`rules/base`). `zpool` signals its own threads (seen on the lab, 2026-12-13: under
/// `torngat-agent//&torngat-agent-zfs` an import finds no pool without both its rules): the zfs
/// stack may signal only itself, the agent's half of it takes those signals, and no other peer.
#[test]
fn each_profile_s_signal_rules_are_these() {
    let signal = |text: &str| -> Vec<String> {
        statements(text)
            .into_iter()
            .filter(|s| s.strip_prefix("deny ").unwrap_or(s).starts_with("signal"))
            .map(String::from)
            .collect()
    };
    let zfs_stack = "torngat-agent//&torngat-agent-zfs";
    for (name, want) in [
        (
            "base",
            vec![
                "signal (receive) peer=unconfined,".to_owned(),
                "signal (receive) peer=torngat-agent,".to_owned(),
            ],
        ),
        (
            "agent",
            vec![
                "signal (send) peer=torngat-agent,".to_owned(),
                "signal (send) peer=torngat-agent//&torngat-agent-*,".to_owned(),
                "signal (send) peer=torngat-agent-*,".to_owned(),
                format!("signal (receive) peer={zfs_stack},"),
            ],
        ),
        ("lvm", vec![]),
        ("cryptsetup", vec![]),
        (
            "zfs",
            vec![format!("signal (send, receive) peer={zfs_stack},")],
        ),
        ("ip", vec![]),
        ("nft", vec![]),
    ] {
        assert_eq!(signal(&rules(name)), want, "{name}");
    }
}

/// Senior review S2: the allow rules with `**` (a whole tree), by file, exactly; a new one, or one
/// widened, is a change of this list.
#[test]
fn no_allow_rule_reaches_a_tree_outside_this_list() {
    for (name, want) in [
        (
            "base",
            &["/usr/lib/**", "/dev/{,**/}", "/usr/share/zoneinfo/**"][..],
        ),
        (
            "agent",
            &[
                "/var/lib/torngat/{,**}",
                "/var/lib/torngat-vm/{,**}",
                "/run/torngat-vm/{,**}",
                "/run/torngat-vm-control/{,**}",
                "/run/torngat/{,**}",
                "/run/torngat-dhcp/{,**}",
                "/run/torngat-meta/{,**}",
                "/dev/disk/{,**}",
                "/dev/zvol/{,**}",
                "/sys/**",
                "/run/udev/data/**",
                "/usr/share/**",
                "/etc/**",
                "/var/lib/smartmontools/{,**}",
                "/proc/sys/net/**",
                "/etc/lvm/{backup,archive}/{,**}",
                "/run/lvm/{,**}",
                "/run/lock/lvm/{,**}",
                "/run/cryptsetup/{,**}",
                "/run/udev/**",
                "/run/systemd/resolve/**",
                "/var/log/journal/{,**}",
                "/run/log/journal/{,**}",
            ],
        ),
        (
            "lvm",
            &[
                "/dev/disk/{,**}",
                "/etc/lvm/**",
                "/etc/lvm/{backup,archive}/{,**}",
                "/run/lvm/{,**}",
                "/run/lock/lvm/{,**}",
                "/run/udev/**",
                "/sys/**",
            ],
        ),
        (
            "cryptsetup",
            &[
                "/dev/disk/{,**}",
                "/dev/zvol/{,**}",
                "/run/cryptsetup/{,**}",
                "/run/udev/**",
                "/sys/**",
            ],
        ),
        (
            "zfs",
            &[
                "/dev/disk/{,**}",
                "/dev/zvol/{,**}",
                "/etc/zfs/**",
                "/sys/**",
                "/run/udev/**",
            ],
        ),
        (
            "ip",
            &[
                "/etc/iproute2/**",
                "/usr/share/iproute2/**",
                "/sys/class/net/{,**}",
                "/sys/devices/**",
            ],
        ),
        ("nft", &["/etc/iproute2/**", "/usr/share/iproute2/**"]),
    ] {
        let got: Vec<String> = statements(&rules(name))
            .into_iter()
            .filter_map(file_rule)
            .filter(|(deny, glob, _)| !deny && glob.contains("**"))
            .map(|(_, glob, _)| glob.to_owned())
            .collect();
        assert_eq!(got, want, "{name}");
    }
}

/// What the development loop (docs/lab/2026-12-12-s1-9b-profiles.md) found the programs need, each
/// of which failed on the node without its rule, some with no log line: the tool that makes the
/// access (none: the agent or a program under its profile alone), the path, the permissions.
const LOOP_ACCESSES: [(Option<&str>, &str, &str); 17] = [
    (Some("lvm"), "/run/lvm/hints", "rwk"),
    (Some("lvm"), "/run/lock/lvm/V_data", "rwk"),
    (
        Some("lvm"),
        "/etc/lvm/archive/data_00001-1234567890.vg",
        "rwkl",
    ),
    (Some("lvm"), "/etc/lvm/backup/data", "rwkl"),
    (Some("lvm"), "/dev/net/", "r"),
    (Some("lvm"), "/proc/sys/kernel/osrelease", "r"),
    (Some("cryptsetup"), "/run/", "r"),
    (Some("cryptsetup"), "/run/cryptsetup/L_254:3", "rwk"),
    (Some("cryptsetup"), "/proc/sys/crypto/fips_enabled", "r"),
    (Some("cryptsetup"), "/proc/filesystems", "r"),
    (Some("zfs"), "/proc/sys/kernel/spl/hostid", "r"),
    (Some("ip"), "/proc/filesystems", "r"),
    (Some("ip"), "/run/netns/tgr-1c88051785", "rwk"),
    (Some("ip"), "/disconnected/", "r"),
    (
        None,
        "/var/lib/private/torngat-vm/01a26d9c-4501-7494-8cb6-58e3ec005324/",
        "rw",
    ),
    (None, "/run/udev/data/b254:3", "r"),
    (None, "/var/lib/smartmontools/drivedb/drivedb.h", "r"),
];

/// Senior review S1: each access of [`LOOP_ACCESSES`] is allowed by the agent's profile and by the
/// tool's (both labels of a stack check each access), and matched by no deny rule of either:
/// deleting or narrowing one of those rules fails here instead of on a node.
#[test]
fn the_accesses_the_loop_found_stay_allowed() {
    for (tool, path, perms) in LOOP_ACCESSES {
        for profile in std::iter::once("agent").chain(tool) {
            for perm in perms.chars() {
                assert!(allows(profile, path, perm), "{profile}: {perm} on {path}");
                assert!(
                    !denies(profile, path, perm),
                    "{profile}: {perm} on {path} denied"
                );
            }
        }
    }
}

/// What every profile denies, every permission, whatever a later allow rule says (the rules are in
/// `rules/base`): the node's password hashes with their backups, the old passwords `pam_pwhistory`
/// keeps and the SSH host keys (owner's decision Q222 a; the agent's profile reads `/etc`
/// otherwise), and the directories of the controller and of its serving program.
const DENIED_EVERYWHERE: [&str; 23] = [
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/shadow.bak",
    "/etc/shadow~",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/gshadow.old",
    "/etc/nshadow",
    "/etc/security/opasswd",
    "/etc/security/opasswd.old",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key.pub",
    "/var/lib/torngat-controller/pki/ca.key",
    "/var/lib/torngat-controller",
    "/var/lib/torngat-controller-serve/tls/api.key",
    "/var/lib/torngat-controller-serve/tls/platform-api.key",
    "/var/lib/torngat-controller-serve",
    "/var/lib/torngat-controller-platform/tls/platform-api.key",
    "/var/lib/torngat-controller-platform",
    "/var/lib/torngat-controller-tenant/tls/api.key",
    "/var/lib/torngat-controller-tenant",
    "/etc/ssh/ssh_host_ed25519_key-cert.pub",
];

/// The denials of [`DENIED_EVERYWHERE`] as `rules/base` writes them; `sysext/check-profiles.sh`
/// refuses profiles without any one of these lines.
const SECRET_DENIALS: [&str; 4] = [
    "deny /etc/{shadow,gshadow}* rwklmx,",
    "deny /etc/nshadow rwklmx,",
    "deny /etc/security/opasswd* rwklmx,",
    "deny /etc/ssh/ssh_host_* rwklmx,",
];

/// Q222 a: each path of [`DENIED_EVERYWHERE`] is denied by each of the six profiles, every
/// permission; and the files beside the denied ones stay readable to the agent.
#[test]
fn every_profile_denies_the_node_s_secrets() {
    let base = rules("base");
    let check = std::fs::read_to_string(repo("image/sysext/check-profiles.sh")).unwrap();
    for want in SECRET_DENIALS {
        assert!(statements(&base).contains(&want), "rules/base: {want}");
        assert!(
            check.contains(&format!("'{want}'")),
            "check-profiles.sh requires {want}"
        );
    }
    for (name, _) in rule_files() {
        for path in DENIED_EVERYWHERE {
            for perm in "rwklmx".chars() {
                assert!(denies(&name, path, perm), "{name}: {perm} on {path}");
            }
        }
    }
    for path in [
        "/etc/passwd",
        "/etc/group",
        "/etc/ssh/sshd_config",
        "/etc/lvm/lvm.conf",
    ] {
        assert!(
            allows("agent", path, 'r') && !denies("agent", path, 'r'),
            "{path}"
        );
    }
}

/// RR-5 (#240, round 1): what the forced sweep reads is allowed to the agent and denied by no
/// rule: its own control group (`/proc/self/cgroup`, which AppArmor sees as `/proc/<pid>/cgroup`;
/// the rule cannot say "self only", so it allows the control group path of any process root
/// owns), and the VM slice's groups and their `cgroup.procs` under `/sys/fs/cgroup`, wherever
/// systemd puts them (readable already through `/sys/** r`); never a write there.
#[test]
fn the_forced_sweep_s_reads_are_allowed() {
    for path in [
        "/proc/4242/cgroup",
        "/sys/fs/cgroup/cgroup.controllers",
        "/sys/fs/cgroup/system.slice/torngatd.service/cgroup.procs",
        "/sys/fs/cgroup/torngat.slice/torngat-vms.slice/",
        "/sys/fs/cgroup/torngat.slice/torngat-vms.slice/cgroup.procs",
        "/sys/fs/cgroup/torngat.slice/torngat-vms.slice/torngat-vm-x.service/cgroup.procs",
    ] {
        assert!(allows("agent", path, 'r'), "{path}");
        assert!(!denies("agent", path, 'r'), "{path} denied");
        assert!(!allows("agent", path, 'w'), "{path} writable");
    }
}

/// Security review S2: the root's key the initrd leaves in `/run/torngat` on a machine without a
/// TPM (`root.key`, from `make-root`) and `make-root`'s work directory are denied to the agent,
/// every permission, although its profile allows `/run/torngat` for its socket and marker.
#[test]
fn the_agent_never_reaches_the_root_s_key_in_run() {
    let agent = rules("agent");
    let s = statements(&agent);
    for want in [
        "deny /run/torngat/root.key rwklmx,",
        "deny /run/torngat/make-root{,/**} rwklmx,",
    ] {
        assert!(s.contains(&want), "{want}");
    }
    for path in [
        "/run/torngat/root.key",
        "/run/torngat/make-root",
        "/run/torngat/make-root/esp/torngat/root.key",
    ] {
        for perm in "rwklmx".chars() {
            assert!(denies("agent", path, perm), "{perm} on {path}");
        }
    }
    for path in ["/run/torngat/agent.sock", "/run/torngat/ready"] {
        assert!(
            allows("agent", path, 'w') && !denies("agent", path, 'w'),
            "{path}"
        );
    }
}

/// Q170 a, Q180 a: the only writes under `/proc/sys` in any profile are the three network key
/// patterns, in the agent's profile (IPv6 off on four interface names, forwarding, the first
/// unprivileged port), and every key the agent's code writes matches one of them: a key added to
/// the code without a rule fails here.
#[test]
fn the_agent_writes_only_its_network_sysctls() {
    let pinned = [
        "/proc/sys/net/ipv6/conf/{all,default,tg-dhcp,tgi*}/disable_ipv6",
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/ip_unprivileged_port_start",
    ];
    for (name, text) in std::iter::once(("base".to_owned(), rules("base"))).chain(rule_files()) {
        let writes: Vec<&str> = statements(&text)
            .into_iter()
            .filter_map(file_rule)
            .filter(|(deny, path, perms)| {
                !deny
                    && (perms.contains('w') || perms.contains('a'))
                    && expand(path).iter().any(|p| p.starts_with("/proc/sys"))
            })
            .map(|(_, path, _)| path)
            .collect();
        if name == "agent" {
            assert_eq!(writes, pinned);
        } else {
            assert!(writes.is_empty(), "{name}: {writes:?}");
        }
    }
    // The keys the code writes: in a namespace the agent entered (router.rs, metadata.rs), on the
    // host for a tap (qemu.rs) and for the DHCP port (net.rs, through sysctl(8)).
    let mut keys = Vec::new();
    for file in ["crates/agent/src/router.rs", "crates/agent/src/metadata.rs"] {
        let text = read(&repo(file));
        let code = text.split("#[cfg(test)]").next().unwrap();
        for piece in code.split('"').skip(1).step_by(2) {
            if (piece.starts_with("ipv4/") || piece.starts_with("ipv6/"))
                && !piece.contains(char::is_whitespace)
            {
                keys.push(format!("/proc/sys/net/{piece}"));
            }
        }
    }
    assert!(keys.len() >= 4, "{keys:?}");
    let qemu = read(&repo("crates/agent/src/qemu.rs"));
    assert!(qemu.contains("format!(\"/proc/sys/net/ipv6/conf/{name}/disable_ipv6\")"));
    // A tap's name (net::port_name): "tgi" and hex digits.
    let net = read(&repo("crates/agent/src/net.rs"));
    assert!(net.contains("\"tgi{:02x}"), "net::port_name's format");
    keys.push("/proc/sys/net/ipv6/conf/tgi0b0c0d0e0f0/disable_ipv6".to_owned());
    assert!(net.contains("format!(\"net.ipv6.conf.{DHCP_PORT}.disable_ipv6=1\")"));
    keys.push(format!(
        "/proc/sys/net/ipv6/conf/{}/disable_ipv6",
        torngat_agent::net::DHCP_PORT
    ));
    for key in &keys {
        assert!(
            pinned.iter().any(|p| matches(p, key)),
            "the code writes {key}, which no rule allows"
        );
    }
    // And nothing else of the network.
    for key in [
        "/proc/sys/net/ipv4/conf/all/route_localnet",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        "/proc/sys/net/ipv6/conf/eth0/disable_ipv6",
        "/proc/sys/net/core/bpf_jit_harden",
    ] {
        assert!(!pinned.iter().any(|p| matches(p, key)), "{key}");
    }
}

/// The glob matcher these tests use, on AppArmor's own forms.
#[test]
fn the_glob_matcher_reads_apparmor_s_forms() {
    assert!(matches("/usr/sbin/{zfs,zpool}", "/usr/sbin/zpool"));
    assert!(matches(
        "/dev/nvme[0-9]*n[0-9]*{,p[0-9]*}",
        "/dev/nvme0n1p2"
    ));
    assert!(matches("/var/lib/torngat/{,**}", "/var/lib/torngat/"));
    assert!(matches("/var/lib/torngat/{,**}", "/var/lib/torngat/a/b"));
    assert!(!matches(
        "/var/lib/torngat/{,**}",
        "/var/lib/torngat-controller"
    ));
    assert!(matches("/etc/{[^l]*,l}{,/**}", "/etc/passwd"));
    assert!(!matches("/etc/{[^l]*,l}{,/**}", "/etc/lvm"));
    assert!(!matches("/run/*", "/run/a/b"));
    assert!(matches("/a/?", "/a/b") && !matches("/a/?", "/a/"));
}
