//! Tables, and text that is safe to show on a terminal.

use serde_json::Value;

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
    let clean = |s: &str| sanitize(s.as_bytes()).replace(['\n', '\t'], " ");
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| clean(c)).collect())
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
    headers: &["NAME", "PHASE", "AGENT VERSION", "SCHEDULABLE"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/status/phase"),
            field(v, "/status/agent_version"),
            yes_no(v.pointer("/spec/unschedulable") != Some(&Value::Bool(true))),
        ]
    },
};

pub const POOLS: Columns = Columns {
    headers: &["NAME", "NODE", "DRIVER", "HEALTH", "CAPACITY GIB"],
    row: |v| {
        let cap = v
            .pointer("/status/capacity_bytes")
            .and_then(Value::as_u64)
            .map_or("-".to_string(), |b| {
                format!("{:.1}", b as f64 / (1u64 << 30) as f64)
            });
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
    headers: &["NAME", "POOLS", "DESCRIPTION"],
    row: |v| {
        let pools = v
            .pointer("/spec/pools")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        vec![
            field(v, "/metadata/name"),
            pools,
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
    headers: &["NAME", "PHASE", "NODE", "VCPUS", "MEMORY MIB"],
    row: |v| {
        vec![
            field(v, "/metadata/name"),
            field(v, "/status/phase"),
            field(v, "/status/node"),
            field(v, "/spec/vcpus"),
            field(v, "/spec/memory_mib"),
        ]
    },
};

pub fn render(cols: &Columns, items: &[Value]) -> String {
    let rows: Vec<Vec<String>> = items.iter().map(cols.row).collect();
    table(cols.headers, &rows)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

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

    #[test]
    fn nodes_and_pools() {
        let node = json!({"metadata": {"name": "n1"}, "spec": {"roles": []},
            "status": {"phase": "active", "agent_version": "0.0.1"}});
        assert_eq!(
            render(&NODES, &[node]),
            "NAME  PHASE   AGENT VERSION  SCHEDULABLE\nn1    active  0.0.1          yes\n"
        );
        let pool = json!({"metadata": {"name": "p"}, "spec": {"node": "n1", "driver": "lvm"},
            "status": {"capacity_bytes": 3u64 << 30, "health": {"state": "healthy"}}});
        assert_eq!(
            render(&POOLS, &[pool]),
            "NAME  NODE  DRIVER  HEALTH   CAPACITY GIB\np     n1    lvm     healthy  3.0\n"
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
}
