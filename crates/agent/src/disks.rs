//! The node's disks and their health, for its inventory: from sysfs, `/dev/disk/by-id` and
//! `smartctl --json` (SMART for ATA and SCSI, the health log for NVMe).
//!
//! Only what changes rarely goes in the inventory (it is stored): health, wear and error counts,
//! not temperatures or hours.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use torngat_api::node::{AttrValue, Device, DeviceKind, MAX_STR_LEN};

use crate::read_trimmed as read;

const SMARTCTL: &str = "/usr/sbin/smartctl";
/// Longest wait for one disk's answer: a hung disk must not hold the others' report.
const SMARTCTL_TIMEOUT: Duration = Duration::from_secs(30);

/// Kernel names of block devices that are not disks: what the host makes, or removable media.
const NOT_DISKS: [&str; 10] = [
    "loop", "dm-", "md", "zd", "nbd", "ram", "zram", "sr", "fd", "drbd",
];
/// `/dev/disk/by-id` names by preference: the most stable first.
const BY_ID: [&str; 8] = [
    "wwn-",
    "nvme-eui.",
    "nvme-",
    "ata-",
    "scsi-3",
    "scsi-",
    "virtio-",
    "usb-",
];
/// Longest by-id name used in an id (ids are bounded); a disk with only longer ones goes by its
/// kernel name.
const MAX_BY_ID: usize = 200;
/// NVMe wear (percentage used) from which a disk is reported as worn.
const WORN_PERCENT: i64 = 90;
/// NVMe critical warning bits: spare below its threshold (worn)...
const NVME_LOW_SPARE: i64 = 0x01;
/// ...temperature out of range (passing: left out, like temperatures)...
const NVME_TEMPERATURE: i64 = 0x02;
/// ...and the disk failing: reliability degraded, read only, volatile backup or persistent memory
/// failed.
const NVME_FAILING: i64 = 0x04 | 0x08 | 0x10 | 0x20;

/// Disk health, worst last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Health {
    /// No SMART data: not supported (a virtual disk), asleep, or `smartctl` missing.
    #[default]
    Unknown,
    Ok,
    /// Works, with signs of wear or errors: replace it soon.
    Warning,
    /// The disk itself says it fails.
    Failed,
}

impl Health {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Failed => "failed",
        }
    }
}

/// A disk as sysfs shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Kernel name, e.g. `sda`, `nvme0n1`.
    pub name: String,
    pub size_bytes: u64,
    pub rotational: bool,
    /// Its preferred `/dev/disk/by-id` name, if it has one.
    pub by_id: Option<String>,
}

impl Disk {
    /// Its inventory id: stable over reboots, unlike the kernel name.
    fn id(&self) -> String {
        format!("disk:{}", self.by_id.as_deref().unwrap_or(&self.name))
    }
}

/// Whether by-id name `n` is a partition's (`...-part3`).
fn partition_link(n: &str) -> bool {
    n.rsplit_once("-part")
        .is_some_and(|(_, d)| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The disks under `sys` (`/sys/block`), with their names in `by_id` (`/dev/disk/by-id`).
pub fn disks(sys: &Path, by_id: &Path) -> Vec<Disk> {
    // Kernel name -> by-id names pointing at it.
    let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in std::fs::read_dir(by_id).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        // Only known kinds (not e.g. `lvm-pv-uuid-`, which changes with what is on the disk), and
        // names that make a valid id.
        if partition_link(&n)
            || !BY_ID.iter().any(|prefix| n.starts_with(prefix))
            || n.len() > MAX_BY_ID
            || n.chars().any(torngat_api::is_hidden)
        {
            continue;
        }
        if let Some(target) = std::fs::read_link(e.path())
            .ok()
            .and_then(|t| t.file_name().map(|f| f.to_string_lossy().into_owned()))
        {
            links.entry(target).or_default().push(n);
        }
    }
    let rank = |l: &String| BY_ID.iter().position(|prefix| l.starts_with(prefix));
    let mut out = Vec::new();
    for e in std::fs::read_dir(sys).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        // Only devices of a bus (not made by the host), not removable media, not the hidden
        // paths of a multipath NVMe namespace (`nvme0c0n1`), not eMMC boot areas.
        if NOT_DISKS.iter().any(|n| name.starts_with(n))
            || !p.join("device").exists()
            || read(&p.join("removable")) == "1"
            || read(&p.join("hidden")) == "1"
            || (name.starts_with("mmcblk") && name.contains("boot"))
        {
            continue;
        }
        let by_id = links
            .get(&name)
            .and_then(|ls| ls.iter().min_by_key(|l| (rank(l), (*l).clone())).cloned());
        out.push(Disk {
            // In 512-byte sectors whatever the disk's own.
            size_bytes: read(&p.join("size"))
                .parse::<u64>()
                .unwrap_or(0)
                .saturating_mul(512),
            rotational: read(&p.join("queue/rotational")) == "1",
            by_id,
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// What `smartctl --json` says of a disk.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Smart {
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// `nvme`, `ata` or `scsi`.
    pub protocol: Option<String>,
    pub attributes: BTreeMap<String, AttrValue>,
    pub health: Health,
}

/// What a disk answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Smart(Smart),
    /// Asleep: not woken to ask (what it said before still holds).
    Asleep,
    /// Nothing of its health: no SMART (a virtual disk), or it could not be read.
    Silent,
}

/// Bounded and without hidden characters: the disk's firmware writes these.
fn clean(s: &str) -> Option<String> {
    let out = crate::sanitize_to(s.trim(), MAX_STR_LEN);
    let out = out.trim_end();
    (!out.is_empty()).then(|| out.to_owned())
}

/// The count an ATA attribute's raw string starts with: `8`, `3 (1 0)`, `0/0`, `0x000000000008`.
fn printed_count(t: &str) -> Option<i64> {
    let first = t.trim().split([' ', '(', '/']).next()?;
    match first.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => first.parse().ok(),
    }
}

/// From `smartctl --json --all --nocheck=standby` output.
pub fn parse_smart(json: &str) -> Answer {
    let Ok(v) = serde_json::from_str::<Value>(json) else {
        return Answer::Silent;
    };
    let passed = v.pointer("/smart_status/passed").and_then(Value::as_bool);
    let mut health = match passed {
        Some(true) => Health::Ok,
        Some(false) => Health::Failed,
        None => {
            let asleep = v
                .pointer("/smartctl/messages")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("string").and_then(Value::as_str))
                // "Device is in STANDBY mode, exit(2)": also STANDBY_Y, SLEEP...
                .any(|m| m.starts_with("Device is in ") && m.contains(" mode, exit("));
            return if asleep {
                Answer::Asleep
            } else {
                Answer::Silent
            };
        }
    };
    let text = |p: &str| v.pointer(p).and_then(Value::as_str).and_then(clean);
    let int = |p: &str| v.pointer(p).and_then(Value::as_i64);
    let mut s = Smart {
        model: text("/model_name").or_else(|| text("/scsi_model_name")),
        vendor: text("/scsi_vendor"),
        serial: text("/serial_number"),
        protocol: text("/device/protocol").map(|p| p.to_lowercase()),
        ..Default::default()
    };
    let mut put = |k: &str, n: Option<i64>| {
        if let Some(n) = n {
            s.attributes.insert(k.to_owned(), AttrValue::Int(n));
        }
    };
    // NVMe.
    let nvme = "/nvme_smart_health_information_log";
    let raw_critical = int(&format!("{nvme}/critical_warning"));
    // smartctl fails an NVMe disk on any critical warning bit, the passing ones too: when the bits
    // explain its verdict, the health is from them.
    if raw_critical.is_some_and(|c| c != 0) {
        health = Health::Ok;
    }
    let critical = raw_critical.map(|c| c & !NVME_TEMPERATURE);
    let used = int(&format!("{nvme}/percentage_used"));
    let media = int(&format!("{nvme}/media_errors"));
    let spare = int(&format!("{nvme}/available_spare"));
    let spare_min = int(&format!("{nvme}/available_spare_threshold"));
    put("critical_warning", critical);
    put("wear_percent", used);
    put("media_errors", media);
    put("available_spare_percent", spare);
    // ATA: by attribute id, their counts. The raw value may pack more than the count (vendors
    // do): the count is what smartctl prints first.
    let ata = |id: i64| {
        let raw = v
            .pointer("/ata_smart_attributes/table")?
            .as_array()?
            .iter()
            .find(|a| a.get("id").and_then(Value::as_i64) == Some(id))?
            .get("raw")?;
        let printed = raw
            .get("string")
            .and_then(Value::as_str)
            .and_then(printed_count);
        printed.or_else(|| Some(raw.get("value")?.as_i64()? & 0xffff))
    };
    let (realloc, pending, uncorrectable) = (ata(5), ata(197), ata(198));
    put("reallocated_sectors", realloc);
    put("pending_sectors", pending);
    put("uncorrectable_sectors", uncorrectable);
    // SCSI.
    let grown = int("/scsi_grown_defect_list");
    put("grown_defects", grown);

    if critical.is_some_and(|c| c & NVME_FAILING != 0) {
        health = Health::Failed;
    }
    let low_spare = critical.is_some_and(|c| c & NVME_LOW_SPARE != 0)
        || matches!((spare, spare_min), (Some(a), Some(m)) if a < m);
    let errors = [media, realloc, pending, uncorrectable, grown]
        .iter()
        .any(|n| n.is_some_and(|n| n > 0));
    if health == Health::Ok && (errors || low_spare || used.is_some_and(|u| u >= WORN_PERCENT)) {
        health = Health::Warning;
    }
    s.health = health;
    Answer::Smart(s)
}

/// The inventory entry of `d`, with what `smart` said (if anything).
pub fn device(d: &Disk, smart: Option<&Smart>) -> Device {
    let mut attributes = BTreeMap::new();
    attributes.insert("size_bytes".to_owned(), AttrValue::UInt(d.size_bytes));
    attributes.insert("rotational".to_owned(), AttrValue::Bool(d.rotational));
    attributes.insert("kernel_name".to_owned(), AttrValue::String(d.name.clone()));
    let health = smart.map_or(Health::Unknown, |s| s.health);
    attributes.insert(
        "health".to_owned(),
        AttrValue::String(health.as_str().to_owned()),
    );
    if let Some(s) = smart {
        attributes.extend(s.attributes.clone());
        if let Some(serial) = &s.serial {
            attributes.insert("serial".to_owned(), AttrValue::String(serial.clone()));
        }
        if let Some(p) = &s.protocol {
            attributes.insert("protocol".to_owned(), AttrValue::String(p.clone()));
        }
    }
    Device {
        id: d.id(),
        kind: DeviceKind::Disk,
        parent: None,
        numa_node: None,
        pci_address: None,
        vendor: smart.and_then(|s| s.vendor.clone()),
        model: smart.and_then(|s| s.model.clone()),
        attributes,
    }
}

/// Asks `smartctl` about `/dev/<name>`, without waking a sleeping disk.
async fn smartctl(name: String) -> Answer {
    let dev = format!("/dev/{name}");
    let args = ["--json=c", "--all", "--nocheck=standby", &dev];
    // Its exit status is a bit mask of what it found: the output says it all.
    let call = crate::storage::driver::run_tool(SMARTCTL, &args, &[]);
    match tokio::time::timeout(SMARTCTL_TIMEOUT, call).await {
        Ok(Ok(out)) => parse_smart(&String::from_utf8_lossy(&out.stdout)),
        _ => Answer::Silent,
    }
}

/// Whether a disk that does not answer now keeps `prev` (what it said last): when asleep, and
/// when it had said it was worn or failing (a disk that stops answering has not healed).
fn keeps(answer: &Answer, prev: &Device) -> bool {
    let bad =
        |h: Health| prev.attributes.get("health") == Some(&AttrValue::String(h.as_str().into()));
    match answer {
        Answer::Smart(_) => false,
        Answer::Asleep => true,
        Answer::Silent => bad(Health::Warning) || bad(Health::Failed),
    }
}

/// The node's disks for its inventory, all asked at once; `last` is what they said before. Read
/// under `root` (`/`, or a made-up tree in tests): `sys/block` and `dev/disk/by-id`.
pub async fn collect(root: &Path, last: &[Device]) -> Vec<Device> {
    let found = disks(&root.join("sys/block"), &root.join("dev/disk/by-id"));
    let mut asks = tokio::task::JoinSet::new();
    for (i, d) in found.iter().enumerate() {
        let name = d.name.clone();
        asks.spawn(async move { (i, smartctl(name).await) });
    }
    let mut answers: Vec<Answer> = vec![Answer::Silent; found.len()];
    while let Some(r) = asks.join_next().await {
        if let Ok((i, a)) = r {
            answers[i] = a;
        }
    }
    found
        .iter()
        .zip(&answers)
        .map(|(d, a)| match last.iter().find(|p| p.id == d.id()) {
            Some(prev) if keeps(a, prev) => {
                // What sysfs says is current; only the disk's own answer is kept.
                let mut kept = prev.clone();
                kept.attributes.extend(
                    device(d, None)
                        .attributes
                        .into_iter()
                        .filter(|(k, _)| k != "health"),
                );
                kept
            }
            _ => device(
                d,
                match a {
                    Answer::Smart(s) => Some(s),
                    _ => None,
                },
            ),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn smart(json: &str) -> Smart {
        match parse_smart(json) {
            Answer::Smart(s) => s,
            a => panic!("no SMART answer: {a:?}"),
        }
    }

    fn health(json: &str) -> Health {
        smart(json).health
    }

    const NVME: &str = r#"{"device":{"name":"/dev/nvme0n1","protocol":"NVMe"},
      "model_name":"Example NVMe 1TB","serial_number":"S1234","smart_status":{"passed":true},
      "nvme_smart_health_information_log":{"critical_warning":0,"temperature":35,
        "available_spare":100,"available_spare_threshold":10,"percentage_used":3,
        "media_errors":0,"power_on_hours":1200}}"#;

    #[test]
    fn nvme() {
        let s = smart(NVME);
        assert_eq!(s.health, Health::Ok);
        assert_eq!(s.model.as_deref(), Some("Example NVMe 1TB"));
        assert_eq!(s.protocol.as_deref(), Some("nvme"));
        assert_eq!(s.attributes["wear_percent"], AttrValue::Int(3));
        // Hours and temperatures change all the time: not in the inventory.
        assert!(
            !s.attributes
                .keys()
                .any(|k| k.contains("hour") || k.contains("temp"))
        );

        let worn = NVME.replace(r#""percentage_used":3"#, r#""percentage_used":95"#);
        assert_eq!(health(&worn), Health::Warning);
        let spare = NVME.replace(r#""available_spare":100"#, r#""available_spare":5"#);
        assert_eq!(health(&spare), Health::Warning);
        let errors = NVME.replace(r#""media_errors":0"#, r#""media_errors":2"#);
        assert_eq!(health(&errors), Health::Warning);
        let critical = NVME.replace(r#""critical_warning":0"#, r#""critical_warning":4"#);
        assert_eq!(health(&critical), Health::Failed);
        // Too hot is passing (and not kept, like temperatures); spare low is wear.
        let hot = NVME.replace(r#""critical_warning":0"#, r#""critical_warning":2"#);
        assert_eq!(health(&hot), Health::Ok);
        assert_eq!(
            smart(&hot).attributes["critical_warning"],
            AttrValue::Int(0)
        );
        let low = NVME.replace(r#""critical_warning":0"#, r#""critical_warning":1"#);
        assert_eq!(health(&low), Health::Warning);
        // What smartctl says of them: failed, on any bit.
        let says = |bits: &str| {
            NVME.replace(r#""passed":true"#, r#""passed":false"#)
                .replace(
                    r#""critical_warning":0"#,
                    &format!(r#""critical_warning":{bits}"#),
                )
        };
        assert_eq!(health(&says("2")), Health::Ok);
        assert_eq!(health(&says("1")), Health::Warning);
        assert_eq!(health(&says("8")), Health::Failed);
        // Failed for another reason: trusted.
        assert_eq!(health(&says("0")), Health::Failed);
    }

    #[test]
    fn ata_and_scsi() {
        let ata = |realloc: i64| {
            format!(
                r#"{{"device":{{"protocol":"ATA"}},"model_family":"Example HDD","model_name":"HD 4TB",
                "serial_number":"Z1","smart_status":{{"passed":true}},
                "ata_smart_attributes":{{"table":[
                  {{"id":5,"name":"Reallocated_Sector_Ct","raw":{{"value":{realloc}}}}},
                  {{"id":9,"name":"Power_On_Hours","raw":{{"value":20000}}}},
                  {{"id":197,"name":"Current_Pending_Sector","raw":{{"value":0}}}}]}}}}"#
            )
        };
        let s = smart(&ata(0));
        assert_eq!(s.health, Health::Ok);
        assert_eq!(s.model.as_deref(), Some("HD 4TB"));
        assert_eq!(s.attributes["reallocated_sectors"], AttrValue::Int(0));
        assert!(!s.attributes.contains_key("uncorrectable_sectors"));
        assert_eq!(health(&ata(8)), Health::Warning);

        let scsi = r#"{"device":{"protocol":"SCSI"},"scsi_vendor":"EXAMPLE","scsi_model_name":"SAS 2TB",
          "smart_status":{"passed":true},"scsi_grown_defect_list":12}"#;
        let s = smart(scsi);
        assert_eq!(
            (s.vendor.as_deref(), s.model.as_deref()),
            (Some("EXAMPLE"), Some("SAS 2TB"))
        );
        assert_eq!(s.health, Health::Warning);
        let failed = scsi.replace(r#""passed":true"#, r#""passed":false"#);
        assert_eq!(health(&failed), Health::Failed);
    }

    #[test]
    fn ata_packed_raw() {
        // Some vendors pack more than the count in the raw value: the printed count is used.
        let packed = r#"{"smart_status":{"passed":true},"ata_smart_attributes":{"table":[
          {"id":5,"raw":{"value":4294967299,"string":"3 (1 0)"}},
          {"id":197,"raw":{"value":7}},
          {"id":198,"raw":{"value":8,"string":"0x000000000008"}}]}}"#;
        let s = smart(packed);
        assert_eq!(s.attributes["reallocated_sectors"], AttrValue::Int(3));
        assert_eq!(s.attributes["pending_sectors"], AttrValue::Int(7));
        assert_eq!(s.attributes["uncorrectable_sectors"], AttrValue::Int(8));
        assert_eq!(printed_count("0/0"), Some(0));
        assert_eq!(printed_count("N/A"), None);
    }

    #[test]
    fn who_keeps_what_it_said() {
        let d = Disk {
            name: "sda".into(),
            size_bytes: 1,
            rotational: true,
            by_id: None,
        };
        let ok = device(&d, Some(&smart(NVME)));
        let mut failing = smart(NVME);
        failing.health = Health::Failed;
        let failing = device(&d, Some(&failing));
        assert!(keeps(&Answer::Asleep, &ok));
        assert!(!keeps(&Answer::Silent, &ok));
        assert!(keeps(&Answer::Silent, &failing));
        assert!(!keeps(&Answer::Smart(smart(NVME)), &failing));
    }

    #[test]
    fn nothing_to_say() {
        // A virtual disk, or one asleep: no SMART status.
        let asleep = r#"{"device":{"protocol":"ATA"},"smartctl":{"exit_status":2,"messages":[{"string":"Device is in STANDBY mode, exit(2)"}]}}"#;
        assert_eq!(parse_smart(asleep), Answer::Asleep);
        let deeper = asleep.replace("STANDBY mode", "STANDBY_Y mode");
        assert_eq!(parse_smart(&deeper), Answer::Asleep);
        let virt = r#"{"device":{"protocol":"SCSI"},"smartctl":{"exit_status":4,"messages":[{"string":"SMART support is: Unavailable"}]}}"#;
        assert_eq!(parse_smart(virt), Answer::Silent);
        assert_eq!(parse_smart("not json"), Answer::Silent);
        // Firmware strings are cleaned.
        let odd = NVME.replace("Example NVMe 1TB", "Ex\\u202eample\\u0007");
        assert_eq!(smart(&odd).model.as_deref(), Some("Ex ample"));
    }

    #[test]
    fn disks_from_sysfs() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("block");
        let by_id = dir.path().join("by-id");
        std::fs::create_dir_all(&by_id).unwrap();
        let dev = |name: &str, size: &str, rot: &str, removable: &str, bus: bool| {
            let p = sys.join(name);
            std::fs::create_dir_all(p.join("queue")).unwrap();
            std::fs::write(p.join("size"), size).unwrap();
            std::fs::write(p.join("queue/rotational"), rot).unwrap();
            std::fs::write(p.join("removable"), removable).unwrap();
            if bus {
                std::fs::create_dir_all(p.join("device")).unwrap();
            }
        };
        dev("sda", "2048\n", "1\n", "0\n", true);
        dev("nvme0n1", "4096\n", "0\n", "0\n", true);
        dev("sr0", "0", "1", "1", true);
        dev("sdb", "10", "1", "1", true);
        dev("dm-0", "10", "0", "0", false);
        dev("loop0", "10", "0", "0", true);
        dev("vda", "10", "0", "0", false);
        // A multipath NVMe namespace's path, and an eMMC boot area.
        dev("nvme0c0n1", "4096", "0", "0", true);
        std::fs::write(sys.join("nvme0c0n1/hidden"), "1\n").unwrap();
        dev("mmcblk0boot0", "8", "0", "0", true);
        let link = |n: &str, t: &str| {
            std::os::unix::fs::symlink(format!("../../{t}"), by_id.join(n)).unwrap()
        };
        link("ata-HD_Z1", "sda");
        link("wwn-0x5000", "sda");
        link("ata-HD_Z1-part1", "sda1");
        // "-part" in a model name is not a partition.
        link("ata-HD-partner_Z2", "sdc");
        dev("sdc", "8", "1", "0", true);
        link("nvme-Example_S1234", "nvme0n1");
        link("nvme-eui.0025", "nvme0n1");
        // Not a disk's own name: changes with what is on it.
        link("lvm-pv-uuid-abc", "vdb");
        dev("vdb", "8", "0", "0", true);
        let found = disks(&sys, &by_id);
        assert_eq!(
            found,
            vec![
                Disk {
                    name: "nvme0n1".into(),
                    size_bytes: 4096 * 512,
                    rotational: false,
                    by_id: Some("nvme-eui.0025".into()),
                },
                Disk {
                    name: "sda".into(),
                    size_bytes: 2048 * 512,
                    rotational: true,
                    by_id: Some("wwn-0x5000".into()),
                },
                Disk {
                    name: "sdc".into(),
                    size_bytes: 8 * 512,
                    rotational: true,
                    by_id: Some("ata-HD-partner_Z2".into()),
                },
                Disk {
                    name: "vdb".into(),
                    size_bytes: 8 * 512,
                    rotational: false,
                    by_id: None,
                },
            ]
        );
        let d = device(&found[0], Some(&smart(NVME)));
        assert_eq!(d.id, "disk:nvme-eui.0025");
        assert_eq!(d.attributes["health"], AttrValue::String("ok".into()));
        assert_eq!(d.attributes["serial"], AttrValue::String("S1234".into()));
        let unknown = device(&found[1], None);
        assert_eq!(
            unknown.attributes["health"],
            AttrValue::String("unknown".into())
        );
        let inv = torngat_api::node::Inventory {
            devices: vec![d, unknown],
            ..Default::default()
        };
        assert_eq!(inv.validate(), Ok(()));
    }
}
