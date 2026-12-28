use crate::common::{Crud, Read, parse_name};
use crate::operation::DeleteArgs;
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::Name;

#[derive(Subcommand, Debug)]
pub(crate) enum PoolCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Node that holds the storage
        #[arg(long, value_parser = parse_name)]
        node: Name,
        #[arg(long, value_enum)]
        driver: Driver,
        /// Volume group or ZFS pool name
        #[arg(long)]
        source: String,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum Driver {
    Lvm,
    Zfs,
}

#[derive(Subcommand, Debug)]
pub(crate) enum TypeCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Pool behind the type (repeatable)
        #[arg(long = "pool", required = true, value_parser = parse_name)]
        pools: Vec<Name>,
        #[arg(long)]
        description: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum VolumeCmd {
    #[command(flatten)]
    Read(Read),
    /// Delete a volume; its answer is an operation
    Delete(DeleteArgs),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Volume type
        #[arg(long = "type", value_parser = parse_name)]
        volume_type: Name,
        #[arg(long)]
        size_gib: u64,
    },
    /// Grow a volume
    Resize {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[arg(long)]
        size_gib: u64,
    },
}

// ---------- request bodies ----------

pub(crate) fn pool_body(node: &Name, driver: Driver, source: &str) -> Value {
    let driver = match driver {
        Driver::Lvm => "lvm",
        Driver::Zfs => "zfs",
    };
    json!({"spec": {"node": node, "driver": driver, "source": source}})
}

pub(crate) fn type_body(pools: &[Name], description: Option<&str>) -> Value {
    let mut spec = json!({"pools": pools});
    if let Some(d) = description {
        spec["description"] = json!(d);
    }
    json!({"spec": spec})
}

pub(crate) fn volume_body(volume_type: &Name, size_gib: u64) -> Value {
    json!({"spec": {"volume_type": volume_type, "size_gib": size_gib}})
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::n;

    #[test]
    fn simple_bodies() {
        assert_eq!(
            pool_body(&n("n1"), Driver::Zfs, "tank"),
            json!({"spec": {"node": "n1", "driver": "zfs", "source": "tank"}})
        );
        assert_eq!(
            type_body(&[n("a"), n("b")], Some("d")),
            json!({"spec": {"pools": ["a", "b"], "description": "d"}})
        );
        assert_eq!(
            type_body(&[n("a")], None),
            json!({"spec": {"pools": ["a"]}})
        );
        assert_eq!(
            volume_body(&n("fast"), 10),
            json!({"spec": {"volume_type": "fast", "size_gib": 10}})
        );
    }
}
