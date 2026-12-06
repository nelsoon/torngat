//! Release versions, `year.release.revision`, and the bundle file names that carry them.

use uuid::Uuid;

use crate::Refusal;

/// A release version: `scripts/release/lib.sh`'s `valid_version` exactly (a four-digit year, the
/// release of that year from 1 with up to three digits, the revision from 0 with up to four, no
/// leading zeros), ordered by year, then release, then revision. `tests/scripts.rs` runs both on
/// the same list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    year: u16,
    release: u16,
    revision: u16,
}

impl Version {
    /// The year, as in `year.release.revision`.
    pub fn year(&self) -> u16 {
        self.year
    }

    /// The release of the year.
    pub fn release(&self) -> u16 {
        self.release
    }

    pub fn parse(s: &str) -> Option<Self> {
        // ASCII digits only, `first` of them at least 1 and at most `max`, no leading zero
        // unless `zero` and the number is 0 itself.
        let number = |p: &str, len: std::ops::RangeInclusive<usize>, zero: bool| {
            let ok = len.contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_digit())
                && (!p.starts_with('0') || (zero && p == "0"));
            ok.then(|| p.parse::<u16>().ok()).flatten()
        };
        let mut parts = s.split('.');
        let (Some(y), Some(r), Some(v), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        // The year may start with 0 (`[0-9]{4}`); the others may not.
        let year = (y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            .then(|| y.parse().ok())
            .flatten()?;
        Some(Self {
            year,
            release: number(r, 1..=3, false)?,
            revision: number(v, 1..=4, true)?,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}.{}.{}", self.year, self.release, self.revision)
    }
}

/// The bundle's version, which must be strictly greater than the running one.
pub fn newer(bundle: Version, running: &str) -> Result<Version, Refusal> {
    let running = Version::parse(running).ok_or(Refusal::RunningVersionMalformed)?;
    if bundle <= running {
        return Err(Refusal::VersionNotNewer);
    }
    Ok(bundle)
}

/// The three partitions of a `/usr` slot, as the bundle names their files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionKind {
    Usr,
    UsrVerity,
    UsrVeritySig,
}

impl PartitionKind {
    /// The partition type as `systemd-repart` names it in a split file.
    fn type_name(self) -> &'static str {
        match self {
            Self::Usr => "usr-x86-64",
            Self::UsrVerity => "usr-x86-64-verity",
            Self::UsrVeritySig => "usr-x86-64-verity-sig",
        }
    }
}

/// The version in a UKI's file name, `torngat_V.efi`.
pub fn uki_file(name: &str) -> Result<Version, Refusal> {
    let v = name
        .strip_prefix("torngat_")
        .and_then(|n| n.strip_suffix(".efi"))
        .ok_or(Refusal::FileNameMalformed)?;
    Version::parse(v).ok_or(Refusal::VersionMalformed)
}

/// The version and partition UUID in a partition's file name as `image/build.sh` makes it,
/// `torngat_V.TYPE.UUID.raw` (the UUID as 32 lowercase hex digits), for a partition of `kind`.
pub fn partition_file(name: &str, kind: PartitionKind) -> Result<(Version, Uuid), Refusal> {
    let (rest, uuid) = name
        .strip_prefix("torngat_")
        .and_then(|n| n.strip_suffix(".raw"))
        .and_then(|n| n.rsplit_once('.'))
        .ok_or(Refusal::FileNameMalformed)?;
    let v = rest
        .strip_suffix(kind.type_name())
        .and_then(|r| r.strip_suffix('.'))
        .ok_or(Refusal::FileNameMalformed)?;
    if uuid.len() != 32 || !uuid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Refusal::FileNameMalformed);
    }
    let uuid = Uuid::try_parse(uuid).map_err(|_| Refusal::FileNameMalformed)?;
    if uuid.is_nil() || uuid.is_max() {
        return Err(Refusal::PartitionUuidReserved);
    }
    Ok((Version::parse(v).ok_or(Refusal::VersionMalformed)?, uuid))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses_exactly_year_release_revision() {
        for good in [
            "2026.1.0",
            "2026.12.3",
            "2027.1.10",
            "0000.1.0",
            "9999.999.9999",
        ] {
            assert_eq!(Version::parse(good).unwrap().to_string(), good);
        }
        for bad in [
            "",
            "2026",
            "2026.1",
            "2026.1.0.0",
            "2026.0.0",
            "2026.01.0",
            "2026.1.00",
            "2026.1.01",
            "2026.1000.0",
            "2026.1.10000",
            "202.1.0",
            "20260.1.0",
            "2026.1.0\n",
            " 2026.1.0",
            "2026.+1.0",
            "2026.1.-0",
            "２０２６.1.0",
            "2026..0",
            "2026.1.0-rc1",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn only_a_strictly_newer_version_passes() {
        assert_eq!(
            newer(v("2026.2.0"), "2026.1.9").unwrap().to_string(),
            "2026.2.0"
        );
        assert!(newer(v("2026.1.10"), "2026.1.9").is_ok());
        assert!(newer(v("2027.1.0"), "2026.999.9999").is_ok());
        assert_eq!(
            newer(v("2026.1.0"), "2026.1.0"),
            Err(Refusal::VersionNotNewer)
        );
        assert_eq!(
            newer(v("2026.1.9"), "2026.1.10"),
            Err(Refusal::VersionNotNewer)
        );
        assert_eq!(
            newer(v("2025.9.0"), "2026.1.0"),
            Err(Refusal::VersionNotNewer)
        );
        assert_eq!(
            newer(v("2026.2.0"), "dev"),
            Err(Refusal::RunningVersionMalformed)
        );
    }

    #[test]
    fn file_names_as_the_build_makes_them() {
        let uuid = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            uki_file("torngat_2026.2.0.efi").unwrap().to_string(),
            "2026.2.0"
        );
        for kind in [
            PartitionKind::Usr,
            PartitionKind::UsrVerity,
            PartitionKind::UsrVeritySig,
        ] {
            let name = format!("torngat_2026.2.0.{}.{uuid}.raw", kind.type_name());
            let (v, u) = partition_file(&name, kind).unwrap();
            assert_eq!(
                (v.to_string(), u.simple().to_string()),
                ("2026.2.0".into(), uuid.into())
            );
        }
        for (name, kind, want) in [
            (
                "torngat_2026.2.0.usr-x86-64-verity.U.raw",
                PartitionKind::Usr,
                Refusal::FileNameMalformed,
            ),
            (
                "torngat_2026.2.0.usr-x86-64.U.raw",
                PartitionKind::UsrVerity,
                Refusal::FileNameMalformed,
            ),
            (
                "torngat_2026.2.0.usr-x86-64.U.raw.xz",
                PartitionKind::Usr,
                Refusal::FileNameMalformed,
            ),
            (
                "torngat_2026.2.0usr-x86-64.U.raw",
                PartitionKind::Usr,
                Refusal::FileNameMalformed,
            ),
            (
                "other_2026.2.0.usr-x86-64.U.raw",
                PartitionKind::Usr,
                Refusal::FileNameMalformed,
            ),
            (
                "torngat_2026.2.usr-x86-64.U.raw",
                PartitionKind::Usr,
                Refusal::VersionMalformed,
            ),
        ] {
            let name = name.replace('U', uuid);
            assert_eq!(partition_file(&name, kind), Err(want), "{name}");
        }
        for uuid in [
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "01234567-89ab-cdef-0123-456789abcdef",
            "0123456789abcdef0123456789abcdeg",
        ] {
            let name = format!("torngat_2026.2.0.usr-x86-64.{uuid}.raw");
            assert_eq!(
                partition_file(&name, PartitionKind::Usr),
                Err(Refusal::FileNameMalformed)
            );
        }
        // The nil and the all-ones UUID are no partition's UUID, in every kind of file.
        for kind in [
            PartitionKind::Usr,
            PartitionKind::UsrVerity,
            PartitionKind::UsrVeritySig,
        ] {
            for uuid in ["0".repeat(32), "f".repeat(32)] {
                let name = format!("torngat_2026.2.0.{}.{uuid}.raw", kind.type_name());
                assert_eq!(
                    partition_file(&name, kind),
                    Err(Refusal::PartitionUuidReserved),
                    "{name}"
                );
            }
        }
        assert_eq!(
            uki_file("torngat_2026.2.0.EFI"),
            Err(Refusal::FileNameMalformed)
        );
        assert_eq!(
            uki_file("torngat_2026.2.efi"),
            Err(Refusal::VersionMalformed)
        );
    }
}
