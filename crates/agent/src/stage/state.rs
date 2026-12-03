//! What the record, the slots and the boot images say together: pure functions, shared by node
//! status ([`crate::host`]), `cancel` and the tests.

use time::OffsetDateTime;
use torngat_hostupdate::layout::{SlotImage, Slots};
use torngat_hostupdate::{Slot, Version};

use super::record::Record;

/// The boot counter in a boot image's name (`torngat_V+L-D.efi`, systemd's automatic boot
/// assessment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// `torngat_V.efi`: no counter, an image that was marked good.
    None,
    /// `torngat_V+L.efi`: `L` tries left, none used: never booted.
    Fresh,
    /// `torngat_V+L-D.efi`: booted before (`D` tries used).
    Tried,
}

/// The version and counter of a boot image's file name, `torngat_V.efi`, `torngat_V+L.efi` or
/// `torngat_V+L-D.efi`; `None` for any other name.
pub fn parse_uki_name(name: &str) -> Option<(Version, Counter)> {
    let body = name.strip_prefix("torngat_")?.strip_suffix(".efi")?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit());
    match body.split_once('+') {
        None => Some((Version::parse(body)?, Counter::None)),
        Some((v, counter)) => {
            let version = Version::parse(v)?;
            match counter.split_once('-') {
                None if digits(counter) => Some((version, Counter::Fresh)),
                Some((left, done)) if digits(left) && digits(done) => {
                    Some((version, Counter::Tried))
                }
                _ => None,
            }
        }
    }
}

/// The boot images of `version` among the file names `names`.
pub fn ukis_of<'a>(
    names: impl IntoIterator<Item = &'a str>,
    version: Version,
) -> impl Iterator<Item = &'a str> {
    names
        .into_iter()
        .filter(move |n| parse_uki_name(n).is_some_and(|(v, _)| v == version))
}

/// What a record says about the version it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    /// Written, with a boot image never booted: it will be tried at the next boot.
    Staged(Version),
    /// The write did not finish: no boot image, or the slot does not hold the version complete.
    Interrupted(Version),
}

/// What the record says about the version it names, with `running` the version this node runs,
/// `slots` what its slots hold and `booted_at` when this boot started (`None`: not known).
///
/// - the other slot holds that version and the record says its boot image is installed: `Staged`,
///   unless the node started again since the record was written, which tried it (a failed or kept
///   trial, which the slots and the boot say: `None`);
/// - the record says the boot image is not installed, or the slot does not hold the version
///   complete: `Interrupted`;
/// - a version that is not newer than the running one, or a boot time that is not known: `None`.
///
/// The node daemon cannot read the boot partition, so what the boot partition holds is not an
/// input: the record's `installed` is written after the boot image is.
pub fn pending(
    record: &Record,
    running: Version,
    slots: &Slots,
    booted_at: Option<OffsetDateTime>,
) -> Option<Pending> {
    let version = record.version;
    if version <= running {
        return None;
    }
    let other = match slots.booted {
        Slot::A => slots.b,
        Slot::B => slots.a,
    };
    match other {
        SlotImage::Image(held) if held == version && record.installed => {
            (booted_at? <= record.time).then_some(Pending::Staged(version))
        }
        _ => Some(Pending::Interrupted(version)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn boot_image_names() {
        let at = |n| parse_uki_name(n);
        assert_eq!(
            at("torngat_2026.2.0+1.efi"),
            Some((v("2026.2.0"), Counter::Fresh))
        );
        assert_eq!(
            at("torngat_2026.2.0+3.efi"),
            Some((v("2026.2.0"), Counter::Fresh))
        );
        assert_eq!(
            at("torngat_2026.2.0+0-1.efi"),
            Some((v("2026.2.0"), Counter::Tried))
        );
        assert_eq!(
            at("torngat_2026.2.0+0-2.efi"),
            Some((v("2026.2.0"), Counter::Tried))
        );
        assert_eq!(
            at("torngat_2026.2.0.efi"),
            Some((v("2026.2.0"), Counter::None))
        );
        for bad in [
            "torngat_2026.2.0+.efi",
            "torngat_2026.2.0+1-.efi",
            "torngat_2026.2.0+x.efi",
            "torngat_2026.2.0+1.efi.tmp",
            ".stage-torngat_2026.2.0+1.efi",
            "torngat_2026.02.0+1.efi",
            "torngat_2026.2.0+1+1.efi",
            "other_2026.2.0+1.efi",
            "torngat_2026.2.0+12345.efi",
        ] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_boot_images_of_a_version() {
        assert_eq!(
            ukis_of(
                ["torngat_2026.2.0+1.efi", "torngat_2026.1.0.efi", "x"],
                v("2026.2.0")
            )
            .collect::<Vec<_>>(),
            ["torngat_2026.2.0+1.efi"]
        );
    }

    #[test]
    fn what_a_record_says() {
        let slots = |booted, a, b| Slots { booted, a, b };
        let img = |s: &str| SlotImage::Image(v(s));
        let on_a = |other| slots(Slot::A, img("2026.1.0"), other);
        let at = |n: i64| OffsetDateTime::from_unix_timestamp(n).unwrap();
        let record = |version: &str, installed| Record {
            version: v(version),
            generation: 1,
            time: at(1000),
            installed,
        };
        let say = |s: &Slots, r: &Record, booted: Option<i64>| {
            pending(r, v("2026.1.0"), s, booted.map(at))
        };
        let held = on_a(img("2026.2.0"));
        let staged = Some(Pending::Staged(v("2026.2.0")));
        let broken = Some(Pending::Interrupted(v("2026.2.0")));
        // Installed, and the node has not started since: staged.
        assert_eq!(say(&held, &record("2026.2.0", true), Some(500)), staged);
        assert_eq!(say(&held, &record("2026.2.0", true), Some(1000)), staged);
        // Started since: it was tried, which the slots and the boot say.
        assert_eq!(say(&held, &record("2026.2.0", true), Some(1001)), None);
        // When the node started is not known: nothing is said.
        assert_eq!(say(&held, &record("2026.2.0", true), None), None);
        // The boot image was not installed: the write did not finish.
        assert_eq!(say(&held, &record("2026.2.0", false), Some(500)), broken);
        // The other slot does not hold the version complete.
        for other in [SlotImage::Empty, SlotImage::Unknown, img("2026.3.0")] {
            assert_eq!(
                say(&on_a(other), &record("2026.2.0", true), Some(500)),
                broken
            );
        }
        // B booted: the other slot is A.
        let on_b = slots(Slot::B, img("2026.2.0"), img("2026.1.0"));
        assert_eq!(say(&on_b, &record("2026.2.0", true), Some(500)), staged);
        // A record not newer than what runs does not apply.
        assert_eq!(say(&held, &record("2026.1.0", true), Some(500)), None);
        assert_eq!(say(&held, &record("2025.9.0", false), Some(500)), None);
    }
}
