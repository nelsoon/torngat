//! What the record, the slots and the boot images say together: pure functions, shared by node
//! status ([`crate::host`]), `cancel` and the tests.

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
/// `slots` what its slots hold and `boot_id` the kernel's boot id of this boot (`None`: not
/// known).
///
/// - the other slot holds that version and the record says its boot image is installed: `Staged`,
///   unless this boot is not the one the record was written in (its boot id differs), which means
///   the machine has started since and tried it (a failed or kept trial, which the slots and the
///   boot say: `None`);
/// - the record says the boot image is not installed, or the slot does not hold the version
///   complete: `Interrupted`;
/// - a version that is not newer than the running one, or a boot id that is not known: `None`.
///
/// The node daemon cannot read the boot partition, so what the boot partition holds is not an
/// input: the record's `installed` is written after the boot image is.
pub fn pending(
    record: &Record,
    running: Version,
    slots: &Slots,
    boot_id: Option<&str>,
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
            (boot_id? == record.boot_id).then_some(Pending::Staged(version))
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
        const SAME: &str = "3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15";
        const LATER: &str = "9b2d4c6e-1a3f-4e5d-8c7b-6a5f4e3d2c1b";
        let slots = |booted, a, b| Slots { booted, a, b };
        let img = |s: &str| SlotImage::Image(v(s));
        let on_a = |other| slots(Slot::A, img("2026.1.0"), other);
        let record = |version: &str, installed| Record {
            version: v(version),
            generation: 1,
            time: time::OffsetDateTime::from_unix_timestamp(1000).unwrap(),
            boot_id: SAME.into(),
            installed,
        };
        let say = |s: &Slots, r: &Record, boot: Option<&str>| pending(r, v("2026.1.0"), s, boot);
        let held = on_a(img("2026.2.0"));
        let staged = Some(Pending::Staged(v("2026.2.0")));
        let broken = Some(Pending::Interrupted(v("2026.2.0")));
        // Installed, and this is the boot the record was written in: staged.
        assert_eq!(say(&held, &record("2026.2.0", true), Some(SAME)), staged);
        // Another boot id: the machine has started since, so it was tried, which the slots and
        // the boot say.
        assert_eq!(say(&held, &record("2026.2.0", true), Some(LATER)), None);
        // The boot id is not known: nothing is said.
        assert_eq!(say(&held, &record("2026.2.0", true), None), None);
        // The boot image was not installed: the write did not finish.
        assert_eq!(say(&held, &record("2026.2.0", false), Some(SAME)), broken);
        // The same after the machine started again: whatever the boot partition holds (an empty
        // file under the boot image's name included), a record that is not marked installed means
        // the write did not finish, and the version was never tried.
        assert_eq!(say(&held, &record("2026.2.0", false), Some(LATER)), broken);
        assert_eq!(say(&held, &record("2026.2.0", false), None), broken);
        // The other slot does not hold the version complete.
        for other in [SlotImage::Empty, SlotImage::Unknown, img("2026.3.0")] {
            assert_eq!(
                say(&on_a(other), &record("2026.2.0", true), Some(SAME)),
                broken
            );
        }
        // B booted: the other slot is A.
        let on_b = slots(Slot::B, img("2026.2.0"), img("2026.1.0"));
        assert_eq!(say(&on_b, &record("2026.2.0", true), Some(SAME)), staged);
        // A record not newer than what runs does not apply.
        assert_eq!(say(&held, &record("2026.1.0", true), Some(SAME)), None);
        assert_eq!(say(&held, &record("2025.9.0", false), Some(SAME)), None);
    }
}
