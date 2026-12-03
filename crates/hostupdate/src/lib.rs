//! Host image update: the checks an update bundle must pass before anything is written to the
//! node (issue #87, steps 2 to 5 of "Delivery and verification"). Pure Rust, no I/O: every function
//! reads only the bytes and values it is given. The agent's stage command calls [`check`]. The agent uses
//! [`Version`], [`RootHash::from_cmdline`], [`osrel::one_value`] and [`layout::slots`] to say what
//! a node runs (node status, shown only: nothing is decided from it), and the agent and the
//! controller both check that status with [`status::check`].
//!
//! [`check`] runs them all, in this order, and stops at the first refusal:
//! 1. the bundle's version (from its file names, all of one version) is `year.release.revision`
//!    and strictly greater than the running one ([`version`]);
//! 2. the UKI ([`uki::check`]): one Authenticode signature by the node's own image certificate,
//!    verified (digest of the PE as Authenticode defines it, PKCS#7 SignedData, signer certificate
//!    equal to the trusted one, RSA signature); a PE shape in which the sections this crate reads
//!    are read as systemd-stub reads them, for the shape the image build writes ([`pe`] rules; see
//!    "what is not checked" below); its `.cmdline` passes
//!    `image/check-cmdline.sh`'s rules and names one `usrhash=` (the development rules, which
//!    allow `torngat.test.` switches, when the node's own certificate is a development one, the
//!    release rules otherwise: never chosen by the bundle); its `.osrel` has the bundle's
//!    `IMAGE_VERSION` and states the layout (below); its `.pcrpkey` is the running PCR policy key;
//! 3. the verity signature partition ([`verity::check`]): the root hash signed (PKCS#7) by the same
//!    certificate is the UKI's `usrhash=`;
//! 4. the partition files' UUIDs are the halves of that root hash, as the build makes them;
//! 5. the disk is layout 1, the slot booted from is labelled with the running version, and the
//!    slot not booted from can take the bundle: it is empty, or holds one complete image of
//!    another version (its three labels are those of one valid version that is neither the
//!    running one nor the bundle's, and may be newer than both, an image whose trial failed;
//!    [`Verified::replaces`] says which), and neither this version nor this root hash is already
//!    on the disk; the verity signature partition's UUID (from its file name) is not another UUID
//!    of the new slot or of the disk.
//!
//! # The layout statement
//!
//! The bundle states the disk layout it needs in the signed `.osrel` section of its UKI, as one
//! line `TORNGAT_LAYOUT=1` (bare value, exactly once, like no other key); a missing line, a
//! second one and any other value are refused, so the statement is covered by the signature and
//! cannot be changed by whoever carries the bundle. The image build does not write this line
//! yet (a later change to `image/`): until it does, no real image passes this check.
//!
//! A development-signed UKI or verity signature on a node whose certificate is not a development
//! one is refused explicitly ([`Refusal::DevelopmentSigner`]), before the signer is compared with
//! the node's certificate (which alone would refuse it too).
//!
//! # What the caller must do
//!
//! - **Inputs from the running, verified image only:** the image certificate from
//!   `/usr/lib/verity.d/torngat.crt`, the running version from `/usr/lib/os-release` (both read from
//!   the merged `/usr`, the view that holds the extensions), the PCR policy key from
//!   [`BOOTED_PCR_PUBLIC_KEY`] (written by the booted UKI's stub), the booted root hash from
//!   `/proc/cmdline` ([`RootHash::from_cmdline`]), and the slot booted from must be labelled with
//!   the running version (step 5). Reading the certificate and os-release from the merged `/usr`
//!   is safe only while the image's extension check holds: an extension must be signed by a
//!   certificate of the image itself, so it cannot add a file of its own there. Root, by hand, can
//!   bypass that check, but root can write the disk anyway. Never anything shipped with the
//!   update.
//! - **The target version comes from authenticated state:** the check has no protection against
//!   replay of an older, genuinely signed release that is still newer than the running one, and
//!   no revocation of old signed images (a release with a known flaw stays installable as long as
//!   it is newer than the running version). The caller takes the target version from
//!   authenticated controller state (the exact version, or a floor) and installs only that: a
//!   bundle whose [`Verified::version`] is not it is not written.
//! - **Compressed partition files are not accepted:** the file names must end in `.raw` (an
//!   `.xz` or `.zst` file is refused as a malformed name). A caller that receives compressed
//!   files decompresses them into a directory only it can write first, then runs [`check`] on
//!   those names and the UKI and signature bytes there, and writes exactly those bytes.
//! - **The partition files' sizes:** the `usr` and `usr-verity` files are not read here (only
//!   their names). The caller checks that they have exactly the layout's slot sizes (3 GiB for
//!   `usr`, 256 MiB for `usr-verity`; the signature partition file is checked here, 16 KiB), and
//!   takes the three partition UUIDs from [`Verified`], never from a file name.
//! - **Checked, then written:** pass the bytes and names that are then written, and write
//!   nothing that was not checked. The stage command reads the boot image and the signature
//!   partition into memory (the bytes checked are the bytes installed). It does not copy the two
//!   large partition files: it reads them from the operator's directory, so they could change
//!   between the check and the write; what reaches the disk is verified after it was written
//!   (`veritysetup verify` against [`Verified::usrhash`], and the hash and signature partitions
//!   read back and compared with the files). The GPT description is read right before the check,
//!   and the write must go to the slot [`Verified::target`] names. When [`Verified::replaces`] is
//!   a version, the target still holds that image: remove that version's boot file before
//!   writing the slot.
//! - **What is not checked here:** the contents of the `usr` and `usr-verity` partition files
//!   (run `veritysetup verify` on the written slot against [`Verified::usrhash`] before the boot
//!   entry is written); that the firmware's `db` trusts the signer (§31.1 of the design: check
//!   before writing the boot entry, with `torngat-boottrust`); the `.pcrsig` section (a bad
//!   policy signature makes the trial boot fall back); `.linux`, `.initrd` and the other sections
//!   beyond the signature over them; that the UKI's `.osrel` is the `/usr`'s own os-release.
//! - **Not covered by the PE rules:** the rules show only that the sections this crate reads
//!   (`.cmdline`, `.osrel`, `.pcrpkey`) are read from the file as systemd-stub reads them, for
//!   the shape the image build writes. They do not cover boot add-ons (files on the boot
//!   partition that systemd-boot passes to the stub, which can add to the command line), nor
//!   command-line sources used at runtime when Secure Boot is off.
//! - **The command-line rules are the build script's fixed list** (`image/check-cmdline.sh`),
//!   not a security boundary against the holder of the signing key: that holder signs any UKI.
//! - **Certificate validity dates are not checked, on purpose:** the signer must be the
//!   byte-identical trusted certificate (so an expired one that the node trusts still verifies;
//!   the node's own `/usr` decides when to replace it).
//! - Every input is held in memory: read files with a size cap ([`pe::MAX_UKI_SIZE`],
//!   [`verity::VERITY_SIG_SIZE`], [`cert::MAX_CERTIFICATE_SIZE`]).
//!
//! # Limits
//!
//! Each size and count read from the input is checked against what is left and against these
//! limits; an input over a limit is refused, never a panic or an allocation of a size it states.
//!
//! | Input | Limit | Why |
//! |---|---|---|
//! | UKI | [`pe::MAX_UKI_SIZE`] 160 MiB | three must fit the 512 MiB ESP; one is ~90 MiB today |
//! | PE sections | [`pe::MAX_SECTIONS`] 32 | a UKI has about 15 |
//! | Certificate table entry | [`pe::MAX_SIGNATURE_SIZE`] 64 KiB | one signature is ~2 KiB |
//! | Signatures in the UKI | 1 | `sbsign` writes one |
//! | Certificates in a signature | [`MAX_CERTIFICATES`] 1 | the signer's own |
//! | Signed attributes | [`MAX_SIGNED_ATTRIBUTES`] 16 | OpenSSL writes 4 |
//! | `.cmdline` | [`cmdline::MAX_CMDLINE_LEN`] 2047 B | the kernel keeps 2047 characters |
//! | `.osrel` | [`osrel::MAX_OSREL_SIZE`] 16 KiB | ~600 B today |
//! | `.pcrpkey` | [`uki::MAX_PCRPKEY_SIZE`] 4 KiB | a PEM RSA 4096 key is ~800 B |
//! | Verity signature partition | exactly [`verity::VERITY_SIG_SIZE`] 16 KiB | layout 1 |
//! | Image certificate | [`cert::MAX_CERTIFICATE_SIZE`] 64 KiB; RSA 2048 to 4096 bits | ours is RSA 3072 |
//! | Attributes in a certificate name | [`cert::MAX_NAME_ATTRIBUTES`] 64 | ours have 1 or 2 |

#![forbid(unsafe_code)]

/// Where the booted UKI's stub leaves the PCR policy public key the node booted with, which
/// [`check`] compares with the bundle's `.pcrpkey` ([`Node::pcr_public_key`]). Read by the caller.
pub const BOOTED_PCR_PUBLIC_KEY: &str = "/run/systemd/tpm2-pcr-public-key.pem";

// Sizes and offsets read from the input are `u32`, converted with `as usize`.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("torngat-hostupdate needs a 64-bit target (u32 sizes are converted to usize)");

pub mod cert;
pub mod cmdline;
mod der;
pub mod layout;
pub mod osrel;
pub mod pe;
mod pkcs7;
pub mod status;
pub mod uki;
pub mod verity;
pub mod version;

pub use cert::ImageCertificate;
pub use layout::{Partition, Slot, SlotImage, Slots};
pub use pkcs7::{MAX_CERTIFICATES, MAX_SIGNED_ATTRIBUTES};
pub use version::Version;

/// Which signature a refusal is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signed {
    /// The UKI's Authenticode signature.
    Uki,
    /// The PKCS#7 signature in the verity signature partition.
    VeritySig,
}

/// A UKI section the checks read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Cmdline,
    Osrel,
    Pcrpkey,
}

impl Section {
    /// Every section the checks read.
    pub(crate) const ALL: [Self; 3] = [Self::Cmdline, Self::Osrel, Self::Pcrpkey];

    /// The section name as it is in the table, NUL-padded.
    pub(crate) fn name(self) -> [u8; 8] {
        *match self {
            Self::Cmdline => b".cmdline",
            Self::Osrel => b".osrel\0\0",
            Self::Pcrpkey => b".pcrpkey",
        }
    }
}

/// Why an update bundle is refused: one value per rule. None carries input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    // Version and files.
    #[error("the bundle's version is not year.release.revision")]
    VersionMalformed,
    #[error("the running version is not year.release.revision")]
    RunningVersionMalformed,
    #[error("the bundle's version is not newer than the running one")]
    VersionNotNewer,
    #[error("a bundle file name is not as the build writes it")]
    FileNameMalformed,
    #[error("a bundle file name has the nil or the all-ones UUID")]
    PartitionUuidReserved,
    #[error("the bundle's files are not all of one version")]
    FileVersionsDiffer,
    // Layout.
    #[error("the UKI's TORNGAT_LAYOUT is not a bare 1, the only layout supported")]
    LayoutUnsupported,
    #[error("the disk is not layout 1")]
    DiskNotLayout1,
    #[error("two partitions on the disk have the same UUID")]
    DiskPartitionUuidTwice,
    #[error("neither /usr slot is the one booted from")]
    BootedSlotNotFound,
    #[error("the slot not booted from is neither empty nor one complete image of one version")]
    TargetSlotLabels,
    #[error("the slot not booted from already holds the bundle's version")]
    TargetSlotHoldsNewVersion,
    #[error("the slot not booted from holds the running version")]
    TargetSlotHoldsRunningVersion,
    #[error("the slot booted from is labelled with the bundle's version")]
    VersionInOtherSlot,
    #[error("the slot booted from is not labelled with the running version")]
    BootedSlotNotRunning,
    #[error("a partition on the disk already has a UUID of this root hash")]
    RootHashOnDisk,
    // The node's certificate.
    #[error("the image certificate cannot be read")]
    CertificateMalformed,
    #[error("the image certificate's key is not RSA of 2048 to 4096 bits")]
    CertificateKeyUnsupported,
    // The UKI as a PE image.
    #[error("the UKI is larger than the limit")]
    UkiTooLarge,
    #[error("the UKI is not a well-formed PE image")]
    PeMalformed,
    #[error("the UKI is not an x86-64 PE32+ image")]
    PeNotX86_64,
    #[error("the UKI has no sections or too many")]
    PeSectionCount,
    #[error("the UKI has a COFF symbol table")]
    PeSymbolTable,
    #[error("two sections of the UKI have the same name")]
    PeSectionNameTwice,
    #[error("the UKI has a .profile section")]
    PeProfileSection,
    #[error("the UKI's section data is not contiguous after its headers")]
    PeSectionsNotContiguous,
    #[error("the UKI's base relocation table is not well formed or not in one section")]
    PeRelocationsMalformed,
    #[error("the UKI's base relocation table has an entry of a type other than ABSOLUTE or DIR64")]
    PeRelocationType,
    #[error(
        "the UKI's base relocation table changes a section the checks read, the headers or the table itself, or reaches past the image"
    )]
    PeRelocationIntoReadSection,
    #[error("the UKI's sections overlap in memory")]
    PeSectionsOverlap,
    #[error("a section of the UKI is outside the image in memory")]
    PeSectionOutsideImage,
    #[error("the UKI has data outside its sections and its signature")]
    PeTrailingData,
    #[error("the UKI is not signed")]
    UkiUnsigned,
    #[error("the UKI has more than one signature")]
    UkiSignatureCount,
    #[error("the UKI's signed digest is not its Authenticode digest")]
    UkiDigestMismatch,
    // Signatures (the UKI's and the verity signature partition's).
    #[error("signature ({0:?}) larger than the limit")]
    SignatureTooLarge(Signed),
    #[error("signature ({0:?}) malformed")]
    SignatureMalformed(Signed),
    #[error("signature ({0:?}) of a form not supported")]
    SignatureUnsupported(Signed),
    #[error("signature ({0:?}) carries other certificates than the signer's")]
    SignatureCertificates(Signed),
    #[error("signature ({0:?}) by a development certificate on a release node")]
    DevelopmentSigner(Signed),
    #[error("signature ({0:?}) not by the image certificate")]
    UntrustedSigner(Signed),
    #[error("signature ({0:?}): the signed digest is not the content's")]
    SignedDigestMismatch(Signed),
    #[error("signature ({0:?}) does not verify")]
    SignatureInvalid(Signed),
    // UKI sections.
    #[error("the UKI has no {0:?} section")]
    SectionMissing(Section),
    #[error("the UKI's {0:?} section is empty or not all in the file")]
    SectionSize(Section),
    #[error("the UKI's {0:?} section is larger than the limit")]
    SectionTooLarge(Section),
    #[error("the UKI's command line: {0}")]
    Cmdline(cmdline::CmdlineFault),
    #[error("the UKI's command line has no usrhash=")]
    UsrhashMissing,
    #[error("the UKI's command line has more than one usrhash=")]
    UsrhashTwice,
    #[error("the UKI's usrhash= is not 64 lowercase hex digits")]
    UsrhashMalformed,
    #[error("the UKI's .osrel is not in the accepted form")]
    OsrelMalformed,
    #[error("the UKI's .osrel has no IMAGE_VERSION")]
    OsrelNoImageVersion,
    #[error("the UKI's .osrel has IMAGE_VERSION twice")]
    OsrelImageVersionTwice,
    #[error("the UKI's IMAGE_VERSION is not the bundle's version")]
    OsrelVersionMismatch,
    #[error("the UKI's .osrel has no TORNGAT_LAYOUT")]
    OsrelNoLayout,
    #[error("the UKI's .osrel has TORNGAT_LAYOUT twice")]
    OsrelLayoutTwice,
    #[error("the UKI's PCR policy key is not the running one")]
    PcrKeyMismatch,
    // The verity signature partition and the partition files.
    #[error("the verity signature partition is not 16 KiB")]
    VeritySigSize,
    #[error("the verity signature partition is not as systemd-repart writes it")]
    VeritySigFormat,
    #[error("the signed root hash is not the UKI's usrhash=")]
    VerityRootHashMismatch,
    #[error("the verity signature's certificate fingerprint is not the image certificate's")]
    VerityFingerprintMismatch,
    #[error("the partition UUIDs are not the halves of the root hash")]
    PartitionUuidMismatch,
    #[error("the verity signature partition's UUID is another partition's")]
    VeritySigUuidNotFresh,
}

/// The dm-verity root hash of a `/usr` (SHA-256), as `usrhash=` and the signature name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootHash([u8; 32]);

impl RootHash {
    /// Exactly 64 lowercase hex digits.
    pub fn from_hex(s: &str) -> Option<Self> {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let s = s.as_bytes();
        if s.len() != 64 {
            return None;
        }
        let mut out = [0; 32];
        for (o, pair) in out.iter_mut().zip(s.chunks(2)) {
            *o = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Some(Self(out))
    }

    /// The one `usrhash=` of the running kernel's command line (`/proc/cmdline`: words one space
    /// apart, then a newline).
    pub fn from_cmdline(proc_cmdline: &[u8]) -> Result<Self, Refusal> {
        let text = proc_cmdline.strip_suffix(b"\n").unwrap_or(proc_cmdline);
        let text = std::str::from_utf8(text).map_err(|_| Refusal::UsrhashMalformed)?;
        cmdline::usrhash(&text.split(' ').collect::<Vec<_>>())
    }

    /// The UUIDs of the data and hash partitions it names: its two halves, as
    /// `systemd-veritysetup-generator` reads them and `image/build.sh` checks them.
    pub fn uuids(&self) -> (uuid::Uuid, uuid::Uuid) {
        let (a, b) = self.0.split_at(16);
        let half = |h: &[u8]| uuid::Uuid::from_slice(h).unwrap_or_default();
        (half(a), half(b))
    }
}

impl std::fmt::Display for RootHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// What [`check`] reads of the node: see the crate documentation for where each must come from.
pub struct Node<'a> {
    pub certificate: &'a ImageCertificate,
    /// `/run/systemd/tpm2-pcr-public-key.pem`, as it is.
    pub pcr_public_key: &'a [u8],
    /// `IMAGE_VERSION` of the booted `/usr`.
    pub running_version: &'a str,
    pub booted_usrhash: RootHash,
    /// The GPT, entry by entry.
    pub disk: &'a [Partition<'a>],
}

/// The update bundle: the files `image/build.sh` writes (names and contents of the UKI and the
/// signature partition; names only of the two partitions whose contents `veritysetup verify`
/// checks once written). The layout it needs is stated in the UKI's signed `.osrel`, not here.
pub struct Bundle<'a> {
    /// `torngat_V.efi`.
    pub uki_name: &'a str,
    pub uki: &'a [u8],
    /// `torngat_V.usr-x86-64.UUID.raw`.
    pub usr_name: &'a str,
    /// `torngat_V.usr-x86-64-verity.UUID.raw`.
    pub verity_name: &'a str,
    /// `torngat_V.usr-x86-64-verity-sig.UUID.raw`.
    pub verity_sig_name: &'a str,
    pub verity_sig: &'a [u8],
}

/// Sizes and names only: no contents, no key.
impl std::fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("certificate", self.certificate)
            .field("pcr_public_key_len", &self.pcr_public_key.len())
            .field("running_version", &self.running_version)
            .field("partitions", &self.disk.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Bundle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bundle")
            .field("uki_name", &self.uki_name)
            .field("uki_len", &self.uki.len())
            .field("usr_name", &self.usr_name)
            .field("verity_name", &self.verity_name)
            .field("verity_sig_name", &self.verity_sig_name)
            .field("verity_sig_len", &self.verity_sig.len())
            .finish()
    }
}

/// A bundle that passed every check. Only [`check`] makes one (the checks in [`uki`], [`verity`]
/// and [`layout`] are parts of it: none of them gives a `Verified`). The caller takes the UUIDs
/// of the partitions to write from here, never from a file name of the bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    version: Version,
    usrhash: RootHash,
    target: Slot,
    replaces: Option<Version>,
    usr_uuid: uuid::Uuid,
    verity_uuid: uuid::Uuid,
    verity_sig_uuid: uuid::Uuid,
}

impl Verified {
    /// The bundle's version.
    pub fn version(&self) -> Version {
        self.version
    }

    /// The root hash of the new `/usr`: what `veritysetup verify` checks the written slot against.
    pub fn usrhash(&self) -> RootHash {
        self.usrhash
    }

    /// The slot to write (the one not booted from).
    pub fn target(&self) -> Slot {
        self.target
    }

    /// The version the target slot holds, whose boot file the caller removes before writing, or
    /// `None` when the slot is empty.
    pub fn replaces(&self) -> Option<Version> {
        self.replaces
    }

    /// The UUID of the `usr` partition to write: the first half of [`Self::usrhash`].
    pub fn usr_uuid(&self) -> uuid::Uuid {
        self.usr_uuid
    }

    /// The UUID of the `usr-verity` partition to write: the second half of [`Self::usrhash`].
    pub fn verity_uuid(&self) -> uuid::Uuid {
        self.verity_uuid
    }

    /// The UUID of the `usr-verity-sig` partition to write: the one in the bundle's file name,
    /// which differs from every other UUID of the new slot and of the disk.
    pub fn verity_sig_uuid(&self) -> uuid::Uuid {
        self.verity_sig_uuid
    }
}

/// Every check, in the order of the crate documentation.
pub fn check(node: &Node<'_>, bundle: &Bundle<'_>) -> Result<Verified, Refusal> {
    use version::PartitionKind::{Usr, UsrVerity, UsrVeritySig};
    let v = version::uki_file(bundle.uki_name)?;
    let (usr_v, usr_uuid) = version::partition_file(bundle.usr_name, Usr)?;
    let (verity_v, verity_uuid) = version::partition_file(bundle.verity_name, UsrVerity)?;
    let (sig_v, sig_uuid) = version::partition_file(bundle.verity_sig_name, UsrVeritySig)?;
    if [usr_v, verity_v, sig_v] != [v; 3] {
        return Err(Refusal::FileVersionsDiffer);
    }
    let version = version::newer(v, node.running_version)?;
    // Parsed by `newer` just above: it cannot fail here.
    let running = Version::parse(node.running_version).ok_or(Refusal::RunningVersionMalformed)?;
    let text = version.to_string();

    let usrhash = uki::check(bundle.uki, node.certificate, node.pcr_public_key, &text)?;
    verity::check(bundle.verity_sig, node.certificate, &usrhash)?;
    if (usr_uuid, verity_uuid) != usrhash.uuids() {
        return Err(Refusal::PartitionUuidMismatch);
    }
    let (target, replaces) =
        layout::check(node.disk, &node.booted_usrhash, &usrhash, running, version)?;
    // Nothing else on the disk or in the new slot may carry the signature partition's UUID.
    if sig_uuid == usr_uuid
        || sig_uuid == verity_uuid
        || node.disk.iter().any(|p| p.uuid == sig_uuid)
    {
        return Err(Refusal::VeritySigUuidNotFresh);
    }
    Ok(Verified {
        version,
        usrhash,
        target,
        replaces,
        usr_uuid,
        verity_uuid,
        verity_sig_uuid: sig_uuid,
    })
}
