//! The crypto-agile TCG2 event log (TCG PC Client Platform Firmware Profile, §10), as Linux
//! exposes it in `/sys/kernel/security/tpm0/binary_bios_measurements`.
//!
//! The first event is in the SHA-1 format and carries the Spec ID event, which lists the digest
//! algorithms and their sizes; every later event has one digest per algorithm. Only the SHA-256
//! digest is kept; the others are skipped by the size the Spec ID event declares. Every size and
//! count is checked against what is left of the input and against the limits below; malformed
//! input is an error, never a panic or an allocation of an input-declared size.

use crate::efivar::{MAX_NAME_LEN, MAX_VARIABLE_SIZE};
use crate::read::Reader;
use crate::{Error, Result};

/// Largest log accepted: 8 MiB. Logs seen are 10–60 KiB, but one log carries PK, KEK, db and
/// dbx whole, so it must hold four variables at [`MAX_VARIABLE_SIZE`] with room for the rest.
/// Parsing keeps one copy of the event data, so this also bounds the memory used.
pub const MAX_LOG_SIZE: usize = 8 << 20;
/// Largest event data accepted: a `UEFI_VARIABLE_DATA` of the largest variable accepted with the
/// longest name accepted (a variable event carries the whole variable).
pub const MAX_EVENT_DATA: usize = MAX_VARIABLE_SIZE + 32 + 2 * MAX_NAME_LEN;
/// Most events accepted. Logs seen have about 100; a boot loader that measures each of its
/// commands (grub) logs a few thousand.
pub const MAX_EVENTS: usize = 10_000;
/// Most digest algorithms in the Spec ID event (the TCG registry has fewer).
const MAX_ALGORITHMS: usize = 16;
/// Largest digest size accepted (SHA-512).
const MAX_DIGEST_SIZE: usize = 64;

pub const EV_NO_ACTION: u32 = 0x0000_0003;
pub const EV_SEPARATOR: u32 = 0x0000_0004;
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

const TPM_ALG_SHA256: u16 = 0x000B;
const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";
const STARTUP_LOCALITY_SIGNATURE: &[u8; 16] = b"StartupLocality\0";

/// One measured event: its PCR, type, SHA-256 digest and event data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub pcr: u32,
    pub event_type: u32,
    pub sha256: [u8; 32],
    pub data: Vec<u8>,
}

/// A parsed log (the Spec ID event itself is not in [`Log::events`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    events: Vec<Event>,
}

/// Parses a crypto-agile log. A log without a SHA-256 bank, or with an event that has no SHA-256
/// digest, is refused. The log must end exactly after its last event (as Linux exposes it): bytes
/// after it, zero padding included, are an incomplete event.
pub fn parse(input: &[u8]) -> Result<Log> {
    if input.len() > MAX_LOG_SIZE {
        return Err(Error::TooLarge("event log"));
    }
    let mut r = Reader::new(input, "event log");
    let sizes = spec_id(&mut r)?;
    let mut events = Vec::new();
    while !r.is_empty() {
        if events.len() == MAX_EVENTS {
            return Err(Error::TooLarge("event log: event count"));
        }
        events.push(event(&mut r, &sizes)?);
    }
    Ok(Log { events })
}

/// The first event (TCG_PCR_EVENT, SHA-1 format) and its Spec ID data: the digest size of each
/// algorithm, as `(algorithm, size)`.
fn spec_id(r: &mut Reader<'_>) -> Result<Vec<(u16, usize)>> {
    let pcr = r.u32()?;
    let event_type = r.u32()?;
    r.take(20)?;
    let size = r.u32()?;
    if pcr != 0 || event_type != EV_NO_ACTION {
        return Err(Error::Unsupported("event log: not crypto-agile"));
    }
    if size as usize > MAX_EVENT_DATA {
        return Err(Error::TooLarge("event log: Spec ID event"));
    }
    let mut s = Reader::new(r.take_len(size.into())?, "event log: Spec ID event");
    if s.array::<16>()? != *SPEC_ID_SIGNATURE {
        return Err(Error::Unsupported("event log: not crypto-agile"));
    }
    s.take(8)?; // platformClass, specVersionMinor/Major, specErrata, uintnSize
    let count = s.u32()?;
    if count == 0 || count as usize > MAX_ALGORITHMS {
        return Err(Error::Malformed("event log: Spec ID algorithm count"));
    }
    let mut sizes: Vec<(u16, usize)> = Vec::new();
    for _ in 0..count {
        let alg = s.u16()?;
        let size = usize::from(s.u16()?);
        if size == 0 || size > MAX_DIGEST_SIZE || sizes.iter().any(|&(a, _)| a == alg) {
            return Err(Error::Malformed("event log: Spec ID algorithm"));
        }
        if alg == TPM_ALG_SHA256 && size != 32 {
            return Err(Error::Malformed("event log: SHA-256 digest size"));
        }
        sizes.push((alg, size));
    }
    let vendor = s.u8()?;
    s.take(vendor.into())?;
    if !sizes.iter().any(|&(a, _)| a == TPM_ALG_SHA256) {
        return Err(Error::Unsupported("event log without a SHA-256 bank"));
    }
    Ok(sizes)
}

/// One TCG_PCR_EVENT2.
fn event(r: &mut Reader<'_>, sizes: &[(u16, usize)]) -> Result<Event> {
    let pcr = r.u32()?;
    let event_type = r.u32()?;
    let count = r.u32()?;
    if count == 0 || count as usize > sizes.len() {
        return Err(Error::Malformed("event log: digest count"));
    }
    let mut sha256 = None;
    let mut seen: Vec<u16> = Vec::new();
    for _ in 0..count {
        let alg = r.u16()?;
        let &(_, size) = sizes
            .iter()
            .find(|&&(a, _)| a == alg)
            .ok_or(Error::Malformed(
                "event log: digest algorithm not in the Spec ID event",
            ))?;
        if seen.contains(&alg) {
            return Err(Error::Malformed("event log: digest algorithm repeated"));
        }
        seen.push(alg);
        let digest = r.take(size)?;
        if alg == TPM_ALG_SHA256 {
            let mut d = [0; 32];
            d.copy_from_slice(digest);
            sha256 = Some(d);
        }
    }
    let sha256 = sha256.ok_or(Error::Malformed(
        "event log: event without a SHA-256 digest",
    ))?;
    let size = r.u32()?;
    if size as usize > MAX_EVENT_DATA {
        return Err(Error::TooLarge("event log: event data"));
    }
    let data = r.take_len(size.into())?.to_vec();
    Ok(Event {
        pcr,
        event_type,
        sha256,
        data,
    })
}

impl Log {
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// The SHA-256 bank value of `pcr` that this log claims: each event of that PCR extended in
    /// order, `EV_NO_ACTION` events left out. PCR 0 starts at the locality of a
    /// `StartupLocality` event, if there is one.
    pub fn replay(&self, pcr: u32) -> [u8; 32] {
        let mut value = [0; 32];
        if pcr == 0
            && let Some(locality) = self.events.iter().find_map(startup_locality)
        {
            value[31] = locality;
        }
        for e in self
            .events
            .iter()
            .filter(|e| e.pcr == pcr && e.event_type != EV_NO_ACTION)
        {
            value = crate::sha256(&[&value, &e.sha256]);
        }
        value
    }
}

/// Writes `events` as a crypto-agile log with the SHA-256 bank only (the inverse of [`parse`] for
/// such a log): for logs built by tests and tools, never read from a machine. Each event's size
/// must fit the format's 32 bits.
pub fn encode(events: &[Event]) -> Vec<u8> {
    let mut spec = SPEC_ID_SIGNATURE.to_vec();
    // platformClass 0, specVersionMinor 0, specVersionMajor 2, specErrata 0, uintnSize 2.
    spec.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 2]);
    spec.extend_from_slice(&1u32.to_le_bytes());
    spec.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
    spec.extend_from_slice(&32u16.to_le_bytes());
    spec.push(0); // vendorInfoSize
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
    out.extend_from_slice(&[0; 20]);
    out.extend_from_slice(&(spec.len() as u32).to_le_bytes());
    out.extend_from_slice(&spec);
    for e in events {
        out.extend_from_slice(&e.pcr.to_le_bytes());
        out.extend_from_slice(&e.event_type.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&TPM_ALG_SHA256.to_le_bytes());
        out.extend_from_slice(&e.sha256);
        out.extend_from_slice(
            &u32::try_from(e.data.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&e.data);
    }
    out
}

fn startup_locality(e: &Event) -> Option<u8> {
    match e.data.as_slice() {
        [sig @ .., locality]
            if e.pcr == 0 && e.event_type == EV_NO_ACTION && sig == STARTUP_LOCALITY_SIGNATURE =>
        {
            Some(*locality)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A minimal log: the Spec ID event for `algs`, then `events` as raw bytes.
    fn log(algs: &[(u16, u16)], events: &[u8]) -> Vec<u8> {
        let mut spec = SPEC_ID_SIGNATURE.to_vec();
        spec.extend_from_slice(&[0; 8]);
        spec.extend_from_slice(&(algs.len() as u32).to_le_bytes());
        for (a, s) in algs {
            spec.extend_from_slice(&a.to_le_bytes());
            spec.extend_from_slice(&s.to_le_bytes());
        }
        spec.push(0);
        let mut out = Vec::new();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        out.extend_from_slice(&[0; 20]);
        out.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        out.extend_from_slice(&spec);
        out.extend_from_slice(events);
        out
    }

    fn event2(pcr: u32, event_type: u32, digests: &[(u16, Vec<u8>)], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&pcr.to_le_bytes());
        out.extend_from_slice(&event_type.to_le_bytes());
        out.extend_from_slice(&(digests.len() as u32).to_le_bytes());
        for (a, d) in digests {
            out.extend_from_slice(&a.to_le_bytes());
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    const SHA1: u16 = 0x0004;

    #[test]
    fn skips_other_banks_and_replays_sha256() {
        let e1 = event2(
            7,
            1,
            &[(SHA1, vec![1; 20]), (TPM_ALG_SHA256, vec![2; 32])],
            b"x",
        );
        let e2 = event2(
            7,
            EV_NO_ACTION,
            &[(SHA1, vec![0; 20]), (TPM_ALG_SHA256, vec![0; 32])],
            b"",
        );
        let e3 = event2(
            4,
            1,
            &[(TPM_ALG_SHA256, vec![3; 32]), (SHA1, vec![1; 20])],
            b"",
        );
        let log = parse(&log(
            &[(SHA1, 20), (TPM_ALG_SHA256, 32)],
            &[e1, e2, e3].concat(),
        ))
        .unwrap();
        assert_eq!(log.events().len(), 3);
        assert_eq!(log.events()[0].data, b"x");
        let expect = crate::sha256(&[&[0; 32], &[2; 32]]);
        assert_eq!(log.replay(7), expect, "EV_NO_ACTION is not extended");
        assert_eq!(log.replay(5), [0; 32]);
    }

    #[test]
    fn pcr0_starts_at_the_startup_locality() {
        let mut loc = STARTUP_LOCALITY_SIGNATURE.to_vec();
        loc.push(3);
        let e1 = event2(0, EV_NO_ACTION, &[(TPM_ALG_SHA256, vec![0; 32])], &loc);
        let e2 = event2(0, 8, &[(TPM_ALG_SHA256, vec![9; 32])], b"");
        let log = parse(&log(&[(TPM_ALG_SHA256, 32)], &[e1, e2].concat())).unwrap();
        let mut start = [0; 32];
        start[31] = 3;
        assert_eq!(log.replay(0), crate::sha256(&[&start, &[9; 32]]));
    }

    #[test]
    fn an_event_may_carry_a_large_variable() {
        let sha = [(TPM_ALG_SHA256, 32)];
        let big = vec![7; 300 << 10]; // ten times today's vendor dbx
        let e = event2(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &[(TPM_ALG_SHA256, vec![2; 32])],
            &big,
        );
        assert_eq!(
            parse(&log(&sha, &e)).unwrap().events()[0].data.len(),
            big.len()
        );
        let over = vec![7; MAX_EVENT_DATA + 1];
        let e = event2(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &[(TPM_ALG_SHA256, vec![2; 32])],
            &over,
        );
        assert_eq!(
            parse(&log(&sha, &e)),
            Err(Error::TooLarge("event log: event data"))
        );
    }

    #[test]
    fn event_and_algorithm_counts_are_bounded() {
        let sha = [(TPM_ALG_SHA256, 32)];
        let e = event2(7, 1, &[(TPM_ALG_SHA256, vec![2; 32])], b"");
        let at_limit = e.repeat(MAX_EVENTS);
        assert_eq!(
            parse(&log(&sha, &at_limit)).unwrap().events().len(),
            MAX_EVENTS
        );
        assert_eq!(
            parse(&log(&sha, &[at_limit, e].concat())),
            Err(Error::TooLarge("event log: event count"))
        );
        let mut algs: Vec<(u16, u16)> = (0x100..0x100 + MAX_ALGORITHMS as u16 - 1)
            .map(|a| (a, 20))
            .collect();
        algs.push((TPM_ALG_SHA256, 32));
        assert!(parse(&log(&algs, &[])).is_ok());
        algs.push((0x200, 20));
        assert_eq!(
            parse(&log(&algs, &[])),
            Err(Error::Malformed("event log: Spec ID algorithm count"))
        );
    }

    #[test]
    fn an_encoded_log_parses_back_to_its_events() {
        let events = vec![
            Event {
                pcr: 7,
                event_type: EV_SEPARATOR,
                sha256: crate::sha256(&[&[0; 4]]),
                data: vec![0; 4],
            },
            Event {
                pcr: 4,
                event_type: 1,
                sha256: [9; 32],
                data: b"x".to_vec(),
            },
        ];
        let log = parse(&encode(&events)).unwrap();
        assert_eq!(log.events(), events.as_slice());
        assert_eq!(
            log.replay(7),
            crate::sha256(&[&[0; 32], &crate::sha256(&[&[0; 4]])])
        );
        assert!(parse(&encode(&[])).unwrap().events().is_empty());
    }

    #[test]
    fn trailing_bytes_are_an_incomplete_event() {
        let e = event2(7, 1, &[(TPM_ALG_SHA256, vec![2; 32])], b"x");
        let mut bytes = log(&[(TPM_ALG_SHA256, 32)], &e);
        assert_eq!(parse(&bytes).unwrap().events().len(), 1);
        bytes.extend_from_slice(&[0; 100]);
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn refuses_bad_headers_and_counts() {
        let sha = [(TPM_ALG_SHA256, 32)];
        // Not crypto-agile: no Spec ID signature.
        let mut bad = log(&sha, &[]);
        bad[32] = b'X';
        assert_eq!(
            parse(&bad),
            Err(Error::Unsupported("event log: not crypto-agile"))
        );
        // No SHA-256 bank.
        assert_eq!(
            parse(&log(&[(SHA1, 20)], &[])),
            Err(Error::Unsupported("event log without a SHA-256 bank"))
        );
        // A wrong SHA-256 digest size.
        assert!(parse(&log(&[(TPM_ALG_SHA256, 20)], &[])).is_err());
        // A digest count of 2^32 - 1.
        let mut e = event2(7, 1, &[(TPM_ALG_SHA256, vec![2; 32])], b"");
        e[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse(&log(&sha, &e)),
            Err(Error::Malformed("event log: digest count"))
        );
        // An event data size of 2^32 - 1, and one just past the end.
        let mut e = event2(7, 1, &[(TPM_ALG_SHA256, vec![2; 32])], b"abc");
        let at = e.len() - 7;
        e[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse(&log(&sha, &e)),
            Err(Error::TooLarge("event log: event data"))
        );
        e[at..at + 4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(parse(&log(&sha, &e)), Err(Error::Truncated("event log")));
        // An algorithm the Spec ID event does not list.
        let e = event2(7, 1, &[(SHA1, vec![2; 20])], b"");
        assert!(parse(&log(&sha, &e)).is_err());
        // An event with only a SHA-1 digest in a log with both banks.
        let e = event2(7, 1, &[(SHA1, vec![2; 20])], b"");
        assert_eq!(
            parse(&log(&[(SHA1, 20), (TPM_ALG_SHA256, 32)], &e)),
            Err(Error::Malformed(
                "event log: event without a SHA-256 digest"
            ))
        );
        // A Spec ID algorithm count of 2^32 - 1.
        let mut bad = log(&sha, &[]);
        bad[32 + 24..32 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse(&bad),
            Err(Error::Malformed("event log: Spec ID algorithm count"))
        );
        // A Spec ID event size of 2^32 - 1.
        let mut bad = log(&sha, &[]);
        bad[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse(&bad),
            Err(Error::TooLarge("event log: Spec ID event"))
        );
        // Too large overall.
        assert_eq!(
            parse(&vec![0; MAX_LOG_SIZE + 1]),
            Err(Error::TooLarge("event log"))
        );
    }
}
