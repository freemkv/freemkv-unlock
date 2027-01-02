use super::*;
use crate::scsi::mock::{MockTransport, Reply, StopFake, agid_ledger};
use crate::scsi::{SCSI_STATUS_CHECK_CONDITION, SCSI_STATUS_TRANSPORT_FAILURE, ScsiResult};
use crate::{DiscKind, DriveId};
use std::path::Path;

/// SECURITY: no `tracing` line of this crate may bind a key's name to a value, other than a
/// string literal. Another field that starts with the name (`<name>_fp`) is fine.
#[test]
fn no_key_bytes_in_instrumentation() {
    fn scan(dir: &Path, violations: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("source directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                scan(&path, violations);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(&path).expect("source file");
                let leaks = source.lines().filter(|line| leaks_a_key(line));
                violations.extend(leaks.map(|line| format!("{}: {line}", path.display())));
            }
        }
    }
    fn leaks_a_key(line: &str) -> bool {
        const KEYS: [&str; 6] = [
            "title_key",
            "disc_key",
            "unit_key",
            "vuk",
            "player_key",
            "bus_key",
        ];
        let macros = ["debug!", "info!", "warn!", "trace!", "error!"];
        let code = line.trim_start();
        (code.contains("tracing::") || macros.iter().any(|m| code.starts_with(m)))
            && KEYS.iter().any(|key| {
                line.split_once(key)
                    .and_then(|(_, rest)| rest.trim_start().strip_prefix('='))
                    .is_some_and(|value| !value.trim_start().starts_with('"'))
            })
    }
    // Split, or this file would be a violation.
    assert!(leaks_a_key(concat!("tracing", "::info!(bus_key = ?k);")));
    assert!(!leaks_a_key(concat!("tracing", "::info!(bus_key_fp = 1);")));
    assert!(!leaks_a_key(concat!("tracing", r#"::info!(vuk = "-");"#)));
    let mut violations = Vec::new();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    scan(&src, &mut violations);
    assert!(violations.is_empty(), "key logged: {violations:#?}");
}

// ── CryptKey ──────────────────────────────────────────────────────────────

/// Pins (as an FNV-1a hash) the output for both key types, every variant and a spread of
/// challenges, and so the tables too.
#[test]
fn crypt_key_known_answers() {
    let counting = std::array::from_fn(|i| i as u8);
    let mut seed: u64 = 0x1234_5678_9ABC_DEF0;
    let mut challenges = vec![[0u8; 10], [0xFF; 10], counting];
    for _ in 0..5 {
        challenges.push(std::array::from_fn(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 56) as u8
        }));
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for key_type in 0..2 {
        for variant in 0..32 {
            for c in &challenges {
                for b in crypt_key(key_type, variant, c) {
                    hash = (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
                }
            }
        }
    }
    let first = crypt_key(0, 0, &counting);
    assert_eq!(first, [0xfd, 0x14, 0xd4, 0x74, 0x2a]);
    assert_eq!(hash, 0xa26c_85b4_b9d3_d4e4, "{hash:#018x}");
}

/// The host finds the drive's variant by comparing Key1, so no two may give the same.
#[test]
fn key1_is_distinct_per_variant() {
    let keys: std::collections::HashSet<_> = (0..32).map(|v| crypt_key(0, v, &[7; 10])).collect();
    assert_eq!(keys.len(), 32);
}

// ── Bus-auth against a drive that plays its half ──────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    Refused,
    /// GOOD, but one byte fewer than asked for.
    Short,
    DeadBus,
    /// Wrong data: a Key1 that no variant explains.
    Wrong,
}

/// A DVD drive with CSS variant 7. It allocates AGID 1 and answers Key1 for the host's
/// challenge; at the command with this opcode and key format it has the fault.
#[derive(Default)]
struct CssDrive {
    fault: Option<(u8, u8, Fault)>,
    host_challenge: [u8; 10],
    /// What SEND KEY carried.
    sent: Vec<Vec<u8>>,
}

const DRIVE_CHALLENGE: [u8; 10] = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0];

impl ScsiTransport for CssDrive {
    fn execute(
        &mut self,
        cdb: &[u8],
        dir: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        assert_eq!(timeout_ms, 5_000);
        let to_drive = dir == DataDirection::ToDevice;
        assert_eq!(to_drive, cdb[0] == SCSI_SEND_KEY);
        let format = cdb.get(10).map_or(0, |b| b & 0x3F);
        let fault = self
            .fault
            .and_then(|(op, f, fault)| ((op, f) == (cdb[0], format)).then_some(fault));
        match (cdb[0], format) {
            (SCSI_GET_CONFIGURATION, _) => data[7] = 0x10, // DVD-ROM
            (SCSI_REPORT_KEY, 0x00) => data[7] = 1 << 6,
            (SCSI_REPORT_KEY, 0x01) => {
                data[4..14].copy_from_slice(&DRIVE_CHALLENGE);
                data[4..14].reverse();
            }
            (SCSI_REPORT_KEY, 0x02) if fault != Some(Fault::Wrong) => {
                data[4..9].copy_from_slice(&crypt_key(0, 7, &self.host_challenge));
                data[4..9].reverse();
            }
            (SCSI_SEND_KEY, _) => {
                self.sent.push(data.to_vec());
                if format == 0x01 {
                    self.host_challenge = std::array::from_fn(|i| data[13 - i]);
                }
            }
            _ => {}
        }
        let (status, bytes_transferred) = match fault {
            Some(Fault::DeadBus) => {
                return Err(ScsiError {
                    status: SCSI_STATUS_TRANSPORT_FAILURE,
                    sense: None,
                });
            }
            Some(Fault::Refused) => (SCSI_STATUS_CHECK_CONDITION, 0),
            Some(Fault::Short) => (0, data.len() - 1),
            _ => (0, data.len()),
        };
        Ok(ScsiResult {
            status,
            bytes_transferred,
            sense: [0u8; 32],
        })
    }
}

fn unlock(t: &mut dyn ScsiTransport) -> Result<Option<Unlocked>> {
    DvdUnlocker::new().unlock(t, &UnlockCtx::new(&DriveId::default(), DiscKind::Css))
}

/// Every command, in order and to the byte. On success the AGID stays held for the disc-key
/// read and is never released (design D9; do not change without a design citation).
#[test]
fn bus_auth_wire_contract() {
    let mut t = StopFake::new(CssDrive::default());
    let unlocked = unlock(&mut t).expect("no fault").expect("unlocked");
    assert!(unlocked.vid.is_none() && unlocked.bus_key.is_none());
    assert_eq!(DvdUnlocker::new().name(), "DVD", "apps show this name");

    let agid = 1 << 6;
    let commands: [&[u8]; 11] = [
        &[0x46, 0, 0, 0, 0, 0, 0, 0, 8, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3F, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xBF, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0],
        &[0xA3, 0, 0, 0, 0, 0, 0, 0, 0, 16, agid | 1, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 12, agid | 2, 0],
        &[0xA4, 0, 0, 0, 0, 0, 0, 0, 0, 16, agid | 1, 0],
        &[0xA3, 0, 0, 0, 0, 0, 0, 0, 0, 12, agid | 3, 0],
        &[0xAD, 0, 0, 0, 0, 0, 0, 0x02, 0x08, 0x04, agid, 0],
    ];
    assert_eq!(t.execs(), commands);
    assert_eq!(agid_ledger(&t.log), (1, true));

    let reversed = |header: [u8; 4], key: &[u8], padding: usize| {
        let mut payload = header.to_vec();
        payload.extend(key.iter().rev());
        payload.extend(vec![0; padding]);
        payload
    };
    let challenge = t.inner.host_challenge;
    let key2 = crypt_key(1, 7, &DRIVE_CHALLENGE);
    assert_eq!(
        t.inner.sent,
        [
            reversed([0, 0x0E, 0, 0], &challenge, 2),
            reversed([0, 0x0A, 0, 0], &key2, 3),
        ]
    );
}

/// A refusal at any bus-auth step declines, a dead bus aborts, and neither goes on to the next
/// step. An AGID that was allocated is released once, as a clean-up. Only the disc-key read
/// may fail.
#[test]
fn a_fault_at_any_step_ends_the_bus_auth() {
    use Fault::*;
    let steps: [(u8, u8, &[Fault]); 5] = [
        (SCSI_REPORT_KEY, 0x00, &[Refused, Short, DeadBus]),
        (SCSI_SEND_KEY, 0x01, &[Refused, DeadBus]),
        (SCSI_REPORT_KEY, 0x02, &[Refused, Short, Wrong, DeadBus]),
        (SCSI_REPORT_KEY, 0x01, &[Refused, Short, DeadBus]),
        (SCSI_SEND_KEY, 0x03, &[Refused, DeadBus]),
    ];
    for (i, (opcode, format, faults)) in steps.into_iter().enumerate() {
        for &fault in faults {
            let mut t = StopFake::new(CssDrive {
                fault: Some((opcode, format, fault)),
                ..Default::default()
            });
            let case = format!("{opcode:#x} format {format}: {fault:?}");
            match unlock(&mut t) {
                Ok(None) => assert_ne!(fault, DeadBus, "{case}"),
                Err(UnlockError::Transport) => assert_eq!(fault, DeadBus, "{case}"),
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(t.execs().len(), 6 + i, "{case}");
            // The ledger counts the allocation command, also a failed one.
            assert_eq!(t.cleanups().len(), usize::from(i > 0), "{case}");
            assert_eq!(agid_ledger(&t.log), (1, i == 0), "{case}");
        }
    }
    let mut t = CssDrive {
        fault: Some((SCSI_READ_DISC_STRUCTURE, 0, Refused)),
        ..Default::default()
    };
    assert!(unlock(&mut t).expect("no fault").is_some());
}

/// SS-7, UT5 (stop-design-v5 §5.2): a Stop sends no further command, not even the AGID
/// invalidations, except the release of an AGID that is held.
#[test]
fn a_stop_releases_only_a_held_agid() {
    let stops: [(fn(&[u8]) -> bool, usize, usize); 2] = [
        (|cdb| cdb[0] == SCSI_GET_CONFIGURATION, 1, 0),
        (|cdb| cdb[0] == SCSI_SEND_KEY, 7, 1),
    ];
    for (stop, commands, releases) in stops {
        let mut t = StopFake::new(CssDrive::default());
        t.cancel_after = Some(stop);
        assert_eq!(unlock(&mut t).unwrap_err(), UnlockError::Transport);
        assert_eq!(t.execs().len(), commands);
        assert_eq!(t.cleanups().len(), releases);
        assert_eq!(agid_ledger(&t.log), (releases, false));
    }
}

// ── Detection ─────────────────────────────────────────────────────────────

/// Only a whole GOOD reply with a profile of the DVD family lets a CSS command out, whatever
/// disc kind the caller names.
#[test]
fn only_a_dvd_profile_starts_the_bus_auth() {
    let profile = |hi, lo| vec![0, 0, 0, 0, 0, 0, hi, lo];
    for (reply, dvd) in [
        (Reply::good(profile(0x00, 0x0F)), false),
        (Reply::good(profile(0x00, 0x10)), true),
        (Reply::good(profile(0x00, 0x1F)), true),
        (Reply::good(profile(0x00, 0x20)), false),
        (Reply::good(profile(0x00, 0x40)), false),
        (Reply::good(profile(0x01, 0x10)), false),
        (Reply::short(profile(0x00, 0x10), 7), false),
        (Reply::illegal_request(), false),
    ] {
        let mut t = MockTransport::scripted(vec![reply.clone()], Reply::illegal_request());
        assert!(unlock(&mut t).expect("no fault").is_none());
        // The profile, then four AGID invalidations and the refused allocation.
        assert_eq!(t.calls(), if dvd { 6 } else { 1 }, "{reply:?}");
    }
    // The status decides, even with a DVD profile in the buffer.
    let mut t = CssDrive {
        fault: Some((SCSI_GET_CONFIGURATION, 0, Fault::Refused)),
        ..Default::default()
    };
    assert!(unlock(&mut t).expect("no fault").is_none());

    let mut t = MockTransport::always(Reply::TransportFault);
    assert_eq!(unlock(&mut t).unwrap_err(), UnlockError::Transport);
    assert_eq!(t.calls(), 1, "a dead bus is not probed on");
}

/// Only a transport failure without a sense is a dead bus.
#[test]
fn a_transport_error_with_a_sense_is_a_refusal() {
    for (status, sense, want) in [
        (SCSI_STATUS_TRANSPORT_FAILURE, None, UnlockError::Transport),
        (
            SCSI_STATUS_TRANSPORT_FAILURE,
            Some([0; 32]),
            UnlockError::NotApplicable,
        ),
        (
            SCSI_STATUS_CHECK_CONDITION,
            None,
            UnlockError::NotApplicable,
        ),
        (
            SCSI_STATUS_CHECK_CONDITION,
            Some([0; 32]),
            UnlockError::NotApplicable,
        ),
    ] {
        assert_eq!(step_err(ScsiError { status, sense }), want);
    }
}
