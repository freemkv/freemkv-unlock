//! Tests for the firmware vendor-command mirror + [`FirmwareControl`].

use super::*;
use crate::scsi::mock::{MockTransport, Reply};
use crate::scsi::{DataDirection, Result as ScsiTResult, ScsiResult, ScsiTransport};

// ── Pinned-value drift guards (vs. freemkv-fw/src/abi.rs) ────────────────────

#[test]
fn verb_and_feature_values_match_abi() {
    use Verb::*;
    assert_eq!(
        [Identity, Set, Get, Reset, DumpAll, Save, Call, Poke].map(|v| v as u8),
        [0x01, 0x02, 0x03, 0x04, 0x09, 0x0B, 0x0C, 0x0D]
    );
    // Wire id 0x04 (`Bd`, deprecated in fw 0.9.2) is deliberately not exposed.
    // Wire id 0x07 (was `Bus`) is retired — proven inert on BU40N/MT1959.
    use Feature::*;
    assert_eq!(ALL_FEATURES, [Speed, Region, Unrestricted, Hrl, Encryption]);
    assert_eq!(
        ALL_FEATURES.map(|f| f as u8),
        [0x01, 0x02, 0x03, 0x05, 0x06]
    );
}

#[test]
fn state_and_frame_constants_match_abi() {
    assert_eq!(RESP_MAGIC, b"freemkv");
    assert_eq!(MEMREAD_LEN, 64);
    assert_eq!([STATE_PASSTHROUGH, STATE_OFF, STATE_ON], [0xFF, 0x00, 0x01]);
    assert_eq!(SPEED_MAX, 0x01);
    assert_eq!(
        [REGION_FREE, REGION_BD_A, REGION_DVD_BASE],
        [0x01, 0x0A, 0x10]
    );
    assert_eq!(MIN_FW_VERSION, (0, 9));
}

// ── CDB builders ─────────────────────────────────────────────────────────────

/// Every builder's exact wire bytes. SET/GET/RESET/SAVE ask for 64 bytes (0x0040 at
/// cdb[7..9]), because the drive aborts a data-in under ~16 bytes; Call and Poke carry
/// the debug knock, so a safe verb never runs under it or the reverse.
#[test]
fn cdb_builders_exact_bytes() {
    for (cdb, tail) in [
        (
            build_identity_cdb(0x1234),
            [0xC0, 0xDE, 0x01, 0x00, 0x00, 0x12, 0x34, 0x00],
        ),
        (
            build_set_cdb(Feature::Encryption, STATE_ON),
            [0xC0, 0xDE, 0x02, 0x06, 0x01, 0x00, 0x40, 0x00],
        ),
        (
            build_get_cdb(Feature::Encryption),
            [0xC0, 0xDE, 0x03, 0x06, 0x00, 0x00, 0x40, 0x00],
        ),
        (
            build_reset_cdb(RESET_TO_OEM),
            [0xC0, 0xDE, 0x04, 0x00, 0xFF, 0x00, 0x40, 0x00],
        ),
        (
            build_reset_cdb(RESET_TO_FLASH),
            [0xC0, 0xDE, 0x04, 0x00, 0x00, 0x00, 0x40, 0x00],
        ),
        (
            build_reset_cdb(RESET_TO_DEFAULTS),
            [0xC0, 0xDE, 0x04, 0x00, 0x01, 0x00, 0x40, 0x00],
        ),
        (
            build_save_cdb(),
            [0xC0, 0xDE, 0x0B, 0x00, 0x00, 0x00, 0x40, 0x00],
        ),
        (
            build_memread_cdb(0xDEAD_BEEF),
            [0xC0, 0xDE, 0x09, 0xDE, 0xAD, 0xBE, 0xEF, 0x00],
        ),
        (
            build_call_cdb(0x0102_0304, 0xAB),
            [0xDE, 0xB9, 0x0C, 0x01, 0x02, 0x03, 0x04, 0xAB],
        ),
        (
            build_poke_cdb(0x0200_0E40, 0xAA),
            [0xDE, 0xB9, 0x0D, 0x02, 0x00, 0x0E, 0x40, 0xAA],
        ),
    ] {
        assert_eq!(cdb[..2], [0x3C, 0x0E]);
        assert_eq!(cdb[2..], tail);
    }
}

// ── Identity parsing ─────────────────────────────────────────────────────────

/// An IDENTITY reply: `banner`, then the raw `flags`, zero-padded to the window.
fn identity_reply(banner: &str, flags: &[u8]) -> Vec<u8> {
    let mut p = banner.as_bytes().to_vec();
    p.extend_from_slice(flags);
    p.resize(MEMREAD_LEN, 0);
    p
}

/// The version is the token after the magic, and the appended flag table (no NUL before it)
/// must not leak into it, whatever the live feature states are. Released fw 0.7.1 sends no
/// flags; magic with no ` <version>` token is freemkv with an empty version.
#[test]
fn identity_parse_reads_the_version_and_ignores_the_flag_table() {
    let cases: [(&str, &[u8], &str, bool); 5] = [
        ("freemkv 0.9.2", &[0; 6], "0.9.2", true),
        (
            "freemkv 0.9.2",
            &[0xFF, 0xFF, 0x01, 0x01, 0xFF, 0xFF],
            "0.9.2",
            true,
        ),
        (
            "freemkv 0.9.2",
            &[0x0F, 0x0F, 0x01, 0xFF, 0x00, 0x00],
            "0.9.2",
            true,
        ),
        ("freemkv 0.7.1", &[], "0.7.1", false),
        ("freemkv", &[0x01], "", false),
    ];
    for (banner, flags, version, supported) in cases {
        let id = FirmwareIdentity::parse(&identity_reply(banner, flags)).expect("has magic");
        assert_eq!(id.version, version, "flags {flags:02X?}");
        assert_eq!(id.is_supported(), supported, "{banner}");
    }
    assert!(FirmwareIdentity::parse(&[0u8; 64]).is_none(), "no magic");
}

/// The supported-grammar predicate: 0.9+ only; 0.8.x, 0.7.x, an empty token
/// and garbage are refused. A trailing flag char never moves minor.
#[test]
fn identity_is_supported_only_from_min_fw_version() {
    let id = |v: &str| FirmwareIdentity {
        version: v.to_string(),
    };
    for v in ["0.9.0", "0.9.2", "0.9.2-rc1", "0.9.22", "0.10.0", "1.0.0"] {
        assert!(id(v).is_supported(), "{v}");
    }
    for v in ["0.8.3", "0.8.14", "0.7.1", "", "0", "0.", "x.9.0", "0.x"] {
        assert!(!id(v).is_supported(), "{v}");
    }
}

// ── FirmwareControl behaviour ────────────────────────────────────────────────

/// Answers every command with a fixed status and the bytes 0, 1, 2 …, after checking that
/// it has the data-in phase without which the real drive aborts any vendor verb.
struct Drive {
    status: u8,
    reply: Vec<u8>,
    cdbs: Vec<Vec<u8>>,
}

impl ScsiTransport for Drive {
    fn execute(
        &mut self,
        cdb: &[u8],
        dir: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> ScsiTResult<ScsiResult> {
        assert_eq!(dir, DataDirection::FromDevice);
        assert_eq!((data.len(), timeout_ms), (MEMREAD_LEN, 5_000));
        self.cdbs.push(cdb.to_vec());
        data.copy_from_slice(&self.reply);
        Ok(ScsiResult {
            status: self.status,
            bytes_transferred: data.len(),
            sense: [0u8; 32],
        })
    }
}

#[test]
fn every_command_sends_its_cdb_and_reads_its_reply() {
    let mut d = Drive {
        status: 0,
        reply: (7..7 + MEMREAD_LEN as u8).collect(),
        cdbs: Vec::new(),
    };
    let mut fw = FirmwareControl::new(&mut d);
    fw.set(Feature::Encryption, STATE_ON).expect("set");
    assert_eq!(fw.get(Feature::Encryption), Ok(7), "data offset 0");
    fw.reset().expect("reset");
    fw.reset_to_defaults().expect("reset to defaults");
    fw.reset_to_flash().expect("reset to flash");
    fw.save().expect("save");
    let window = fw.dump(0x0102_0304).expect("dump");
    assert_eq!((window[0], window[63]), (7, 70));
    assert_eq!(fw.identity(), Ok(None), "no magic");
    assert_eq!(
        d.cdbs,
        [
            build_set_cdb(Feature::Encryption, STATE_ON),
            build_get_cdb(Feature::Encryption),
            build_reset_cdb(RESET_TO_OEM),
            build_reset_cdb(RESET_TO_DEFAULTS),
            build_reset_cdb(RESET_TO_FLASH),
            build_save_cdb(),
            build_memread_cdb(0x0102_0304),
            build_identity_cdb(MEMREAD_LEN as u16),
        ]
    );
}

/// A refusal carrying a full magic-bearing buffer must still be `None`: the
/// status guard, not the empty transfer, decides.
#[test]
fn identity_needs_good_status_and_the_magic() {
    for (status, version) in [(0, Some("0.9.2")), (2, None)] {
        let mut d = Drive {
            status,
            reply: identity_reply("freemkv 0.9.2", &[0xFF; 6]),
            cdbs: Vec::new(),
        };
        let id = FirmwareControl::new(&mut d).identity().expect("no fault");
        assert_eq!(id.as_ref().map(|id| id.version.as_str()), version);
    }
}

/// A drive refusal is `Rejected` (for IDENTITY: not freemkv), whether the transport reports
/// it as `Ok` + CHECK CONDITION or as `Err` carrying a sense. A dead bus is `Transport`.
#[test]
fn every_command_tells_a_refusal_from_a_dead_bus() {
    for (reply, error) in [
        (Reply::illegal_request(), FirmwareError::Rejected),
        (Reply::illegal_request_as_err(), FirmwareError::Rejected),
        (Reply::TransportFault, FirmwareError::Transport),
    ] {
        let mut t = MockTransport::always(reply);
        let mut fw = FirmwareControl::new(&mut t);
        assert_eq!(fw.get(Feature::Encryption), Err(error.clone()));
        assert_eq!(fw.dump(0), Err(error.clone()));
        for result in [
            fw.set(Feature::Encryption, STATE_OFF),
            fw.reset(),
            fw.reset_to_defaults(),
            fw.reset_to_flash(),
            fw.save(),
        ] {
            assert_eq!(result, Err(error.clone()));
        }
        let identity = match error {
            FirmwareError::Rejected => Ok(None),
            dead => Err(dead),
        };
        assert_eq!(fw.identity(), identity);
    }
}

/// Untrusted lengths: a GOOD-status zero-byte GET is not state 0x00, and a
/// short DUMPALL is not a RAM window padded with zeros.
#[test]
fn get_and_dump_reject_short_transfers() {
    let mut t = MockTransport::always(Reply::zero_transfer(MEMREAD_LEN));
    assert_eq!(
        FirmwareControl::new(&mut t).get(Feature::Encryption),
        Err(FirmwareError::Rejected)
    );
    let mut t = MockTransport::always(Reply::short(vec![0xAB; MEMREAD_LEN], MEMREAD_LEN - 1));
    assert_eq!(
        FirmwareControl::new(&mut t).dump(0),
        Err(FirmwareError::Rejected)
    );
}
