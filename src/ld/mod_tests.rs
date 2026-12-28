use super::*;
use crate::DiscKind;
use crate::scsi::{DataDirection, ScsiResult, ScsiTransport};

/// Unlock context for a fake drive id (kind/host-certs irrelevant to the
/// firmware unlocker — it keys off the drive identity).
fn ctx(id: &DriveId) -> UnlockCtx<'_> {
    UnlockCtx::new(id, DiscKind::Unknown)
}

/// A fake transport that fills the response buffer from a fixed payload and
/// reports a configurable transferred-byte count.
struct FakeTransport {
    payload: Vec<u8>,
    bytes_transferred: usize,
}
impl ScsiTransport for FakeTransport {
    fn execute(
        &mut self,
        _cdb: &[u8],
        _dir: DataDirection,
        data: &mut [u8],
        _timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        let n = self.payload.len().min(data.len());
        data[..n].copy_from_slice(&self.payload[..n]);
        Ok(ScsiResult {
            status: 0,
            bytes_transferred: self.bytes_transferred,
            sense: [0u8; 32],
        })
    }
}

/// A DriveId for the bundled HL-DT-ST profile that carries a real
/// `read_vid_cdb`, so `read_oem_vid` finds a profile and issues the CDB.
fn known_vid_drive_id() -> DriveId {
    make_drive_id("HL-DT-ST", "1.01", "NM00100", "211711202000")
}

fn make_drive_id(vendor: &str, rev: &str, vs: &str, date: &str) -> DriveId {
    DriveId {
        vendor_id: vendor.to_string(),
        product_id: String::new(),
        product_revision: rev.to_string(),
        vendor_specific: vs.to_string(),
        firmware_date: date.to_string(),
    }
}

/// The bundled profile of the fixture drive (the one carrying a real
/// `read_vid_cdb`).
fn known_vid_profile() -> profile::DriveProfile {
    let m = profile::find_bundled(&known_vid_drive_id()).expect("profile match");
    assert!(
        m.profile.read_vid_cdb.is_some(),
        "test fixture drive must carry an OEM VID CDB"
    );
    m.profile
}

/// A well-formed 36-byte response (signature 00 22 00, VID at [4..20]) parses
/// to `Some(vid)`.
#[test]
fn read_oem_vid_parses_well_formed_response() {
    let mut payload = vec![0u8; 36];
    payload[0..3].copy_from_slice(&[0x00, 0x22, 0x00]);
    let vid = [0x3Cu8; 16];
    payload[4..20].copy_from_slice(&vid);
    let mut t = FakeTransport {
        payload,
        bytes_transferred: 36,
    };
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("parse ok");
    assert_eq!(got, Some(vid), "VID parsed from [4..20]");
}

/// A short response → `Ok(None)` (drive unlocked, just no readable VID).
#[test]
fn read_oem_vid_short_response_is_none() {
    let mut t = FakeTransport {
        payload: vec![0u8; 36],
        bytes_transferred: 20,
    };
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("short response is Ok(None)");
    assert_eq!(got, None);
}

/// One byte short of the full 36-byte response is still short, even when
/// the signature and VID bytes are valid.
#[test]
fn read_oem_vid_one_byte_short_is_none() {
    let mut payload = vec![0u8; 36];
    payload[0..3].copy_from_slice(&[0x00, 0x22, 0x00]);
    payload[4..20].fill(0x3C);
    let mut t = FakeTransport {
        payload,
        bytes_transferred: 35,
    };
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("short response is Ok(None)");
    assert_eq!(got, None);
}

/// A response whose 3-byte signature isn't `00 22 00` → `Ok(None)`.
#[test]
fn read_oem_vid_bad_header_is_none() {
    let mut payload = vec![0u8; 36];
    payload[0..3].copy_from_slice(&[0xDE, 0xAD, 0xBE]);
    let mut t = FakeTransport {
        payload,
        bytes_transferred: 36,
    };
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("bad header is Ok(None)");
    assert_eq!(got, None);
}

/// Catches dropping the `result.status` check: a CHECK CONDITION arrives as
/// `Ok` per the transport contract, so without it the caller's zero-filled
/// buffer is parsed as a real 36-byte response.
#[test]
fn read_oem_vid_check_condition_is_none_not_a_vid() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut t = MockTransport::always(Reply::illegal_request());
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("a drive sense is not a transport fault");
    assert_eq!(got, None, "a CHECK CONDITION must never yield a VID");
}

/// Catches swallowing a transport fault in the OEM-VID read: a dead bus must
/// propagate (→ `UnlockError::Transport`), never become `Ok(None)`.
#[test]
fn read_oem_vid_transport_fault_propagates() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut t = MockTransport::always(Reply::TransportFault);
    let err = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect_err("a dead bus must not be Ok(None)");
    assert!(err.is_transport_failure());
    assert_eq!(UnlockError::from(err), UnlockError::Transport);
}

// libfreemkv's transport reports a drive's refusal as `Err` with the sense: still "no
// Volume ID", never a transport fault.
#[test]
fn read_oem_vid_refused_as_err_is_none() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut t = MockTransport::always(Reply::illegal_request_as_err());
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &known_vid_profile())
        .expect("a refusal is not a transport fault");
    assert_eq!(got, None);
}

// Answers everything as a fully unlocked drive, but refuses the Volume ID command the way
// libfreemkv's transport reports it.
struct RefusesVid {
    resp: Vec<u8>,
    vid_cdb: [u8; 10],
    refused: usize,
}
impl ScsiTransport for RefusesVid {
    fn execute(
        &mut self,
        cdb: &[u8],
        _dir: DataDirection,
        data: &mut [u8],
        _timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        if cdb == self.vid_cdb {
            self.refused += 1;
            let mut sense = [0u8; 32];
            (sense[2], sense[12]) = (0x05, 0x24);
            return Err(crate::scsi::ScsiError {
                status: 0x02,
                sense: Some(sense),
            });
        }
        let n = self.resp.len().min(data.len());
        data[..n].copy_from_slice(&self.resp[..n]);
        Ok(ScsiResult {
            status: 0,
            bytes_transferred: n,
            sense: [0u8; 32],
        })
    }
}

// BP60NB10 field report: the drive confirmed the unlock, then refused the Volume ID. The
// unlock was dropped and the scan went on to E7024.
#[test]
fn a_refused_volume_id_keeps_the_unlock() {
    let id = known_vid_drive_id();
    let profile = known_vid_profile();
    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&profile.signature);
    resp[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]);
    resp[16..20].copy_from_slice(&[0x4C, 0x62, 0x44, 0x72]);
    let mut t = RefusesVid {
        resp,
        vid_cdb: profile.read_vid_cdb.expect("vid cdb"),
        refused: 0,
    };
    let unlocked = LdUnlocker::new()
        .unlock(&mut t, &ctx(&id))
        .expect("no transport fault")
        .expect("the drive confirmed the unlock");
    assert_eq!(t.refused, 1, "the Volume ID was asked for once");
    assert_eq!(unlocked.vid, None);
}

/// A profile with no OEM-VID CDB → `Ok(None)` without touching the drive.
#[test]
fn read_oem_vid_no_cdb_is_none() {
    let mut p = known_vid_profile();
    p.read_vid_cdb = None;
    let mut t = FakeTransport {
        payload: vec![0u8; 36],
        bytes_transferred: 36,
    };
    let got = LdUnlocker::new()
        .read_oem_vid(&mut t, &p)
        .expect("no CDB is Ok(None)");
    assert_eq!(got, None);
}

/// Public catalog accessors: `profiles()` returns the bundled catalog and
/// `profile()` is `profiles().and_then(get)` for a known drive.
#[test]
fn public_catalog_accessors_find_the_bundled_fixture_drive() {
    assert!(super::profiles().is_some(), "bundled catalog must parse");
    let m = super::profile(&known_vid_drive_id()).expect("known fixture drive matches");
    assert!(m.profile.read_vid_cdb.is_some());
}

/// `unlock_features` on a drive with no matching profile → `NotApplicable`
/// (fall through), short-circuiting before any firmware handshake.
#[test]
fn unlock_no_profile_is_not_applicable() {
    let mut t = FakeTransport {
        payload: vec![0u8; 36],
        bytes_transferred: 36,
    };
    let unlocked = LdUnlocker::new()
        .unlock(
            &mut t,
            &ctx(&make_drive_id("FAKE-VND", "9.99", "XX12345", "")),
        )
        .expect("no profile → declines, not a hard error");
    assert!(unlocked.is_none());
}

// THE defect-1 test: response carries the signature + primary marker but not
// the secondary one, so init() succeeds but the drive isn't in extended-access
// state. Catches removing the `is_unlocked()` gate in `firmware_unlock`.
#[test]
fn half_unlocked_drive_falls_through_instead_of_claiming_unlocked() {
    use crate::scsi::mock::{MockTransport, Reply};
    let id = known_vid_drive_id();
    let sig = profile::find_bundled(&id)
        .expect("profile")
        .profile
        .signature;

    // 64-byte unlock response: signature + primary marker "MMkv" at [12..16],
    // secondary marker at [16..20] left zeroed.
    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&sig);
    resp[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]);

    let mut t = MockTransport::always(Reply::good(resp));
    let unlocked = LdUnlocker::new()
        .unlock(&mut t, &ctx(&id))
        .expect("a half-unlock declines, not a hard error");
    assert!(
        unlocked.is_none(),
        "a half-unlocked drive must fall through to cert-auth"
    );
}

/// The whole-unlock happy path still reports unlocked when BOTH firmware
/// markers are present — the `is_unlocked()` gate must not have made a
/// genuinely unlocked drive fall through.
#[test]
fn fully_unlocked_drive_reports_unlocked() {
    use crate::scsi::mock::{MockTransport, Reply};
    let id = known_vid_drive_id();
    let sig = profile::find_bundled(&id)
        .expect("profile")
        .profile
        .signature;

    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&sig);
    resp[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]);
    resp[16..20].copy_from_slice(&[0x4C, 0x62, 0x44, 0x72]);

    let mut t = MockTransport::always(Reply::good(resp));
    assert!(
        LdUnlocker::new()
            .unlock(&mut t, &ctx(&id))
            .expect("no fault")
            .is_some(),
        "both markers → unlocked"
    );
}

// What the drive does after the speed probe faults at the transport.
#[derive(Clone, Copy, PartialEq)]
enum AfterProbeFault {
    // The bus recovers and the drive still answers unlocked (the BU40N field case).
    Recovers,
    // Every later command faults too: a dead bus.
    Dead,
    // The bus recovers but the reset dropped the firmware: the unlock read has no markers.
    LostFirmware,
    // The bus recovers with the firmware answering but out of extended access: the
    // secondary marker is gone.
    LostExtendedAccess,
    // The reset left a pending UNIT ATTENTION (06/29/00) on the first unlock read.
    PendingUnitAttention,
}

// A drive that unlocks fully, then faults on the first speed probe (READ_BUFFER
// sub 0x14) and behaves per `after` from then on.
struct ProbeFaultsDrive {
    resp: Vec<u8>,
    after: AfterProbeFault,
    faulted: bool,
    ua_sent: bool,
}
impl ScsiTransport for ProbeFaultsDrive {
    fn execute(
        &mut self,
        cdb: &[u8],
        _dir: DataDirection,
        data: &mut [u8],
        _timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        let fault = || crate::scsi::ScsiError {
            status: crate::scsi::SCSI_STATUS_TRANSPORT_FAILURE,
            sense: None,
        };
        let is_probe = cdb.first() == Some(&0x3C) && cdb.get(3) == Some(&0x14);
        if is_probe && !self.faulted {
            self.faulted = true;
            return Err(fault());
        }
        if self.faulted && self.after == AfterProbeFault::Dead {
            return Err(fault());
        }
        if self.faulted && self.after == AfterProbeFault::PendingUnitAttention && !self.ua_sent {
            self.ua_sent = true;
            let mut sense = [0u8; 32];
            (sense[2], sense[12], sense[13]) = (0x06, 0x29, 0x00);
            return Ok(ScsiResult {
                status: 0x02,
                bytes_transferred: 0,
                sense,
            });
        }
        let mut resp = self.resp.clone();
        if self.faulted && self.after == AfterProbeFault::LostFirmware {
            resp[12..20].fill(0);
        }
        if self.faulted && self.after == AfterProbeFault::LostExtendedAccess {
            resp[16..20].fill(0);
        }
        let n = resp.len().min(data.len());
        data[..n].copy_from_slice(&resp[..n]);
        Ok(ScsiResult {
            status: 0,
            bytes_transferred: n,
            sense: [0u8; 32],
        })
    }
}

fn probe_fault_unlock(
    after: AfterProbeFault,
) -> std::result::Result<Option<Unlocked>, UnlockError> {
    probe_fault_unlock_logged(after, false).0
}

// As `probe_fault_unlock`, behind a cancellable host that records every command and
// wait (no real sleep); `stop_in_settle` lands a Stop on the first wait.
fn probe_fault_unlock_logged(
    after: AfterProbeFault,
    stop_in_settle: bool,
) -> (
    std::result::Result<Option<Unlocked>, UnlockError>,
    Vec<crate::scsi::mock::Ev>,
) {
    let id = known_vid_drive_id();
    let sig = profile::find_bundled(&id)
        .expect("profile")
        .profile
        .signature;
    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&sig);
    resp[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]); // primary marker
    resp[16..20].copy_from_slice(&[0x4C, 0x62, 0x44, 0x72]); // secondary marker
    let mut t = crate::scsi::mock::StopFake::new(ProbeFaultsDrive {
        resp,
        after,
        faulted: false,
        ua_sent: false,
    });
    t.cancel_on_pause = stop_in_settle;
    let r = LdUnlocker::new().unlock(&mut t, &ctx(&id));
    (r, t.log)
}

// What reached the drive from the faulting speed probe on, as labels.
fn from_the_fault(log: &[crate::scsi::mock::Ev]) -> Vec<String> {
    use crate::scsi::mock::Ev;
    let vid = known_vid_profile().read_vid_cdb.expect("vid cdb");
    let at = log
        .iter()
        .position(|e| matches!(e, Ev::Exec(c) if c[0] == 0x3C && c[3] == 0x14))
        .expect("the speed probe ran");
    log[at..]
        .iter()
        .map(|e| match e {
            Ev::Exec(c) if c[0] == 0x3C && c[3] == 0x14 => "probe".into(),
            Ev::Exec(c) if c[0] == 0x3C && c[3] == 0x00 && c[8] == 64 => "unlock".into(),
            Ev::Exec(c) if c[..] == vid[..] => "vid".into(),
            Ev::Exec(c) => format!("{:02X?}", c),
            Ev::Pause(d) => format!("pause {}ms", d.as_millis()),
            Ev::PauseRefused(d) => format!("pause refused {}ms", d.as_millis()),
            other => format!("{other:?}"),
        })
        .collect()
}

// #75: after the calibration fault the drive gets 5 s of silence (libfreemkv's
// dead-bus budget), then exactly one re-confirm read; the unlock stands and the VID
// is read. 1.8.4 re-sent the unlock read at once into the just-faulted bus.
#[test]
fn calibration_fault_settles_quietly_then_reconfirms_once() {
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::Recovers, false);
    assert!(r.expect("best-effort calibration").is_some());
    assert_eq!(
        from_the_fault(&log),
        ["probe", "pause 5000ms", "unlock", "vid"],
        "silence, one re-confirm read, the VID"
    );
}

// A pending UNIT ATTENTION after the device reset is read past, not reported as a
// lost unlock: 06/29/00, then the good response, still unlocked.
#[test]
fn calibration_fault_reconfirm_reads_past_a_pending_unit_attention() {
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::PendingUnitAttention, false);
    assert!(r.expect("still unlocked").is_some());
    assert_eq!(
        from_the_fault(&log),
        [
            "probe",
            "pause 5000ms",
            "unlock",
            "pause 1000ms",
            "unlock",
            "vid"
        ]
    );
}

// #75: a bus still dead after the silence gets the one re-confirm read and nothing
// else: Transport, as before.
#[test]
fn calibration_fault_on_a_dead_bus_sends_one_read_after_the_settle() {
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::Dead, false);
    assert_eq!(r.expect_err("dead bus"), UnlockError::Transport);
    assert_eq!(from_the_fault(&log), ["probe", "pause 5000ms", "unlock"]);
}

// #75: a drive that lost the firmware across the fault is not unlocked, and this
// path never uploads it again.
#[test]
fn calibration_fault_that_drops_the_firmware_never_reuploads() {
    use crate::scsi::mock::Ev;
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::LostFirmware, false);
    assert!(r.expect("not a dead bus").is_none());
    assert_eq!(from_the_fault(&log), ["probe", "pause 5000ms", "unlock"]);
    assert!(
        !log.iter()
            .any(|e| matches!(e, Ev::Exec(c) if matches!(c[0], 0x3B | 0x55))),
        "no firmware upload"
    );
}

// #75: a Stop during the post-fault silence ends the unlock with no further command
// (the refusal shape libfreemkv reclassifies as Halted).
#[test]
fn stop_during_the_calibration_fault_settle_sends_nothing() {
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::Recovers, true);
    assert_eq!(r.expect_err("stopped"), UnlockError::Transport);
    assert_eq!(from_the_fault(&log), ["probe", "pause refused 5000ms"]);
}

// BU40N field report: a transport fault during calibration must not throw away an
// unlock the drive still confirms, or the scan runs the cert AKE on an unlocked drive.
#[test]
fn calibration_transport_fault_keeps_a_reconfirmed_unlock() {
    assert!(
        probe_fault_unlock(AfterProbeFault::Recovers)
            .expect("calibration is best-effort")
            .is_some()
    );
}

#[test]
fn calibration_transport_fault_on_a_dead_bus_is_transport() {
    assert_eq!(
        probe_fault_unlock(AfterProbeFault::Dead).expect_err("dead bus"),
        UnlockError::Transport
    );
}

#[test]
fn calibration_transport_fault_that_drops_the_firmware_is_not_unlocked() {
    assert!(
        probe_fault_unlock(AfterProbeFault::LostFirmware)
            .expect("not a dead bus")
            .is_none()
    );
}

// The re-confirm read answers with the signature and primary marker but no
// secondary marker: the drive left extended access, so the unlock is not kept.
#[test]
fn calibration_transport_fault_that_leaves_extended_access_is_not_unlocked() {
    let (r, log) = probe_fault_unlock_logged(AfterProbeFault::LostExtendedAccess, false);
    assert!(r.expect("not a dead bus").is_none());
    assert_eq!(from_the_fault(&log), ["probe", "pause 5000ms", "unlock"]);
}

// A drive-sense (not a dead bus) rejecting the speed probe is a genuine
// calibration miss: warn-and-continue on the default speed table, still
// reporting a full unlock. Non-transport sibling of the probe-fault test.
#[test]
fn drive_sense_during_probe_disc_still_reports_a_successful_unlock() {
    let id = known_vid_drive_id();
    let sig = profile::find_bundled(&id)
        .expect("profile")
        .profile
        .signature;

    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&sig);
    resp[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]); // primary marker
    resp[16..20].copy_from_slice(&[0x4C, 0x62, 0x44, 0x72]); // secondary marker

    struct ProbeSenseDrive {
        resp: Vec<u8>,
    }
    impl ScsiTransport for ProbeSenseDrive {
        fn execute(
            &mut self,
            cdb: &[u8],
            _dir: DataDirection,
            data: &mut [u8],
            _timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            // READ_BUFFER (0x3C) / SUB_CMD_PROBE (0x14) is the speed probe.
            if cdb.first() == Some(&0x3C) && cdb.get(3) == Some(&0x14) {
                return Ok(ScsiResult {
                    status: 0x02,
                    bytes_transferred: 0,
                    sense: [0u8; 32],
                });
            }
            let n = self.resp.len().min(data.len());
            data[..n].copy_from_slice(&self.resp[..n]);
            Ok(ScsiResult {
                status: 0,
                bytes_transferred: n,
                sense: [0u8; 32],
            })
        }
    }
    let mut t = ProbeSenseDrive { resp };
    assert!(
        LdUnlocker::new()
            .unlock(&mut t, &ctx(&id))
            .expect("a calibration miss must not fail the whole unlock")
            .is_some()
    );
}

/// Catches classifying a dead bus as "not this unlocker's drive": the very
/// first unlock command faulting at the transport layer must abort the
/// consumer (`Transport`), not fall through to the next unlocker.
// Review of ST-D10: after a confirmed firmware upload, a drive whose media never
// becomes ready (the same 02/04/01 for 60 s, T6) must still report the unlock,
// and probe_disc + the VID read must still run (not `NotApplicable`).
#[test]
fn readiness_stall_after_upload_keeps_the_unlock() {
    use crate::scsi::{DataDirection, ScsiResult};
    use platform::mt1959::tests::{FakeClock, TEST_READY_CLOCK};
    struct UploadThenNotReady {
        sig: [u8; 4],
        unlock_calls: usize,
        cdbs: Vec<Vec<u8>>,
    }
    impl ScsiTransport for UploadThenNotReady {
        fn execute(
            &mut self,
            cdb: &[u8],
            _dir: DataDirection,
            data: &mut [u8],
            _timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            self.cdbs.push(cdb.to_vec());
            let unlock = cdb[0] == 0x3C && matches!(cdb[2], 0x44 | 0x77) && cdb[3] == 0;
            let (status, n) = if cdb[0] == 0x00 {
                let mut sense = [0u8; 32];
                (sense[2], sense[12], sense[13]) = (0x02, 0x04, 0x01);
                return Ok(ScsiResult {
                    status: 0x02,
                    bytes_transferred: 0,
                    sense,
                });
            } else if unlock && cdb[8] == 64 {
                self.unlock_calls += 1;
                data.fill(0);
                data[0..4].copy_from_slice(&self.sig);
                data[12..16].copy_from_slice(&[0x4D, 0x4D, 0x6B, 0x76]);
                data[16..20].copy_from_slice(&[0x4C, 0x62, 0x44, 0x72]);
                // The first unlock fails short, forcing the firmware upload.
                (0, if self.unlock_calls == 1 { 10 } else { 64 })
            } else {
                data.fill(0);
                (0, data.len())
            };
            Ok(ScsiResult {
                status,
                bytes_transferred: n,
                sense: [0u8; 32],
            })
        }
    }
    let id = known_vid_drive_id();
    let sig = profile::find_bundled(&id)
        .expect("profile")
        .profile
        .signature;
    let mut t = UploadThenNotReady {
        sig,
        unlock_calls: 0,
        cdbs: Vec::new(),
    };
    TEST_READY_CLOCK.set(Some(|| Box::new(FakeClock::new())));
    let r = LdUnlocker::new().unlock(&mut t, &ctx(&id));
    TEST_READY_CLOCK.set(None);
    let unlocked = r.expect("no fault");
    assert!(
        unlocked.is_some(),
        "the confirmed unlock stands despite the stall"
    );
    let uploaded = t.cdbs.iter().any(|c| matches!(c[0], 0x3B | 0x55));
    assert!(uploaded, "the firmware upload ran");
    let last_tur = t
        .cdbs
        .iter()
        .rposition(|c| c[0] == 0x00)
        .expect("polled TUR");
    let turs = t.cdbs.iter().filter(|c| c[0] == 0x00).count();
    assert_eq!(turs, 121, "polled until the 60 s stall (virtual clock)");
    let capacity = t
        .cdbs
        .iter()
        .rposition(|c| c[0] == 0x25)
        .expect("probe_disc ran");
    assert!(capacity > last_tur, "probe_disc runs after the poll");
}

#[test]
fn transport_fault_during_unlock_is_transport_not_not_applicable() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut t = MockTransport::always(Reply::TransportFault);
    let err = LdUnlocker::new()
        .unlock(&mut t, &ctx(&known_vid_drive_id()))
        .expect_err("dead bus");
    assert_eq!(err, UnlockError::Transport);
}
