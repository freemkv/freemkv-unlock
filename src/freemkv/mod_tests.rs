use super::*;
use crate::DiscKind;
use crate::protocol::pioneer_identity;
use crate::scsi::mock::{MockTransport, Reply, StopFake, answer, drive};
use crate::scsi::{Result, SCSI_STATUS_TRANSPORT_FAILURE, ScsiError};

const VID: [u8; 16] = [0x7C; 16];

/// The fw IDENTITY wire shape: `freemkv <ver>` (no NUL), the raw flag
/// table, then zero padding to the 64-byte window.
fn identity_payload(version: &str, flags: &[u8]) -> Vec<u8> {
    let mut p = b"freemkv ".to_vec();
    p.extend_from_slice(version.as_bytes());
    p.extend_from_slice(flags);
    p.resize(MEMREAD_LEN, 0);
    p
}

/// A fresh-boot fw 0.9.2 drive (DEFAULT_FLAGS: Unrestricted + Bd on).
fn flashed_identity() -> Vec<u8> {
    identity_payload("0.9.2", &[0xFF, 0xFF, 0x01, 0x01, 0xFF, 0xFF])
}

/// A well-formed format-0x80 VID structure; see `crate::vid`.
fn vid_response() -> Vec<u8> {
    let mut p = vec![0u8; 36];
    p[4..20].copy_from_slice(&VID);
    p
}

fn unlock_as(
    t: &mut dyn ScsiTransport,
    id: &DriveId,
) -> std::result::Result<Option<Unlocked>, UnlockError> {
    FreemkvUnlocker::new().unlock(t, &UnlockCtx::new(id, DiscKind::Unknown))
}

fn unlock(t: &mut dyn ScsiTransport) -> std::result::Result<Option<Unlocked>, UnlockError> {
    unlock_as(t, &DriveId::default())
}

fn dead_bus() -> Result<ScsiResult> {
    Err(ScsiError {
        status: SCSI_STATUS_TRANSPORT_FAILURE,
        sense: None,
    })
}

// ── Detection ────────────────────────────────────────────────────────

#[test]
fn probe_recognises_only_a_good_reply_with_a_freemkv_identity() {
    let flashed = Some(Implementation::Firmware);
    for (reply, want) in [
        (Reply::good(flashed_identity()), Ok(flashed)),
        (Reply::good(vec![0u8; MEMREAD_LEN]), Ok(None)),
        (Reply::short(flashed_identity(), 3), Ok(None)),
        (Reply::short(flashed_identity(), MEMREAD_LEN + 1), Ok(None)),
        (Reply::illegal_request(), Ok(None)),
        (Reply::illegal_request_as_err(), Ok(None)),
        (Reply::TransportFault, Err(UnlockError::Transport)),
    ] {
        let mut t = MockTransport::always(reply.clone());
        assert_eq!(probe(&mut t), want, "{reply:?}");
        assert_eq!(t.cdbs, [build_identity_cdb(64)]);
    }
    // The status decides, even with a full magic-bearing (residual/echoed) buffer.
    let mut t = drive(|_, _, data, _| {
        data.copy_from_slice(&flashed_identity());
        answer(2, data.len())
    });
    assert_eq!(probe(&mut t), Ok(None));
}

/// Released fw 0.7.x (old sub-function grammar where 0x02 = Speed) answers GOOD to every
/// SET, and on 0.8.x (0x06 = `Ake`, separate `Bus`) a de-bus via 0x06 alone is not
/// validated. Like an unknown runtime extension, both are declined after the probe, not
/// claimed as unlocked and not taken for flashed firmware.
#[test]
fn declines_other_freemkv_grammars_without_sending_a_set() {
    let mut replies = vec![
        identity_payload("0.7.1", &[]),
        identity_payload("0.8.3", &[0xFF, 0xFF, 0x01, 0x01, 0xFF, 0xFF, 0xFF]),
    ];
    for offset in 32..40 {
        let mut identity = pioneer_identity();
        identity[offset] ^= 0x80;
        replies.push(identity.to_vec());
    }
    for reply in replies {
        let mut t = MockTransport::always(Reply::good(reply));
        assert!(unlock(&mut t).expect("no fault").is_none());
        assert_eq!(t.calls(), 1, "only the IDENTITY probe");
    }
}

// #75: a drive the LD unlocker claims by identity is never sent the Renesas probe: only the
// IDENTITY knock reaches it, then freemkv declines and LD runs (as in 1.7.7). A drive LD does
// not claim still gets the probe.
#[test]
fn only_a_drive_ld_does_not_claim_gets_the_renesas_probe() {
    let ld = DriveId {
        vendor_id: "HL-DT-ST".into(),
        product_revision: "1.01".into(),
        vendor_specific: "NM00100".into(),
        firmware_date: "211711202000".into(),
        ..Default::default()
    };
    let pioneer = DriveId {
        vendor_id: "PIONEER".into(),
        product_id: "BD-RW   BDR-XD08".into(),
        ..Default::default()
    };
    let identity = build_identity_cdb(64).to_vec();
    let renesas_probe = pioneer_optical::cdb::vendor_identity().to_vec();
    for (id, claimed, cdbs) in [
        (ld, true, vec![identity.clone()]),
        (pioneer, false, vec![identity, renesas_probe]),
    ] {
        assert_eq!(crate::ld::LdUnlocker::new().claims(&id), claimed);
        let mut t = MockTransport::always(Reply::illegal_request());
        assert!(unlock_as(&mut t, &id).expect("no fault").is_none());
        assert_eq!(t.cdbs, cdbs);
    }
}

// ── Flashed firmware ─────────────────────────────────────────────────

/// IDENTITY → Set(Region) → Set(Speed) → Set(Unrestricted) → Set(Encryption) → bare VID, each
/// with its exact bytes, a 64-byte data-in phase (BU40N fw 0.8.1 aborts a SET without one)
/// and 5 s. Running it again on the unlocked drive sends the same.
#[test]
fn flashed_firmware_unlock_wire_contract() {
    let set = |f: u8, s: u8| vec![0x3C, 0x0E, 0xC0, 0xDE, 0x02, f, s, 0x00, 0x40, 0x00];
    // Flashed firmware answers a SET with its state table.
    let mut states = vec![0; 64];
    states[..6].copy_from_slice(&[0, 0x0f, 1, 1, 0xff, 0]);
    let script = [
        (
            build_identity_cdb(64).to_vec(),
            identity_payload("0.9.2", &[0, 0x0f, 1, 1, 0xff, 0]),
        ),
        (set(0x02, 0x01), states.clone()), // Region = free
        (set(0x01, 0x01), states.clone()), // Speed = max
        (set(0x03, 0x01), states.clone()), // Unrestricted = on
        (set(0x06, 0x00), states),         // Encryption = off
        (crate::vid::build_vid_cdb().to_vec(), vid_response()),
    ];
    let mut calls = 0;
    let mut t = drive(|cdb, direction, data, timeout| {
        let (expected, reply) = &script[calls % 6];
        calls += 1;
        assert_eq!(cdb, expected);
        assert_eq!((direction, timeout), (DataDirection::FromDevice, 5_000));
        data.copy_from_slice(reply);
        answer(0, reply.len())
    });
    for _ in 0..2 {
        let out = unlock(&mut t).expect("no fault").expect("unlocked");
        assert_eq!((out.vid, out.bus_key), (Some(VID), None));
    }
    assert_eq!(calls, 12);
}

/// Region, Speed, Unrestricted and the Volume ID are best-effort; Encryption=off is the
/// unlock, and its refusal declines before the VID read. Either refusal shape counts.
#[test]
fn only_the_encryption_set_is_load_bearing() {
    for refused in [Reply::illegal_request(), Reply::illegal_request_as_err()] {
        let good = || Reply::good(vec![]);
        for (optional, encryption, vid_reply, unlocked, calls) in [
            (
                &refused,
                good(),
                Reply::good(vid_response()),
                Some(Some(VID)),
                6,
            ),
            (&good(), good(), refused.clone(), Some(None), 6),
            (&good(), refused.clone(), Reply::TransportFault, None, 5),
        ] {
            let mut script = vec![Reply::good(flashed_identity())];
            script.extend(std::iter::repeat_n(optional.clone(), 3));
            script.extend([encryption, vid_reply]);
            let mut t = MockTransport::scripted(script, Reply::TransportFault);
            let out = unlock(&mut t).expect("no fault");
            assert_eq!(out.map(|u| u.vid), unlocked, "{refused:?}");
            assert_eq!(t.calls(), calls);
        }
    }
}

/// A dead bus at ANY step aborts with `Transport` (never a fall-through): the IDENTITY probe,
/// each best-effort SET, the load-bearing SET, the VID read.
#[test]
fn dead_bus_aborts_at_every_step() {
    for good_before_fault in 0..6 {
        let mut script = vec![Reply::good(flashed_identity())];
        script.extend(std::iter::repeat_n(Reply::good(vec![]), 4));
        script.truncate(good_before_fault);
        let mut t = MockTransport::scripted(script, Reply::TransportFault);
        assert_eq!(
            unlock(&mut t).unwrap_err(),
            UnlockError::Transport,
            "fault after {good_before_fault} commands"
        );
        assert_eq!(t.calls(), good_before_fault + 1, "aborted at the fault");
    }
}

// ── Pioneer runtime ──────────────────────────────────────────────────

#[test]
fn pioneer_activation_skips_speed_and_allows_oem_media_reacquisition() {
    let mut sent = Vec::new();
    let mut t = drive(|cdb, _, data, timeout| {
        sent.push((cdb.to_vec(), timeout));
        data.fill(0);
        answer(0, data.len())
    });
    activate(&mut t, &renesas::Backend::new()).unwrap();
    assert_eq!(
        sent,
        [
            (Feature::Region, REGION_FREE, 5_000),
            (Feature::Unrestricted, STATE_ON, 5_000),
            (Feature::Encryption, STATE_OFF, 30_000),
        ]
        .map(|(feature, state, timeout)| (build_set_cdb(feature, state).to_vec(), timeout))
    );
}

#[test]
fn cancellation_during_pioneer_preparation_never_enters_critical_span_or_installs() {
    struct Transport(MockTransport);
    impl ScsiTransport for Transport {
        fn execute(
            &mut self,
            cdb: &[u8],
            d: DataDirection,
            data: &mut [u8],
            timeout: u32,
        ) -> Result<ScsiResult> {
            assert!(
                !(cdb[0] == 0x3b && !data.is_empty()),
                "no RAM upload before preparation completes"
            );
            self.0.execute(cdb, d, data, timeout)
        }
        fn begin_critical(&mut self) -> Result<()> {
            panic!("preparation must remain cancellable")
        }
    }
    let mut vendor = vec![0; 48];
    vendor[16..19].copy_from_slice(b"SAT");
    let mut t = Transport(MockTransport::scripted(
        vec![
            Reply::illegal_request(),
            Reply::good(vendor),
            Reply::good(vec![]),
        ],
        Reply::TransportFault,
    ));
    assert_eq!(unlock(&mut t).unwrap_err(), UnlockError::Transport);
    assert_eq!(t.0.calls(), 4);
}

/// Installs nothing, has no Volume ID, and tunes like the Renesas backend.
struct Native(Implementation);
impl Backend for Native {
    fn implementation(&self) -> Implementation {
        self.0
    }
    fn get_vid(&self, _: &mut dyn ScsiTransport) -> BackendResult<Option<[u8; 16]>> {
        Ok(None)
    }
    fn tune(&self, t: &mut dyn ScsiTransport) -> BackendResult<()> {
        renesas::Backend::new().tune(t)
    }
}

/// Native speed tuning follows the verified activation and the media reacquisition pause, outside
/// the critical span. A refused or malformed (all zeros) answer leaves the unlock usable; a
/// dead bus aborts; a failed activation is not tuned.
#[test]
fn pioneer_tuning_runs_last_and_outside_the_critical_span() {
    #[derive(Default)]
    struct T {
        log: Vec<(&'static str, bool)>,
        critical: bool,
        refuse_encryption: bool,
        tune_status: Option<u8>,
    }
    impl ScsiTransport for T {
        fn begin_critical(&mut self) -> Result<()> {
            self.critical = true;
            Ok(())
        }
        fn end_critical(&mut self) {
            self.critical = false;
        }
        fn pause(&mut self, _: std::time::Duration) -> Result<()> {
            self.log.push(("pause", self.critical));
            Ok(())
        }
        fn execute(
            &mut self,
            c: &[u8],
            _: DataDirection,
            b: &mut [u8],
            _: u32,
        ) -> Result<ScsiResult> {
            b.fill(0);
            if c[0..3] == [0x3c, 2, 0xf4] {
                self.log.push(("tune", self.critical));
                return self
                    .tune_status
                    .map_or_else(dead_bus, |status| answer(status, b.len()));
            }
            self.log.push(("set", self.critical));
            let refuse = self.refuse_encryption && c[5] == Feature::Encryption as u8;
            answer(if refuse { 2 } else { 0 }, b.len())
        }
    }
    for (refuse_encryption, tune_status, want) in [
        (false, Some(0), Ok(())),
        (false, Some(2), Ok(())),
        (false, None, Err(UnlockError::Transport)),
        (true, Some(0), Err(UnlockError::VidUnavailable)),
    ] {
        let mut t = T {
            refuse_encryption,
            tune_status,
            ..T::default()
        };
        let mut backend = Native(Implementation::PioneerRuntime);
        let result = unlock_backend(&mut t, &mut backend, true);
        assert_eq!(result.map(|_| ()), want);
        let mut log = vec![
            ("set", true),
            ("set", true),
            ("set", true),
            ("pause", false),
        ];
        if !refuse_encryption {
            log.push(("tune", false));
        }
        assert_eq!(t.log, log);
    }
}

#[test]
fn a_pioneer_runtime_identity_selects_the_renesas_backend() {
    let mut t = MockTransport::scripted(
        vec![Reply::good(pioneer_identity().to_vec())],
        Reply::good(vec![0; 64]),
    );
    // A resident hook that cannot be verified aborts rather than falling through.
    assert_eq!(
        unlock(&mut t).unwrap_err(),
        UnlockError::Transport,
        "a blank image cannot be hooked"
    );
    assert_eq!(
        t.cdbs.get(1),
        Some(&pioneer_optical::cdb::knock().to_vec()),
        "the Renesas backend prepares after the identity probe"
    );
    let region_set = build_set_cdb(Feature::Region, REGION_FREE).to_vec();
    assert!(
        !t.cdbs.contains(&region_set),
        "the flashed-firmware path must not run for a runtime identity"
    );
}

#[test]
fn post_install_identity_must_match_the_backend() {
    let flashed = (Implementation::Firmware, flashed_identity());
    let runtime = (Implementation::PioneerRuntime, pioneer_identity().to_vec());
    for (installed, _) in [&flashed, &runtime] {
        for (reported, reply) in [&flashed, &runtime] {
            let mut t = MockTransport::always(Reply::good(reply.clone()));
            let r = unlock_backend(&mut t, &mut Native(*installed), false);
            if installed == reported {
                assert!(r.is_ok(), "matching identity proceeds");
            } else {
                assert_eq!(r.unwrap_err(), UnlockError::NotApplicable);
                assert_eq!(t.calls(), 1, "no SET after a refused identity");
            }
        }
    }
}

/// A Stop before the critical span sends nothing; one inside it takes effect only when the
/// span closes, after every command of the activation.
#[test]
fn a_stop_never_splits_the_critical_span() {
    for (cancelled, sent) in [(true, 0), (false, 4)] {
        let mut t = StopFake::new(MockTransport::always(Reply::good(flashed_identity())));
        t.cancelled = cancelled;
        t.cancel_after = Some(|_| true);
        let r = unlock_backend(&mut t, &mut Native(Implementation::Firmware), true);
        assert_eq!(r.unwrap_err(), UnlockError::Transport);
        assert_eq!(t.inner.calls(), sent);
    }
}
