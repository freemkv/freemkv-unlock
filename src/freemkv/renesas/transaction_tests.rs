use super::*;
use crate::scsi::{ScsiError, ScsiResult};
use std::collections::BTreeMap;

#[derive(Default)]
struct Drive {
    ram: BTreeMap<u32, u8>,
    critical: bool,
    spans: usize,
    activations: usize,
    fail_activation: bool,
    bad_state: bool,
    bad_nested: bool,
    bad_policy: bool,
    fail_policy_restore: bool,
    partial_policy_restore: usize,
    partial_stage: bool,
    partial_pointer: bool,
    partial_vid_pointer: bool,
    fail_vid_detach: bool,
    cancel: bool,
    cancelled: bool,
    /// A foreign READ BUFFER hook answers reads, as a working one does.
    foreign_hook_works: bool,
    /// A half-written READ BUFFER hook answers with wrong bytes instead of an error.
    broken_hook_garbles: bool,
}
impl Drive {
    fn put(&mut self, at: u32, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            self.ram.insert(at + i as u32, *b);
        }
    }
    fn get(&self, at: u32, n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| *self.ram.get(&(at + i as u32)).unwrap_or(&0))
            .collect()
    }
}
fn fault() -> ScsiError {
    ScsiError {
        status: 0xff,
        sense: None,
    }
}
impl ScsiTransport for Drive {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        _: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        assert!(self.critical);
        if cdb[1..4] == [0x0e, 0xc0, 0xde] {
            self.activations += 1;
            assert_eq!(self.get(0xe20, 4), 0xa01040u32.to_be_bytes());
            self.put(
                operations::SECURITY_SLOT,
                &operations::policy_table(0xa01000, 1024).to_be_bytes(),
            );
            if self.bad_policy {
                self.put(operations::SECURITY_SLOT, &0xdeadbeefu32.to_be_bytes());
            }
            self.cancelled = self.cancel;
            if self.bad_nested {
                self.put(0xa0a966, &0xa01060u32.to_be_bytes());
            }
            if self.fail_activation {
                return Err(fault());
            }
            if !self.bad_state {
                self.put(0x2f86, &[0, 1, 0]);
            }
            data.fill(0);
        } else {
            let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]);
            let at = offset + if cdb[2] == 0x93 { 0xa00000 } else { 0 };
            if direction == DataDirection::ToDevice {
                if at == 0xe28 && self.partial_vid_pointer {
                    self.partial_vid_pointer = false;
                    self.put(at, &data[..2]);
                    return Err(fault());
                }
                if at == 0xe28 && self.fail_vid_detach && data == 0x5b7700u32.to_be_bytes() {
                    return Err(fault());
                }
                if at == operations::SECURITY_SLOT && self.partial_policy_restore != 0 {
                    self.put(at, &data[..self.partial_policy_restore]);
                    return Err(fault());
                }
                if at == operations::SECURITY_SLOT && self.fail_policy_restore {
                    return Err(fault());
                }
                if at == 0xa01000 && self.partial_stage {
                    self.partial_stage = false;
                    self.put(at, &data[..data.len() / 2]);
                    return Err(fault());
                }
                if at == 0xe20 && self.partial_pointer {
                    self.partial_pointer = false;
                    self.put(at, &data[..2]);
                    return Err(fault());
                }
                self.put(at, data);
            } else {
                let pointer = self.get(0xe20, 4);
                if !self.foreign_hook_works
                    && pointer != 0x5b754au32.to_be_bytes()
                    && pointer != 0xa01040u32.to_be_bytes()
                {
                    if self.broken_hook_garbles {
                        data.fill(0xff);
                        return Ok(ScsiResult {
                            status: 0,
                            bytes_transferred: data.len(),
                            sense: [0; 32],
                        });
                    }
                    return Err(fault());
                }
                data.copy_from_slice(&self.get(at, data.len()));
            }
        }
        Ok(ScsiResult {
            status: 0,
            bytes_transferred: data.len(),
            sense: [0; 32],
        })
    }
    fn begin_critical(&mut self) -> crate::scsi::Result<()> {
        assert!(!self.critical);
        self.critical = true;
        self.spans += 1;
        Ok(())
    }
    fn end_critical(&mut self) {
        assert!(self.critical);
        self.critical = false;
    }
    fn pause(&mut self, _: std::time::Duration) -> crate::scsi::Result<()> {
        assert!(!self.critical);
        if self.cancelled { Err(fault()) } else { Ok(()) }
    }
}
fn fixture() -> (Drive, Prepared) {
    let profile = Profile {
        normal_address: 0x410000,
        normal_length: 1,
        normal_sha256: String::new(),
        controller_cpu_base: 0xa00000,
        pointer_address: 0xe20,
        original_table: 0x5b754a,
        write_pointer_address: 0xe24,
        write_original_table: 0x5b7600,
        table_length: 40,
        main_callback_offset: 0x24,
        reserved_windows: vec![],
        occupied: vec![],
        guards: vec![operations::Operation::Suppress.guard()],
        ownership_evidence: String::new(),
        write_path_evidence: String::new(),
    };
    let p = Prepared {
        sites: operations::Sites::fixture(),
        operation: operations::Operation::Suppress,
        profile,
        allocation: Range::new(0xa01000, 1024).unwrap(),
        original: vec![0xaa; 1024],
        payload: vec![0x55; 1024],
        installed_pointer: 0xa01040u32.to_be_bytes(),
        vid_installed_pointer: 0xa01080u32.to_be_bytes(),
        pointer_window: None,
        vid_window: None,
        security_window: None,
    };
    let mut d = Drive::default();
    d.put(0xe20, &p.profile.original_table.to_be_bytes());
    d.put(0xe24, &p.profile.write_original_table.to_be_bytes());
    d.put(p.sites.vid.slot, &p.sites.vid.table.to_be_bytes());
    d.put(0xa0a966, &p.profile.guards[0].expected);
    d.put(
        operations::SECURITY_SLOT,
        &operations::SECURITY_TABLE.to_be_bytes(),
    );
    d.put(p.allocation.start(), &p.original);
    (d, p)
}
fn restored(d: &Drive, p: &Prepared) {
    assert!(!d.critical);
    assert_eq!(
        d.get(operations::SECURITY_SLOT, 4),
        operations::SECURITY_TABLE.to_be_bytes()
    );
    assert_eq!(d.spans, 1);
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}

#[test]
fn partial_vid_installation_restores_both_hooks_before_freeing_payload() {
    let (mut d, p) = fixture();
    d.partial_vid_pointer = true;
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    restored(&d, &p);
}

#[test]
fn failed_vid_detachment_keeps_referenced_payload() {
    let (mut d, p) = fixture();
    d.fail_vid_detach = true;
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(
        d.get(p.profile.pointer_address, 4),
        p.profile.original_table.to_be_bytes()
    );
    assert_eq!(d.get(p.sites.vid.slot, 4), p.vid_installed_pointer);
    assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
}

#[test]
fn foreign_vid_hook_before_installation_is_not_overwritten() {
    let (mut d, p) = fixture();
    d.put(p.sites.vid.slot, &0xdeadbeefu32.to_be_bytes());
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    assert_eq!(d.get(p.sites.vid.slot, 4), 0xdeadbeefu32.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}
#[test]
fn success_detaches_and_restores_scratch() {
    let (mut d, p) = fixture();
    assert_eq!(finish(&mut d, &p).unwrap(), vec![0; 64]);
    assert_eq!(d.activations, 1);
    restored(&d, &p);
}
#[test]
fn activation_failure_still_restores() {
    let (mut d, p) = fixture();
    d.fail_activation = true;
    assert!(matches!(
        finish(&mut d, &p),
        Err(crate::UnlockError::Transport)
    ));
    restored(&d, &p);
}
#[test]
fn eligibility_verification_failure_still_restores() {
    let (mut d, p) = fixture();
    d.bad_state = true;
    assert!(finish(&mut d, &p).is_err());
    restored(&d, &p);
}
#[test]
fn partial_upload_is_restored_without_activation() {
    let (mut d, p) = fixture();
    d.partial_stage = true;
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    restored(&d, &p);
}
#[test]
fn cancellation_is_delivered_after_restoration() {
    let (mut d, p) = fixture();
    d.cancel = true;
    assert!(matches!(
        finish(&mut d, &p),
        Err(crate::UnlockError::Transport)
    ));
    restored(&d, &p);
}
#[test]
fn dangling_nested_callback_keeps_payload_allocated_and_aborts() {
    let (mut d, p) = fixture();
    d.bad_nested = true;
    assert!(finish(&mut d, &p).is_err());
    assert!(!d.critical);
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
}
#[test]
fn ownership_change_aborts_before_writes() {
    let (mut d, p) = fixture();
    d.foreign_hook_works = true;
    d.put(0xe20, &0x123456u32.to_be_bytes());
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    assert_eq!(d.get(0xe20, 4), 0x123456u32.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}

#[test]
#[ignore = "requires RENESAS_REFERENCE_DUMP pointing to the archived UD04 dump"]
fn archived_image_builds_runtime_and_discovers_allocation() {
    let dump =
        std::fs::read(std::env::var_os("RENESAS_REFERENCE_DUMP").expect("reference dump path"))
            .unwrap();
    let image = &dump[0x410000..0x5d7500];
    let profile = discovery::profile(image).unwrap();
    {
        let op = operations::Operation::Suppress;
        let (payload, _) = operations::build(image, op).unwrap();
        assert_eq!(payload.source_sha256, profile.normal_sha256);
        let gaps = layout::free_ranges(
            &profile.reserved_windows,
            &profile.occupied,
            payload.alignment,
        )
        .unwrap();
        assert!(
            gaps.iter()
                .any(|g| g.length() >= payload.bytes.len() as u32)
        );
    }
}

#[test]
#[ignore = "requires RENESAS_REFERENCE_DUMP pointing to the archived UD04 dump"]
fn archived_fresh_backend_recognizes_resident_payload_without_upload() {
    use crate::freemkv::Backend as _;
    struct Snapshot {
        bytes: Vec<u8>,
        uploads: usize,
    }
    impl ScsiTransport for Snapshot {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            _: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if cdb == pioneer_optical::cdb::knock() {
                assert_eq!(direction, DataDirection::None);
            } else if cdb == pioneer_optical::cdb::vendor_identity() {
                assert_eq!(direction, DataDirection::FromDevice);
                data.fill(0);
                data[16..19].copy_from_slice(b"SAT");
            } else {
                assert_eq!(cdb[1], 2);
                let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]) as usize;
                let at = match cdb[2] {
                    0xb0 => offset,
                    0x93 => 0x800000 + offset,
                    _ => panic!("unexpected selector"),
                };
                match direction {
                    DataDirection::FromDevice => {
                        data.copy_from_slice(&self.bytes[at..at + data.len()])
                    }
                    DataDirection::ToDevice => {
                        assert!(
                            data.len().is_multiple_of(512),
                            "expected 512-byte aligned Data-Out write, got {} bytes at {:#x}",
                            data.len(),
                            at
                        );
                        self.uploads += 1;
                        self.bytes[at..at + data.len()].copy_from_slice(data);
                    }
                    DataDirection::None => panic!("unexpected no-data command"),
                }
            }
            Ok(ScsiResult {
                status: 0,
                bytes_transferred: data.len(),
                sense: [0; 32],
            })
        }
    }
    let mut drive = Snapshot {
        bytes: std::fs::read(
            std::env::var_os("RENESAS_REFERENCE_DUMP").expect("reference dump path"),
        )
        .unwrap(),
        uploads: 0,
    };
    let prepared = prepare(&mut drive, operations::Operation::Suppress, false).unwrap();
    if let Some(path) = std::env::var_os("RENESAS_PAYLOAD_PLAN") {
        let plan = serde_json::json!({
            "base": prepared.allocation.start(),
            "payload": prepared.payload,
            "security_slot": prepared.sites.security_slot,
            "security_table": prepared.sites.security_table,
            "policy_table": prepared.sites.policy_table(prepared.allocation.start(), prepared.payload.len()),
            "acquisition_slot": prepared.sites.acquisition.cpu_address,
            "acquisition_table": u32::from_be_bytes(prepared.sites.acquisition.expected[..].try_into().unwrap()),
            "read_engine_state": prepared.sites.read_engine_state,
            "scheduler_delay": prepared.sites.scheduler_delay,
            "vid_slot": prepared.sites.vid.slot,
            "vid_table": prepared.sites.vid.table,
            "vid_installed_table": u32::from_be_bytes(prepared.vid_installed_pointer[..].try_into().unwrap()),
        });
        std::fs::write(path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    }
    stage(&mut drive, &prepared).unwrap();
    let uploads = drive.uploads;
    for policy in [
        prepared.sites.security_table,
        prepared
            .sites
            .policy_table(prepared.allocation.start(), prepared.payload.len()),
    ] {
        let at = prepared.sites.security_slot as usize;
        drive.bytes[at..at + 4].copy_from_slice(&policy.to_be_bytes());
        let mut backend = crate::freemkv::renesas::Backend::new();
        backend.prepare(&mut drive, true).unwrap();
        backend.install(&mut drive, true).unwrap();
        assert_eq!(
            drive.uploads, uploads,
            "resident preparation must not upload again"
        );
        assert_eq!(backend.prepared.as_ref().unwrap().payload, prepared.payload);
    }
}

#[test]
fn partial_pointer_write_detaches_without_using_broken_read_path() {
    let (mut d, p) = fixture();
    d.partial_pointer = true;
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    restored(&d, &p);
}

#[test]
fn resident_success_retains_code_and_reactivation_does_not_reinstall() {
    use crate::freemkv::Backend as _;
    let (mut d, p) = fixture();
    d.begin_critical().unwrap();
    check_prepared(&mut d, &p, false).unwrap();
    stage(&mut d, &p).unwrap();
    let mut backend = crate::freemkv::renesas::Backend {
        prepared: Some(p),
        existing: false,
        touched: true,
    };
    for _ in 0..2 {
        generic_cdb(
            &mut d,
            &operations::Operation::Suppress.cdb(),
            DataDirection::FromDevice,
            vec![0; 64],
        )
        .unwrap();
        backend.verify(&mut d).unwrap();
        backend.finish(&mut d, true).unwrap();
        let p = backend.prepared.as_ref().unwrap();
        assert_eq!(d.get(0xe20, 4), p.installed_pointer);
        assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
    }
    assert_eq!(d.activations, 2);
    d.end_critical();
}

#[test]
fn final_verification_failure_detaches_new_installation() {
    use crate::freemkv::Backend as _;
    let (mut d, p) = fixture();
    d.begin_critical().unwrap();
    stage(&mut d, &p).unwrap();
    d.put(0x2f86, &[0, 1, 0]);
    d.put(
        operations::SECURITY_SLOT,
        &operations::policy_table(p.allocation.start(), p.payload.len()).to_be_bytes(),
    );
    let mut backend = crate::freemkv::renesas::Backend {
        prepared: Some(p),
        existing: false,
        touched: true,
    };
    backend.verify(&mut d).unwrap();
    d.put(0xa01000, &[0x99]);
    assert!(backend.finish(&mut d, true).is_err());
    d.end_critical();
    restored(&d, backend.prepared.as_ref().unwrap());
}
#[test]
fn pioneer_requires_exact_activation_reply_even_if_already_eligible() {
    use crate::freemkv::Backend as _;
    let backend = crate::freemkv::renesas::Backend::new();
    for n in [0, 1, 63, 65] {
        let r = ScsiResult {
            status: 0,
            bytes_transferred: n,
            sense: [0; 32],
        };
        assert!(backend.validate_set_reply(&r, &[0; 64]).is_err());
    }
    let r = ScsiResult {
        status: 0,
        bytes_transferred: 64,
        sense: [0; 32],
    };
    assert!(backend.validate_set_reply(&r, &[1; 64]).is_err());
    assert!(backend.validate_set_reply(&r, &[0; 64]).is_ok());
}

#[test]
fn policy_restoration_failure_keeps_referenced_payload() {
    for foreign in [false, true] {
        let (mut d, p) = fixture();
        d.fail_policy_restore = !foreign;
        d.bad_policy = foreign;
        assert!(finish(&mut d, &p).is_err());
        assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
        assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
        assert_eq!(
            d.get(operations::SECURITY_SLOT, 4),
            if foreign {
                0xdeadbeef
            } else {
                operations::policy_table(p.allocation.start(), p.payload.len())
            }
            .to_be_bytes()
        );
    }
}

#[test]
fn partially_restored_security_pointer_never_reclaims_payload() {
    for prefix in 1..4 {
        let (mut d, p) = fixture();
        d.partial_policy_restore = prefix;
        assert!(finish(&mut d, &p).is_err());
        assert!(!d.critical);
        assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
        assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
        let mut expected = p
            .sites
            .policy_table(p.allocation.start(), p.payload.len())
            .to_be_bytes();
        expected[..prefix].copy_from_slice(&p.sites.security_table.to_be_bytes()[..prefix]);
        assert_eq!(d.get(p.sites.security_slot, 4), expected);
    }
}

#[test]
fn foreign_policy_before_installation_is_not_overwritten() {
    let (mut d, p) = fixture();
    d.put(operations::SECURITY_SLOT, &0xdeadbeefu32.to_be_bytes());
    assert!(finish(&mut d, &p).is_err());
    assert_eq!(d.activations, 0);
    assert_eq!(
        d.get(operations::SECURITY_SLOT, 4),
        0xdeadbeefu32.to_be_bytes()
    );
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}

#[test]
fn allocation_profile_rejects_unproven_and_out_of_map_memory() {
    let (_, prepared) = fixture();
    let mut valid = prepared.profile;
    valid.normal_length = 0x200000;
    valid.ownership_evidence = "synthetic RAM ownership proof".into();
    valid.write_path_evidence = "synthetic independent write callback".into();
    valid.reserved_windows = vec![Range::new(0xa01000, 4096).unwrap()];
    validate(&valid).unwrap();
    let invalid: Vec<Profile> = vec![
        Profile { ownership_evidence: " \n".into(), ..valid.clone() },
        Profile { write_path_evidence: String::new(), ..valid.clone() },
        // Tables moved inside the short image, so only the size check can refuse it.
        Profile { normal_length: 0x10ff, original_table: 0x410000, write_original_table: 0x410100, ..valid.clone() },
        Profile { normal_length: 0x400001, ..valid.clone() },
        Profile { normal_address: u32::MAX - 8, ..valid.clone() },
        // The tables move with the image, so only the CPU read map limit can refuse it.
        Profile { normal_address: 0x700000, normal_length: 0x200000, original_table: 0x700000, write_original_table: 0x700100, ..valid.clone() },
        // The window moves with the base, so only the alias check can refuse it.
        Profile { controller_cpu_base: 0xb00000, reserved_windows: vec![Range::new(0xb01000, 4096).unwrap()], ..valid.clone() },
        Profile { pointer_address: 3, ..valid.clone() },
        Profile { pointer_address: 0x8000, ..valid.clone() },
        Profile { table_length: 39, ..valid.clone() },
        Profile { main_callback_offset: 0x20, ..valid.clone() },
        Profile { write_pointer_address: valid.pointer_address, ..valid.clone() },
        Profile { write_pointer_address: 3, ..valid.clone() },
        Profile { original_table: 0x400000, ..valid.clone() },
        Profile { write_original_table: 0x610000, ..valid.clone() },
        Profile { reserved_windows: vec![], ..valid.clone() },
        Profile { reserved_windows: vec![Range::new(0x900000, 16).unwrap()], ..valid.clone() },
    ];
    for profile in invalid {
        assert!(validate(&profile).is_err(), "accepted invalid profile: {profile:?}");
    }
    assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn runtime_backend_stages_verifies_and_keeps_only_an_owned_resident_hook() {
    use crate::freemkv::Backend as _;
    for installed in [false, true] {
        let (mut drive, mut prepared) = fixture();
        drive.critical = true;
        if installed {
            stage(&mut drive, &prepared).unwrap();
            prepared.original = prepared.payload.clone();
        }
        let mut backend = crate::freemkv::renesas::Backend::new();
        backend.prepared = Some(prepared);
        backend.existing = installed;
        backend.install(&mut drive, installed).unwrap();
        assert!(backend.touched);
        drive.put(operations::SECURITY_SLOT, &operations::policy_table(0xa01000, 1024).to_be_bytes());
        drive.put(0x2f86, &[0]);
        drive.put(0x2f87, &[1]);
        drive.put(0x2f88, &[0]);
        backend.verify(&mut drive).unwrap();
        backend.finish(&mut drive, true).unwrap();
        assert_eq!(drive.get(0xe20, 4), 0xa01040u32.to_be_bytes());
        drive.put(0xa01000, &[0xff]);
        assert_eq!(backend.verify(&mut drive).unwrap_err(), crate::UnlockError::Transport);
    }
    let (mut drive, _) = fixture();
    let mut backend = crate::freemkv::renesas::Backend::new();
    backend.finish(&mut drive, false).unwrap();
    assert_eq!(backend.install(&mut drive, false).unwrap_err(), crate::UnlockError::NotApplicable);
}

#[test]
fn normal_image_reader_checks_header_length_and_chunked_contents() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut image = vec![0x53; 0x1100];
    image[..8].copy_from_slice(b"PIONEER ");
    image[20..24].copy_from_slice(&0x1100u32.to_be_bytes());
    let mut drive = MockTransport::scripted(vec![
        Reply::good(image[..256].to_vec()),
        Reply::good(image[..4096].to_vec()),
        Reply::good(image[4096..].to_vec()),
    ], Reply::TransportFault);
    assert_eq!(discovery::load_normal(&mut drive).unwrap(), image);
    assert_eq!(
        drive.cdbs[2],
        pioneer_optical::cdb::read_memory(0x411000, 0x100).to_vec(),
        "the second chunk is read at base + bytes already read"
    );
    // A bad header must be refused before any body read, so count the commands: a
    // header-only mock would fail a later body read and hide a missing check.
    let mut wrong_magic = image[..256].to_vec();
    wrong_magic[0] = b'X';
    for header in [wrong_magic, image[..255].to_vec()] {
        let mut drive = MockTransport::always(Reply::good(header));
        assert!(discovery::load_normal(&mut drive).is_err());
        assert_eq!(drive.calls(), 1);
    }
    for size in [0, 0x10ff, 0x3f0001, u32::MAX] {
        let mut header = image[..256].to_vec();
        header[20..24].copy_from_slice(&size.to_be_bytes());
        let mut drive = MockTransport::always(Reply::good(header));
        assert!(discovery::load_normal(&mut drive).is_err(), "size {size:#x}");
        assert_eq!(drive.calls(), 1, "size {size:#x}");
    }
}

#[test]
fn raw_diagnostic_commands_reject_invalid_requests_before_io() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut drive = MockTransport::always(Reply::TransportFault);
    for (cdb, direction, bytes) in [
        (vec![0; 9], DataDirection::FromDevice, vec![0; 16]),
        (vec![0; 10], DataDirection::None, vec![0; 1]),
        (vec![0; 10], DataDirection::FromDevice, vec![0; 4097]),
    ] {
        assert!(generic_cdb(&mut drive, &cdb, direction, bytes).is_err());
    }
    assert_eq!(drive.calls(), 0);
    for (direction, bytes) in [
        (DataDirection::None, vec![]),
        (DataDirection::ToDevice, vec![0x5a; 16]),
    ] {
        let mut drive = MockTransport::always(Reply::good(vec![0; 16]));
        let reply = generic_cdb(&mut drive, &[0; 10], direction, bytes).unwrap();
        assert!(reply.data.is_empty());
    }
}

#[test]
fn memory_access_and_guards_fail_closed_before_installer_writes() {
    use crate::scsi::mock::{MockTransport, Reply};
    let (_, prepared) = fixture();
    let mut profile = prepared.profile;
    let mut drive = MockTransport::always(Reply::TransportFault);
    assert!(address(&profile, 0xdfffff, 2).is_err());
    assert!(address(&profile, 0x87ffff, 2).is_err());
    assert!(memory(&mut drive, &profile, 0x410000, &mut [0; 16], true).is_err());
    assert_eq!(drive.calls(), 0);
    profile.guards = vec![Guard { cpu_address: 0x1000, expected: vec![] }];
    assert!(guards(&mut drive, &profile).is_err());
    assert_eq!(drive.calls(), 0);
    for reply in [Reply::illegal_request(), Reply::short(vec![0; 16], 15)] {
        let mut drive = MockTransport::always(reply);
        assert!(read(&mut drive, &profile, 0x1000, 16).is_err());
    }
}

#[test]
fn free_space_search_rejects_invalid_payloads_and_unbound_live_images() {
    use crate::scsi::mock::{MockTransport, Reply};
    let (_, prepared) = fixture();
    let mut profile = prepared.profile;
    profile.normal_length = 0x200000;
    profile.ownership_evidence = "synthetic reviewed RAM ownership".into();
    profile.write_path_evidence = "synthetic independent callback".into();
    profile.reserved_windows = vec![Range::new(0xa01000, 4096).unwrap()];
    let mut drive = MockTransport::always(Reply::good(vec![0; 4096]));
    for size in [0, MAX_PAYLOAD as u32 + 1] {
        let error = find_free_space_with_image(&mut drive, &profile, size, 4, &[]).unwrap_err();
        assert_eq!(error.to_string(), "invalid payload size");
    }
    assert_eq!(drive.calls(), 0);
    assert!(find_free_spaces(&mut drive, &profile, 4).unwrap_err().to_string().contains("does not match its profile"));
    assert!(drive.calls() > 0);
}

#[test]
fn a_dead_bus_command_error_names_the_transport_failure() {
    let e = command_error(ScsiError {
        status: crate::scsi::SCSI_STATUS_TRANSPORT_FAILURE,
        sense: None,
    });
    assert_eq!(e.to_string(), "Renesas transport failed");
}

#[test]
fn decoded_controller_refs_excludes_real_instructions_and_ignores_cross_insn_false_positives() {
    let mut image = Vec::new();
    // False positive #1: MOV.L ER0,@(160:16,ER2) (01006fa000a0) + MOV.B #1,R0L (f801)
    // Straddles 0x00a0f801 across two unrelated instructions.
    image.extend_from_slice(&[0x01, 0x00, 0x6f, 0xa0, 0x00, 0xa0, 0xf8, 0x01]);
    // False positive #2: BNE $+164:16 (586000a0) + MOV.B #9,R0L (f809)
    // Straddles 0x00a0f809 across two unrelated instructions.
    image.extend_from_slice(&[0x58, 0x60, 0x00, 0xa0, 0xf8, 0x09]);
    // Real #1: MOV.L #0x00a01200:32, ER0
    image.extend_from_slice(&[0x7a, 0x00, 0x00, 0xa0, 0x12, 0x00]);
    // Real #2: MOV.B @0x00a01304:32, R0L
    image.extend_from_slice(&[0x6a, 0x28, 0x00, 0xa0, 0x13, 0x04]);
    // Real #3: MOV.L @0x00a01408:32, ER1
    image.extend_from_slice(&[0x01, 0x00, 0x6b, 0x21, 0x00, 0xa0, 0x14, 0x08]);

    let refs = decoded_controller_refs(&image, 0xa00000);
    let starts: Vec<u32> = refs.iter().map(|r| r.start()).collect();
    assert_eq!(starts, vec![0xa01200, 0xa01304, 0xa01408]);
}

#[test]
fn cleanup_skips_writes_when_drive_is_already_stock() {
    // Simulates a drive that reset back to stock after a Write #1 transport fault:
    // cleanup() reads stock slots and issues zero WRITE BUFFER commands.
    struct ReadOnlyStockDrive {
        inner: Drive,
        writes: usize,
    }
    impl ScsiTransport for ReadOnlyStockDrive {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if direction == DataDirection::ToDevice {
                self.writes += 1;
            }
            self.inner.execute(cdb, direction, data, timeout_ms)
        }
        fn begin_critical(&mut self) -> crate::scsi::Result<()> {
            self.inner.begin_critical()
        }
        fn end_critical(&mut self) {
            self.inner.end_critical()
        }
    }
    let (mut d, p) = fixture();
    d.critical = true;
    let mut stock = ReadOnlyStockDrive {
        inner: d,
        writes: 0,
    };
    cleanup(&mut stock, &p).expect("cleanup on stock drive must succeed");
    assert_eq!(
        stock.writes, 0,
        "cleanup must not send WRITE BUFFER when all slots already match stock"
    );
}

#[test]
fn low_ram_window_excludes_live_cdb_sense_and_mutating_bytes() {
    struct LiveLowRamDrive {
        ram: Vec<u8>,
        tick: u8,
    }
    impl ScsiTransport for LiveLowRamDrive {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            _: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            assert_eq!(direction, DataDirection::FromDevice);
            // Mirror Pioneer firmware: write active CDB into 0xdc4 and bump a runtime tick at 0xdd0.
            self.ram[0xdc4..0xdc4 + cdb.len()].copy_from_slice(cdb);
            self.tick = self.tick.wrapping_add(1);
            self.ram[0xdd0] = self.tick;
            let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]) as usize;
            data.copy_from_slice(&self.ram[offset..offset + data.len()]);
            Ok(ScsiResult {
                status: 0,
                bytes_transferred: data.len(),
                sense: [0; 32],
            })
        }
    }
    let (_, mut p) = fixture();
    p.sites.vid.slot = 0xea4;
    let mut ram = vec![0u8; 0x2000];
    // Populate static pattern across [0xddc, 0xfe8) and a SCSI sense header at 0xfee.
    for (i, b) in ram[0xddc..0xfe8].iter_mut().enumerate() {
        *b = ((i * 7 + 13) & 0xff) as u8;
    }
    ram[0xfee..0xff6].copy_from_slice(&[0x70, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0e]);
    let mut drive = LiveLowRamDrive { ram, tick: 0 };

    let scan = LowRamScan::begin(&mut drive, &p.profile, &[0xe20, 0xea4], Some(0xde0))
        .unwrap()
        .expect("slots fit in a 512-byte window");
    let excluded = low_ram_mutable_ranges(&p.profile, &p.sites).unwrap();
    let win = scan
        .finish(&mut drive, &p.profile, &excluded)
        .unwrap()
        .expect("static 512-byte window between CDB and sense must be discovered");
    assert_eq!(win.start, 0xde2);
    assert_eq!(win.baseline.len(), LOW_RAM_RMW_LEN);
    assert!(win.contains_slot(0xe20));
    assert!(win.contains_slot(0xea4));
    // Verify CDB (0xdc4) and sense (0xfee) are strictly outside [win.start, win.start + 512).
    assert!(win.start >= 0xddc);
    assert!(win.start + LOW_RAM_RMW_LEN as u32 <= 0xfe8);

    // If a byte between 0xe20 and 0xea4 mutates between Pass 1 and Pass 2, no window
    // covering both slots can be selected.
    let scan2 = LowRamScan::begin(&mut drive, &p.profile, &[0xe20, 0xea4], Some(0xde0))
        .unwrap()
        .unwrap();
    drive.ram[0xe50] ^= 0xff;
    assert!(
        scan2
            .finish(&mut drive, &p.profile, &excluded)
            .unwrap()
            .is_none(),
        "mutating byte between target slots must prevent selecting any window"
    );
}

#[test]
fn strict_512_bridge_stages_and_cleans_up_with_512_byte_rmw_writes() {
    struct Strict512Bridge {
        inner: Drive,
        write_lengths: Vec<usize>,
    }
    impl ScsiTransport for Strict512Bridge {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if direction == DataDirection::ToDevice {
                self.write_lengths.push(data.len());
                if !data.len().is_multiple_of(512) {
                    return Err(fault());
                }
            }
            self.inner.execute(cdb, direction, data, timeout_ms)
        }
        fn begin_critical(&mut self) -> crate::scsi::Result<()> {
            self.inner.begin_critical()
        }
        fn end_critical(&mut self) {
            self.inner.end_critical()
        }
        fn pause(&mut self, d: std::time::Duration) -> crate::scsi::Result<()> {
            self.inner.pause(d)
        }
    }

    let (mut d, mut p) = fixture();
    // Fill [0xde0, 0xfe0) with recognizable non-zero neighbor bytes, keeping slots stock.
    let mut neighbor = vec![0u8; LOW_RAM_RMW_LEN];
    for (i, b) in neighbor.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ 0x5a) & 0xff) as u8;
    }
    d.put(0xde0, &neighbor);
    d.put(0xe20, &p.profile.original_table.to_be_bytes());
    d.put(0xe24, &p.profile.write_original_table.to_be_bytes());
    d.put(p.sites.vid.slot, &p.sites.vid.table.to_be_bytes());
    let ptr_baseline = d.get(0xde0, LOW_RAM_RMW_LEN);
    let ptr_win = LowRamWindow {
        start: 0xde0,
        baseline: ptr_baseline.clone(),
    };
    let sec_baseline = d.get(operations::SECURITY_SLOT, LOW_RAM_RMW_LEN);
    let sec_win = LowRamWindow {
        start: operations::SECURITY_SLOT,
        baseline: sec_baseline,
    };
    p.pointer_window = Some(ptr_win.clone());
    p.vid_window = Some(ptr_win);
    p.security_window = Some(sec_win);

    let mut bridge = Strict512Bridge {
        inner: d,
        write_lengths: Vec::new(),
    };
    assert_eq!(finish(&mut bridge, &p).unwrap(), vec![0; 64]);
    assert!(
        !bridge.write_lengths.is_empty()
            && bridge.write_lengths.iter().all(|&n| n.is_multiple_of(512)),
        "every 0x3B Data-Out write must be a 512-byte multiple, got {:?}",
        bridge.write_lengths
    );
    restored(&bridge.inner, &p);
    assert_eq!(
        bridge.inner.get(0xde0, LOW_RAM_RMW_LEN),
        ptr_baseline,
        "all 512 bytes of the low-RAM window must return to exact baseline"
    );
}

#[test]
fn rmw_window_aborts_stage_if_neighbor_byte_drifts_before_write() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    let baseline = d.get(0xde0, LOW_RAM_RMW_LEN);
    let win = LowRamWindow {
        start: 0xde0,
        baseline,
    };
    p.pointer_window = Some(win.clone());
    p.vid_window = Some(win);
    // Mutate an unrelated neighbor byte inside [0xde0, 0xfe0) before staging.
    d.put(0xf00, &[0xfe]);
    assert!(stage(&mut d, &p).is_err());
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
    assert_eq!(
        d.get(p.profile.pointer_address, 4),
        p.profile.original_table.to_be_bytes()
    );
    assert_eq!(d.get(0xf00, 1), vec![0xfe]);
}

#[test]
fn rmw_partial_pointer_write_detaches_using_cached_baseline_when_read_broken() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    let baseline = d.get(0xde0, LOW_RAM_RMW_LEN);
    let win = LowRamWindow {
        start: 0xde0,
        baseline: baseline.clone(),
    };
    p.pointer_window = Some(win.clone());
    p.vid_window = Some(win);
    // Simulate a partial rb_pointer_write that corrupted 0xe20 so READ BUFFER fails.
    d.put(0xe20, &[0xde, 0xad]);
    assert!(read(&mut d, &p.profile, 0xe20, 4).is_err());
    // cleanup() must still detach via 512-byte WRITE BUFFER using cached baseline.
    cleanup(&mut d, &p).expect("cleanup must restore corrupted pointer via cached 512-byte baseline");
    assert_eq!(d.get(0xde0, LOW_RAM_RMW_LEN), baseline);
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
}

/// One 512-byte window at 0xde0 holding both callback slots, as `prepare` snapshots it.
fn shared_window(d: &Drive) -> LowRamWindow {
    LowRamWindow {
        start: 0xde0,
        baseline: d.get(0xde0, LOW_RAM_RMW_LEN),
    }
}

#[test]
fn resident_hook_is_not_declined_when_a_window_neighbour_changes() {
    use crate::freemkv::Backend as _;
    let (mut d, mut p) = fixture();
    d.critical = true;
    stage(&mut d, &p).unwrap();
    p.original = p.payload.clone();
    p.pointer_window = Some(shared_window(&d));
    p.vid_window = p.pointer_window.clone();
    d.put(0xf00, &[0xfe]);
    let mut backend = crate::freemkv::renesas::Backend {
        prepared: Some(p),
        existing: true,
        touched: false,
    };
    // Nothing is written for a resident hook, so live neighbours do not matter.
    backend.install(&mut d, true).unwrap();
}

#[test]
fn cleanup_restores_vid_hook_when_the_first_slot_read_fails() {
    struct FailOneVidRead {
        inner: Drive,
        failed: bool,
    }
    impl ScsiTransport for FailOneVidRead {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if !self.failed && direction == DataDirection::FromDevice && cdb[3..6] == [0, 0x0e, 0x28]
            {
                self.failed = true;
                return Err(fault());
            }
            self.inner.execute(cdb, direction, data, timeout_ms)
        }
    }
    let (mut d, p) = fixture();
    d.critical = true;
    stage(&mut d, &p).unwrap();
    let mut drive = FailOneVidRead {
        inner: d,
        failed: false,
    };
    cleanup(&mut drive, &p).expect("one failed read must not leave the VID callback hooked");
    assert!(drive.failed);
    let d = drive.inner;
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}

#[test]
fn decoded_controller_refs_includes_absolute_bit_instructions() {
    let image = [
        // BTST #0, @0x00a01500:32
        0x6a, 0x30, 0x00, 0xa0, 0x15, 0x00, 0x73, 0x00,
        // BSET #0, @0x00a01600:32
        0x6a, 0x38, 0x00, 0xa0, 0x16, 0x00, 0x70, 0x00,
    ];
    let starts: Vec<u32> = decoded_controller_refs(&image, 0xa00000)
        .iter()
        .map(|r| r.start())
        .collect();
    assert_eq!(starts, [0xa01500, 0xa01600]);
}

#[test]
fn low_ram_scan_sees_state_straddling_the_outermost_window() {
    // Slots 512 bytes apart leave exactly one candidate window: [0x1000, 0x1200).
    let scan = |at: u32, bytes: &[u8]| {
        let (mut d, p) = fixture();
        d.critical = true;
        d.put(at, bytes);
        LowRamScan::begin(&mut d, &p.profile, &[0x1000, 0x11fc], None)
            .unwrap()
            .expect("slots fit in one window")
            .finish(&mut d, &p.profile, &[])
            .unwrap()
    };
    assert_eq!(scan(0x1200, &[0]).expect("static window").start, 0x1000);
    let sense = [0x70, 0, 5, 0, 0, 0, 0, 0x0a];
    let cdb = [0x3c, 2, 0xb0, 0, 0, 0, 0, 0, 4, 0];
    for (at, bytes) in [
        (0x1200, &sense[..]),
        (0xff0, &sense[..]),
        // The farthest start whose 32-byte reach still touches the window.
        (0xfe1, &sense[..]),
        (0x1200, &cdb[..]),
    ] {
        assert_eq!(scan(at, bytes), None, "state at {at:#x} overlaps the window");
    }
}

/// Records each transfer as (is write, CPU address, length).
struct Log {
    inner: Drive,
    ops: Vec<(bool, u32, usize)>,
}
impl ScsiTransport for Log {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]);
        let at = offset + if cdb[2] == 0x93 { 0xa00000 } else { 0 };
        self.ops
            .push((direction == DataDirection::ToDevice, at, data.len()));
        self.inner.execute(cdb, direction, data, timeout_ms)
    }
}

#[test]
fn cleanup_rereads_each_window_once_and_rewrites_none() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    p.pointer_window = Some(shared_window(&d));
    p.vid_window = p.pointer_window.clone();
    p.security_window = Some(LowRamWindow {
        start: operations::SECURITY_SLOT,
        baseline: d.get(operations::SECURITY_SLOT, LOW_RAM_RMW_LEN),
    });
    stage(&mut d, &p).unwrap();
    d.put(0xf00, &[0xfe]);
    let mut drive = Log {
        inner: d,
        ops: Vec::new(),
    };
    cleanup(&mut drive, &p).expect("neighbour damage is reported, not fatal");
    assert_eq!(drive.inner.get(0xf00, 1), [0xfe]);
    let last_write = drive.ops.iter().rposition(|op| op.0).unwrap();
    for start in [0xde0, operations::SECURITY_SLOT] {
        let reads = drive.ops[last_write..]
            .iter()
            .filter(|op| **op == (false, start, LOW_RAM_RMW_LEN))
            .count();
        assert_eq!(reads, 1, "final check of the window at {start:#x}");
    }
}

/// Runs window selection for slots 0xe20 and 0xea4 over otherwise static RAM.
fn select_in_static_ram(patch: &[(u32, &[u8])], excluded: &[Range]) -> u32 {
    let (scan_start, high) = (0xca8u32, 0xe20u32);
    let len = high - scan_start + LOW_RAM_RMW_LEN as u32;
    let mut ram = vec![0u8; len as usize];
    for (at, bytes) in patch {
        ram[(at - scan_start) as usize..][..bytes.len()].copy_from_slice(bytes);
    }
    select_low_ram_window(
        &[0xe20, 0xea4],
        Some(0xde0),
        scan_start,
        high,
        scan_start,
        &ram,
        &ram,
        &pioneer_optical::cdb::read_memory(scan_start, len),
        excluded,
    )
    .expect("a static window")
    .start
}

#[test]
fn low_ram_window_excludes_sense_data_with_the_valid_bit_set() {
    for code in [0x70, 0x71, 0xf0, 0xf1] {
        let sense = [code, 0, 5, 0, 0, 0, 0, 0x0a];
        assert_eq!(
            select_in_static_ram(&[(0xf00, &sense)], &[]),
            0xcea,
            "response code {code:#x}"
        );
    }
}

#[test]
fn low_ram_window_excludes_known_mutable_sites() {
    let (_, mut p) = fixture();
    p.sites.vid.slot = 0xea4;
    p.sites.loaded = 0xf00;
    let excluded = low_ram_mutable_ranges(&p.profile, &p.sites).unwrap();
    assert_eq!(select_in_static_ram(&[], &[]), 0xde0);
    // The window must end before the mutable byte; the targeted slots stay usable.
    assert_eq!(select_in_static_ram(&[], &excluded), 0xcf0);
}

#[test]
fn window_drift_before_the_first_write_is_refused() {
    for vid_only in [false, true] {
        let (mut d, mut p) = fixture();
        d.critical = true;
        let window = Some(shared_window(&d));
        if vid_only {
            p.vid_window = window;
        } else {
            p.pointer_window = window;
        }
        check_prepared(&mut d, &p, false).unwrap();
        d.put(0xf00, &[0xfe]);
        let error = check_prepared(&mut d, &p, false).unwrap_err().to_string();
        let name = if vid_only { "VID" } else { "pointer" };
        assert_eq!(error, format!("{name} low-RAM RMW window changed"));
    }
}

#[test]
fn window_drift_between_the_pointer_writes_stops_the_second_write() {
    struct DriftAfterVidInstall {
        inner: Drive,
        low_writes: usize,
        drifted: bool,
    }
    impl ScsiTransport for DriftAfterVidInstall {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            let result = self.inner.execute(cdb, direction, data, timeout_ms)?;
            if cdb[2] == 0xb0 && direction == DataDirection::ToDevice {
                self.low_writes += 1;
            } else if cdb[2] == 0xb0 && self.low_writes == 1 && !self.drifted {
                // The VID write has just been read back and verified.
                self.drifted = true;
                self.inner.put(0xf00, &[0xfe]);
            }
            Ok(result)
        }
    }
    let (mut d, mut p) = fixture();
    d.critical = true;
    p.pointer_window = Some(shared_window(&d));
    p.vid_window = p.pointer_window.clone();
    let mut drive = DriftAfterVidInstall {
        inner: d,
        low_writes: 0,
        drifted: false,
    };
    let error = stage(&mut drive, &p).unwrap_err().to_string();
    assert!(error.contains("changed before rb_pointer_write"), "{error}");
    assert_eq!(drive.low_writes, 1);
    assert_eq!(
        drive.inner.get(0xe20, 4),
        p.profile.original_table.to_be_bytes()
    );
}

/// The smallest Normal image that `discovery::profile` and placement accept:
/// a COMP directory and loader, an opcode registry with READ and WRITE BUFFER
/// objects, the global-data canaries and one buffer map. The structural gap is
/// [0xa00120, 0xa02000).
fn synthetic_normal() -> Vec<u8> {
    const BASE: u32 = 0x410000;
    fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn long(image: &mut [u8], at: usize, value: u32) {
        put(image, at, &value.to_be_bytes());
    }
    let mut image = vec![0xff; 0x3000];
    let m = &mut image[..];
    // COMP loader: directory reference, entry indexing and three destinations.
    put(m, 0x40, &[1, 0, 0x6b, 0x20, 0, 0x41, 0x10, 0, 0x7a, 0x20]);
    put(m, 0x4a, b"COMP");
    put(
        m,
        0x60,
        &[
            0x0d, 0x39, 0x10, 0x19, 0x0d, 0x90, 0x0b, 0x50, 0x17, 0xf0, 0x10, 0x70, 0x7a, 0x05, 0,
            0x41, 0x10, 0, 0x0a, 0xd0, 1, 0, 0x69, 4, 0x0f, 0xc0, 0x0b, 0x90, 0, 0, 0, 0,
        ],
    );
    put(
        m,
        0xa0,
        &[
            0xa8, 0, 0x47, 0x1a, 0xa8, 1, 0x47, 0x0e, 0xa8, 2, 0x58, 0x60, 0, 0x70, 0x7a, 4, 0,
            0xd0, 0x30, 0, 0x40, 0x0e, 0x7a, 4, 0, 0xd0, 0x20, 0, 0x40, 6, 0x7a, 4, 0, 0xd0, 0x10,
            0,
        ],
    );
    put(m, 0xc4, &[1, 0, 0x6f, 0xf5]);
    put(m, 0xd0, &[0x0f, 0xc0, 0x5e, 0x41, 0x20, 0]);
    // Three COMP streams: 32 zero bytes each in a stored zlib block.
    put(m, 0x1000, b"COMP");
    let mut stream = vec![0x78, 0x01, 0x01, 0x20, 0x00, 0xdf, 0xff];
    stream.extend([0; 32]);
    stream.extend([0x00, 0x20, 0x00, 0x01]);
    for index in 0..3 {
        let at = 0x2000 + index * 0x100;
        long(m, at, 32);
        put(m, at + 4, &stream);
        long(m, 0x1004 + index * 8, BASE + at as u32);
        long(m, 0x1008 + index * 8, BASE + (at + stream.len()) as u32);
    }
    // Opcode registry, then the two object initializers and callback tables.
    put(m, 0x400, &[0; 256]);
    for opcode in [0, 1, 3, 4, 0x12] {
        long(m, 0x400 + opcode * 4, 0x1000);
    }
    for (opcode, object, init, table) in [
        (0x3c, 0x0e20, 0x600, 0x800),
        (0x3b, 0x0e24, 0x620, 0x840),
    ] {
        long(m, 0x400 + opcode * 4, object);
        put(m, init, &[0x7a, 0x01]);
        long(m, init + 2, BASE + table as u32);
        put(m, init + 6, &[1, 0, 0x6b, 0xa1]);
        long(m, init + 10, object);
        put(m, table, &[0; 40]);
        long(m, table + 0x10, BASE + 0x900);
        long(m, table + 0x1a, BASE + 0x910);
        long(m, table + 0x24, BASE + 0x920);
    }
    put(m, 0x900, &[0x54, 0x70]);
    put(m, 0x910, &[0x18, 0x88, 0x54, 0x70]);
    // Canaries at 0xa00100 and 0xa00102, and the initializer copy ending there.
    put(m, 0x640, &[0x79, 0x01, 0xa5, 0xa5]);
    put(m, 0x644, &[0x6b, 0xa1, 0x00, 0xa0, 0x01, 0x00]);
    put(m, 0x64a, &[0x6b, 0xa1, 0x00, 0xa0, 0x01, 0x02]);
    for (at, register, value) in [
        (0x660, 0, BASE + 0x2800),
        (0x666, 1, BASE + 0x2902),
        (0x66c, 2, 0xa00000),
        (0x680, 0, BASE + 0x700),
    ] {
        put(m, at, &[0x7a, register]);
        long(m, at + 2, value);
    }
    // Buffer map: controller offsets 0x2000 and 0x3000.
    for (row, start) in [0x2000, 0x3000].into_iter().enumerate() {
        let at = 0x700 + row * 12;
        put(m, at, &[row as u8, 0, 0, 0]);
        long(m, at + 4, start);
        long(m, at + 8, 0x100);
    }
    put(m, 0x718, &[0xff, 0]);
    image
}

#[test]
fn placement_avoids_controller_addresses_the_firmware_references() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut image = synthetic_normal();
    // MOV.L #0x00a01000:32, ER0: a reference into the middle of the gap.
    image[0x940..0x946].copy_from_slice(&[0x7a, 0x00, 0x00, 0xa0, 0x10, 0x00]);
    let profile = discovery::profile(&image).unwrap();
    // The only drive reads are the two canary guards.
    let mut drive = MockTransport::always(Reply::good(vec![0xa5; 2]));
    let spaces = find_free_spaces_with_image(&mut drive, &profile, 4, &image).unwrap();
    let ranges: Vec<(u32, u32)> = spaces
        .iter()
        .map(|s| (s.cpu.start(), s.cpu.end()))
        .collect();
    assert_eq!(ranges, [(0xa00120, 0xa01000), (0xa01004, 0xa02000)]);
}

#[test]
fn each_pointer_gets_its_own_window_when_no_shared_one_is_usable() {
    /// A runtime byte at 0xe50 that changes across every identity probe.
    struct Busy {
        inner: Drive,
        probes: usize,
    }
    impl ScsiTransport for Busy {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if cdb == pioneer_optical::cdb::vendor_identity() {
                self.probes += 1;
                self.inner.put(0xe50, &[self.probes as u8]);
                return Ok(ScsiResult {
                    status: 0,
                    bytes_transferred: data.len(),
                    sense: [0; 32],
                });
            }
            self.inner.execute(cdb, direction, data, timeout_ms)
        }
    }
    // The shared scan finds no window (0xea4), or cannot span both slots (0x1400).
    for vid_slot in [0xea4, 0x1400] {
        let (mut d, p) = fixture();
        d.critical = true;
        let mut drive = Busy {
            inner: d,
            probes: 0,
        };
        let shared =
            LowRamScan::begin(&mut drive, &p.profile, &[0xe20, vid_slot], Some(0xde0)).unwrap();
        assert_eq!(shared.is_some(), vid_slot == 0xea4);
        drive.inner.put(0xe50, &[0xff]);
        let (pointer, vid) = select_pointer_windows(
            &mut drive,
            &p.profile,
            shared,
            vid_slot,
            Some(0xde0),
            &[],
        )
        .unwrap();
        let pointer = pointer.expect("READ BUFFER slot has a window of its own");
        let vid = vid.expect("VID slot has a window of its own");
        assert!(pointer.contains_slot(0xe20));
        assert!(vid.contains_slot(vid_slot));
        assert_eq!(drive.probes, 1, "the separate passes are a probe apart");
        for window in [pointer, vid] {
            assert!(!(window.start..window.start + 512).contains(&0xe50));
        }
    }
}

#[test]
fn a_failed_window_reread_after_cleanup_is_not_repeated() {
    /// Low RAM no longer answers window-sized reads once cleanup has written everything.
    struct Stalled {
        inner: Drive,
        window_reads: usize,
    }
    impl ScsiTransport for Stalled {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            if direction == DataDirection::FromDevice && data.len() == LOW_RAM_RMW_LEN {
                self.window_reads += 1;
                return Err(fault());
            }
            self.inner.execute(cdb, direction, data, timeout_ms)
        }
    }
    let (mut d, mut p) = fixture();
    d.critical = true;
    p.pointer_window = Some(shared_window(&d));
    p.security_window = Some(LowRamWindow {
        start: operations::SECURITY_SLOT,
        baseline: d.get(operations::SECURITY_SLOT, LOW_RAM_RMW_LEN),
    });
    let mut drive = Stalled {
        inner: d,
        window_reads: 0,
    };
    // Everything is stock already, so the only window reads are the damage check's.
    cleanup(&mut drive, &p).expect("the check cannot fail a good cleanup");
    assert_eq!(drive.window_reads, 1, "each stalled read costs a full timeout");
}

/// Every slot and the borrowed SDRAM are back to what the firmware had.
fn stock(d: &Drive, p: &Prepared) {
    assert_eq!(
        d.get(operations::SECURITY_SLOT, 4),
        p.sites.security_table.to_be_bytes()
    );
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.original.len()), p.original);
}

/// Fails the first read of `length` bytes at CPU address `at`.
struct FailOneRead {
    inner: Drive,
    at: u32,
    length: usize,
    failed: bool,
}
impl ScsiTransport for FailOneRead {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]);
        let at = offset + if cdb[2] == 0x93 { 0xa00000 } else { 0 };
        if !self.failed
            && direction == DataDirection::FromDevice
            && at == self.at
            && data.len() == self.length
        {
            self.failed = true;
            return Err(fault());
        }
        self.inner.execute(cdb, direction, data, timeout_ms)
    }
}

/// Cleans up a staged drive on which one read of `length` bytes at `at` fails, and
/// returns it.
fn cleanup_past_one_failed_read(d: Drive, p: &Prepared, at: u32, length: usize) -> Drive {
    let mut drive = FailOneRead {
        inner: d,
        at,
        length,
        failed: false,
    };
    cleanup(&mut drive, p).expect("one failed read must not end cleanup");
    assert!(drive.failed);
    stock(&drive.inner, p);
    drive.inner
}

#[test]
fn cleanup_survives_one_failed_vid_window_read() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    // Only the VID slot has a window, so the failed read is its own.
    p.vid_window = Some(shared_window(&d));
    stage(&mut d, &p).unwrap();
    // A neighbour changed since the snapshot: the retry must patch the live window.
    d.put(0xf00, &[0xfe]);
    let d = cleanup_past_one_failed_read(d, &p, 0xde0, LOW_RAM_RMW_LEN);
    assert_eq!(d.get(0xf00, 1), [0xfe]);
}

#[test]
fn cleanup_survives_one_failed_policy_window_read() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    p.security_window = Some(LowRamWindow {
        start: operations::SECURITY_SLOT,
        baseline: d.get(operations::SECURITY_SLOT, LOW_RAM_RMW_LEN),
    });
    stage(&mut d, &p).unwrap();
    d.put(
        operations::SECURITY_SLOT,
        &operations::policy_table(p.allocation.start(), p.payload.len()).to_be_bytes(),
    );
    // A neighbour changed since the snapshot: the retry must patch the live window.
    d.put(0x1400, &[0xfe]);
    let d = cleanup_past_one_failed_read(d, &p, operations::SECURITY_SLOT, LOW_RAM_RMW_LEN);
    assert_eq!(d.get(0x1400, 1), [0xfe]);
}

#[test]
fn cleanup_survives_one_failed_sdram_comparison_read() {
    let (mut d, p) = fixture();
    d.critical = true;
    stage(&mut d, &p).unwrap();
    cleanup_past_one_failed_read(d, &p, p.allocation.start(), p.original.len());
}

#[test]
fn separate_pointer_and_vid_windows_stage_and_clean_up() {
    // (VID slot, VID window start, a neighbour only that window holds): the windows
    // are apart, then overlapping so that the READ BUFFER one also holds the VID slot.
    for (slot, start, neighbour) in [(0x1400, 0x1400, 0x1500), (0xe28, 0xd00, 0xd10)] {
        let (mut d, mut p) = fixture();
        d.critical = true;
        p.sites.vid.slot = slot;
        d.put(slot, &p.sites.vid.table.to_be_bytes());
        d.put(neighbour, &[0x11]);
        d.put(0xf80, &[0x22]);
        let pointer_window = shared_window(&d);
        let vid_window = LowRamWindow {
            start,
            baseline: d.get(start, LOW_RAM_RMW_LEN),
        };
        p.pointer_window = Some(pointer_window.clone());
        p.vid_window = Some(vid_window.clone());

        d.put(neighbour, &[0x33]);
        let error = check_prepared(&mut d, &p, false).unwrap_err().to_string();
        assert_eq!(error, "VID low-RAM RMW window changed");
        d.put(neighbour, &[0x11]);
        check_prepared(&mut d, &p, false).unwrap();

        let mut drive = Log {
            inner: d,
            ops: Vec::new(),
        };
        stage(&mut drive, &p).unwrap();
        assert_eq!(drive.inner.get(0xe20, 4), 0xa01040u32.to_be_bytes());
        assert_eq!(drive.inner.get(slot, 4), 0xa01080u32.to_be_bytes());
        cleanup(&mut drive, &p).unwrap();
        stock(&drive.inner, &p);
        for window in [&pointer_window, &vid_window] {
            assert_eq!(
                drive.inner.get(window.start, LOW_RAM_RMW_LEN),
                window.baseline
            );
        }
        let low_writes: Vec<(u32, usize)> = drive
            .ops
            .iter()
            .filter(|op| op.0 && op.1 < LOW_RAM_END)
            .map(|op| (op.1, op.2))
            .collect();
        let (vid, pointer) = ((start, LOW_RAM_RMW_LEN), (0xde0, LOW_RAM_RMW_LEN));
        assert_eq!(low_writes, [vid, pointer, pointer, vid]);
    }
}

#[test]
fn backend_rolls_back_an_install_that_fails_partway() {
    use crate::freemkv::Backend as _;
    let (mut d, p) = fixture();
    d.critical = true;
    d.partial_pointer = true;
    let mut backend = crate::freemkv::renesas::Backend {
        prepared: Some(p),
        existing: false,
        touched: false,
    };
    assert_eq!(
        backend.install(&mut d, false).unwrap_err(),
        crate::UnlockError::Transport
    );
    assert_eq!(
        backend.finish(&mut d, false).unwrap_err(),
        crate::UnlockError::Transport
    );
    stock(&d, backend.prepared.as_ref().unwrap());
}

#[test]
fn backend_leaves_a_foreign_hook_found_before_the_first_write() {
    use crate::freemkv::Backend as _;
    let (mut d, p) = fixture();
    d.critical = true;
    let slot = p.sites.vid.slot;
    d.put(slot, &0xdeadbeefu32.to_be_bytes());
    let mut backend = crate::freemkv::renesas::Backend {
        prepared: Some(p),
        existing: false,
        touched: false,
    };
    let mut drive = Log {
        inner: d,
        ops: Vec::new(),
    };
    assert_eq!(
        backend.install(&mut drive, false).unwrap_err(),
        crate::UnlockError::NotApplicable
    );
    backend.finish(&mut drive, false).unwrap();
    assert!(drive.ops.iter().all(|op| !op.0), "nothing may be written");
    assert_eq!(drive.inner.get(slot, 4), 0xdeadbeefu32.to_be_bytes());
}

#[test]
fn decoded_controller_refs_includes_store_and_word_forms() {
    let image = [
        // MOV.B R0L, @0x00a01700:32
        0x6a, 0xa8, 0x00, 0xa0, 0x17, 0x00,
        // MOV.W @0x00a01800:32, R0
        0x6b, 0x20, 0x00, 0xa0, 0x18, 0x00,
        // MOV.W R0, @0x00a01900:32
        0x6b, 0xa0, 0x00, 0xa0, 0x19, 0x00,
        // MOV.L ER0, @0x00a01a00:32
        0x01, 0x00, 0x6b, 0xa0, 0x00, 0xa0, 0x1a, 0x00,
        // ADD.L #0x00a01b00, ER0
        0x7a, 0x10, 0x00, 0xa0, 0x1b, 0x00,
        // CMP.L #0x00a01c00, ER0
        0x7a, 0x20, 0x00, 0xa0, 0x1c, 0x00,
    ];
    let starts: Vec<u32> = decoded_controller_refs(&image, 0xa00000)
        .iter()
        .map(|r| r.start())
        .collect();
    assert_eq!(
        starts,
        [0xa01700, 0xa01800, 0xa01900, 0xa01a00, 0xa01b00, 0xa01c00]
    );
}

#[test]
fn low_ram_windows_stay_inside_low_ram_at_both_ends() {
    for (slot, start) in [(2, 2), (0x7ffc, 0x7e00)] {
        let (mut d, p) = fixture();
        d.critical = true;
        let mut drive = Log {
            inner: d,
            ops: Vec::new(),
        };
        let window = LowRamScan::begin(&mut drive, &p.profile, &[slot], None)
            .unwrap()
            .expect("an end slot fits in a window")
            .finish(&mut drive, &p.profile, &[])
            .unwrap()
            .expect("static window");
        assert_eq!(window.start, start);
        assert!(window.contains_slot(slot));
        assert!(
            drive
                .ops
                .iter()
                .all(|&(_, at, length)| at >= 2 && at + length as u32 <= LOW_RAM_END),
            "{:x?}",
            drive.ops
        );
    }
}

#[test]
fn damage_check_counts_changed_neighbours_but_not_the_slots() {
    let window = LowRamWindow {
        start: 0xde0,
        baseline: vec![0; LOW_RAM_RMW_LEN],
    };
    let mut live = window.baseline.clone();
    // The slot at 0xe20 is offset 0x40; the bytes either side of it are neighbours.
    live[0x40..0x44].fill(1);
    assert_eq!(changed_neighbours(&window, &live, &[0xe20]), 0);
    for at in [0x3f, 0x44, LOW_RAM_RMW_LEN - 1] {
        live[at] = 1;
    }
    assert_eq!(changed_neighbours(&window, &live, &[0xe20]), 3);
}

/// Fails read number `fail` (counting every Data-In command from 0) once, or every read
/// of `always` bytes at that address.
struct FaultyReads {
    inner: Drive,
    reads: usize,
    fail: Option<usize>,
    always: Option<(u32, usize)>,
    refused: usize,
}
impl ScsiTransport for FaultyReads {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        if direction == DataDirection::FromDevice {
            let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]);
            let at = offset + if cdb[2] == 0x93 { 0xa00000 } else { 0 };
            let number = self.reads;
            self.reads += 1;
            if self.fail == Some(number) || self.always == Some((at, data.len())) {
                self.refused += 1;
                return Err(fault());
            }
        }
        self.inner.execute(cdb, direction, data, timeout_ms)
    }
}

/// A drive with the hook staged and its security policy installed, with or without windows.
fn activated(windows: bool) -> (Drive, Prepared) {
    let (mut d, mut p) = fixture();
    d.critical = true;
    if windows {
        p.pointer_window = Some(shared_window(&d));
        p.vid_window = p.pointer_window.clone();
        p.security_window = Some(LowRamWindow {
            start: operations::SECURITY_SLOT,
            baseline: d.get(operations::SECURITY_SLOT, LOW_RAM_RMW_LEN),
        });
    }
    stage(&mut d, &p).unwrap();
    d.put(
        operations::SECURITY_SLOT,
        &operations::policy_table(p.allocation.start(), p.payload.len()).to_be_bytes(),
    );
    (d, p)
}

#[test]
fn cleanup_restores_everything_whichever_single_read_fails() {
    for windows in [false, true] {
        let run = |fail: Option<usize>| {
            let (d, p) = activated(windows);
            let mut drive = FaultyReads {
                inner: d,
                reads: 0,
                fail,
                always: None,
                refused: 0,
            };
            let result = cleanup(&mut drive, &p);
            assert!(result.is_ok(), "windows {windows}, read {fail:?}: {result:?}");
            stock(&drive.inner, &p);
            drive.reads
        };
        let reads = run(None);
        for number in 0..reads {
            run(Some(number));
        }
    }
}

#[test]
fn cleanup_tries_a_refused_read_twice_and_then_stops() {
    let (d, p) = activated(false);
    let mut drive = FaultyReads {
        inner: d,
        reads: 0,
        fail: None,
        always: Some((operations::SECURITY_SLOT, 4)),
        refused: 0,
    };
    assert!(cleanup(&mut drive, &p).is_err());
    assert_eq!(drive.refused, 2);
    // The policy may still point into the payload, so the payload stays.
    assert_eq!(
        drive.inner.get(p.allocation.start(), p.payload.len()),
        p.payload
    );
}

#[test]
fn cleanup_keeps_a_changed_neighbour_when_one_pointer_window_read_fails() {
    let (mut d, p) = activated(true);
    d.put(0xf00, &[0xfe]);
    let d = cleanup_past_one_failed_read(d, &p, 0xde0, LOW_RAM_RMW_LEN);
    assert_eq!(d.get(0xf00, 1), [0xfe], "the old snapshot was written");
}

/// Applies only the first `keep` bytes of write number `cut` (from 1) to `selector`, zeroes
/// the rest and reports GOOD.
struct CutShortWrite {
    inner: Drive,
    selector: u8,
    cut: usize,
    keep: usize,
    writes: usize,
}
impl ScsiTransport for CutShortWrite {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        if cdb[2] == self.selector && direction == DataDirection::ToDevice {
            self.writes += 1;
            if self.writes == self.cut {
                let mut cut = data.to_vec();
                cut[self.keep..].fill(0);
                return self.inner.execute(cdb, direction, &mut cut, timeout_ms);
            }
        }
        self.inner.execute(cdb, direction, data, timeout_ms)
    }
}

#[test]
fn a_cut_short_window_write_reported_good_fails_stage() {
    for (cut, expected) in [
        (1, "VID installation verification failed"),
        (2, "installation verification failed"),
    ] {
        let (mut d, mut p) = fixture();
        d.critical = true;
        // A neighbour past the cut, so both slots arrive and only the window shows it.
        d.put(0xf00, &[0x11]);
        p.pointer_window = Some(shared_window(&d));
        p.vid_window = p.pointer_window.clone();
        let mut drive = CutShortWrite {
            inner: d,
            selector: 0xb0,
            cut,
            keep: 0x100,
            writes: 0,
        };
        let error = stage(&mut drive, &p).unwrap_err().to_string();
        assert_eq!(error, expected);
        assert_eq!(drive.writes, cut);
    }
}

/// Acknowledges and drops every write that starts at CPU address `at`.
struct DropWrite {
    inner: Drive,
    at: u32,
    dropped: usize,
}
impl ScsiTransport for DropWrite {
    fn execute(
        &mut self,
        cdb: &[u8],
        direction: DataDirection,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> crate::scsi::Result<ScsiResult> {
        let offset = u32::from_be_bytes([0, cdb[3], cdb[4], cdb[5]]);
        let at = offset + if cdb[2] == 0x93 { 0xa00000 } else { 0 };
        if direction == DataDirection::ToDevice && at == self.at {
            self.dropped += 1;
            return Ok(ScsiResult {
                status: 0,
                bytes_transferred: data.len(),
                sense: [0; 32],
            });
        }
        self.inner.execute(cdb, direction, data, timeout_ms)
    }
}

#[test]
fn cleanup_fails_when_a_restore_write_is_acknowledged_but_dropped() {
    let (_, p) = fixture();
    for (at, expected) in [
        (p.profile.pointer_address, "hook detach failed"),
        (p.sites.vid.slot, "VID hook detach failed"),
        (p.sites.security_slot, "security table restoration failed"),
        (p.allocation.start(), "allocation restore failed"),
    ] {
        let (d, p) = activated(false);
        let mut drive = DropWrite {
            inner: d,
            at,
            dropped: 0,
        };
        let error = cleanup(&mut drive, &p).unwrap_err().to_string();
        assert_eq!(error, expected);
        assert_eq!(drive.dropped, 1);
        // While a slot may still point into the payload, the payload stays.
        if at != p.allocation.start() {
            assert_eq!(
                drive.inner.get(p.allocation.start(), p.payload.len()),
                p.payload
            );
        }
    }
}

#[test]
fn a_failed_window_read_in_stage_stops_before_the_write() {
    // Data-In command 0 verifies the payload; 1 and 3 read a window ahead of its write.
    for (number, vid_written) in [(1, false), (3, true)] {
        let (mut d, mut p) = fixture();
        d.critical = true;
        p.pointer_window = Some(shared_window(&d));
        p.vid_window = p.pointer_window.clone();
        let mut drive = FaultyReads {
            inner: d,
            reads: 0,
            fail: Some(number),
            always: None,
            refused: 0,
        };
        assert!(stage(&mut drive, &p).is_err(), "read {number}");
        assert_eq!(drive.refused, 1);
        let vid = if vid_written {
            p.vid_installed_pointer
        } else {
            p.sites.vid.table.to_be_bytes()
        };
        assert_eq!(drive.inner.get(p.sites.vid.slot, 4), vid);
        assert_eq!(
            drive.inner.get(p.profile.pointer_address, 4),
            p.profile.original_table.to_be_bytes()
        );
    }
}

#[test]
fn a_controller_ram_slot_gets_no_low_ram_scan() {
    use crate::scsi::mock::{MockTransport, Reply};
    let (_, p) = fixture();
    let mut drive = MockTransport::always(Reply::TransportFault);
    let scan = LowRamScan::begin(&mut drive, &p.profile, &[0xa01234], None);
    assert!(matches!(scan, Ok(None)));
    assert_eq!(drive.calls(), 0);
}

/// Moves entry `entry` of `Sites::mutable_sites` to `at`.
fn move_site(sites: &mut operations::Sites, entry: usize, at: u32) {
    let field = match entry {
        0 => &mut sites.vid.slot,
        1 => &mut sites.security_slot,
        2 => &mut sites.acquisition.cpu_address,
        3 => &mut sites.reset.cpu_address,
        4 => &mut sites.loaded,
        5 => &mut sites.checked,
        6 => &mut sites.result,
        7 => &mut sites.read_engine_state,
        8 => &mut sites.buffers[0],
        _ => &mut sites.buffers[1],
    };
    *field = at;
}

#[test]
fn window_selection_avoids_every_mutable_site() {
    const LENGTHS: [u32; 10] = [4, 4, 4, 4, 1, 1, 1, 1, 16, 16];
    let avoids = |window: &LowRamWindow, at: u32, length: u32| {
        at + length <= window.start || window.start + LOW_RAM_RMW_LEN as u32 <= at
    };
    for (entry, length) in LENGTHS.into_iter().enumerate() {
        // The first start that leaves 16 quiet bytes after a site at 0xde0.
        let expected = match length {
            1 => 0xdf2,
            4 => 0xdf4,
            _ => 0xe00,
        };
        // Every other site is parked far from all the scans.
        let setup = |vid_slot: u32, at: u32| {
            let (mut d, mut p) = fixture();
            d.critical = true;
            for other in 0..LENGTHS.len() {
                move_site(&mut p.sites, other, 0x4000 + 0x20 * other as u32);
            }
            p.sites.vid.slot = vid_slot;
            move_site(&mut p.sites, entry, at);
            let excluded = low_ram_mutable_ranges(&p.profile, &p.sites).unwrap();
            (d, p, excluded)
        };

        // One window for both slots. The VID slot is then a target, not a site to avoid.
        if entry != 0 {
            let (mut d, p, excluded) = setup(0xe28, 0xde0);
            let shared = LowRamScan::begin(&mut d, &p.profile, &[0xe20, 0xe28], Some(0xde0))
                .unwrap()
                .expect("slots fit in one window")
                .finish(&mut d, &p.profile, &excluded)
                .unwrap()
                .expect("static window");
            assert!(avoids(&shared, 0xde0, length), "entry {entry}");
            assert_eq!(shared.start, expected, "entry {entry}");
        }

        // A window per slot, with the site next to the READ BUFFER slot.
        let (mut d, p, excluded) = setup(0x1400, 0xde0);
        let vid_slot = p.sites.vid.slot;
        let (pointer, _) = select_pointer_windows(
            &mut d,
            &p.profile,
            None,
            vid_slot,
            Some(0xde0),
            &excluded,
        )
        .unwrap();
        let pointer = pointer.expect("static window");
        assert!(avoids(&pointer, 0xde0, length), "entry {entry}");
        assert_eq!(pointer.start, expected, "entry {entry}");

        // And next to the VID slot.
        if entry != 0 {
            let (mut d, p, excluded) = setup(0x1400, 0x1300);
            let (_, vid) =
                select_pointer_windows(&mut d, &p.profile, None, 0x1400, Some(0xde0), &excluded)
                    .unwrap();
            let vid = vid.expect("static window");
            assert!(avoids(&vid, 0x1300, length), "entry {entry}");
            assert_eq!(vid.start, 0x1320, "entry {entry}");
        }
    }
}

#[test]
fn a_window_read_refused_twice_never_restores_from_the_snapshot() {
    // Only the READ BUFFER pointer may be restored from the snapshot.
    for (security, start) in [(false, 0xde0), (true, operations::SECURITY_SLOT)] {
        let (mut d, mut p) = activated(true);
        p.pointer_window = None;
        if security {
            p.vid_window = None;
        }
        d.put(start + 0x100, &[0xfe]);
        let mut drive = FaultyReads {
            inner: d,
            reads: 0,
            fail: None,
            always: Some((start, LOW_RAM_RMW_LEN)),
            refused: 0,
        };
        assert!(cleanup(&mut drive, &p).is_err());
        assert_eq!(drive.refused, 2);
        assert_eq!(drive.inner.get(start + 0x100, 1), [0xfe]);
        assert_eq!(
            drive.inner.get(p.allocation.start(), p.payload.len()),
            p.payload
        );
    }
}

#[test]
fn a_cut_short_payload_upload_reported_good_leaves_both_slots_stock() {
    let (mut d, p) = fixture();
    d.critical = true;
    let mut drive = CutShortWrite {
        inner: d,
        selector: 0x93,
        cut: 1,
        keep: 1000,
        writes: 0,
    };
    let error = stage(&mut drive, &p).unwrap_err().to_string();
    assert_eq!(error, "payload verification failed");
    let d = drive.inner;
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
}

#[test]
fn a_change_after_prepare_is_refused_before_the_first_write() {
    let (_, p) = fixture();
    let changes = [
        (p.sites.security_slot, "security table ownership changed"),
        (p.profile.pointer_address, "hook ownership changed"),
        (p.profile.write_pointer_address, "write ownership changed"),
        (p.sites.vid.slot, "VID hook ownership changed"),
        (p.allocation.start(), "allocation changed"),
        (
            p.sites.acquisition.cpu_address,
            "runtime map changed at 0xa0a966",
        ),
    ];
    let refusals = changes.map(|(at, _)| {
        let (mut d, p) = fixture();
        d.critical = true;
        d.foreign_hook_works = true;
        d.put(at, &0x12345678u32.to_be_bytes());
        check_prepared(&mut d, &p, false).map_err(|e| e.to_string())
    });
    assert_eq!(refusals, changes.map(|(_, why)| Err(why.to_string())));
}

#[test]
fn cleanup_stops_when_its_own_write_damaged_the_write_buffer_slot() {
    let (d, p) = activated(true);
    let mut drive = CutShortWrite {
        inner: d,
        selector: 0xb0,
        cut: 1,
        // The window starts at 0xde0: 0xe20..0xe24 arrives, 0xe24 does not.
        keep: 0x44,
        writes: 0,
    };
    let error = cleanup(&mut drive, &p).unwrap_err().to_string();
    assert_eq!(error, "independent restoration path changed");
    // Nothing more goes out through the damaged callback.
    assert_eq!(drive.writes, 1);
    assert_eq!(
        drive.inner.get(p.allocation.start(), p.payload.len()),
        p.payload
    );
}

#[test]
fn placement_skips_a_region_too_small_for_the_payload() {
    use crate::scsi::mock::{MockTransport, Reply};
    let mut image = synthetic_normal();
    // MOV.L #0x00a00200:32, ER0 leaves only 0xe0 bytes before the reference.
    image[0x940..0x946].copy_from_slice(&[0x7a, 0x00, 0x00, 0xa0, 0x02, 0x00]);
    let profile = discovery::profile(&image).unwrap();
    let mut drive = MockTransport::always(Reply::good(vec![0xa5; 2]));
    let space = find_free_space_with_image(&mut drive, &profile, 1024, 4, &image).unwrap();
    assert_eq!(
        (space.cpu.start(), space.cpu.length()),
        (0xa00204, 1024)
    );
}

#[test]
fn cleanup_stops_when_the_policy_write_damaged_the_write_buffer_slot() {
    let (mut d, mut p) = activated(true);
    // A drive whose WRITE BUFFER slot sits in the policy window.
    p.profile.write_pointer_address = operations::SECURITY_SLOT + 0x10;
    d.put(
        p.profile.write_pointer_address,
        &p.profile.write_original_table.to_be_bytes(),
    );
    let mut drive = CutShortWrite {
        inner: d,
        selector: 0xb0,
        // After the READ BUFFER and VID restores.
        cut: 3,
        keep: 8,
        writes: 0,
    };
    let error = cleanup(&mut drive, &p).unwrap_err().to_string();
    assert_eq!(error, "independent restoration path changed");
    // The SDRAM restore would have gone out through the damaged callback.
    assert_eq!(
        drive.inner.get(p.allocation.start(), p.payload.len()),
        p.payload
    );
}

#[test]
fn cleanup_sends_nothing_when_staging_damaged_the_write_buffer_slot() {
    // Either pointer write arrives up to 0xe24, so the slot after it is lost.
    for cut in [1, 2] {
        let (mut d, mut p) = fixture();
        d.critical = true;
        p.pointer_window = Some(shared_window(&d));
        p.vid_window = p.pointer_window.clone();
        let mut drive = CutShortWrite {
            inner: d,
            selector: 0xb0,
            cut,
            keep: 0x44,
            writes: 0,
        };
        assert!(stage(&mut drive, &p).is_err());
        assert_eq!(drive.writes, cut);
        let error = cleanup(&mut drive, &p).unwrap_err().to_string();
        assert_eq!(error, "independent restoration path changed");
        assert_eq!(drive.writes, cut, "sent through the damaged callback");
        assert_eq!(
            drive.inner.get(p.allocation.start(), p.payload.len()),
            p.payload
        );
    }
}

#[test]
fn an_unreadable_write_buffer_slot_does_not_stop_the_pointer_restores() {
    let (d, p) = activated(false);
    let mut drive = FaultyReads {
        inner: d,
        reads: 0,
        fail: None,
        always: Some((p.profile.write_pointer_address, 4)),
        refused: 0,
    };
    assert!(cleanup(&mut drive, &p).is_err());
    let d = drive.inner;
    assert_eq!(d.get(0xe20, 4), p.profile.original_table.to_be_bytes());
    assert_eq!(d.get(p.sites.vid.slot, 4), p.sites.vid.table.to_be_bytes());
    assert_eq!(d.get(p.allocation.start(), p.payload.len()), p.payload);
}

#[test]
fn one_refused_read_does_not_hide_a_damaged_write_buffer_slot() {
    let (d, p) = activated(true);
    let mut drive = FaultyReads {
        inner: d,
        reads: 0,
        fail: Some(0),
        always: None,
        refused: 0,
    };
    drive.inner.put(p.profile.write_pointer_address, &[0; 4]);
    let error = cleanup(&mut drive, &p).unwrap_err().to_string();
    assert_eq!(error, "independent restoration path changed");
    assert_eq!(
        drive.inner.get(0xe20, 4),
        p.installed_pointer,
        "sent through the damaged callback"
    );
}

#[test]
fn a_half_written_hook_that_garbles_reads_is_still_restored() {
    for windows in [false, true] {
        let (mut d, p) = activated(windows);
        d.broken_hook_garbles = true;
        d.put(0xe20, &[0x00, 0xa0, 0x75, 0x4a]);
        let result = cleanup(&mut d, &p).map_err(|e| e.to_string());
        assert_eq!(result, Ok(()), "windows {windows}");
        stock(&d, &p);
        // Nothing read through the broken hook may be written back.
        assert!(!d.get(0xde0, LOW_RAM_RMW_LEN).contains(&0xff));
    }
}

#[test]
fn cleanup_stops_when_the_vid_write_damaged_the_write_buffer_slot() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    // A VID slot below the WRITE BUFFER slot, so a cut write still restores it.
    p.sites.vid.slot = 0xe10;
    d.put(0xe10, &p.sites.vid.table.to_be_bytes());
    p.pointer_window = Some(shared_window(&d));
    p.vid_window = p.pointer_window.clone();
    stage(&mut d, &p).unwrap();
    d.put(
        operations::SECURITY_SLOT,
        &operations::policy_table(p.allocation.start(), p.payload.len()).to_be_bytes(),
    );
    let mut drive = CutShortWrite {
        inner: d,
        selector: 0xb0,
        cut: 2,
        keep: 0x44,
        writes: 0,
    };
    let error = cleanup(&mut drive, &p).unwrap_err().to_string();
    assert_eq!(error, "independent restoration path changed");
    assert_eq!(drive.writes, 2);
}

#[test]
fn low_ram_scan_excludes_a_byte_that_follows_the_transfer_length() {
    /// Keeps the length of the running transfer at 0xf40, as firmware state does.
    struct StoresLength(Drive);
    impl ScsiTransport for StoresLength {
        fn execute(
            &mut self,
            cdb: &[u8],
            direction: DataDirection,
            data: &mut [u8],
            timeout_ms: u32,
        ) -> crate::scsi::Result<ScsiResult> {
            self.0.put(0xf40, &cdb[6..9]);
            self.0.execute(cdb, direction, data, timeout_ms)
        }
    }
    let (mut d, p) = fixture();
    d.critical = true;
    let mut drive = StoresLength(d);
    let window = LowRamScan::begin(&mut drive, &p.profile, &[0xe20, 0xea4], Some(0xde0))
        .unwrap()
        .expect("slots fit in one window")
        .finish(&mut drive, &p.profile, &[])
        .unwrap()
        .expect("static window");
    assert!(window.start + LOW_RAM_RMW_LEN as u32 <= 0xf42);
}

#[test]
fn a_detached_hook_still_lets_the_live_window_be_used() {
    let (mut d, mut p) = fixture();
    d.critical = true;
    p.pointer_window = Some(shared_window(&d));
    d.put(0xf00, &[0xfe]);
    // The slot is stock, but its own read is refused, so it is restored to be safe.
    let mut drive = FaultyReads {
        inner: d,
        reads: 0,
        fail: None,
        always: Some((0xe20, 4)),
        refused: 0,
    };
    assert!(cleanup(&mut drive, &p).is_err());
    assert_eq!(
        drive.inner.get(0xf00, 1),
        [0xfe],
        "the old snapshot was written"
    );
}

#[test]
fn a_failed_unlock_on_a_resident_hook_writes_nothing() {
    use crate::freemkv::Backend as _;
    // The caller reports a failure, or the final check finds the payload changed.
    for success in [false, true] {
        let (mut d, mut p) = activated(true);
        p.original = p.payload.clone();
        // prepare() selects no windows for a resident hook.
        p.pointer_window = None;
        p.vid_window = None;
        p.security_window = None;
        if success {
            d.put(p.allocation.start(), &[0x56]);
        }
        let installed = (p.installed_pointer, p.vid_installed_pointer);
        let mut backend = crate::freemkv::renesas::Backend {
            prepared: Some(p),
            existing: true,
            touched: true,
        };
        let mut drive = Log {
            inner: d,
            ops: Vec::new(),
        };
        assert_eq!(
            backend.finish(&mut drive, success).unwrap_err(),
            crate::UnlockError::Transport
        );
        assert!(drive.ops.iter().all(|op| !op.0), "success {success}");
        assert_eq!(drive.inner.get(0xe20, 4), installed.0);
        let slot = backend.prepared.as_ref().unwrap().sites.vid.slot;
        assert_eq!(drive.inner.get(slot, 4), installed.1);
    }
}
