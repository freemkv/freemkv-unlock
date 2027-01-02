use super::*;
use crate::scsi::mock::{MockTransport, Reply};
use handshake::tests::{DriveEmu, dummy_cert};

/// AES-128-ECB decrypt against the FIPS-197 known-answer test vector.
#[test]
fn aes_ecb_decrypt_matches_fips197_test_vector() {
    let key: [u8; 16] = std::array::from_fn(|i| i as u8);
    let plaintext: [u8; 16] = std::array::from_fn(|i| i as u8 * 0x11);
    let ciphertext: [u8; 16] = [
        0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5,
        0x5A,
    ];
    assert_eq!(aes_ecb_decrypt(&key, &ciphertext), plaintext);
}

/// `unlock()` declines WITHOUT touching the drive on a non-AACS disc, even with a
/// certificate, and on an AACS disc without one.
#[test]
fn declines_non_aacs_kinds_and_missing_certs_untouched() {
    for (kind, certs) in [
        (DiscKind::Unknown, vec![dummy_cert()]),
        (DiscKind::Unencrypted, vec![dummy_cert()]),
        (DiscKind::Css, vec![dummy_cert()]),
        (DiscKind::Aacs, vec![]),
    ] {
        let mut t = MockTransport::always(Reply::TransportFault);
        let id = crate::DriveId::default();
        let out = AacsUnlocker::new(certs).unlock(&mut t, &UnlockCtx::new(&id, kind));
        assert!(out.expect("declines").is_none(), "{kind:?}");
        assert_eq!(t.calls(), 0, "{kind:?}");
    }
}

/// `unlock()` on an AACS disc in the emulated drive `emu`, which has a test authority.
fn unlock_emulated(mut emu: DriveEmu) -> Unlocked {
    let (x, y) = (emu.la_x, emu.la_y);
    let id = crate::DriveId::default();
    AacsUnlocker::new(vec![dummy_cert()])
        .with_test_v1_anchor(x, y)
        .unlock(&mut emu, &UnlockCtx::new(&id, DiscKind::Aacs))
        .expect("no fault")
        .expect("the cert route unlocks the drive")
}

/// The entry point learns the Volume ID and the bus key. A drive that serves no bus key
/// (GOOD status, all-zero key block) is still unlocked, and says so with `bus_key: None`.
#[test]
fn unlock_reports_the_vid_and_any_served_bus_key() {
    let mut emu = DriveEmu::new();
    emu.serve_data_keys = true;
    let out = unlock_emulated(emu);
    assert_eq!(out.vid, Some([0x5A; 16]));
    assert!(out.bus_key.is_some());

    let mut emu = DriveEmu::new();
    emu.serve_zero_data_keys = true;
    let out = unlock_emulated(emu);
    assert_eq!(out.vid, Some([0x5A; 16]));
    assert!(out.bus_key.is_none());
}
