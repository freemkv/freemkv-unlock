#![no_main]
use freemkv_unlock::protocol::{FirmwareIdentity, Implementation};
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    if let Some(id) = FirmwareIdentity::parse(data) {
        let _ = id.is_supported();
    }
    let _ = Implementation::parse(data);
});
