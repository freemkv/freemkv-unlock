//! MediaTek drives: which are known by identity, and the live-loader seam.
//!
//! The common freemkv API is probed first. If it is absent and the drive is
//! identified as MediaTek, a caller-provided loader may install the runtime
//! implementation. The device-specific patching strategy intentionally lives
//! outside this crate until its protocol is defined.

use crate::scsi::ScsiTransport;
use crate::{DriveId, UnlockError};

/// Whether `drive` is a known MediaTek drive, by INQUIRY identity. `false` proves nothing.
/// Every HL-DT-ST drive counts: those on a Renesas chip have no hook here either (it needs a
/// "PIONEER " firmware header). ASUS and hp also sell drives of other makers, so they go by
/// model.
pub(super) fn is_known(drive: &DriveId) -> bool {
    let models: &[&str] = match drive.vendor_id.trim() {
        "HL-DT-ST" => return true,
        "ASUS" => &[
            "BC-12B1ST",
            "BC-12D2HT",
            "BW-12B1ST",
            "BW-14D1XT",
            "BW-16D1H-U",
            "BW-16D1HT",
            "BW-16D1X-U",
        ],
        "hp" => &["BD-RE", "BDDVDRW", "BDRW"],
        _ => return false,
    };
    // A drive may put its model name after the generic one ("BD-RE  BU40N").
    let product = drive.product_id.split_whitespace().next();
    product.is_some_and(|p| models.contains(&p))
}

pub trait LiveLoader: Send + Sync {
    fn is_mediatek(&self, drive: &DriveId) -> bool;

    /// Called inside the unlocker's critical span; do not open a nested span.
    /// Cancellation before entry prevents loading; cancellation during loading
    /// is deferred until post-load identity validation and activation finish.
    /// On error, restore any partial installation before returning. On success,
    /// leave a safe resident implementation even if later validation fails.
    fn load(&self, scsi: &mut dyn ScsiTransport) -> Result<(), UnlockError>;
}
