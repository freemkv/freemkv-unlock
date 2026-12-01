//! MediaTek live-loader: trait + OEM runtime probe.
//!
//! The common freemkv API is probed first. If it is absent and the drive is
//! identified as MediaTek (via [`oem::probe`]), a runtime implementation is
//! loaded via MODE SELECT + F1 (the OEM pre-dispatch hook). Detection uses
//! [`mediatek_optical::drive::identify`] — no profile database.

pub mod oem;

use crate::scsi::ScsiTransport;
use crate::{DriveId, UnlockError};

pub trait LiveLoader: Send + Sync {
    fn is_mediatek(&self, drive: &DriveId) -> bool;

    /// Called inside the unlocker's critical span; do not open a nested span.
    /// Cancellation before entry prevents loading; cancellation during loading
    /// is deferred until post-load identity validation and activation finish.
    /// On error, restore any partial installation before returning. On success,
    /// leave a safe resident implementation even if later validation fails.
    fn load(&self, scsi: &mut dyn ScsiTransport) -> Result<(), UnlockError>;
}
