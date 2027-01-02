//! [`FirmwareControl`]: a typed driver for the freemkv vendor commands, for tools that
//! inspect or set a freemkv drive directly. The wire format is [`crate::protocol`].

use crate::scsi::{DataDirection, ScsiTransport, is_dead_bus};

pub use crate::protocol::*;

/// Why a firmware command did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirmwareError {
    /// The drive rejected the command (CHECK CONDITION / vendor refusal). Not a
    /// freemkv drive, or the feature/state is unsupported.
    Rejected,
    /// A genuine SCSI transport fault (bus dead). Callers must abort.
    Transport,
}

/// Result of a firmware command.
pub type Result<T> = std::result::Result<T, FirmwareError>;

/// A timeout every firmware command uses (ms). Matches the wider unlocker.
const CMD_TIMEOUT_MS: u32 = 5_000;

/// An ergonomic, typed driver for the freemkv vendor-command grammar over any
/// [`ScsiTransport`].
///
/// ```no_run
/// # use freemkv_unlock::firmware::{Feature, FirmwareControl, FirmwareError, STATE_OFF};
/// # fn demo(scsi: &mut dyn freemkv_unlock::scsi::ScsiTransport) -> Result<(), FirmwareError> {
/// let mut fw = FirmwareControl::new(scsi);
/// if fw.identity()?.is_some_and(|id| id.is_supported()) {
///     fw.set(Feature::Encryption, STATE_OFF)?;
/// }
/// # Ok(())
/// # }
/// ```
pub struct FirmwareControl<'a> {
    scsi: &'a mut dyn ScsiTransport,
}

impl<'a> FirmwareControl<'a> {
    /// Wrap a transport.
    pub fn new(scsi: &'a mut dyn ScsiTransport) -> Self {
        FirmwareControl { scsi }
    }

    /// Issue a CDB with a data-in phase, returning the bytes transferred into a
    /// fixed [`MEMREAD_LEN`]-byte buffer.
    fn exec_in(&mut self, cdb: &[u8; CDB_LEN]) -> Result<([u8; MEMREAD_LEN], usize)> {
        let mut buf = [0u8; MEMREAD_LEN];
        match self
            .scsi
            .execute(cdb, DataDirection::FromDevice, &mut buf, CMD_TIMEOUT_MS)
        {
            Ok(r) if r.status == 0 => Ok((buf, r.bytes_transferred)),
            Err(e) if is_dead_bus(&e) => Err(FirmwareError::Transport),
            _ => Err(FirmwareError::Rejected),
        }
    }

    /// Issue a verb that only changes state. The drive aborts ANY vendor verb without a
    /// data-in transfer, so the echoed state frame is read and dropped.
    fn command(&mut self, cdb: [u8; CDB_LEN]) -> Result<()> {
        self.exec_in(&cdb).map(|_| ())
    }

    /// Send IDENTITY and parse the magic + version banner. `Ok(None)` if the reply lacked
    /// [`RESP_MAGIC`] or the drive refused the command (not freemkv firmware);
    /// `Err(Transport)` only on a dead bus.
    pub fn identity(&mut self) -> Result<Option<FirmwareIdentity>> {
        match self.exec_in(&build_identity_cdb(MEMREAD_LEN as u16)) {
            Ok((buf, n)) => Ok(FirmwareIdentity::parse(&buf[..n.min(buf.len())])),
            Err(FirmwareError::Rejected) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Read one feature's current state byte (GET). Firmware answers a refused or
    /// out-of-range GET with GOOD + zeros, which reads as [`STATE_OFF`].
    pub fn get(&mut self, feature: Feature) -> Result<u8> {
        match self.exec_in(&build_get_cdb(feature))? {
            (_, 0) => Err(FirmwareError::Rejected),
            (buf, _) => Ok(buf[0]),
        }
    }

    /// Set one feature to an explicit state byte (SET).
    pub fn set(&mut self, feature: Feature, state: u8) -> Result<()> {
        self.command(build_set_cdb(feature, state))
    }

    /// RESET with [`RESET_TO_OEM`].
    pub fn reset(&mut self) -> Result<()> {
        self.command(build_reset_cdb(RESET_TO_OEM))
    }

    /// RESET with [`RESET_TO_DEFAULTS`].
    pub fn reset_to_defaults(&mut self) -> Result<()> {
        self.command(build_reset_cdb(RESET_TO_DEFAULTS))
    }

    /// RESET with [`RESET_TO_FLASH`].
    pub fn reset_to_flash(&mut self) -> Result<()> {
        self.command(build_reset_cdb(RESET_TO_FLASH))
    }

    /// Persist the whole RAM feature-state table to the flash config block ([`Verb::Save`]).
    pub fn save(&mut self) -> Result<()> {
        self.command(build_save_cdb())
    }

    /// Diagnostic RAM peek: [`MEMREAD_LEN`] bytes at `addr` (DUMPALL).
    pub fn dump(&mut self, addr: u32) -> Result<[u8; MEMREAD_LEN]> {
        match self.exec_in(&build_memread_cdb(addr))? {
            (buf, n) if n >= MEMREAD_LEN => Ok(buf),
            _ => Err(FirmwareError::Rejected),
        }
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
