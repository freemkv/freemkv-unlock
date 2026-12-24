//! Common unlock sequence for freemkv's flashed and runtime protocol implementations.
//! Backend capabilities select optional settings; encryption activation is required.
//! Hardware backends provide installation, verification and VID retrieval.

pub mod mediatek;
pub mod renesas;

#[cfg(test)]
use crate::firmware::build_memread_cdb;
use crate::firmware::{
    Feature, FirmwareIdentity, MEMREAD_LEN, MIN_ALLOC_LEN, REGION_FREE, SPEED_MAX, STATE_OFF,
    STATE_ON, build_identity_cdb, build_set_cdb,
};
use crate::scsi::{DataDirection, ScsiTransport, is_dead_bus};
use crate::{UnlockCtx, UnlockError, Unlocked, Unlocker};

/// Allocation the IDENTITY / DUMPALL data-in phase reads back (a fixed 64-byte
/// window, matching [`MEMREAD_LEN`]).
const RESP_LEN: usize = MEMREAD_LEN;

type BackendResult<T> = std::result::Result<T, UnlockError>;

trait Backend {
    fn command_timeout_ms(&self, _feature: Feature) -> u32 {
        5_000
    }
    fn prepare(&mut self, _scsi: &mut dyn ScsiTransport, _installed: bool) -> BackendResult<()> {
        Ok(())
    }
    fn validate_set_reply(
        &self,
        _reply: &crate::scsi::ScsiResult,
        _data: &[u8],
    ) -> BackendResult<()> {
        Ok(())
    }
    fn install(&mut self, _scsi: &mut dyn ScsiTransport, installed: bool) -> BackendResult<()> {
        if installed {
            Ok(())
        } else {
            Err(UnlockError::NotApplicable)
        }
    }
    fn capabilities(&self) -> crate::protocol::Capabilities;
    fn verify(&self, _scsi: &mut dyn ScsiTransport) -> BackendResult<()> {
        Ok(())
    }
    fn tune(&self, _scsi: &mut dyn ScsiTransport) -> BackendResult<()> {
        Ok(())
    }
    fn get_vid(&self, scsi: &mut dyn ScsiTransport) -> BackendResult<Option<[u8; 16]>> {
        crate::vid::read_aacs_vid(scsi)
    }
    fn finish(&mut self, _scsi: &mut dyn ScsiTransport, _success: bool) -> BackendResult<()> {
        Ok(())
    }
}
struct Preinstalled {
    capabilities: crate::protocol::Capabilities,
}
impl Backend for Preinstalled {
    fn capabilities(&self) -> crate::protocol::Capabilities {
        self.capabilities
    }
}

/// Boxed live loader; unwind-safe so `FreemkvUnlocker` keeps the auto traits
/// it had as a unit struct.
type MediatekLoader = dyn mediatek::LiveLoader + std::panic::RefUnwindSafe + std::panic::UnwindSafe;

/// Unlocks freemkv firmware drives, and stock Pioneer Renesas drives through a
/// hook in drive RAM that lasts until a power cycle.
#[derive(Default)]
pub struct FreemkvUnlocker {
    mediatek_loader: Option<Box<MediatekLoader>>,
}

impl FreemkvUnlocker {
    pub fn new() -> Self {
        FreemkvUnlocker {
            mediatek_loader: None,
        }
    }

    /// Install the device-specific MediaTek live loader: `claims_in` asks it
    /// `is_mediatek` (no probe); it loads only after the common probe fails.
    /// Not wired to a production caller yet.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_mediatek_loader(mut self, loader: Box<MediatekLoader>) -> Self {
        self.mediatek_loader = Some(loader);
        self
    }

    fn probe(
        &self,
        scsi: &mut dyn ScsiTransport,
    ) -> BackendResult<Option<crate::protocol::ProtocolIdentity>> {
        let mut buf = [0; RESP_LEN];
        match scsi.execute(
            &build_identity_cdb(RESP_LEN as u16),
            DataDirection::FromDevice,
            &mut buf,
            5_000,
        ) {
            Ok(r) if r.status == 0 && r.bytes_transferred <= buf.len() => {
                let bytes = &buf[..r.bytes_transferred];
                match crate::protocol::ProtocolIdentity::parse(bytes) {
                    Some(id) => Ok(Some(id)),
                    None if FirmwareIdentity::parse(bytes).is_some() => {
                        Err(UnlockError::NotApplicable)
                    }
                    None => Ok(None),
                }
            }
            Ok(_) => Ok(None),
            Err(e) if is_dead_bus(&e) => Err(UnlockError::Transport),
            Err(_) => Ok(None),
        }
    }
    #[cfg(test)]
    fn identify(&self, scsi: &mut dyn ScsiTransport) -> BackendResult<bool> {
        match self.probe(scsi) {
            Ok(id) => Ok(id.is_some()),
            Err(UnlockError::NotApplicable) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // Issue a `Set(feature, state)` over the required data-in phase. Ok(()) on GOOD status;
    // NotApplicable if rejected; Transport only on a dead bus.
    #[cfg(test)]
    fn set(&self, scsi: &mut dyn ScsiTransport, feature: Feature, state: u8) -> BackendResult<()> {
        self.set_checked(scsi, feature, state, None)
    }
    fn set_checked(
        &self,
        scsi: &mut dyn ScsiTransport,
        feature: Feature,
        state: u8,
        backend: Option<&dyn Backend>,
    ) -> std::result::Result<(), UnlockError> {
        let cdb = build_set_cdb(feature, state);
        // SET needs the data-in phase its CDB advertises — a no-data SET is aborted
        // (CHECK CONDITION, HW-confirmed on BU40N fw 0.8.1). Buffer sized from the SAME
        // const the CDB advertises (MIN_ALLOC_LEN) so the transfer length has one source.
        let mut buf = [0u8; MIN_ALLOC_LEN as usize];
        match scsi.execute(
            &cdb,
            DataDirection::FromDevice,
            &mut buf,
            backend.map_or(5_000, |b| b.command_timeout_ms(feature)),
        ) {
            Ok(r) if r.status == 0 => match backend {
                Some(b) => b.validate_set_reply(&r, &buf),
                None => Ok(()),
            },
            Ok(r) => {
                tracing::debug!(
                    target: "freemkv::disc",
                    phase = "freemkv_set_rejected",
                    feature = ?feature,
                    state,
                    status = r.status,
                    "freemkv SET rejected by the drive"
                );
                Err(UnlockError::NotApplicable)
            }
            Err(e) => {
                if is_dead_bus(&e) {
                    tracing::warn!(
                        target: "freemkv::disc",
                        phase = "freemkv_set_transport_fault",
                        feature = ?feature,
                        "transport fault on a freemkv SET; aborting"
                    );
                    return Err(UnlockError::Transport);
                }
                tracing::debug!(
                    target: "freemkv::disc",
                    phase = "freemkv_set_rejected_as_err",
                    feature = ?feature,
                    status = e.status,
                    "freemkv SET rejected (via Err)"
                );
                Err(UnlockError::NotApplicable)
            }
        }
    }

    /// DumpAll diagnostic RAM read (DUMPALL): return the 64-byte window at
    /// `addr`. A host-side diagnostic path only — not used by the unlock flow.
    #[cfg(test)]
    fn dump_ram(
        &self,
        scsi: &mut dyn ScsiTransport,
        addr: u32,
    ) -> std::result::Result<[u8; MEMREAD_LEN], UnlockError> {
        let cdb = build_memread_cdb(addr);
        let mut buf = [0u8; MEMREAD_LEN];
        match scsi.execute(&cdb, DataDirection::FromDevice, &mut buf, 5_000) {
            Ok(r) if r.status == 0 && r.bytes_transferred >= MEMREAD_LEN => Ok(buf),
            Ok(_) => Err(UnlockError::NotApplicable),
            Err(e) => {
                if is_dead_bus(&e) {
                    Err(UnlockError::Transport)
                } else {
                    Err(UnlockError::NotApplicable)
                }
            }
        }
    }

    // Kept as a focused test seam for the legacy default-drive path. The
    // production unlock entry point carries the real drive identity through
    // `full_unlock_with_drive`.
    #[cfg(test)]
    fn full_unlock(&self, scsi: &mut dyn ScsiTransport) -> BackendResult<Unlocked> {
        self.full_unlock_with_drive(scsi, &crate::DriveId::default())
    }

    fn full_unlock_with_drive(
        &self,
        scsi: &mut dyn ScsiTransport,
        drive_id: &crate::DriveId,
    ) -> BackendResult<Unlocked> {
        use crate::protocol::Implementation;
        let identity = self.probe(scsi)?;
        let installed = identity.is_some();
        let mut backend: Box<dyn Backend> = match identity {
            Some(id) if id.capabilities.implementation() == Implementation::Firmware => {
                Box::new(Preinstalled {
                    capabilities: id.capabilities,
                })
            }
            Some(_) => Box::new(renesas::Backend::new()),
            None if self
                .mediatek_loader
                .as_ref()
                .is_some_and(|loader| loader.is_mediatek(drive_id)) =>
            {
                let loader = self
                    .mediatek_loader
                    .as_ref()
                    .ok_or(UnlockError::NotApplicable)?;
                return self.load_mediatek(scsi, loader.as_ref());
            }
            // A drive the LD unlocker claims by identity is not Renesas: it never gets
            // the Renesas probe, so a faulted bus there cannot stop LD from running (#75).
            None if crate::ld::profiles()
                .is_some_and(|c| crate::ld::LdUnlocker::claims_in(c, drive_id)) =>
            {
                tracing::info!(
                    target: "freemkv::disc",
                    phase = "renesas_probe_skipped",
                    "drive is claimed by the LD unlocker; not sending the Renesas identity probe"
                );
                return Err(UnlockError::NotApplicable);
            }
            None if renesas::is_renesas(scsi)? => Box::new(renesas::Backend::new()),
            None => return Err(UnlockError::NotApplicable),
        };
        backend.prepare(scsi, installed)?;
        self.unlock_backend(scsi, &mut *backend, installed)
    }

    fn unlock_backend(
        &self,
        scsi: &mut dyn ScsiTransport,
        backend: &mut dyn Backend,
        installed: bool,
    ) -> BackendResult<Unlocked> {
        let result = {
            let mut critical =
                crate::scsi::CriticalGuard::enter(scsi).map_err(|_| UnlockError::Transport)?;
            let scsi = &mut *critical;
            let result = (|| {
                backend.install(scsi, installed)?;
                if !installed {
                    let id = self.probe(scsi)?.ok_or(UnlockError::NotApplicable)?;
                    if id.capabilities != backend.capabilities() {
                        return Err(UnlockError::NotApplicable);
                    }
                }
                self.activate_backend(scsi, &*backend)
            })();
            backend.finish(scsi, result.is_ok())?;
            result
        };
        scsi.pause(std::time::Duration::ZERO)
            .map_err(|_| UnlockError::Transport)?;
        // Tune after OEM media reacquisition and outside the installation critical span.
        // A refused optional setting must not roll back a verified encryption unlock.
        if result.is_ok() {
            backend.tune(scsi)?;
        }
        result
    }

    fn load_mediatek(
        &self,
        scsi: &mut dyn ScsiTransport,
        loader: &dyn mediatek::LiveLoader,
    ) -> BackendResult<Unlocked> {
        let result = {
            let mut critical =
                crate::scsi::CriticalGuard::enter(scsi).map_err(|_| UnlockError::Transport)?;
            let scsi = &mut *critical;
            (|| {
                loader.load(scsi)?;
                let id = self.probe(scsi)?.ok_or(UnlockError::NotApplicable)?;
                if id.capabilities.implementation() != crate::protocol::Implementation::Firmware {
                    return Err(UnlockError::NotApplicable);
                }
                self.activate_backend(
                    scsi,
                    &Preinstalled {
                        capabilities: id.capabilities,
                    },
                )
            })()
        };
        scsi.pause(std::time::Duration::ZERO)
            .map_err(|_| UnlockError::Transport)?;
        result
    }

    fn activate_backend(
        &self,
        scsi: &mut dyn ScsiTransport,
        backend: &dyn Backend,
    ) -> BackendResult<Unlocked> {
        self.activate(scsi, backend)?;
        backend.verify(scsi)?;
        let vid = backend.get_vid(scsi)?;
        Ok(Unlocked { vid, bus_key: None })
    }

    fn activate(&self, scsi: &mut dyn ScsiTransport, backend: &dyn Backend) -> BackendResult<()> {
        let capabilities = backend.capabilities();
        for (feature, state) in [
            (Feature::Region, REGION_FREE),
            (Feature::Speed, SPEED_MAX),
            (Feature::Unrestricted, STATE_ON),
        ] {
            if capabilities.supports_set(feature, state)
                && let Err(UnlockError::Transport) =
                    self.set_checked(scsi, feature, state, Some(backend))
            {
                return Err(UnlockError::Transport);
            }
        }
        if !capabilities.supports_set(Feature::Encryption, STATE_OFF) {
            return Err(UnlockError::NotApplicable);
        }
        self.set_checked(scsi, Feature::Encryption, STATE_OFF, Some(backend))
            .map_err(|e| match e {
                UnlockError::Transport => e,
                _ => UnlockError::VidUnavailable,
            })
    }
}

impl FreemkvUnlocker {
    // freemkv owns the Renesas section of `catalog`, plus MediaTek drives its
    // configured live loader recognises.
    pub(crate) fn claims_in(
        &self,
        catalog: Option<&crate::ld::Profiles>,
        id: &crate::DriveId,
    ) -> bool {
        catalog
            .and_then(|c| c.get(id))
            .is_some_and(|m| m.platform == crate::ld::Platform::Renesas)
            || self
                .mediatek_loader
                .as_ref()
                .is_some_and(|loader| loader.is_mediatek(id))
    }
}

impl Unlocker for FreemkvUnlocker {
    fn name(&self) -> &'static str {
        "freemkv"
    }

    fn claims(&self, id: &crate::DriveId) -> bool {
        self.claims_in(crate::ld::profiles(), id)
    }

    /// Recognise freemkv firmware by its IDENTITY knock; a stock Pioneer Renesas
    /// drive instead gets a hook in drive RAM that lasts until a power cycle. On
    /// freemkv firmware, lift riplock/region and open Unrestricted (best-effort).
    /// Then set Encryption=off (the actual unlock) and read the Volume ID with a
    /// bare `0xAD` (best-effort). `Some` when the Encryption=off set succeeded, so
    /// the drive is unlocked whether or not the VID read did; `None` if the drive is
    /// not one of these or could not be unlocked here.
    /// `Err(Transport)` means stop using this drive session: the bus is dead, or
    /// the drive may have been left changed and needs a power cycle. A configured
    /// MediaTek loader uses `ctx.drive_id` only when the initial protocol probe
    /// finds no identity.
    fn unlock(
        &self,
        scsi: &mut dyn ScsiTransport,
        ctx: &UnlockCtx,
    ) -> std::result::Result<Option<Unlocked>, UnlockError> {
        crate::fallthrough(self.full_unlock_with_drive(scsi, ctx.drive_id))
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "mediatek_tests.rs"]
mod mediatek_tests;
