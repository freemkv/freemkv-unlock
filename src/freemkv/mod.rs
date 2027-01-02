//! Common unlock sequence for freemkv's flashed and runtime protocol implementations.
//! The implementation selects optional settings; encryption activation is required.
//! Hardware backends provide installation, verification and VID retrieval.

pub mod renesas;

use crate::protocol::{
    Feature, Implementation, MEMREAD_LEN, MIN_ALLOC_LEN, REGION_FREE, SPEED_MAX, STATE_OFF,
    STATE_ON, build_identity_cdb, build_set_cdb, verify_response,
};
use crate::scsi::{DataDirection, ScsiResult, ScsiTransport, is_dead_bus};
use crate::{DriveId, UnlockCtx, UnlockError, Unlocked, Unlocker};

type BackendResult<T> = std::result::Result<T, UnlockError>;

trait Backend {
    fn command_timeout_ms(&self, _feature: Feature) -> u32 {
        5_000
    }
    fn prepare(&mut self, _scsi: &mut dyn ScsiTransport, _installed: bool) -> BackendResult<()> {
        Ok(())
    }
    fn validate_set_reply(&self, _reply: &ScsiResult, _data: &[u8]) -> BackendResult<()> {
        Ok(())
    }
    fn install(&mut self, _scsi: &mut dyn ScsiTransport, _installed: bool) -> BackendResult<()> {
        Ok(())
    }
    fn implementation(&self) -> Implementation;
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

/// Flashed firmware: nothing to install.
struct Flashed;
impl Backend for Flashed {
    fn implementation(&self) -> Implementation {
        Implementation::Firmware
    }
}

/// Unlocks freemkv firmware drives, and stock Pioneer Renesas drives through a
/// hook in drive RAM that lasts until a power cycle.
#[derive(Default)]
pub struct FreemkvUnlocker;

/// The implementation that answers the IDENTITY knock. `NotApplicable` if it is freemkv but
/// not one this crate can drive.
fn probe(scsi: &mut dyn ScsiTransport) -> BackendResult<Option<Implementation>> {
    let mut buf = [0; MEMREAD_LEN];
    let cdb = build_identity_cdb(MEMREAD_LEN as u16);
    let reply = match scsi.execute(&cdb, DataDirection::FromDevice, &mut buf, 5_000) {
        Ok(r) if r.status == 0 => buf.get(..r.bytes_transferred).unwrap_or_default(),
        Err(e) if is_dead_bus(&e) => return Err(UnlockError::Transport),
        _ => return Ok(None),
    };
    match Implementation::parse(reply) {
        None if verify_response(reply) => Err(UnlockError::NotApplicable),
        implementation => Ok(implementation),
    }
}

/// Issue `Set(feature, state)`. `NotApplicable` if the drive refuses it.
fn set(
    scsi: &mut dyn ScsiTransport,
    backend: &dyn Backend,
    feature: Feature,
    state: u8,
) -> BackendResult<()> {
    // SET needs the data-in phase its CDB advertises — a no-data SET is aborted
    // (CHECK CONDITION, HW-confirmed on BU40N fw 0.8.1).
    let mut buf = [0u8; MIN_ALLOC_LEN as usize];
    let status = match scsi.execute(
        &build_set_cdb(feature, state),
        DataDirection::FromDevice,
        &mut buf,
        backend.command_timeout_ms(feature),
    ) {
        Ok(r) if r.status == 0 => return backend.validate_set_reply(&r, &buf),
        Ok(r) => r.status,
        Err(e) if is_dead_bus(&e) => {
            tracing::warn!(
                target: "freemkv::disc",
                phase = "freemkv_set_transport_fault",
                feature = ?feature,
                "transport fault on a freemkv SET; aborting"
            );
            return Err(UnlockError::Transport);
        }
        Err(e) => e.status,
    };
    tracing::debug!(
        target: "freemkv::disc",
        phase = "freemkv_set_rejected",
        feature = ?feature,
        state,
        status,
        "freemkv SET rejected by the drive"
    );
    Err(UnlockError::NotApplicable)
}

fn full_unlock(scsi: &mut dyn ScsiTransport, drive_id: &DriveId) -> BackendResult<Unlocked> {
    let identity = probe(scsi)?;
    let mut backend: Box<dyn Backend> = match identity {
        Some(Implementation::Firmware) => Box::new(Flashed),
        Some(Implementation::PioneerRuntime) => Box::new(renesas::Backend::new()),
        // A drive the LD unlocker claims by identity is not Renesas: it never gets
        // the Renesas probe, so a faulted bus there cannot stop LD from running (#75).
        None if crate::ld::LdUnlocker.claims(drive_id) => {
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
    let installed = identity.is_some();
    backend.prepare(scsi, installed)?;
    unlock_backend(scsi, &mut *backend, installed)
}

fn unlock_backend(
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
            if !installed && probe(scsi)? != Some(backend.implementation()) {
                return Err(UnlockError::NotApplicable);
            }
            activate(scsi, &*backend)?;
            backend.verify(scsi)?;
            let vid = backend.get_vid(scsi)?;
            Ok(Unlocked { vid, bus_key: None })
        })();
        backend.finish(scsi, result.is_ok())?;
        result
    };
    // Deliver a cancellation that the critical span deferred.
    scsi.pause(std::time::Duration::ZERO)
        .map_err(|_| UnlockError::Transport)?;
    // Tune after OEM media reacquisition and outside the installation critical span.
    // A refused optional setting must not roll back a verified encryption unlock.
    if result.is_ok() {
        backend.tune(scsi)?;
    }
    result
}

/// The optional settings, whose refusal is ignored, then the one that unlocks.
fn activate(scsi: &mut dyn ScsiTransport, backend: &dyn Backend) -> BackendResult<()> {
    for (feature, state) in [
        (Feature::Region, REGION_FREE),
        (Feature::Speed, SPEED_MAX),
        (Feature::Unrestricted, STATE_ON),
    ] {
        if backend.implementation().supports_set(feature, state)
            && let Err(UnlockError::Transport) = set(scsi, backend, feature, state)
        {
            return Err(UnlockError::Transport);
        }
    }
    set(scsi, backend, Feature::Encryption, STATE_OFF).map_err(|e| match e {
        UnlockError::Transport => e,
        _ => UnlockError::VidUnavailable,
    })
}

impl FreemkvUnlocker {
    pub fn new() -> Self {
        FreemkvUnlocker
    }

    // freemkv owns the Renesas section of `catalog`.
    pub(crate) fn claims_in(catalog: &crate::ld::Profiles, id: &DriveId) -> bool {
        catalog
            .get(id)
            .is_some_and(|m| m.platform == crate::ld::Platform::Renesas)
    }
}

impl Unlocker for FreemkvUnlocker {
    fn name(&self) -> &'static str {
        "freemkv"
    }

    fn claims(&self, id: &DriveId) -> bool {
        crate::ld::profiles().is_some_and(|c| Self::claims_in(c, id))
    }

    /// Recognise freemkv firmware by its IDENTITY knock, or give a stock Pioneer Renesas
    /// drive a hook in drive RAM that lasts until a power cycle. Set Encryption=off (the
    /// actual unlock), then read the Volume ID; the VID and, on freemkv firmware, lifting
    /// riplock/region and opening Unrestricted are best-effort. `Some` when
    /// Encryption=off succeeded; `None` if the drive is not one of these or could not
    /// be unlocked here; `Err(Transport)` as on [`Unlocker::unlock`].
    fn unlock(
        &self,
        scsi: &mut dyn ScsiTransport,
        ctx: &UnlockCtx,
    ) -> std::result::Result<Option<Unlocked>, UnlockError> {
        crate::fallthrough(full_unlock(scsi, ctx.drive_id))
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
