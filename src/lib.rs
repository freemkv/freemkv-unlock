//! freemkv-unlock — the unlock layer for the freemkv toolchain.
//!
//! An **unlocker removes a drive-level bus-encryption barrier** so the drive
//! serves readable (de-bus'd / de-scrambled) sectors. Content-key decryption
//! is a separate layer — the consumer's (libfreemkv's) job.
//!
//! This crate defines the [`Unlocker`] contract + the SCSI transport
//! contract, and holds the self-contained unlocker modules (firmware / AACS
//! cert / CSS). The consumer (libfreemkv) assembles its own dispatch list from
//! the exported unlocker types and drives them all through the same trait.

pub mod scsi;

// `firmware` is the ergonomic, typed mirror of the freemkv vendor-command ABI
// (`freemkv-fw/src/abi.rs`) + the `FirmwareControl` driver. Public so host
// tooling (freemkv-drivetest) can arm/inspect a freemkv drive directly.
pub mod firmware;
pub mod protocol;

mod aacs;
mod css;
// Shared best-effort AACS Volume ID read, used by every route that opens the
// drive to raw reads (freemkv / MT1959 / Renesas). See `vid`.
mod vid;
// The bare best-effort AACS Volume ID read (`0xAD` fmt `0x80`) — public so a
// harness armed `Encryption=off` can read the VID with NO cert AKE and prove no
// SEND KEY crossed the bus.
pub use vid::read_aacs_vid;
// `ld` is public only for its drive-profile catalog + (under `emulation`) the handshake wire
// format bdemu needs; the unlocker impl stays `pub(crate)`.
pub mod ld;
// `renesas` is public for its `is_renesas` drive-probe (dead bus vs. "not a Renesas drive");
// its backend is owned by the common freemkv unlocker.
pub use freemkv::renesas;
// Common protocol orchestration and hardware backends.
mod freemkv;

use scsi::ScsiTransport;

// The unlockers, exposed as concrete types so the consumer assembles its
// own dispatch list and injects each one's deps at construction (certs → AACS)
// — no central factory to thread another unlocker's config through.
pub use aacs::AacsUnlocker;
// The certificate route asked source by source: what it takes, and why it failed.
pub use aacs::{CertRouteFailure, HostCertSupply, SupplyStopped};
// Synthetic certificates for the tests of this crate and of its consumer.
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
pub use aacs::test_util;
// Keypair-validity check for a stored AACS 1.0 host cert (`priv·G ==
// cert_pub_key`), for the key service's host-cert health gate.
pub use aacs::aacs1_keypair_matches;
// Every check the login makes on a v1 host certificate, for a test of a live key service.
pub use aacs::aacs1_host_cert_fault;
pub use css::DvdUnlocker;
// The ergonomic firmware-control surface (typed grammar + recipes).
pub use firmware::{
    ArmRecipe, BdRegion, Feature, FeatureStates, FirmwareControl, FirmwareError, FirmwareIdentity,
    Verb,
};
pub use freemkv::FreemkvUnlocker;
pub use ld::LdUnlocker;

/// Drive identity an unlocker matches against — four raw INQUIRY-derived fields,
/// filled by the consumer (this crate parses no INQUIRY itself).
#[derive(Debug, Clone, Default)]
pub struct DriveId {
    pub vendor_id: String,
    pub product_id: String,
    pub product_revision: String,
    pub vendor_specific: String,
    pub firmware_date: String,
}

/// Bus-encryption class of the mounted disc, probed by the consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscKind {
    Unknown,
    Unencrypted,
    Aacs,
    Css,
}

/// A host certificate for the AACS cert handshake (raw; the consumer collects
/// these from its key sources and passes them in).
// `ZeroizeOnDrop` wipes the two host PRIVATE keys on drop so they don't linger in
// freed memory. The certificates are public material (sent to the drive in the
// clear), so they are `#[zeroize(skip)]` — nothing secret, cert bytes untouched.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct HostCert {
    /// AACS 1.0 host private key (20 bytes).
    pub private_key: [u8; 20],
    /// AACS 1.0 host certificate (92 bytes).
    #[zeroize(skip)]
    pub certificate: Vec<u8>,
    /// AACS 2.0 host private key (P-256, 32 bytes). `None` for AACS 1.0 only.
    pub private_key_v2: Option<[u8; 32]>,
    /// AACS 2.0 host certificate (type 0x11). `None` for AACS 1.0 only.
    #[zeroize(skip)]
    pub certificate_v2: Option<Vec<u8>>,
}

// Manual Debug: neither the private keys nor the certificates may reach a log, as the
// service that gives them out forbids it. Lengths and presence (Some/None) stay observable.
impl std::fmt::Debug for HostCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostCert")
            .field("private_key", &"[redacted]")
            .field("certificate_len", &self.certificate.len())
            .field("private_key_v2", &self.private_key_v2.map(|_| "[redacted]"))
            .field(
                "certificate_v2_len",
                &self.certificate_v2.as_ref().map(|c| c.len()),
            )
            .finish()
    }
}

/// Per-attempt context the consumer hands to EVERY unlocker, uniformly: the drive identity and
/// the mounted disc's kind. These are the shared facts the dispatch loop knows; anything an
/// individual unlocker needs beyond them (the AACS cert route's host certs) is injected into
/// THAT unlocker at construction, so the loop and the other unlockers never see it.
pub struct UnlockCtx<'a> {
    pub drive_id: &'a DriveId,
    pub kind: DiscKind,
}

impl<'a> UnlockCtx<'a> {
    pub fn new(drive_id: &'a DriveId, kind: DiscKind) -> Self {
        Self { drive_id, kind }
    }
}

/// What a successful unlock captured: the Volume ID (best-effort — may be `None`
/// even on success) and, for the cert route, the bus key the read path applies
/// to de-bus content. Returned inside the `Some` of [`Unlocker::unlock`]; there
/// is no `drive_unlocked` flag — "unlocked" is simply `unlock()` returning
/// `Some`, uniformly for every route. Both fields are wiped on drop.
#[derive(Clone, Default, zeroize::ZeroizeOnDrop)]
pub struct Unlocked {
    pub vid: Option<[u8; 16]>,
    pub bus_key: Option<[u8; 16]>,
}

// Hand-written, REDACTING Debug: `bus_key`/`vid` are key material that must never reach a log
// in plaintext; presence (Some/None) stays observable.
impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("vid", &self.vid.map(|_| "[redacted]"))
            .field("bus_key", &self.bus_key.map(|_| "[redacted]"))
            .finish()
    }
}

/// Why an unlock produced no usable result. Only `Transport` is a hard error
/// (the consumer stops using the drive session); the rest mean "fall through to
/// the next unlocker".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockError {
    /// This unlocker does not apply (wrong disc kind / no profile / no certs).
    NotApplicable,
    /// The AACS cert route had no usable host certificate.
    NoUsableHostCert,
    /// The drive rejected the auth handshake.
    HandshakeRejected,
    /// Auth succeeded but no Volume ID could be read.
    VidUnavailable,
    /// Stop using this drive session: the bus is dead, or the drive may have been
    /// left changed and needs a power cycle. The consumer aborts.
    Transport,
}

/// An unlocker removes a drive-level bus-encryption barrier. Implementors are
/// the self-contained modules in this crate; the consumer drives them all
/// through this trait. (Each module owns its own conversion from its internal
/// error to [`UnlockError`].)
///
/// NOTE: drive tuning (e.g. SET CD SPEED to lift riplock) is deliberately NOT
/// here — that is the consumer's concern, not bus removal.
pub trait Unlocker: Send + Sync {
    /// Short, stable identifier for this unlocker (e.g. "freemkv", "LD",
    /// "AACS", "DVD"). The ONE place a name lives — apps render the
    /// unlocker report from `name()`, never hardcoding names, so adding/removing
    /// an unlocker updates every report with no app change.
    fn name(&self) -> &'static str;

    /// Whether this unlocker owns `id` by identity alone: a pure lookup that
    /// touches no drive. A chain reports its first claiming unlocker as the
    /// drive's unlocker. Disc-keyed unlockers (AACS / CSS) claim no drive.
    fn claims(&self, _id: &DriveId) -> bool {
        false
    }

    /// Attempt to unlock the drive, whatever the mechanism. `Ok(Some(unlocked))`: this
    /// one unlocked it (read `vid`/`bus_key`, stop); the VID is best-effort.
    /// `Ok(None)`: not this unlocker's drive, no VID, a rejected handshake, a missing
    /// cert or the wrong disc kind (try the next). `Err(Transport)`: stop using this
    /// drive session, because the bus is dead, or the drive may have been left changed
    /// and needs a power cycle. Nothing else is `Err`. `&self`: stateless, returns what it
    /// learned.
    fn unlock(
        &self,
        scsi: &mut dyn ScsiTransport,
        ctx: &UnlockCtx,
    ) -> std::result::Result<Option<Unlocked>, UnlockError>;
}

/// The shared "only `Transport` is fatal" rule every unlocker uses to turn its
/// mechanism's `Result<Unlocked>` into the trait's outcome: success → `Some`,
/// `Transport` → `Err(Transport)`, any other failure → `None` (fall through to the
/// next unlocker). Written once here so the unlockers stay identical in
/// error handling and differ only in their CDBs and checks.
pub(crate) fn fallthrough(
    r: std::result::Result<Unlocked, UnlockError>,
) -> std::result::Result<Option<Unlocked>, UnlockError> {
    match r {
        Ok(u) => Ok(Some(u)),
        Err(UnlockError::Transport) => Err(UnlockError::Transport),
        Err(_) => Ok(None),
    }
}

/// Name of the first firmware unlocker (freemkv, then LD) that
/// [claims](Unlocker::claims) this drive by identity, or `None`. A pure lookup
/// — does NOT touch the drive or unlock anything. The disc-kind-keyed
/// unlockers (AACS / CSS) claim no drive, so they never match here.
pub fn unlocker_name(drive_id: &DriveId) -> Option<&'static str> {
    let chain: [&dyn Unlocker; 2] = [&FreemkvUnlocker::new(), &LdUnlocker::new()];
    chain
        .into_iter()
        .find(|u| u.claims(drive_id))
        .map(|u| u.name())
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
