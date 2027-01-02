//! The freemkv vendor-command wire format, for flashed firmware and the Pioneer runtime hook.
//! It mirrors `freemkv-firmware/crates/freemkv-fw/src/abi.rs`; the tests pin every value.
//!
//! ```text
//!   cdb[0]    = 0x3C  (READ BUFFER)          ← standard opcode; bridge-safe
//!   cdb[1]    = 0x0E  (KNOCK_MODE)           ← OEM's jump table rejects modes >= 0x0E
//!   cdb[2..4] = 0xC0 0xDE (KNOCK)            ← defence-in-depth signature
//!   cdb[4]    = Verb
//!   cdb[5]    = Feature id                   ← SET/GET only (else 0)
//!   cdb[6]    = State byte                   ← SET, RESET mode (else 0)
//!   cdb[7..9] = allocation length (16-bit big-endian)
//!   cdb[9]    = control (0)
//! ```
//!
//! DumpAll, Call and Poke carry a 32-bit big-endian address in `cdb[5..9]` instead.

/// Standard SCSI `READ BUFFER` opcode — the command freemkv hijacks (`cdb[0]`).
pub const READ_BUFFER_OPCODE: u8 = 0x3C;
/// The freemkv sub-command mode at `cdb[1]`; OEM rejects modes `>= 0x0E`.
pub const KNOCK_MODE: u8 = 0x0E;
/// The *safe* knock at `cdb[2..4]`, carried by every durable verb.
pub const KNOCK: [u8; 2] = [0xC0, 0xDE];
/// The *debug* knock at `cdb[2..4]`: the only one the firmware honours for
/// [`Verb::Call`] and [`Verb::Poke`].
pub const DEBUG_KNOCK: [u8; 2] = [0xDE, 0xB9];
/// Response-framing magic leading the [`Verb::Identity`] reply (`b"freemkv"`).
pub const RESP_MAGIC: &[u8] = b"freemkv";

/// Oldest firmware `(major, minor)` this mirror arms: 0.9 made wire id `0x06`
/// the consolidated `Encryption` lever. Released 0.8.x (`0x06` = `Ake`, separate
/// `0x07 Bus`) de-busses via `0x06` alone only as a hardware-dependent side
/// effect (not validated), and 0.7.x uses a sub-function grammar: both refused.
pub const MIN_FW_VERSION: (u32, u32) = (0, 9);

/// Length of a freemkv (READ BUFFER) CDB.
pub const CDB_LEN: usize = 10;
/// Offset of the verb byte.
pub const CDB_VERB: usize = 4;
/// Offset of the feature-id byte.
pub const CDB_FEATURE: usize = 5;
/// Offset of the state byte.
pub const CDB_STATE: usize = 6;

/// Bytes returned by one [`Verb::DumpAll`] read (fixed 64-byte window).
pub const MEMREAD_LEN: usize = 64;

/// Data-in allocation length of every SET/GET/RESET/SAVE.
///
/// **Hardware-confirmed (LG BU40N on freemkv firmware):** the drive's `READ
/// BUFFER` hijack ABORTS (Check Condition, sense key Aborted Command) any vendor
/// command whose data-in allocation length is under ~16 bytes (0/1/2 all abort;
/// 16 and 64 both succeed). A larger data-in is harmless: the arguments ride in the
/// CDB. Mirrors firmware ABI `MIN_ALLOC_LEN`.
pub const MIN_ALLOC_LEN: u16 = 64;

/// Feature state **passthrough**: firmware does not touch this subsystem (OEM behaviour).
pub const STATE_PASSTHROUGH: u8 = 0xFF;
/// Feature state: explicit **off / disabled**.
pub const STATE_OFF: u8 = 0x00;
/// Feature state: explicit **on / enabled**.
pub const STATE_ON: u8 = 0x01;

/// Lift the read-speed policy ceiling using the source firmware's native limits.
/// `0x00` is not uncapped: modern ramps use it as a zero ceiling, while classic
/// selectors retain OEM behavior. This does not override physical/media maxima.
pub const SPEED_MAX: u8 = STATE_ON;

/// Legacy experimental BD-region A byte. The current MediaTek RPC emitter
/// treats this as OEM; it does not implement Blu-ray region forcing.
pub const REGION_BD_A: u8 = 0x0A;

/// Base for the experimental DVD RPC response override: region N uses
/// `0x10 + N` (`0x11..=0x18`). `0x01` is reserved for region-free.
/// This reports an inverted DVD mask; physical enforcement is not qualified.
pub const REGION_DVD_BASE: u8 = 0x10;

/// Report a region-free DVD RPC-1 response, matching the firmware's
/// Region On path and boot setting. This is not a Blu-ray region override.
pub const REGION_FREE: u8 = STATE_ON;

/// [`Verb::Reset`] mode: reload the saved flash config block into the RAM feature-state
/// table, discarding un-saved changes. Marker-gated in firmware ≥0.8.3: a never-saved
/// drive loads the baked create-time defaults instead.
pub const RESET_TO_FLASH: u8 = 0x00;

/// [`Verb::Reset`] mode: restore the baked per-create **defaults** (e.g. UHD/BD on) into
/// the RAM feature-state table, as a never-saved drive boots to. Firmware ≥0.8.3.
pub const RESET_TO_DEFAULTS: u8 = 0x01;

/// [`Verb::Reset`] mode: TRUE OEM. Forces every feature to [`STATE_PASSTHROUGH`] in RAM
/// **and** (firmware ≥0.8.3) writes the NV config block all-`0xFF`, marker included, so
/// no trace is left. The NEXT boot then loads the baked defaults, like a fresh drive.
pub const RESET_TO_OEM: u8 = 0xFF;

/// The verb selector in `cdb[4]`. These numeric values ARE the wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Verb {
    /// Status/ping — returns `freemkv <version>` (no NUL), then the raw
    /// feature-flag bytes `flag[0x01..=0x06]`, zero-padded to the window.
    Identity = 0x01,
    /// Set one feature to a state, in RAM only.
    Set = 0x02,
    /// Read one feature's current state back at data offset 0.
    Get = 0x03,
    /// Restore the RAM feature-state table; the mode (`RESET_TO_*`) rides in the state slot.
    Reset = 0x04,
    /// Diagnostic RAM peek: [`MEMREAD_LEN`] bytes at an address.
    DumpAll = 0x09,
    /// Persist the whole RAM feature-state table to the flash config block: the ONLY verb
    /// that writes it, so changes survive a power cycle only once saved.
    Save = 0x0B,
    /// **Debug-knock only.** `blx target` with `cdb[9]` in r0; r1..r3 are undefined.
    Call = 0x0C,
    /// **Debug-knock only.** Store the byte `cdb[9]` at any address (RAM or MMIO).
    Poke = 0x0D,
}

/// The feature selector in `cdb[5]` for [`Verb::Set`] / [`Verb::Get`]. These
/// numeric values ARE the wire protocol. [`STATE_PASSTHROUGH`] is OEM behaviour for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Feature {
    /// Read-speed policy; see [`SPEED_MAX`]. Modern ramps treat other bytes as explicit
    /// ceilings; classic selectors retain OEM behavior for every byte except `0x01`.
    Speed = 0x01,
    /// DVD RPC response control: [`REGION_FREE`] reports RPC-1, `0x00` reports RPC-2 with
    /// every region masked, [`REGION_DVD_BASE`] + N overrides the reported mask.
    /// A reported mask alone does not establish playback/enforcement behavior.
    Region = 0x02,
    /// Unrestricted (BD/UHD) capability widen gate. [`STATE_OFF`] is currently a no-op on
    /// byte-extraction classifiers like BU40N. fw 0.9.2 folds BD into this gate by name
    /// only: its BD-refuse detour still reads wire id `0x04` (`Bd`, deprecated), which this
    /// mirror does not expose, so on 0.9.2 this lever governs UHD acceptance.
    Unrestricted = 0x03,
    /// Host Revocation List handling on the cert path. [`STATE_OFF`] ignores the native
    /// HRL lookup's rejection result without changing the list. The lookup still
    /// executes; other certificate checks remain separate.
    Hrl = 0x05,
    /// The one master encryption/cert bypass. [`STATE_OFF`] = every drive-side
    /// encryption/cert requirement gone (cert-AKE relaxed, bus-wrap off). [`STATE_ON`] =
    /// require the real handshake. Wire id `0x07` is retired (was `Bus`, empirically proved
    /// inert as a separate datapath lever on BU40N/MT1959).
    Encryption = 0x06,
}

/// Every exposed feature, in wire-id order. The IDENTITY flag table also carries the
/// unexposed `0x04` slot.
pub const ALL_FEATURES: [Feature; 5] = [
    Feature::Speed,
    Feature::Region,
    Feature::Unrestricted,
    Feature::Hrl,
    Feature::Encryption,
];

/// A CDB under the safe knock; `feature` and `state` are 0 when the verb ignores them.
fn build_cdb(verb: Verb, feature: u8, state: u8, alloc_len: u16) -> [u8; CDB_LEN] {
    let [k0, k1] = KNOCK;
    let [hi, lo] = alloc_len.to_be_bytes();
    [
        READ_BUFFER_OPCODE,
        KNOCK_MODE,
        k0,
        k1,
        verb as u8,
        feature,
        state,
        hi,
        lo,
        0,
    ]
}

/// A CDB with a 32-bit address in `cdb[5..9]` and an argument byte in `cdb[9]`.
fn build_address_cdb(knock: [u8; 2], verb: Verb, address: u32, argument: u8) -> [u8; CDB_LEN] {
    let [k0, k1] = knock;
    let [a, b, c, d] = address.to_be_bytes();
    [
        READ_BUFFER_OPCODE,
        KNOCK_MODE,
        k0,
        k1,
        verb as u8,
        a,
        b,
        c,
        d,
        argument,
    ]
}

/// Build a `SET feature = state` CDB. The returned payload is ignored.
pub fn build_set_cdb(feature: Feature, state: u8) -> [u8; CDB_LEN] {
    build_cdb(Verb::Set, feature as u8, state, MIN_ALLOC_LEN)
}

/// Build a `GET feature` CDB.
pub fn build_get_cdb(feature: Feature) -> [u8; CDB_LEN] {
    build_cdb(Verb::Get, feature as u8, 0, MIN_ALLOC_LEN)
}

/// Build a `RESET` CDB; `mode` is one of the `RESET_TO_*` bytes.
pub fn build_reset_cdb(mode: u8) -> [u8; CDB_LEN] {
    build_cdb(Verb::Reset, 0, mode, MIN_ALLOC_LEN)
}

/// Build a `SAVE` CDB.
pub fn build_save_cdb() -> [u8; CDB_LEN] {
    build_cdb(Verb::Save, 0, 0, MIN_ALLOC_LEN)
}

/// Build an `IDENTITY` CDB. `alloc_len` sizes the magic+version+state reply.
pub fn build_identity_cdb(alloc_len: u16) -> [u8; CDB_LEN] {
    build_cdb(Verb::Identity, 0, 0, alloc_len)
}

/// Build a [`Verb::DumpAll`] CDB: read [`MEMREAD_LEN`] bytes at `addr`.
pub fn build_memread_cdb(addr: u32) -> [u8; CDB_LEN] {
    build_address_cdb(KNOCK, Verb::DumpAll, addr, 0)
}

/// Build a [`Verb::Call`] CDB: `blx target(r0)`. The handler ORs the thumb bit into the
/// address at runtime.
pub fn build_call_cdb(target: u32, r0: u8) -> [u8; CDB_LEN] {
    build_address_cdb(DEBUG_KNOCK, Verb::Call, target, r0)
}

/// Build a [`Verb::Poke`] CDB: store `val` at `target`. NO bounds check on the address —
/// this is a diagnostic primitive for on-drive state discovery, not a durable verb.
pub fn build_poke_cdb(target: u32, val: u8) -> [u8; CDB_LEN] {
    build_address_cdb(DEBUG_KNOCK, Verb::Poke, target, val)
}

/// Whether a device data response leads with [`RESP_MAGIC`].
pub fn verify_response(bytes: &[u8]) -> bool {
    bytes.starts_with(RESP_MAGIC)
}

/// A parsed [`Verb::Identity`] reply. Only present when the reply led with
/// [`RESP_MAGIC`]. The reply is `freemkv <version>` with no terminator, then the
/// raw feature-flag bytes; only the version is parsed — read the live states with GET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareIdentity {
    /// The version token after `freemkv ` (printable non-space ASCII), e.g.
    /// `"0.9.2"`; empty if no `freemkv ` token follows the magic. A Speed cap in the
    /// printable range can append one character after the patch number.
    pub version: String,
}

impl FirmwareIdentity {
    /// Parse an IDENTITY data-in payload. `None` unless it leads with
    /// [`RESP_MAGIC`] (i.e. not freemkv firmware).
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if !verify_response(bytes) {
            return None;
        }
        let version = match bytes[RESP_MAGIC.len()..].split_first() {
            Some((b' ', rest)) => rest
                .iter()
                .take_while(|b| b.is_ascii_graphic())
                .map(|&b| char::from(b))
                .collect(),
            _ => String::new(),
        };
        Some(FirmwareIdentity { version })
    }

    /// Whether this firmware speaks the grammar this mirror sends (version at
    /// or above [`MIN_FW_VERSION`]). `false` for an unparseable version.
    pub fn is_supported(&self) -> bool {
        self.major_minor().is_some_and(|v| v >= MIN_FW_VERSION)
    }

    fn major_minor(&self) -> Option<(u32, u32)> {
        let mut parts = self.version.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?;
        let digits = minor
            .find(|c: char| !c.is_ascii_digit())
            .map_or(minor, |end| &minor[..end]);
        Some((major, digits.parse().ok()?))
    }
}

/// Where the freemkv command implementation lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Implementation {
    /// Existing flashed firmware, without the optional capability extension.
    Firmware,
    /// Pioneer runtime implementation.
    PioneerRuntime,
}

/// Supported requests, independent of their current on/off state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    implementation: Implementation,
}
impl Capabilities {
    /// The Pioneer runtime's requests: what [`pioneer_identity`] parses to.
    pub(crate) const PIONEER_RUNTIME: Self = Self {
        implementation: Implementation::PioneerRuntime,
    };
    /// Implementation selected by the validated identity descriptor.
    pub fn implementation(self) -> Implementation {
        self.implementation
    }
    /// Whether this implementation can perform a particular SET request.
    pub fn supports_set(self, feature: Feature, state: u8) -> bool {
        match self.implementation {
            Implementation::Firmware => true,
            Implementation::PioneerRuntime => {
                feature != Feature::Speed
                    && (feature != Feature::Encryption
                        || matches!(state, STATE_OFF | STATE_ON | STATE_PASSTHROUGH))
            }
        }
    }
}

/// Identity plus the implementation's supported requests. Legacy identity parsing
/// remains available through `FirmwareIdentity`; this descriptor must be used
/// before choosing a hardware backend or issuing a recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolIdentity {
    pub identity: FirmwareIdentity,
    pub capabilities: Capabilities,
}

// Extension: magic, version, implementation, SET and GET bitmaps. Version five
// rejects Speed SETs: the host selects and verifies the native volatile policy.
// Unknown nonzero extensions fail closed, independently of legacy state bytes.
const EXTENSION_OFFSET: usize = 32;
const PIONEER_EXTENSION: &[u8; 8] = b"FMCP\x05\x01\x6c\x00";
impl ProtocolIdentity {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != MEMREAD_LEN {
            return None;
        }
        let identity = FirmwareIdentity::parse(bytes)?;
        if !identity.is_supported() {
            return None;
        }
        let tail = bytes.get(EXTENSION_OFFSET..).unwrap_or_default();
        let implementation = if tail.iter().all(|b| *b == 0) {
            Implementation::Firmware
        } else if tail.starts_with(PIONEER_EXTENSION)
            && tail[PIONEER_EXTENSION.len()..].iter().all(|b| *b == 0)
        {
            Implementation::PioneerRuntime
        } else {
            return None;
        };
        Some(Self {
            identity,
            capabilities: Capabilities { implementation },
        })
    }
}

/// Initial runtime identity. Legacy feature state bytes remain passthrough;
/// optional SETs acknowledge without changing their passthrough state.
pub(crate) fn pioneer_identity() -> [u8; MEMREAD_LEN] {
    let mut bytes = [0; MEMREAD_LEN];
    let banner = b"freemkv 0.9.2";
    bytes[..banner.len()].copy_from_slice(banner);
    bytes[banner.len()..banner.len() + 6].fill(STATE_PASSTHROUGH);
    bytes[EXTENSION_OFFSET..EXTENSION_OFFSET + PIONEER_EXTENSION.len()]
        .copy_from_slice(PIONEER_EXTENSION);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_support_is_distinct_from_state() {
        let id = ProtocolIdentity::parse(&pioneer_identity()).unwrap();
        assert_eq!(id.capabilities, Capabilities::PIONEER_RUNTIME);
        assert_eq!(
            id.capabilities.implementation(),
            Implementation::PioneerRuntime
        );
        for f in ALL_FEATURES {
            for s in [STATE_OFF, STATE_ON, STATE_PASSTHROUGH, 2, 254] {
                assert_eq!(
                    id.capabilities.supports_set(f, s),
                    f != Feature::Speed
                        && (f != Feature::Encryption
                            || matches!(s, STATE_OFF | STATE_ON | STATE_PASSTHROUGH))
                );
            }
        }
    }
    #[test]
    fn pioneer_set_bitmap_advertises_exactly_the_supported_features() {
        let bitmap = PIONEER_EXTENSION[6];
        let caps = Capabilities::PIONEER_RUNTIME;
        let mut expected = 0u8;
        for f in ALL_FEATURES {
            if caps.supports_set(f, STATE_OFF) {
                expected |= 1 << f as u8;
            }
        }
        assert_eq!(bitmap, expected);
        assert_eq!(bitmap & 1 << Feature::Speed as u8, 0);
        assert_eq!(&PIONEER_EXTENSION[..6], b"FMCP\x05\x01");
        assert_eq!(PIONEER_EXTENSION[7], 0, "no GET extensions");
    }
    #[test]
    fn version_four_runtime_that_acknowledged_speed_fails_closed() {
        let mut v4 = pioneer_identity();
        v4[EXTENSION_OFFSET..EXTENSION_OFFSET + 8].copy_from_slice(b"FMCP\x04\x01\x6e\x00");
        assert!(ProtocolIdentity::parse(&v4).is_none());
    }
    #[test]
    fn unknown_and_truncated_extensions_never_become_legacy() {
        let bytes = pioneer_identity();
        for n in 0..64 {
            assert!(ProtocolIdentity::parse(&bytes[..n]).is_none());
        }
        for offset in 32..40 {
            let mut bad = bytes;
            bad[offset] ^= 0x80;
            assert!(ProtocolIdentity::parse(&bad).is_none());
        }
        let mut old_runtime = bytes;
        old_runtime[36] = 1;
        assert!(ProtocolIdentity::parse(&old_runtime).is_none());
        let mut legacy = bytes;
        legacy[32..].fill(0);
        assert_eq!(
            ProtocolIdentity::parse(&legacy)
                .unwrap()
                .capabilities
                .implementation(),
            Implementation::Firmware
        );
    }
}
