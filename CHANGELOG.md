# Changelog

## [1.9.0] — UNRELEASED

### Changed

- A host certificate is no longer printed in debug output, only its length.
- New `AacsUnlocker::unlock_from`: the AACS login takes host certificates from one key source at a time and asks the next only when the drive was not opened. Each source gives one certificate, checked before it is sent (length, type, AACS LA signature, private key) and passed over when it is on the disc's revocation list. A failure says what went wrong (`CertRouteFailure`): no certificate, none valid, refused by the drive, a bad drive certificate, no login, no Volume ID.
- The log shows the drive's own answer (sense) when it refuses a step of the AACS login.

### Removed

- **LibreDrive is no longer used.** freemkv does not load MakeMKV's microcode into drives any more, and the microcode is no longer in this repository's files. Affected are LG (HL-DT-ST), ASUS and hp Blu-ray drives with a MediaTek chip that run the maker's own firmware: 206 firmware versions from 2012 to 2021 were known.
  - DVDs still work on these drives.
  - Blu-rays still work. A disc whose key needs the Volume ID now needs a host certificate from a key source.
  - A UHD with bus encryption is refused, unless the drive gives its bus key to a host certificate.
  - Drives with freemkv firmware and Pioneer drives with a Renesas chip are unlocked as before.
- `LdUnlocker`, the module `ld`, `unlocker_name` and the feature `emulation`.

### Fixed

- **AACS login: the bus key is read in a login of its own.** A drive ends the login once it has returned the Volume ID (MMC-6), so it refused the bus key we then asked for, and a disc that needs bus encryption could not be read this way.

## [1.8.15] — 2026-12-30

### Fixed

- **MediaTek (LG, ASUS) drives: a drive that refuses the Volume ID stays unlocked.** An unlock the drive had confirmed was dropped, and the scan went on as with a locked drive (E7024). The log now says why the Volume ID could not be read.

## [1.8.14] — 2026-12-28

### Changed

- Carry the 1.8.14 unified release version; no code changes.

## [1.8.13] — 2026-12-25

### Fixed

- Pioneer Renesas low-RAM callback pointer writes (`vid_pointer_write`, `rb_pointer_write`, and `cleanup()` pointer/policy restores) now use dynamically discovered, invariance-verified 512-byte read-modify-write windows over `0x3B 02 B0` (excluding active CDB/sense structs and mutable runtime sites, with automatic 4-byte fallback), so USB-SATA bridges that stall on non-512-byte `WRITE BUFFER` Data-Out transfers complete cleanly.
- Pioneer Renesas recovery still restores the VID callback, the security policy and the borrowed RAM contents when a read fails once. Before, one failed read could leave them changed, and the drive could not be unlocked again until a power cycle.
- Pioneer Renesas placement also avoids RAM that the firmware reaches only through bit instructions. A drive still unlocked by an older version may need one power cycle after the upgrade.

## [1.8.12] — 2026-12-18

### Fixed

- Hardened Pioneer Renesas runtime unlock staging and recovery: assembled payloads are now padded to a 512-byte multiple for USB-SATA bridge compatibility, `prepare()` reuses the loaded Normal image instead of reading it twice, placement excludes controller-RAM addresses referenced by decoded 32-bit H8S instructions and probes liveness between stability reads, `cleanup()` skips redundant writes when slots are already stock, and per-step debug telemetry logs each staging/cleanup phase.
- The locked serde_json is 1.0.157, for RUSTSEC-2026-0649, -0650 and -0659.

## [1.8.11] — 2026-11-21

### Changed

- Aligned the component version with the freemkv 1.8.11 release. No behavioral changes.

## [1.8.10] — 2026-11-17

### Changed

- Aligned the component version with the freemkv 1.8.10 release. No behavioral changes.

## [1.8.9] — 2026-11-11

### Fixed

- Pioneer runtime unlock now probes native speed-policy support and selects volatile automatic quiet control off (native Standard mode) after encryption activation, verifying the setting by readback. Unlike Performance mode, this disables the adaptive quiet controller. It does not save to EEPROM or bypass media/servo limits. Unsupported, refused, and unverified settings are logged without discarding a working encryption unlock; transport faults still abort.
- Pioneer custom Speed SET no longer acknowledges an unchanged policy. Runtime identity advances to capability version 5; power-cycle drives with an older resident hook before using this version.
- Speed and Region SETs now send the values the drive firmware implements: `SPEED_MAX` is `0x01` (was `0x00`, a zero ceiling on modern ramps), `REGION_FREE` is `0x01` (was `0x0F`), and `force_region_dvd(n)` sends `0x10 + n` (was `n`). The Blu-ray region bytes are documented as legacy: firmware keeps OEM behaviour for them.

## [1.8.8] — 2026-11-01

### Changed

- Carry the 1.8.8 unified release version; no code changes.

## [1.8.7] — 2026-10-31

### Changed

- Carry the 1.8.7 unified release version; no code changes.

## [1.8.6] — 2026-10-29

### Fixed

- MediaTek (LD) drives (#75): a re-confirm read answered with UNIT ATTENTION or "becoming ready" by the restarting drive is read again, 1 s apart, for up to the readiness stall time (60 s) instead of counting as a dropped firmware and uploading again; this also applies to the re-confirm after a calibration fault, and an upload whose own unlock read gets a restart answer still gets the 10 s settle. "Initializing command required" and "manual intervention required" are not retried.

## [1.8.5] — 2026-10-19

### Fixed

- MediaTek (LD) drives (#75): after a transport fault during calibration the drive gets 5 s with no commands before the one re-confirm read, which is never followed by a firmware upload. After a firmware upload the drive gets 10 s with no commands, as in 1.7.7, then one re-confirm read before the readiness poll; a drive that dropped the firmware while restarting is uploaded again within the same three attempts, and a transport fault during the poll ends it at once.
- Drives the LD unlocker claims are no longer sent the Renesas identity probe, so a faulted bus there cannot stop the LD unlock from running (#75).

## [1.8.4] — 2026-10-11

### Breaking

- `FreemkvUnlocker` is no longer a unit struct: construct it with `FreemkvUnlocker::new()`.

### Added

- `Unlocker::claims` (default false) so exactly one unlocker claims a catalogued drive.

### Changed

- `unlocker_name` reports the first claiming unlocker. Renesas-catalogued drives would no longer be reported as LD; the bundled catalog has none today.

### Fixed

- MediaTek (LD) drives: a transport fault during disc speed calibration no longer discards an unlock the drive still confirms. The unlock is re-read after the fault and kept if the drive is still in the extended-access state; a still-dead bus remains a transport failure, and a drive that lost the firmware is reported not unlocked. Calibration failures are logged at warn with the error and sense, noting that reads may run below full speed.
- A transport fault on the calibration init command now aborts calibration instead of running the validate step against the closed device handle.

## [1.8.3] — 2026-10-08

### Changed

- Use one freemkv unlocker and SET sequence for preinstalled MediaTek firmware and runtime Pioneer H8S hooks. Discover firmware addresses and memory-layout evidence by signatures and verify resident hooks before reuse.
- Pioneer Encryption OFF keeps eligibility suppressed; ON and passthrough restore the OEM policy. Every transition waits for the background read engine before OEM reinitialization, restores temporary callbacks, and verifies the resulting state. Optional SETs acknowledge without changing OEM settings; unknown requests return invalid-field sense.
- Serve Pioneer VID through the standard READ DISC STRUCTURE request using the hardware-ready VID, so flashed and runtime backends share the same VID reader. Preserve OEM handling of other formats and restore both command hooks together on installation failure.
- Expand discovery to A-only BD and A+B UHD eligibility routines, including older CF stack layouts. Reject missing or inconsistent firmware evidence before installation.

## [1.8.2] — 2026-10-08

### Changed

- Released with freemkv 1.8.2 so every component reports the same version. No changes.

## [1.8.1] — 2026-10-07

### Fixed

- Renesas drives: more reliable VID reading from the drive, including drives with an optional VID slot, and a hardened OEM unlock.

### Maintenance

- `pioneer-optical` 0.10 (the 0.7 line is yanked). The vendor CDB bytes are unchanged, and a test pins them.

## [1.8.0] — 2026-10-05

### Changed

- The Renesas/Pioneer unlocker builds its vendor CDBs (identity read, gated memory reads, read-unlock knock) with the `pioneer-optical` crate instead of hard-coded bytes; the commands sent are unchanged.
- AACS handshake diagnostics that a scan now reports itself log below WARN: unsupported or unverifiable drive certs, VID read failures and transport faults at DEBUG, `read_data_key_dropped` at INFO.

## [1.7.7] — 2026-09-26

### Maintenance

- Replace comment-overflow documentation with concise source contracts and README instructions; enforce the shared comment policy in CI.

## [1.7.6] — 2026-09-26

### Changed

- firmware: mirror the fw 0.9.2 ABI — `Feature::Bd` (wire id `0x04`) is retired, and `Feature::Uhd` is renamed to `Feature::Unrestricted` (wire id `0x03`). `ALL_FEATURES` shrinks from 6 to 5. Required to talk to firmware 0.9.2. **Breaking**: any downstream code naming `Feature::Bd` or `Feature::Uhd` must be updated.
- Version aligned to 1.7.6 for the unified release alongside the freemkv 1.7.6 Linux desktop shell (issue #56).

## [1.7.5] — 2026-09-23

### Changed

- firmware: mirror the fw 0.9.0 ABI — `Ake` (`0x06`) and `Bus` (`0x07`) are retired into a single `Encryption` (`0x06`) lever, so the unlock recipe now sets one flag instead of two and wire id `0x07` is gone. Required to talk to firmware 0.9.0.

## [1.7.4] — 2026-09-21

### Maintenance

- CI consolidated to the central reusable workflows; no functional changes.

## [1.7.3] — 2026-09-19

### Changed

- firmware: mirror the fw 0.8.3 RESET ABI — added `RESET_TO_DEFAULTS` (`0x01`, restore the baked create-time defaults into RAM) and `FirmwareControl::reset_to_defaults()`; `RESET_TO_OEM` (`0xFF`) is now documented as TRUE OEM (RAM passthrough **and** the NV block blanked to all-`0xFF`, so the drive is traceless), and `RESET_TO_FLASH` as marker-gated (a never-saved drive loads the defaults). Wire values unchanged.

## [1.7.2] — UNRELEASED

### Fixed

- `FreemkvUnlocker::set` now issues the vendor SET over the required 64-byte data-in phase (mirroring `FirmwareControl::set`). freemkv firmware 0.8.x aborts a SET sent with no data phase (CHECK CONDITION / Aborted Command), so every drive-feature SET failed — including the load-bearing `Set(Ake, off)` — and the freemkv firmware unlock silently fell back to the AACS/online-key route. Drives on freemkv firmware now unlock via the freemkv route again (hardware-confirmed on BU40N fw 0.8.1).

### Changed

- firmware: mirror ABI v2 — `Save` + `RESET`-to-flash/OEM modes, the region/speed value encodings, and the HRL/AKE/BUS `off = unlock` (`0x00`) polarity; `full_unlock`'s default profile flipped to match. Aligns `FirmwareControl` with freemkv firmware 0.8.0.

## [1.7.1] — 2026-09-14

### Added

- freemkv firmware: `full_unlock` now issues a trailing best-effort Raw Read `04 03` (data-clear / bus-off) after the VID read, so an unlocked drive is placed in bus-off mode and subsequent content `READ(10)`s return AACS-at-rest bytes without the in-transit AACS bus wrap. A no-op on firmware without the `04 03` lever and never discards an obtained unlock, so it is inert until the firmware side ships. Also exposed as `set_bus_off`.

### Fixed

- `ld/profile`: `find_by_drive_id` now binds a UNIQUE four-field identity match even when the drive reports a specific `product_id` the catalog stores generically (drive reports "BD-RE BU40N", catalog "BD-RE"). The 1.7.0 gating on an empty product id broke LibreDrive unlock on UHD-capable LG BU40N drives; this restores it.

## [1.7.0] — 2026-09-02

### Added

- Preliminary, beta unlocking support for **Renesas** optical drives and for drives running **freemkv firmware**. Both are early and unvalidated; the established LibreDrive / AACS / CSS unlock routes are unchanged.

### Fixed

- `ld/profile`: `find_by_drive_id` no longer mis-binds a drive whose reported `product_id` is real but not catalogued to a sibling model's profile. The product-id-blind loose match is now gated on an empty product id, so a wrong profile — and its wrong LibreDrive microcode — can't be selected for a drive that does report a product id.

### Changed

- Version aligned to 1.7.0 for the unified release.

## [1.6.14] — 2026-08-31

### Changed

- Version aligned to 1.6.14 for the unified release.

## [1.6.13] — 2026-08-28

### Changed

- Version aligned to 1.6.13 for the unified release.

## [1.6.12] — 2026-08-27

### Changed

- Version aligned to 1.6.12 for the unified release; no functional changes.

## [1.6.11] — 2026-08-26

### Changed

- Version aligned to 1.6.11 for the unified release. No functional changes to
  this crate; the release was driven by the libfreemkv main-feature selection
  improvements and the autorip mux-quarantine fix (see the libfreemkv and
  autorip 1.6.11 notes).

### Added

- Codecov coverage reporting and badge.
- Substantially expanded unit-test coverage.

## [1.6.10] — 2026-08-23

### Changed

- Version aligned to 1.6.10 for the unified release. No functional changes to
  this crate; the release was driven by libfreemkv (TrueHD/MLP audio now resyncs
  to the next major-sync access unit after a source transport-stream
  discontinuity, instead of splicing post-gap audio mid-stream — fixing
  decoder-choking seams on discs whose stream carries a continuity-counter gap;
  see the libfreemkv 1.6.10 notes).
- MSRV lowered from 1.97 to 1.90. The crate does not use anything newer than
  1.90 stabilized; CI's pinned toolchain and `rust-version` are updated to
  match.

## [1.6.9] — 2026-08-22

### Changed

- Version aligned to 1.6.9 for the unified release. No functional changes to
  this crate; the release was driven by autorip (automatic per-episode TV
  ripping — each episode named `S{NN}E{MM}`, with TMDB runtime-aligned episode
  numbering across multi-disc seasons — a Manual Rename option, and a unified
  per-disc staging state file — see the autorip 1.6.9 notes).

## [1.6.8] — 2026-08-21

### Changed

- Version aligned to 1.6.8 for the unified release. No functional changes to
  this crate; the release was driven by autorip (webhooks now fire per pipeline
  stage — Rip / Mux / Move — with the Rip hook firing the moment the drive is
  free again, plus a Ripper-tab activity-banner fix so it also shows during
  moves — see the autorip 1.6.8 notes).

## [1.6.7] — 2026-08-21

### Changed

- Version aligned to 1.6.7 for the unified release. No functional changes to
  this crate; the release was driven by autorip (per-webhook event selection,
  a progress bar per moved artifact, and move-queue / webhook-error fixes —
  see the autorip 1.6.7 notes).

## [1.6.6] — 2026-08-20

### Changed

- Version aligned to 1.6.6 for the unified release. No functional changes
  to this crate; the release was driven by autorip (webhooks may now target
  private/LAN addresses — see the autorip 1.6.6 notes).

## [1.6.5] — 2026-08-20

### Added

- **AACS 2.0 (P-256) drives now complete a live host-certificate
  handshake.** The elliptic-curve (P-256) authentication path is wired
  into the cert handshake for real, not left as dead code. A drive is
  first tried with the AACS 1.0 certificate (a 2.0 drive accepts it for
  the Volume ID); if the drive refuses it and the supplied host
  certificate carries AACS 2.0 credentials, the crate falls back to the
  native P-256 handshake. It is cert-agnostic — it uses whatever the host
  certificate carries, with no separate feature gate — and a bus fault on
  the 1.0 attempt short-circuits the fallback so a dead bus is not
  hammered. The 2.0 path enforces the same chain-of-trust checks as the
  1.0 path (drive-cert type gate, fatal certificate verification under the
  real 2.0 Licensing Administrator key, on-curve validation of every
  attacker-supplied point, and AGID release on every exit). The 2.0
  certificate byte layout is documented as provisional pending a genuine
  drive certificate to pin it against; a wrong layout fails closed and
  never trusts.

### Security

- **A rogue drive or bridge can no longer forge its way to a trusted bus
  key.** A drive certificate whose type was neither AACS 1.0 nor 2.0 used
  to skip Licensing Administrator verification yet still have its own key
  trusted for the bus-key signature check, letting an attacker inject a
  chosen bus key; unknown cert types are now rejected at the type gate
  before any key is trusted. ECDSA verification now validates the signer's
  public key (on-curve, in-field, not the identity point) before use — a
  key of (0,0) previously collapsed verification to a forgeable form. The
  compiled-in AACS 1.0 and 2.0 Licensing Administrator anchor keys, which
  were off-curve, are replaced with the real published keys (both
  confirmed on-curve; the 1.0 key verifies a genuine LA-signed
  certificate). The P-256 certificate-length check now matches the real
  132-byte layout, so AACS 2.0 certificates verify at all.

- **Sensitive material no longer leaks through debug output.** `Unlocked`
  (which carries the bus key and Volume ID) and `DriveProfile` (which
  carries the MediaTek drive firmware image and per-drive vendor SCSI
  templates) now use hand-written redacting `Debug` implementations
  instead of printing everything. The AACS 2.0 authentication path now
  releases the drive AGID on every failure exit, matching the 1.0 path.

### Fixed

- **A dead or failing drive bus is no longer reported as a successful
  unlock.** A transport fault during the AACS data-key read, during
  firmware-unlock disc probing, and in both MediaTek speed-probe passes
  used to be swallowed or flattened into a generic failure — in the
  firmware-unlock case surfacing as `drive_unlocked: true` on a bus that
  had actually died. These paths now abort with a transport error so the
  fault is visible instead of masquerading as clear content.

- **Transport faults are no longer misclassified as "wrong drive" or
  "bad credentials."** A dead bus on the first probe command previously
  read as "not a Renesas drive" or "not a supported DVD profile"; a bus
  that died mid-handshake was reported as a credentials rejection after
  three retries against dead hardware; and CSS bus-auth collapsed every
  fault into a generic auth failure. Each call site now honours the
  transport contract — abort on a real bus fault, fall through only on a
  genuine "not applicable." A merely short probe response is no longer
  fabricated into a transport failure, so rips that would have succeeded
  are no longer aborted.

- **A half-unlocked drive now falls through to certificate
  authentication instead of claiming the bus is clear.** The firmware
  unlocker set `drive_unlocked: true` whenever the handshake merely
  completed, ignoring the computed unlock flag; a drive returning zero
  bytes could even report a full unlock from a buffer it never wrote.
  The unlock outcome is now actually consulted, so a partial unlock
  correctly steers to the cert-auth fallback. Related read paths that
  parsed the caller's own zero-filled buffer as drive data on a CHECK
  CONDITION are fixed to inspect status and bytes transferred.

### Changed

- **Drive preparation issues 88 fewer SCSI commands per disc.** The
  probe's two passes previously walked the same 88 addresses twice; the
  redundant pass is removed.

## [1.6.4] — 2026-08-15

### Changed

- **No functional change.** This crate ships alongside the rest of freemkv at a
  matching version; its behaviour is untouched.

## [1.6.3] — 2026-08-10

### Changed

- **Housekeeping only — nothing about how a drive is unlocked has changed.** The
  cryptography and compression crates this crate builds on were moved to their
  current releases and brought into line with the versions the rest of freemkv
  uses, so one version of each is built instead of two.

## [1.6.2] — 2026-08-08

Version sync with the workspace. No functional change in this crate.

## [1.6.1] — 2026-08-07

Version sync with the workspace. No functional change in this crate.

## [1.6.0] — 2026-08-03

Version sync with the workspace. No functional change in this crate.

## [1.5.2] — 2026-07-22

### Changed

- The DVD read-unlocker (bus-auth) is renamed `CSS` → `DVD`: it reports the
  medium it unlocks, not whether a title-key crack ran. The unlocker report now
  reads `DVD: yes` on any DVD.

## [1.4.1] — 2026-07-14

Version sync with the workspace; inherits libfreemkv 1.4.1.

## [1.4.0] — 2026-07-13

Version sync with the workspace; inherits libfreemkv 1.4.0.

## [1.3.2] — 2026-07-10

Version sync with the workspace; inherits libfreemkv 1.3.2.

## [1.3.1] — 2026-07-10

### Licensing

- **Relicensed to the MIT License, from 1.3.1 onwards** (releases up to and
  including 1.3.0 remain under AGPL-3.0).

Version sync with the workspace; inherits libfreemkv 1.3.1.

## [1.3.0] — 2026-07-08

### Changed

- **`Unlocker` is now two capability methods.** `unlock_features` (drive
  riplock / speed / OEM VID at drive-prep) and `unlock_bus` (bus-encryption
  removal for the mounted disc) replace the single `matches()` + `unlock()`
  contract. Each defaults to `NotApplicable`, so an unlocker implements only the
  capabilities it actually provides.
- **`DriveId` gains a `product_id` field** carrying the SCSI INQUIRY product
  string, so consumers can match on it.
