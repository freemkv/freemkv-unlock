[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![CI](https://github.com/freemkv/freemkv-unlock/actions/workflows/ci.yml/badge.svg)](https://github.com/freemkv/freemkv-unlock/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/freemkv/freemkv-unlock/branch/dev/graph/badge.svg)](https://codecov.io/gh/freemkv/freemkv-unlock)

# freemkv-unlock

The unlock layer for the freemkv toolchain.

An unlocker removes a drive-level bus-encryption barrier so the drive serves
readable (de-bused, de-scrambled) sectors. Decrypting content keys is a separate
job and belongs to the consumer.

This crate defines the `Unlocker` trait and a generic SCSI transport trait
(`ScsiTransport`), and holds the self-contained unlockers:

- `FreemkvUnlocker`: freemkv firmware drives, and stock Pioneer Renesas drives
  through a hook in drive RAM that lasts until a power cycle.
- `AacsUnlocker`: the AACS host-certificate handshake. It is built with the
  host certificates it should use.
- `DvdUnlocker`: DVD bus authentication.

The consumer ([libfreemkv](https://github.com/freemkv/libfreemkv)) depends on
this crate, assembles its own list of unlockers and drives each one through the
same trait. Clients of libfreemkv never see unlockers, just as they never see
the SCSI layer.

```rust
use freemkv_unlock::{AacsUnlocker, DvdUnlocker, FreemkvUnlocker, UnlockCtx, UnlockError, Unlocker};

// Try each unlocker until one opens the drive. `Ok(None)` means "not this
// unlocker's drive", so move on. `Err` means stop using this drive session: the
// bus is dead, or the drive may have been left changed and needs a power cycle.
let ctx = UnlockCtx::new(&drive_id, disc_kind);
let aacs = AacsUnlocker::new(host_certs);
let chain: [&dyn Unlocker; 3] = [&FreemkvUnlocker::new(), &aacs, &DvdUnlocker::new()];
for u in chain {
    match u.unlock(&mut scsi, &ctx) {
        Ok(Some(unlocked)) => return Ok(Some(unlocked)), // carries vid / bus_key
        Ok(None) => continue,
        Err(e) => return Err(e), // UnlockError::Transport
    }
}
```

LG, ASUS and hp drives with a MediaTek chip are unlocked when they run freemkv
firmware. With their own firmware they have only the AACS and DVD logins.

Requires Rust 1.88 or later (`rust-version` in `Cargo.toml`). The crate is not
published on crates.io. Depend on it by git tag.

## License

MIT. See [LICENSE](LICENSE).
