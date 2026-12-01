//! MediaTek OEM runtime loader — inline engine.
//!
//! Identifies MT1959/MT1939 drives via [`mediatek_optical::drive::identify`]
//! (INQUIRY + boot banner probe, no profile database). Reads the live firmware
//! via READ BUFFER mode 6, runs an inline Thumb-1 handler + lever-stub builder
//! (the same logic as `freemkv-fw`'s `modify` path, but self-contained — no
//! `freemkv-fw` dep), then writes the changed bytes to DRAM via OEM POKE
//! (`F1 01/03`) and verifies via OEM PEEK (`F1 02/04`).  After patching,
//! the common freemkv C0DE identity probe fires and the standard activate
//! flow runs.
//!
//! RAM-only: no CMAC resign, no SAVE/FlashWrite verb, no boot-init hook.
//! Patches are volatile and clear on the next power cycle.

use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::UnlockError;
use crate::protocol::{Capabilities, Feature};
use crate::scsi::{DataDirection, ScsiTransport, is_dead_bus};

use mediatek_optical::classify::analysis::ImageAnalysis;
use thumb_asm::{self as thumb, Asm, CommandRecord, CommandTable};

use std::ops::Range;

const IMAGE_SIZE: usize = mediatek_optical::envelope::IMAGE_SIZE;
const CHUNK: usize = mediatek_optical::cdb::CHUNK;

// ── Wire ABI constants (mirror of freemkv-fw abi.rs) ──────────────────

const READ_BUFFER_OPCODE: u8 = 0x3C;
const KNOCK_MODE: u8 = 0x0E;
const KNOCK: [u8; 2] = [0xC0, 0xDE];
const DEBUG_KNOCK: [u8; 2] = [0xDE, 0xB9];
const RESP_MAGIC: &[u8] = b"freemkv";
const CDB_VERB: usize = 4;
const CDB_FEATURE: usize = 5;
const CDB_STATE: usize = 6;
const STATE_PASSTHROUGH: u8 = 0xFF;
const STATE_OFF: u8 = 0x00;
const STATE_ON: u8 = 0x01;
const VERB_IDENTITY: u8 = 0x01;
const VERB_SET: u8 = 0x02;
const VERB_GET: u8 = 0x03;
const VERB_RESET: u8 = 0x04;
const VERB_DUMPALL: u8 = 0x09;
const VERB_CALL: u8 = 0x0C;
const VERB_POKE: u8 = 0x0D;
const VERB_REBOOT: u8 = 0x0F;
const REGION_BD_A: u8 = 0x0A;
const REGION_BD_C: u8 = 0x0C;

// ── Dispatch-table / engine constants ─────────────────────────────────

const LIVE_FLAGS: u8 = 0x01;
const TERM_FLAG: u8 = 0x03;
const STRIDE: usize = 8;
const CODE_REGION_START: usize = 0x9c00;
const CLEAR_LEN: u8 = 64;
const NUM_FEATURES: u8 = 6;
const FLAG_TABLE_BASE: u32 = 0x0200_0e40;
const SRAM_LO: u32 = 0x0200_0000;
const SRAM_END: u32 = 0x0200_2000;

// ── Binary signatures for lever finders ───────────────────────────────

const SPEED_GATE_SIG: &[(u16, u16)] = &[
    (0x4900, 0xFF00), // ldr r1,[pc,#imm]
    (0x780A, 0xFFFF), // ldrb r2,[r1]
    (0x2A32, 0xFFFF), // cmp r2,#0x32
    (0xD800, 0xFF00), // bhi <ramp-exit>
];

const SPEED_GATE_SIG_R0: &[(u16, u16)] = &[
    (0x4900, 0xFF00), // ldr r1,[pc,#imm]
    (0x7808, 0xFFFF), // ldrb r0,[r1]
    (0x2832, 0xFFFF), // cmp r0,#0x32
    (0xD800, 0xFF00), // bhi <ramp-exit>
];

const REGION_EMIT_SIG: &[(u16, u16)] = &[
    (0x466B, 0xFFFF), // mov  r3,sp
    (0x789B, 0xFFFF), // ldrb r3,[r3,#2]
    (0x18D2, 0xFFFF), // adds r2,r2,r3
    (0x7202, 0xFFFF), // strb r2,[r0,#8]  frame[4]
    (0x466B, 0xFFFF), // mov  r3,sp
    (0x78DA, 0xFFFF), // ldrb r2,[r3,#3]
    (0x7202, 0xFFFF), // strb r2,[r0,#8]  frame[5]
    (0x7204, 0xFFFF), // strb r4,[r0,#8]  frame[6]
    (0x7201, 0xFFFF), // strb r1,[r0,#8]  frame[7]
    (0xBD18, 0xFFFF), // pop  {r3,r4,pc}
];

const AKE_GATE_SIG: &[(u16, u16)] = &[
    (0x7AA8, 0xFFFF), // ldrb r0,[r5,#0xa]
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2106, 0xFFFF), // movs r1,#6
    (0xE000, 0xF800), // b <shared>
    (0x7AA8, 0xFFFF), // ldrb r0,[r5,#0xa]
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2101, 0xFFFF), // movs r1,#1
    (0xE000, 0xF800), // b <shared>
];

const AKE_GATE_SIG_NB: &[(u16, u16)] = &[
    (0x7AA0, 0xFFFF), // ldrb r0,[r4,#0xa]
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2106, 0xFFFF), // movs r1,#6
    (0xE000, 0xF800), // b <shared bl @ +12>
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2101, 0xFFFF), // movs r1,#1
];

const AKE_GATE_SIG_NB_V5: &[(u16, u16)] = &[
    (0x7AA0, 0xFFFF), // ldrb r0,[r4,#0xa]
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2106, 0xFFFF), // movs r1,#6
    (0xE000, 0xF800), // b <shared bl @ +14>
    (0x7AA0, 0xFFFF), // ldrb r0,[r4,#0xa]
    (0x0980, 0xFFFF), // lsrs r0,r0,#6
    (0x2101, 0xFFFF), // movs r1,#1
];

// ── Drive probe ───────────────────────────────────────────────────────

pub fn probe(scsi: &mut dyn ScsiTransport) -> Result<bool, UnlockError> {
    let mut adapter = TransportAdapter::new(scsi);
    match mediatek_optical::drive::identify(&mut adapter) {
        Ok(id) => Ok(id.is_mt19()),
        Err(mediatek_optical::drive::Error::Transport(e)) => {
            if e.is_dead_bus {
                Err(UnlockError::Transport)
            } else {
                Ok(false)
            }
        }
        Err(_) => Ok(false),
    }
}

// ── Backend ───────────────────────────────────────────────────────────

struct Patch {
    offset: u32,
    data: Vec<u8>,
}

pub(crate) struct Prepared {
    patches: Vec<Patch>,
}

pub(crate) struct Backend {
    prepared: Option<Prepared>,
    touched: bool,
}

impl Backend {
    pub(super) fn new() -> Self {
        Self {
            prepared: None,
            touched: false,
        }
    }
}

impl super::super::Backend for Backend {
    fn prepare(
        &mut self,
        scsi: &mut dyn ScsiTransport,
        _installed: bool,
    ) -> Result<(), UnlockError> {
        probe_oem(scsi)?;
        let image = read_firmware(scsi)?;
        cross_check_peek(scsi, &image)?;
        let prepared = build_patches(&image).map_err(|e| {
            tracing::warn!(
                target: "freemkv::disc",
                phase = "mediatek_modify_failed",
                error = %e,
                "inline engine could not build a modification for this image"
            );
            UnlockError::NotApplicable
        })?;
        self.prepared = Some(prepared);
        Ok(())
    }

    fn install(
        &mut self,
        scsi: &mut dyn ScsiTransport,
        installed: bool,
    ) -> Result<(), UnlockError> {
        if installed {
            return Ok(());
        }
        let prepared = self.prepared.as_ref().ok_or(UnlockError::NotApplicable)?;
        self.touched = true;
        write_patches(scsi, prepared)?;
        verify_patches(scsi, prepared)?;
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::FIRMWARE
    }

    fn verify(&self, scsi: &mut dyn ScsiTransport) -> Result<(), UnlockError> {
        let prepared = self.prepared.as_ref().ok_or(UnlockError::NotApplicable)?;
        verify_patches(scsi, prepared)
    }

    fn finish(&mut self, _scsi: &mut dyn ScsiTransport, success: bool) -> Result<(), UnlockError> {
        if !success && self.touched {
            tracing::warn!(
                target: "freemkv::disc",
                phase = "mediatek_ram_flash_failed",
                "RAM patches were written but activation failed; \
                 patches are volatile and will clear on next power cycle"
            );
        }
        Ok(())
    }
}

// ── Firmware read ─────────────────────────────────────────────────────

fn read_firmware(scsi: &mut dyn ScsiTransport) -> Result<Vec<u8>, UnlockError> {
    let mut image = vec![0u8; IMAGE_SIZE];
    let mut offset = 0usize;
    while offset < IMAGE_SIZE {
        let remaining = IMAGE_SIZE - offset;
        let chunk_len = remaining.min(CHUNK);
        let cdb = mediatek_optical::cdb::read_memory(offset as u32, chunk_len as u32);
        let buf = &mut image[offset..offset + chunk_len];
        match scsi.execute(&cdb, DataDirection::FromDevice, buf, 10_000) {
            Ok(r) if r.status == 0 && r.bytes_transferred == chunk_len => {}
            Ok(r) => {
                tracing::warn!(
                    target: "freemkv::disc",
                    phase = "mediatek_read_firmware",
                    offset,
                    status = r.status,
                    bytes_transferred = r.bytes_transferred,
                    "firmware read returned unexpected status or length"
                );
                return Err(UnlockError::NotApplicable);
            }
            Err(e) => {
                if is_dead_bus(&e) {
                    return Err(UnlockError::Transport);
                }
                tracing::warn!(
                    target: "freemkv::disc",
                    phase = "mediatek_read_firmware",
                    offset,
                    "firmware read failed"
                );
                return Err(UnlockError::NotApplicable);
            }
        }
        offset += chunk_len;
    }
    tracing::debug!(
        target: "freemkv::disc",
        phase = "mediatek_read_firmware_ok",
        bytes = IMAGE_SIZE,
        "firmware image read complete"
    );
    Ok(image)
}

// ══════════════════════════════════════════════════════════════════════
//  Inline engine: analyse → handler → lever stubs → patch diff
// ══════════════════════════════════════════════════════════════════════

fn build_patches(oem_image: &[u8]) -> Result<Prepared> {
    ensure!(
        !is_freemkv_patched(oem_image),
        "image already contains freemkv firmware"
    );

    let analysis = ImageAnalysis::inspect(oem_image);
    let commands = analysis.commands().context("native command ownership")?;
    let record = live_record(commands, READ_BUFFER_OPCODE)?;
    let response = analysis.response().context("native response I/O")?;

    let cdb = commands.scanner().cdb();
    let writer = response.writer() as u32;
    let commit_off = response.buffer_offset();
    let commit = response.commit().entry() as u32;
    let length_field = response.commit().length_cell();

    assert_sram_free(oem_image, FLAG_TABLE_BASE, NUM_FEATURES as u32 + 1)?;

    let identity = identity_blob();
    let handler_bytes = build_handler(
        cdb,
        record.handler,
        writer,
        commit_off,
        commit,
        length_field,
        &identity,
    )
    .context("assembling the 3C-0E handler")?;

    let mut out = oem_image.to_vec();

    let handler_va = free_space(&out, handler_bytes.len())?;
    thumb::write(&mut out, handler_va as usize, &handler_bytes);

    // Speed lever (best-effort)
    if let Err(e) = emit_speed(oem_image, &mut out) {
        tracing::debug!(target: "freemkv::disc", phase = "mediatek_speed_miss", error = %e);
    }

    // Region lever (best-effort)
    if let Err(e) = emit_region(oem_image, &mut out) {
        tracing::debug!(target: "freemkv::disc", phase = "mediatek_region_miss", error = %e);
    }

    // AKE / raw-read lever (best-effort)
    if let Err(e) = emit_ake(oem_image, &mut out) {
        tracing::debug!(target: "freemkv::disc", phase = "mediatek_ake_miss", error = %e);
    }

    // Repoint 0x3C dispatch record → our handler
    let table = CommandTable {
        base: 0,
        stride: STRIDE,
        opcode_off: 0,
        flags_off: 1,
        handler_off: 4,
        term_flag: TERM_FLAG,
        max_records: 1,
    };
    table.replace(&mut out, &record, handler_va | 1, None);

    // Diff original vs patched
    let patches = diff_patches(oem_image, &out);
    let total_bytes: usize = patches.iter().map(|p| p.data.len()).sum();
    tracing::info!(
        target: "freemkv::disc",
        phase = "mediatek_patches_built",
        patch_count = patches.len(),
        total_bytes,
        "inline engine produced {} patches ({} bytes)",
        patches.len(),
        total_bytes,
    );

    Ok(Prepared { patches })
}

fn diff_patches(original: &[u8], modified: &[u8]) -> Vec<Patch> {
    assert_eq!(original.len(), modified.len());
    let mut patches = Vec::new();
    let mut i = 0;
    while i < original.len() {
        if original[i] != modified[i] {
            let start = i;
            while i < original.len() && original[i] != modified[i] {
                i += 1;
            }
            patches.push(Patch {
                offset: start as u32,
                data: modified[start..i].to_vec(),
            });
        } else {
            i += 1;
        }
    }
    patches
}

fn is_freemkv_patched(image: &[u8]) -> bool {
    image.windows(RESP_MAGIC.len()).any(|w| w == RESP_MAGIC)
}

fn identity_blob() -> Vec<u8> {
    format!(
        "{} {}",
        std::str::from_utf8(RESP_MAGIC).unwrap_or("freemkv"),
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}

// ── Dispatch-record finder ────────────────────────────────────────────

fn live_record(
    commands: &mediatek_optical::classify::analysis::CommandDispatch<'_>,
    opcode: u8,
) -> Result<CommandRecord> {
    let image = commands.image();
    let record = commands
        .record(opcode, LIVE_FLAGS)
        .context("live command record")?;
    ensure!(
        thumb::prologue_is_push_lr(image, (record.handler & !1) as usize, 6),
        "native command handler has no supported saved-LR entry"
    );
    Ok(*record)
}

// ── SRAM validation ───────────────────────────────────────────────────

fn assert_sram_free(image: &[u8], base: u32, len: u32) -> Result<()> {
    let lo = base.checked_sub(4).context("SRAM lower guard underflows")?;
    let hi = base
        .checked_add(len)
        .and_then(|end| end.checked_add(4))
        .context("SRAM upper guard overflows")?;
    ensure!(
        lo >= SRAM_LO && hi <= SRAM_END,
        "flag table {base:#010x}..{:#010x} outside SRAM [{SRAM_LO:#010x}, {SRAM_END:#010x})",
        base + len
    );
    let refs = mediatek_optical::classify::analysis::RamReferences::inspect(image);
    let used = refs.bytes();
    for a in lo..hi {
        ensure!(
            !used.contains(&a),
            "flag table {base:#010x}..{:#010x} overlaps code-referenced SRAM {a:#010x}",
            base + len
        );
    }
    Ok(())
}

// ── Free-space allocator ──────────────────────────────────────────────

fn free_space(image: &[u8], need: usize) -> Result<u32> {
    ensure!(need > 0, "code allocation must contain at least one byte");
    let cmac = mediatek_optical::envelope::cmac::parse_table(image)
        .map_err(|e| anyhow!("CMAC table parse: {e}"))?;
    let authenticated: Vec<_> = cmac
        .into_iter()
        .filter(|e| e.is_active() && e.start <= e.end && (e.end as usize) < image.len())
        .map(|e| e.start as usize..e.end as usize + 1)
        .collect();
    let reserved = mediatek_optical::envelope::reserved_ranges();
    let safe = subtract_ranges(vec![CODE_REGION_START..image.len()], &reserved);
    let mut whole = Vec::new();
    let mut clipped = Vec::new();
    for window in safe {
        let mut at = window.start;
        while at < window.end {
            if image[at] != 0xff {
                at += 1;
                continue;
            }
            let start = at;
            while at < window.end && image[at] == 0xff {
                at += 1;
            }
            let aligned = (start + 3) & !3;
            for coverage in &authenticated {
                let lo = start.max(coverage.start);
                let hi = at.min(coverage.end);
                if lo < hi {
                    clipped.push(lo..hi);
                }
                if coverage.start <= aligned && at <= coverage.end && aligned < at {
                    whole.push(aligned..at);
                }
            }
        }
    }
    let at = thumb::find_free_space_in(image, need, 4, &whole, thumb::Fit::Largest)
        .or_else(|| thumb::find_free_space_in(image, need, 4, &clipped, thumb::Fit::Largest))
        .ok_or_else(|| anyhow!("no CMAC-covered free space of {need} bytes"))?;
    let end = at
        .checked_add(need)
        .ok_or_else(|| anyhow!("code allocation overflow"))?;
    ensure!(
        authenticated.iter().any(|r| r.start <= at && end <= r.end),
        "code allocation crosses integrity coverage"
    );
    ensure!(
        reserved.iter().all(|r| end <= r.start || at >= r.end),
        "code allocation overlaps reserved firmware storage"
    );
    Ok(u32::try_from(at)?)
}

fn subtract_ranges(mut windows: Vec<Range<usize>>, reserved: &[Range<usize>]) -> Vec<Range<usize>> {
    for blocked in reserved {
        windows = windows
            .into_iter()
            .flat_map(|r| {
                if blocked.end <= r.start || blocked.start >= r.end {
                    return vec![r];
                }
                let mut pieces = Vec::with_capacity(2);
                if r.start < blocked.start {
                    pieces.push(r.start..blocked.start);
                }
                if blocked.end < r.end {
                    pieces.push(blocked.end..r.end);
                }
                pieces
            })
            .collect();
    }
    windows
}

// ── Signature scanning ────────────────────────────────────────────────

fn find_unique(
    image: &[u8],
    sig: &[(u16, u16)],
    lo: usize,
    hi: usize,
    what: &str,
) -> Result<usize> {
    let hi = hi.min(image.len());
    match thumb::find_one_in(image, thumb::Needle::Masked(sig), lo..hi) {
        Ok(off) => Ok(off),
        Err(thumb::FindError::NotFound) => {
            bail!("{what} signature matched 0 times in [0x{lo:x},0x{hi:x})")
        }
        Err(thumb::FindError::Ambiguous { count, first }) => bail!(
            "{what} signature matched {count} times in [0x{lo:x},0x{hi:x}) \
             (first at 0x{first:x}, want exactly 1)"
        ),
        Err(e) => bail!("{what} signature: {e}"),
    }
}

fn find_unique_variant(
    image: &[u8],
    variants: &[&[(u16, u16)]],
    lo: usize,
    hi: usize,
    what: &str,
) -> Result<(usize, usize)> {
    let hi = hi.min(image.len());
    let mut found = None;
    for (variant, pattern) in variants.iter().enumerate() {
        let span = pattern.len() * 2;
        if span == 0 || lo > hi || span > hi - lo {
            continue;
        }
        for off in (lo..=hi - span).step_by(2) {
            if matches_sig(image, pattern, off) {
                ensure!(found.is_none(), "{what}: ambiguous instruction variants");
                found = Some((off, variant));
            }
        }
    }
    found.ok_or_else(|| anyhow!("{what}: no supported instruction variant"))
}

fn matches_sig(image: &[u8], sig: &[(u16, u16)], off: usize) -> bool {
    sig.iter().enumerate().all(|(k, &(v, m))| {
        let i = off + 2 * k;
        i + 1 < image.len() && {
            let hw = u16::from_le_bytes([image[i], image[i + 1]]);
            (hw & m) == v
        }
    })
}

// ── Detour commit ─────────────────────────────────────────────────────

fn commit_detour(out: &mut [u8], site: usize, stub_va: u32, stub: &[u8]) -> Result<()> {
    let bl = thumb::encode_bl(site, stub_va).ok_or_else(|| anyhow!("detour `bl` out of range"))?;
    thumb::write(out, stub_va as usize, stub);
    thumb::write(out, site, &bl);
    Ok(())
}

// ══════════════════════════════════════════════════════════════════════
//  Handler builder (Thumb-1) — RAM-only variant
// ══════════════════════════════════════════════════════════════════════

fn build_handler(
    cdb: u32,
    oem_handler: u32,
    writer: u32,
    commit_off: u32,
    commit: u32,
    length_field: u32,
    identity: &[u8],
) -> Result<Vec<u8>> {
    let flag_base = FLAG_TABLE_BASE;
    let id_len = identity.len() as u8;

    let mut a = Asm::with_target(thumb_asm::isa::Target::Thumb1);
    let tail = a.label();
    let knock_ok = a.label();
    let not_set = a.label();
    let not_reset = a.label();
    let apply_defaults = a.label();
    let clr = a.label();
    let clr_loop = a.label();
    let clrd = a.label();
    let not_get = a.label();
    let not_dump = a.label();
    let dump_loop = a.label();
    let id_loop = a.label();
    let id_done = a.label();
    let tbl_loop = a.label();
    let docommit = a.label();

    // ── Knock preamble ────────────────────────────────────────────────
    let debug_ok = a.label();
    let try_debug_knock = a.label();
    a.ldr_lit(3, cdb);
    a.ldrb_imm(0, 3, 1);
    a.cmp_imm(0, KNOCK_MODE);
    a.bne(tail);
    a.ldrb_imm(0, 3, 2);
    a.cmp_imm(0, KNOCK[0]);
    a.bne(try_debug_knock);
    a.ldrb_imm(0, 3, 3);
    a.cmp_imm(0, KNOCK[1]);
    a.bne(try_debug_knock);
    a.b(knock_ok);

    a.bind(try_debug_knock);
    a.ldrb_imm(0, 3, 2);
    a.cmp_imm(0, DEBUG_KNOCK[0]);
    a.bne(tail);
    a.ldrb_imm(0, 3, 3);
    a.cmp_imm(0, DEBUG_KNOCK[1]);
    a.bne(tail);
    a.b(debug_ok);

    // knock miss → tail-call OEM handler
    a.bind(tail);
    a.ldr_lit(3, oem_handler | 1);
    a.bx(3);

    // ── Debug-knock dispatch ──────────────────────────────────────────
    a.bind(debug_ok);
    a.push(0x01F0); // push {r4,r5,r6,r7,lr}
    a.ldr_lit(7, writer | 1);
    a.ldrb_imm(4, 3, CDB_VERB as u16);
    // Assemble 32-bit target VA from cdb[5..9]
    a.ldrb_imm(6, 3, 5);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 6);
    a.adds_reg(6, 6, 0);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 7);
    a.adds_reg(6, 6, 0);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 8);
    a.adds_reg(6, 6, 0);

    // Verb::Call
    let not_debug_call = a.label();
    a.cmp_imm(4, VERB_CALL);
    a.bne(not_debug_call);
    a.movs_imm(5, 1);
    a.orrs(6, 5);
    a.ldrb_imm(0, 3, 9);
    a.blx(6);
    a.movs_imm(4, 0);
    a.b(clr);
    a.bind(not_debug_call);

    // Verb::Poke
    let not_debug_poke = a.label();
    a.cmp_imm(4, VERB_POKE);
    a.bne(not_debug_poke);
    a.ldrb_imm(0, 3, 9);
    a.strb_imm(0, 6, 0);
    a.movs_imm(4, 0);
    a.b(clr);
    a.bind(not_debug_poke);

    // Verb::Reboot — inert in RAM-only (no boot-init site resolved)
    let not_debug_reboot = a.label();
    a.cmp_imm(4, VERB_REBOOT);
    a.bne(not_debug_reboot);
    a.movs_imm(4, 0);
    a.b(clr);
    a.bind(not_debug_reboot);

    // Unknown debug verb → zeroed reply
    a.movs_imm(4, 0);
    a.b(clr);

    // ── Safe-knock dispatch ───────────────────────────────────────────
    a.bind(knock_ok);
    a.push(0x01F0); // push {r4,r5,r6,r7,lr}
    a.ldr_lit(7, writer | 1);
    a.ldrb_imm(4, 3, CDB_VERB as u16);

    // SET: flag[cdb[5]] = cdb[6]
    a.cmp_imm(4, VERB_SET);
    a.bne(not_set);
    a.ldr_lit(0, flag_base);
    a.ldrb_imm(1, 3, CDB_FEATURE as u16);
    a.cmp_imm(1, 1);
    let set_lo_ok = a.label();
    a.bhs(set_lo_ok);
    a.b(clr);
    a.bind(set_lo_ok);
    a.cmp_imm(1, NUM_FEATURES + 1);
    let feature_ok = a.label();
    a.blo(feature_ok);
    a.b(clr);
    a.bind(feature_ok);
    a.adds_reg(0, 0, 1);
    a.ldrb_imm(1, 3, CDB_STATE as u16);
    a.strb_imm(1, 0, 0);
    a.b(clr);
    a.bind(not_set);

    // RESET: RAM-only (no flash persistence)
    //   RESET_TO_OEM (0xFF):      all flags → passthrough
    //   RESET_TO_DEFAULTS (0x01): all flags → passthrough (same for RAM-only)
    //   RESET_TO_FLASH (0x00):    all flags → passthrough (no saved config)
    a.cmp_imm(4, VERB_RESET);
    a.bne(not_reset);
    a.bind(apply_defaults);
    a.ldr_lit(0, flag_base);
    a.movs_imm(1, STATE_PASSTHROUGH);
    for off in 0..=NUM_FEATURES {
        a.strb_imm(1, 0, off as u16);
    }
    a.b(clr);
    a.bind(not_reset);

    // Clear CLEAR_LEN bytes for the response buffer
    a.bind(clr);
    a.movs_imm(5, 0);
    a.bind(clr_loop);
    a.cmp_imm(5, CLEAR_LEN);
    a.bhs(clrd);
    a.mov_reg(0, 5);
    a.movs_imm(1, 0);
    a.blx(7);
    a.adds_imm(5, 1);
    a.b(clr_loop);
    a.bind(clrd);

    // GET: response[0] = flag[cdb[5]]
    a.cmp_imm(4, VERB_GET);
    a.bne(not_get);
    a.ldr_lit(0, flag_base);
    a.ldrb_imm(1, 3, CDB_FEATURE as u16);
    a.cmp_imm(1, 1);
    a.blo(not_get);
    a.cmp_imm(1, NUM_FEATURES + 1);
    a.bhs(not_get);
    a.adds_reg(0, 0, 1);
    a.ldrb_imm(1, 0, 0);
    a.movs_imm(0, 0);
    a.blx(7);
    a.b(docommit);
    a.bind(not_get);

    // DUMPALL: peek CLEAR_LEN bytes at 32-bit addr from cdb[5..9]
    a.cmp_imm(4, VERB_DUMPALL);
    a.bne(not_dump);
    a.ldrb_imm(6, 3, 5);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 6);
    a.adds_reg(6, 6, 0);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 7);
    a.adds_reg(6, 6, 0);
    a.lsls_imm(6, 6, 8);
    a.ldrb_imm(0, 3, 8);
    a.adds_reg(6, 6, 0);
    a.movs_imm(5, 0);
    a.bind(dump_loop);
    a.cmp_imm(5, CLEAR_LEN);
    a.bhs(docommit);
    a.mov_reg(0, 5);
    a.ldrb_reg(1, 6, 5);
    a.blx(7);
    a.adds_imm(5, 1);
    a.b(dump_loop);
    a.bind(not_dump);

    // IDENTITY: RESP_MAGIC + version + feature-state table
    a.cmp_imm(4, VERB_IDENTITY);
    a.bne(docommit);
    let blob = a.data_blob(identity.to_vec());
    a.adr(6, blob);
    a.movs_imm(5, 0);
    a.bind(id_loop);
    a.cmp_imm(5, id_len);
    a.bhs(id_done);
    a.mov_reg(0, 5);
    a.ldrb_reg(1, 6, 5);
    a.blx(7);
    a.adds_imm(5, 1);
    a.b(id_loop);
    a.bind(id_done);
    a.ldr_lit(6, flag_base);
    a.movs_imm(5, id_len);
    a.movs_imm(2, 1);
    a.bind(tbl_loop);
    a.cmp_imm(2, NUM_FEATURES + 1);
    a.bhs(docommit);
    a.ldrb_reg(1, 6, 2);
    a.mov_reg(0, 5);
    a.blx(7);
    a.adds_imm(5, 1);
    a.adds_imm(2, 1);
    a.b(tbl_loop);

    // length + commit + return
    a.bind(docommit);
    a.movs_imm(0, CLEAR_LEN);
    a.ldr_lit(1, length_field);
    a.strh_imm(0, 1, 0);
    a.ldr_lit(0, commit_off);
    a.ldr_lit(2, commit | 1);
    a.blx(2);
    a.pop(0x01F0); // pop {r4,r5,r6,r7,pc}
    a.finish().map_err(anyhow::Error::from)
}

// ══════════════════════════════════════════════════════════════════════
//  Lever stubs
// ══════════════════════════════════════════════════════════════════════

// ── Speed ─────────────────────────────────────────────────────────────

fn emit_speed(image: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let (speed_gate, idx_reg) = find_speed_gate(image)?;
    let cmp_at = speed_gate as usize + 4;
    let bhi_at = speed_gate as usize + 6;
    let bhi_hw = u16::from_le_bytes([image[bhi_at], image[bhi_at + 1]]);
    ensure!(
        (bhi_hw & 0xFF00) == 0xD800,
        "speed gate `bhi` not at 0x{bhi_at:x} (got 0x{bhi_hw:04x})"
    );
    let mut disp = (bhi_hw & 0xFF) as i32;
    if disp >= 0x80 {
        disp -= 0x100;
    }
    let ramp_exit = (bhi_at as i32 + 4 + disp * 2) as u32;
    let fallthrough = speed_gate + 8;
    let speed_bytes = build_speed_stub(fallthrough, ramp_exit, idx_reg)?;
    let stub_va = free_space(out, speed_bytes.len())?;
    commit_detour(out, cmp_at, stub_va, &speed_bytes)?;
    Ok(())
}

fn find_speed_gate(image: &[u8]) -> Result<(u32, u8)> {
    let lo = 0x10000usize.min(image.len());
    let hi = 0x20000usize.min(image.len());
    let (site, variant) = find_unique_variant(
        image,
        &[SPEED_GATE_SIG, SPEED_GATE_SIG_R0],
        lo,
        hi,
        "Speed ramp-ceiling gate",
    )?;
    Ok((site as u32, if variant == 0 { 2 } else { 0 }))
}

fn build_speed_stub(fallthrough: u32, exit: u32, idx_reg: u8) -> Result<Vec<u8>> {
    let flag_cell = FLAG_TABLE_BASE + Feature::Speed as u32;
    let mut a = Asm::with_target(thumb_asm::isa::Target::Thumb1);
    let patched = a.label();
    let oem = a.label();
    let decide = a.label();
    let go_exit = a.label();

    if idx_reg == 2 {
        a.push(0x0001); // push {r0}
        a.ldr_lit(0, flag_cell);
        a.ldrb_imm(0, 0, 0);
        a.cmp_imm(0, STATE_ON);
        a.beq(patched);
        a.cmp_imm(0, STATE_PASSTHROUGH);
        a.beq(oem);
        a.cmp_reg(2, 0);
        a.b(decide);
        a.bind(patched);
        a.cmp_imm(2, 0xFF);
        a.b(decide);
        a.bind(oem);
        a.cmp_imm(2, 0x32);
        a.bind(decide);
        a.pop(0x0001); // pop {r0}
        a.bhi(go_exit);
        a.ldr_lit(2, fallthrough | 1);
        a.bx(2);
        a.bind(go_exit);
        a.ldr_lit(2, exit | 1);
        a.bx(2);
    } else {
        a.push(0x0002); // push {r1}
        a.ldr_lit(1, flag_cell);
        a.ldrb_imm(1, 1, 0);
        a.cmp_imm(1, STATE_ON);
        a.beq(patched);
        a.cmp_imm(1, STATE_PASSTHROUGH);
        a.beq(oem);
        a.cmp_reg(0, 1);
        a.b(decide);
        a.bind(patched);
        a.cmp_imm(0, 0xFF);
        a.b(decide);
        a.bind(oem);
        a.cmp_imm(0, 0x32);
        a.bind(decide);
        a.pop(0x0002); // pop {r1}
        a.bhi(go_exit);
        a.ldr_lit(0, fallthrough | 1);
        a.bx(0);
        a.bind(go_exit);
        a.ldr_lit(0, exit | 1);
        a.bx(0);
    }
    a.finish().map_err(anyhow::Error::from)
}

// ── Region ────────────────────────────────────────────────────────────

fn emit_region(image: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let region_emitter = find_region_emitter(image)?;
    let region_site = region_emitter as usize + 6;
    let region_bytes = build_region_stub()?;
    let stub_va = free_space(out, region_bytes.len())?;
    commit_detour(out, region_site, stub_va, &region_bytes)?;
    Ok(())
}

fn find_region_emitter(image: &[u8]) -> Result<u32> {
    Ok(find_unique(image, REGION_EMIT_SIG, 0, image.len(), "RPC-state emitter")? as u32)
}

fn build_region_stub() -> Result<Vec<u8>> {
    const DVD_MASKS: [u8; 8] = [0xFE, 0xFD, 0xFB, 0xF7, 0xEF, 0xDF, 0xBF, 0x7F];
    const BD_MASKS: [u8; 3] = [0x01, 0x02, 0x04];

    let flag_cell = FLAG_TABLE_BASE + Feature::Region as u32;
    let mut a = Asm::with_target(thumb_asm::isa::Target::Thumb1);
    let region_free = a.label();
    let region_lock = a.label();
    let dvd_force = a.label();
    let bd_force = a.label();
    let oem = a.label();
    let tail = a.label();

    a.ldr_lit(3, flag_cell);
    a.ldrb_imm(3, 3, 0);
    a.cmp_imm(3, STATE_ON);
    a.beq(region_free);
    a.cmp_imm(3, STATE_OFF);
    a.beq(region_lock);
    a.cmp_imm(3, 0x11);
    a.blo(oem);
    a.cmp_imm(3, 0x19);
    a.blo(dvd_force);
    a.cmp_imm(3, REGION_BD_A);
    a.blo(oem);
    a.cmp_imm(3, REGION_BD_C + 1);
    a.blo(bd_force);

    a.bind(oem);
    a.strb_imm(2, 0, 8);
    a.mov_reg(3, 13);
    a.ldrb_imm(2, 3, 3);
    a.strb_imm(2, 0, 8);
    a.strb_imm(4, 0, 8);
    a.b(tail);

    a.bind(region_free);
    a.strb_imm(1, 0, 8);
    a.strb_imm(1, 0, 8);
    a.strb_imm(1, 0, 8);
    a.b(tail);

    a.bind(region_lock);
    a.strb_imm(2, 0, 8);
    a.movs_imm(2, 0xFF);
    a.strb_imm(2, 0, 8);
    a.strb_imm(4, 0, 8);
    a.b(tail);

    a.bind(dvd_force);
    let dvd = a.data_blob(DVD_MASKS.to_vec());
    a.strb_imm(2, 0, 8);
    a.subs_imm(3, 0x11);
    a.adr(2, dvd);
    a.ldrb_reg(2, 2, 3);
    a.strb_imm(2, 0, 8);
    a.strb_imm(4, 0, 8);
    a.b(tail);

    a.bind(bd_force);
    let bd = a.data_blob(BD_MASKS.to_vec());
    a.strb_imm(2, 0, 8);
    a.subs_imm(3, REGION_BD_A);
    a.adr(2, bd);
    a.ldrb_reg(2, 2, 3);
    a.strb_imm(2, 0, 8);
    a.strb_imm(4, 0, 8);
    a.b(tail);

    a.bind(tail);
    a.strb_imm(1, 0, 8);
    a.pop(0x0118); // pop {r3,r4,pc}
    a.finish().map_err(anyhow::Error::from)
}

// ── AKE (raw-read) ───────────────────────────────────────────────────

fn emit_ake(image: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let (anchor, variant) = find_unique_variant(
        image,
        &[AKE_GATE_SIG, AKE_GATE_SIG_NB, AKE_GATE_SIG_NB_V5],
        0,
        image.len(),
        "AACS AKE accept gate",
    )?;

    if variant == 0 {
        // Desktop: detour reject writer `movs r1,#1; b <back>` at anchor+12
        let reset_site = anchor + 12;
        let movs_hw = u16::from_le_bytes([image[reset_site], image[reset_site + 1]]);
        ensure!(
            movs_hw == 0x2101,
            "AKE reset writer not at 0x{reset_site:x}"
        );
        let b_at = reset_site + 2;
        let b_hw = u16::from_le_bytes([image[b_at], image[b_at + 1]]);
        ensure!((b_hw & 0xF800) == 0xE000, "AKE `b` not at 0x{b_at:x}");
        let mut disp = (b_hw & 0x7FF) as i32;
        if disp >= 0x400 {
            disp -= 0x800;
        }
        let back = (b_at as i32 + 4 + disp * 2) as u32;
        let bytes = build_ake_stub_desktop(back)?;
        let stub_va = free_space(out, bytes.len())?;
        commit_detour(out, reset_site, stub_va, &bytes)?;
    } else {
        // NB / V5: detour shared `bl set_agid_state`
        let bl_site = if variant == 1 {
            anchor + 12
        } else {
            anchor + 14
        };
        let back = thumb::decode_bl(image, bl_site)
            .ok_or_else(|| anyhow!("NB AKE: no `bl set_agid_state` at 0x{bl_site:x}"))?;
        let bytes = build_ake_stub_nb(back)?;
        let stub_va = free_space(out, bytes.len())?;
        commit_detour(out, bl_site, stub_va, &bytes)?;
    }

    Ok(())
}

fn build_ake_stub_desktop(back: u32) -> Result<Vec<u8>> {
    let flag_cell = FLAG_TABLE_BASE + Feature::Encryption as u32;
    let mut a = Asm::with_target(thumb_asm::isa::Target::Thumb1);
    let accept = a.label();
    let done = a.label();
    a.ldr_lit(2, flag_cell);
    a.ldrb_imm(2, 2, 0);
    a.cmp_imm(2, STATE_OFF);
    a.beq(accept);
    a.movs_imm(1, 1); // OEM: state 1
    a.b(done);
    a.bind(accept);
    a.movs_imm(1, 6); // forced: state 6 (authenticated)
    a.bind(done);
    a.ldr_lit(2, back | 1);
    a.bx(2);
    a.finish().map_err(anyhow::Error::from)
}

fn build_ake_stub_nb(back: u32) -> Result<Vec<u8>> {
    let flag_cell = FLAG_TABLE_BASE + Feature::Encryption as u32;
    let mut a = Asm::with_target(thumb_asm::isa::Target::Thumb1);
    let force = a.label();
    let done = a.label();
    a.ldr_lit(2, flag_cell);
    a.ldrb_imm(2, 2, 0);
    a.cmp_imm(2, STATE_OFF);
    a.beq(force);
    a.b(done); // preserve r1 as-is (OEM path)
    a.bind(force);
    a.movs_imm(1, 6); // forced: state 6
    a.bind(done);
    a.ldr_lit(2, back | 1);
    a.bx(2);
    a.finish().map_err(anyhow::Error::from)
}

// ── OEM PEEK/POKE helpers ────────────────────────────────────────────

fn probe_oem(scsi: &mut dyn ScsiTransport) -> Result<(), UnlockError> {
    match oem_peek_word(scsi, 4) {
        Ok(_) => Ok(()),
        Err(e) => {
            tracing::warn!(
                target: "freemkv::disc",
                phase = "mediatek_oem_probe_failed",
                "drive does not respond to OEM PEEK; cannot apply runtime patch"
            );
            Err(e)
        }
    }
}

fn cross_check_peek(scsi: &mut dyn ScsiTransport, image: &[u8]) -> Result<(), UnlockError> {
    let actual = oem_peek_word(scsi, 4)?;
    if actual != image[4..8] {
        tracing::warn!(
            target: "freemkv::disc",
            phase = "mediatek_address_mismatch",
            "PEEK/READ-BUFFER address spaces differ; POKE would patch the wrong copy"
        );
        return Err(UnlockError::NotApplicable);
    }
    Ok(())
}

fn oem_poke_word(scsi: &mut dyn ScsiTransport, addr: u32, value: u32) -> Result<(), UnlockError> {
    let cdb = mediatek_optical::cdb::oem_poke(addr, value);
    let mut empty = [0u8; 0];
    match scsi.execute(&cdb, DataDirection::None, &mut empty, 5_000) {
        Ok(r) if r.status == 0 => Ok(()),
        Ok(r) => {
            tracing::warn!(
                target: "freemkv::disc",
                phase = "mediatek_poke_reject",
                addr,
                status = r.status,
                "OEM POKE rejected"
            );
            Err(UnlockError::NotApplicable)
        }
        Err(e) => {
            if is_dead_bus(&e) {
                return Err(UnlockError::Transport);
            }
            Err(UnlockError::NotApplicable)
        }
    }
}

fn oem_poke_byte(scsi: &mut dyn ScsiTransport, addr: u32, value: u8) -> Result<(), UnlockError> {
    let cdb = mediatek_optical::cdb::oem_poke_byte((addr >> 24) as u8, addr & 0x00FF_FFFF, value);
    let mut empty = [0u8; 0];
    match scsi.execute(&cdb, DataDirection::None, &mut empty, 5_000) {
        Ok(r) if r.status == 0 => Ok(()),
        Ok(_) => Err(UnlockError::NotApplicable),
        Err(e) => {
            if is_dead_bus(&e) {
                return Err(UnlockError::Transport);
            }
            Err(UnlockError::NotApplicable)
        }
    }
}

fn oem_peek_word(scsi: &mut dyn ScsiTransport, addr: u32) -> Result<[u8; 4], UnlockError> {
    let cdb = mediatek_optical::cdb::oem_peek(addr);
    let mut buf = [0u8; mediatek_optical::cdb::OEM_PEEK_LEN];
    match scsi.execute(&cdb, DataDirection::FromDevice, &mut buf, 5_000) {
        Ok(r) if r.status == 0 && r.bytes_transferred == mediatek_optical::cdb::OEM_PEEK_LEN => {
            buf.reverse();
            Ok(buf)
        }
        Ok(_) => Err(UnlockError::NotApplicable),
        Err(e) => {
            if is_dead_bus(&e) {
                return Err(UnlockError::Transport);
            }
            Err(UnlockError::NotApplicable)
        }
    }
}

fn oem_peek_byte(scsi: &mut dyn ScsiTransport, addr: u32) -> Result<u8, UnlockError> {
    let cdb = mediatek_optical::cdb::oem_peek_byte((addr >> 24) as u8, addr & 0x00FF_FFFF);
    let mut buf = [0u8; 1];
    match scsi.execute(&cdb, DataDirection::FromDevice, &mut buf, 5_000) {
        Ok(r) if r.status == 0 && r.bytes_transferred >= 1 => Ok(buf[0]),
        Ok(_) => Err(UnlockError::NotApplicable),
        Err(e) => {
            if is_dead_bus(&e) {
                return Err(UnlockError::Transport);
            }
            Err(UnlockError::NotApplicable)
        }
    }
}

// ── DRAM write (OEM POKE) ────────────────────────────────────────────

fn write_patches(scsi: &mut dyn ScsiTransport, prepared: &Prepared) -> Result<(), UnlockError> {
    let mut words = 0u32;
    let mut loose = 0u32;
    for patch in &prepared.patches {
        let base = patch.offset;
        let data = &patch.data;
        let mut off = 0usize;
        while off < data.len() && ((base + off as u32) & 3) != 0 {
            oem_poke_byte(scsi, base + off as u32, data[off])?;
            off += 1;
            loose += 1;
        }
        while off + 4 <= data.len() {
            let addr = base + off as u32;
            let value =
                u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
            oem_poke_word(scsi, addr, value)?;
            off += 4;
            words += 1;
        }
        while off < data.len() {
            oem_poke_byte(scsi, base + off as u32, data[off])?;
            off += 1;
            loose += 1;
        }
    }
    tracing::debug!(
        target: "freemkv::disc",
        phase = "mediatek_patches_poked",
        words,
        loose,
        "patches written via OEM POKE ({words} words + {loose} bytes)"
    );
    Ok(())
}

// ── Read-back verification (OEM PEEK) ────────────────────────────────

fn verify_patches(scsi: &mut dyn ScsiTransport, prepared: &Prepared) -> Result<(), UnlockError> {
    for (i, patch) in prepared.patches.iter().enumerate() {
        let base = patch.offset;
        let data = &patch.data;
        let mut off = 0usize;
        while off < data.len() && ((base + off as u32) & 3) != 0 {
            let addr = base + off as u32;
            let actual = oem_peek_byte(scsi, addr)?;
            if actual != data[off] {
                tracing::warn!(
                    target: "freemkv::disc",
                    phase = "mediatek_verify_mismatch",
                    patch_index = i,
                    addr,
                    "byte verify failed"
                );
                return Err(UnlockError::NotApplicable);
            }
            off += 1;
        }
        while off + 4 <= data.len() {
            let addr = base + off as u32;
            let actual = oem_peek_word(scsi, addr)?;
            let expected = [data[off], data[off + 1], data[off + 2], data[off + 3]];
            if actual != expected {
                tracing::warn!(
                    target: "freemkv::disc",
                    phase = "mediatek_verify_mismatch",
                    patch_index = i,
                    addr,
                    "word verify failed"
                );
                return Err(UnlockError::NotApplicable);
            }
            off += 4;
        }
        while off < data.len() {
            let addr = base + off as u32;
            let actual = oem_peek_byte(scsi, addr)?;
            if actual != data[off] {
                tracing::warn!(
                    target: "freemkv::disc",
                    phase = "mediatek_verify_mismatch",
                    patch_index = i,
                    addr,
                    "byte verify failed"
                );
                return Err(UnlockError::NotApplicable);
            }
            off += 1;
        }
    }
    tracing::debug!(
        target: "freemkv::disc",
        phase = "mediatek_patches_verified",
        "all patches verified via OEM PEEK"
    );
    Ok(())
}

// ── Transport adapter ─────────────────────────────────────────────────

struct TransportAdapter<'a> {
    scsi: &'a mut dyn ScsiTransport,
    last_sense: Option<(u8, u8, u8)>,
}

#[derive(Debug)]
struct AdapterError {
    is_dead_bus: bool,
}

impl std::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_dead_bus {
            write!(f, "dead bus")
        } else {
            write!(f, "command rejected")
        }
    }
}

impl<'a> TransportAdapter<'a> {
    fn new(scsi: &'a mut dyn ScsiTransport) -> Self {
        Self {
            scsi,
            last_sense: None,
        }
    }
}

impl mediatek_optical::drive::Transport for TransportAdapter<'_> {
    type Error = AdapterError;

    fn exec(
        &mut self,
        cdb: &[u8],
        data: mediatek_optical::drive::Data<'_>,
    ) -> Result<usize, Self::Error> {
        self.last_sense = None;
        match data {
            mediatek_optical::drive::Data::In(buf) => {
                match self
                    .scsi
                    .execute(cdb, DataDirection::FromDevice, buf, 5_000)
                {
                    Ok(r) if r.status == 0 => Ok(r.bytes_transferred),
                    Ok(r) => {
                        let sense = crate::scsi::ScsiSense::from_buf(&r.sense);
                        self.last_sense = Some((sense.sense_key(), sense.asc(), sense.ascq()));
                        Err(AdapterError { is_dead_bus: false })
                    }
                    Err(e) => {
                        let dead = is_dead_bus(&e);
                        if let Some(s) = e.sense.as_ref() {
                            let sense = crate::scsi::ScsiSense::from_buf(s);
                            self.last_sense = Some((sense.sense_key(), sense.asc(), sense.ascq()));
                        }
                        Err(AdapterError { is_dead_bus: dead })
                    }
                }
            }
            mediatek_optical::drive::Data::None => {
                let mut empty = [0u8; 0];
                match self
                    .scsi
                    .execute(cdb, DataDirection::None, &mut empty, 5_000)
                {
                    Ok(_) => Ok(0),
                    Err(e) => Err(AdapterError {
                        is_dead_bus: is_dead_bus(&e),
                    }),
                }
            }
            mediatek_optical::drive::Data::Out(bytes) => {
                let mut data = bytes.to_vec();
                match self
                    .scsi
                    .execute(cdb, DataDirection::ToDevice, &mut data, 5_000)
                {
                    Ok(_) => Ok(bytes.len()),
                    Err(e) => Err(AdapterError {
                        is_dead_bus: is_dead_bus(&e),
                    }),
                }
            }
        }
    }

    fn sense(&self) -> Option<(u8, u8, u8)> {
        self.last_sense
    }
}
