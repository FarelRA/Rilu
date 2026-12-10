//! Patch engine over the pristine journal: declarative patches only
//! (ADR-0005). Plugins describe patches with exact expected bytes; this
//! layer (with `rilu-murky`) performs them transactionally.
//!
//! Semantics (dangerous parts, per plan):
//! - Text patches require the `mp_cpus_call` rendezvous; unavailable or
//!   unprovable quiesce ⇒ `UNSUPPORTED`, no write.
//! - Data patches go through CR0.WP clearing inside `KernelMemory`.
//! - Expected bytes are re-checked at write time (TOCTOU); overlap with
//!   live patches is rejected; every commit/revert is journaled with a
//!   generation counter and a human-readable description.
//! - A callback that fails is the registry's concern (M2): the journal
//!   offers `revert_all(owner)` for rollback/quarantine.

use rilu_abi::Status;
use rilu_murky::{CpuRendezvous, KernelMemory};
use rilu_pristine::journal::{MemoryAccess, PatchKind, TextRendezvous};

use crate::{HostState, with_host};

/// Apply a byte/replacement patch at `addr` for plugin `owner`.
/// `is_text` selects rendezvous (text) vs CR0.WP (data) execution.
///
/// # Errors
/// Journal statuses propagate (`MISMATCH`, `UNSUPPORTED`, `NO_MEMORY`, …).
pub fn apply(
    owner: u32,
    addr: u64,
    kind: PatchKind,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
) -> Result<u32, Status> {
    with_host(|state: &mut HostState| {
        apply_kernel(
            state,
            owner,
            addr,
            kind,
            expected,
            replacement,
            description,
            is_text,
        )
    })
}

/// Engine core over an explicit state + memory + rendezvous (host-testable
/// against mock memory without touching the global kernel state).
/// # Errors
/// Propagates journal/memory statuses (see [`Journal::commit`]).
#[allow(clippy::too_many_arguments)] // mirrors PatchRequestV1 fields
pub fn apply_in<M: MemoryAccess, R: TextRendezvous>(
    state: &mut HostState,
    owner: u32,
    addr: u64,
    kind: PatchKind,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
    mem: &M,
    rendezvous: Option<&R>,
) -> Result<u32, Status> {
    let id = state.journal.stage(
        owner,
        addr,
        kind,
        expected,
        replacement,
        description,
        is_text,
    )?;
    state.journal.commit(
        id,
        mem,
        is_text,
        rendezvous.map(|r| -> &dyn TextRendezvous { r }),
    )?;
    Ok(id)
}

/// Convenience form of [`apply`] against the real kernel memory/rendezvous.
#[allow(clippy::too_many_arguments)]
fn apply_kernel(
    state: &mut HostState,
    owner: u32,
    addr: u64,
    kind: PatchKind,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
) -> Result<u32, Status> {
    apply_in(
        state,
        owner,
        addr,
        kind,
        expected,
        replacement,
        description,
        is_text,
        &KernelMemory,
        Some(&CpuRendezvous),
    )
}

/// Revert one patch by id (owner-checked).
///
/// # Errors
/// `NOT_FOUND` for unknown/foreign/stale ids, `MISMATCH` when target
/// bytes changed since commit.
pub fn revert(owner: u32, id: u32) -> Result<(), Status> {
    with_host(|state: &mut HostState| {
        let is_owned = state
            .journal
            .records()
            .iter()
            .any(|r| r.id == id && r.owner == owner);
        if !is_owned {
            return Err(Status::NOT_FOUND);
        }
        state.journal.revert(id, &KernelMemory)
    })
}

/// Revert all of `owner`'s patches in reverse order (rollback path used
/// by `on_stop` and by quarantine after a callback error).
///
/// # Errors
/// First revert error encountered, if any.
pub fn revert_all(owner: u32) -> Result<(), Status> {
    with_host(|state: &mut HostState| state.journal.revert_all(owner, &KernelMemory))
}

/// Total live patches. Non-zero ⇒ `kmod_stop` must refuse unload.
#[must_use]
pub fn live_patch_count() -> usize {
    with_host(|state: &mut HostState| state.journal.live_count())
}

/// Live patches for one plugin owner.
#[must_use]
pub fn live_patch_count_for(owner: u32) -> usize {
    with_host(|state: &mut HostState| state.journal.live_count_for(owner))
}

/// Wire-form entry used by the (M2) registry: validate the request's
/// scalar rules via the ABI types, resolve nothing raw, then apply.
/// M1 implements Bytes/Nop/Fill/Pointer-to-address (address resolution
/// from `SymbolId` lands with the registry in M2); Jump is translated
/// to a 5-byte relative jump by the caller-side planner in M2.
/// # Errors
/// Propagates journal/memory statuses.
pub fn apply_bytes(
    owner: u32,
    addr: u64,
    expected: &[u8],
    replacement: &[u8],
    description: &[u8],
    is_text: bool,
) -> Result<u32, Status> {
    with_host(|state: &mut HostState| {
        apply_kernel(
            state,
            owner,
            addr,
            PatchKind::Bytes,
            expected,
            replacement,
            description,
            is_text,
        )
    })
}
