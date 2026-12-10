//! Platform-service backend traits (implemented by `rilu-murky` for the
//! kernel and by test doubles on the host/`Sim`).
//!
//! Buffer convention (ABI §7.9): backends report `TooSmall(required)`
//! instead of truncating; the hack layer maps that to
//! `INVALID_ARGUMENT` with the required length surfaced to the caller.

use rilu_abi::Status;

/// Outcome of a backend buffer read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendRead {
    /// Bytes written.
    Done(usize),
    /// Buffer too small; payload needs this many bytes.
    TooSmall(usize),
}

/// `IORegistry` property backend (vtable dispatch is E6/VM-gated in murky).
pub trait DeviceBackend {
    /// Read property `key` of the device at `device_path` into `out`.
    /// # Errors
    /// Backend `Status` on failure.
    fn property(&self, device_path: &str, key: &str, out: &mut [u8])
    -> Result<BackendRead, Status>;
}

/// EFI runtime variable backend (read-only in v1; trampoline is VM-gated).
pub trait EfiBackend {
    /// Read variable `name` into `out`.
    /// # Errors
    /// Backend `Status` on failure.
    fn variable(&self, name: &str, out: &mut [u8]) -> Result<BackendRead, Status>;
}

/// NVRAM backend (allowlist + policy enforced in `rilu-hack`).
pub trait NvramBackend {
    /// Read variable `name` into `out`.
    /// # Errors
    /// Backend `Status` on failure.
    fn get(&self, name: &str, out: &mut [u8]) -> Result<BackendRead, Status>;
    /// Write variable `name`.
    /// # Errors
    /// Backend `Status` on failure.
    fn set(&self, name: &str, value: &[u8]) -> Result<(), Status>;
}

/// Config-root file backend (1 MiB cap enforced in `rilu-hack`).
pub trait FileBackend {
    /// Read `path` (already validated relative) into `out`.
    /// # Errors
    /// Backend `Status` on failure.
    fn read(&self, path: &str, out: &mut [u8]) -> Result<BackendRead, Status>;
}

/// Outcome of a buffer-capable hack service call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRead {
    /// Bytes written to the caller's buffer.
    Done(usize),
    /// Caller buffer too small; `required` bytes needed (ABI convention:
    /// glue writes this to `*out_len` and returns `INVALID_ARGUMENT`).
    TooSmall(usize),
}
