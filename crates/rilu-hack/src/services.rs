//! Platform service stubs (M3 fills these in).
//!
//! Each entry point checks the plugin's granted capability first
//! (fail-closed `UNSUPPORTED` when absent), then returns
//! `UNSUPPORTED` until the M3 implementation lands. The ABI shapes are
//! final: `(buffer, in/out len)` conventions per `abi.md` §7.8/§7.9.

use rilu_abi::Status;

/// Device property read placeholder.
/// # Errors
/// `UNSUPPORTED` when the capability is absent or the service is unimplemented (M3).
pub fn device_property(token: u32, _out_len: &mut u64) -> Result<(), Status> {
    if crate::registry::capability_has(token, rilu_abi::CAP_DEVICE_INFO) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Err(Status::UNSUPPORTED)
}

/// EFI variable read placeholder.
/// # Errors
/// `UNSUPPORTED` when the capability is absent or the service is unimplemented (M3).
pub fn efi_variable(token: u32, _out_len: &mut u64) -> Result<(), Status> {
    if crate::registry::capability_has(token, rilu_abi::CAP_EFI_RUNTIME) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Err(Status::UNSUPPORTED)
}

/// NVRAM read placeholder.
/// # Errors
/// `UNSUPPORTED` when the capability is absent or the service is unimplemented (M3).
pub fn nvram_get(token: u32, _out_len: &mut u64) -> Result<(), Status> {
    if crate::registry::capability_has(token, rilu_abi::CAP_NVRAM_READ) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Err(Status::UNSUPPORTED)
}

/// NVRAM write placeholder (also needs `rilu.nvram=1` policy at M3).
/// # Errors
/// `UNSUPPORTED` when the capability is absent or the service is unimplemented (M3).
pub fn nvram_set(token: u32) -> Result<(), Status> {
    if crate::registry::capability_has(token, rilu_abi::CAP_NVRAM_WRITE) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Err(Status::UNSUPPORTED)
}

/// Config-root file read placeholder.
/// # Errors
/// `UNSUPPORTED` when the capability is absent or the service is unimplemented (M3).
pub fn file_read(token: u32, _out_len: &mut u64) -> Result<(), Status> {
    if crate::registry::capability_has(token, rilu_abi::CAP_FILE_READ) == 0 {
        return Err(Status::UNSUPPORTED);
    }
    Err(Status::UNSUPPORTED)
}
