//! Fuzz target: arbitrary bytes as ABI descriptor/patch structs must
//! validate without panic (scalar validation never dereferences).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut desc_bytes = [0u8; core::mem::size_of::<rilu_abi::PluginDescriptorV1>()];
    let take = data.len().min(desc_bytes.len());
    desc_bytes[..take].copy_from_slice(&data[..take]);
    let desc: rilu_abi::PluginDescriptorV1 = unsafe { core::mem::transmute(desc_bytes) };
    let _ = desc.validate_scalars();
    let _ = desc.unsupported_capabilities();

    let mut patch_bytes = [0u8; core::mem::size_of::<rilu_abi::PatchRequestV1>()];
    let rest = &data[take.min(data.len())..];
    let take2 = rest.len().min(patch_bytes.len());
    patch_bytes[..take2].copy_from_slice(&rest[..take2]);
    let req: rilu_abi::PatchRequestV1 = unsafe { core::mem::transmute(patch_bytes) };
    let _ = req.validate_scalars();
});
