//! Simulator-driven plugin tests (M2 exit criteria, host side):
//! register → patch → callback-error rollback → clean unload, plus
//! dependency UUID gating, disable args, and reserved capabilities.

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::assertions_on_constants)]

use rilu_abi::Status;
use rilu_host::sim::Sim;
use rilu_plugin::prelude::*;

const BASE: u64 = 0x10_0000;
const TARGET: u64 = BASE + 0x100;

fn sim_with_target() -> Sim {
    let mut mem = vec![0u8; 0x4000];
    // push rbp; mov rbp,rsp; ret at TARGET
    mem[0x100..0x105].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0xc3]);
    let sim = Sim::new(BASE, mem);
    sim.map_symbol("_test_target", TARGET, BASE + 0x4000, true);
    sim.map_symbol("_test_data", BASE + 0x200, BASE + 0x4000, false);
    sim
}

#[derive(Debug, Default)]
struct TestPlugin {
    saw_kext: bool,
}

const TEST_UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
];

fn hex_uuid_bytes(b: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for x in b {
        let _ = write!(out, "{x:02x}");
    }
    out
}

#[rilu_plugin(
    id = "dev.rilu.plugin.simtest",
    name = "SimTest",
    capabilities = "kernel_patch, kext_patch, kext_watch, symbol_read, boot_args",
    deps = [
        ("com.example.Driver", "2.0.0", "0123456789abcdef1032547698badcfe"),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["rilu.simtestoff"],
)]
impl Plugin for TestPlugin {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }

    fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        let target = ctx.symbol(&["_test_target"])?;
        let mut expected = [0u8; 1];
        ctx.read(target, 0, &mut expected)?;
        ctx.patch(Patch::nop(target, 0, &expected).description("nop push rbp (sim test)"))?;
        Ok(())
    }

    fn on_kext_loaded(&mut self, ctx: &mut Context<'_>, kext: &KextInfo<'_>) -> Result<()> {
        self.saw_kext = true;
        ctx.log_info("simtest: dependency loaded");
        let _ = (kext.identifier(), kext.version(), kext.uuid());
        Ok(())
    }

    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {
        ctx.revert_all()
    }
}

#[test]
fn macro_generates_expected_manifest() {
    assert_eq!(PLUGIN_META.identifier, "dev.rilu.plugin.simtest");
    assert_eq!(PLUGIN_META.name, "SimTest");
    assert_eq!(PLUGIN_META.min_host, 0x0001_0000);
    assert_eq!(PLUGIN_META.max_macos, 0);
    let deps = PLUGIN_META.dependencies;
    assert_eq!(deps.len(), 1);
    let first_dep = deps.first().expect("one dep");
    assert_eq!(first_dep.uuid, TEST_UUID);
    assert_eq!(first_dep.size, 64);
    assert!(PLUGIN_META.capabilities & rilu_abi::CAP_KERNEL_PATCH != 0);
    assert!(PLUGIN_META.capabilities & rilu_abi::CAP_BOOT_ARGS != 0);
    assert_eq!(PLUGIN_META.disable_args.len(), 1);
}

#[test]
fn register_patch_and_clean_unload() {
    let mut sim = sim_with_target();
    let token = sim.register(PLUGIN_META).expect("register");
    assert_ne!(token, 0);
    let mut plugin = TestPlugin::default();
    sim.call_on_patcher_ready(&mut plugin)
        .expect("patcher ready");
    assert_eq!(sim.byte_at(TARGET), 0x90);
    assert!(sim.has_live_patch("nop push rbp (sim test)"));
    sim.call_on_stop(&mut plugin).expect("stop");
    assert_eq!(sim.byte_at(TARGET), 0x55);
    assert_eq!(sim.live_patch_count(), 0);
}

#[test]
fn missing_symbol_fails_closed_no_write() {
    let sim = sim_with_target();
    // No _test_target mapped in a fresh sim.
    let sim2 = Sim::new(BASE, vec![0x55u8; 0x4000]);
    let _ = sim;
    let mut sim2 = sim2;
    sim2.register(PLUGIN_META).expect("register");
    let mut plugin = TestPlugin::default();
    let err = sim2.call_on_patcher_ready(&mut plugin);
    assert_eq!(err, Err(Status::NOT_FOUND));
    assert_eq!(sim2.byte_at(TARGET), 0x55);
    assert!(*sim2.quarantined.borrow());
}

#[test]
fn callback_error_rolls_back_patches() {
    #[derive(Debug, Default)]
    struct BadPlugin;
    impl Plugin for BadPlugin {
        fn init(_ctx: &Context<'_>) -> Result<Self> {
            Ok(Self)
        }
        fn on_patcher_ready(&mut self, ctx: &mut Context<'_>) -> Result<()> {
            let target = ctx.symbol(&["_test_target"])?;
            let mut expected = [0u8; 1];
            ctx.read(target, 0, &mut expected)?;
            ctx.patch(Patch::nop(target, 0, &expected).description("bad plugin nop"))?;
            Err(Status::INTERNAL)
        }
    }
    let mut sim = sim_with_target();
    sim.register(PLUGIN_META).expect("register");
    let mut plugin = BadPlugin;
    assert_eq!(
        sim.call_on_patcher_ready(&mut plugin),
        Err(Status::INTERNAL)
    );
    assert_eq!(sim.byte_at(TARGET), 0x55, "patch must be rolled back");
    assert_eq!(sim.live_patch_count(), 0);
}

#[test]
fn kext_uuid_mismatch_blocks_delivery() {
    let mut sim = sim_with_target();
    sim.register(PLUGIN_META).expect("register");
    let mut plugin = TestPlugin::default();
    let wrong = sim.load_kext("com.example.Driver", "2.5.0", [0xaa; 16]);
    assert_eq!(
        sim.deliver_kext_loaded(&mut plugin, wrong),
        Err(Status::MISMATCH)
    );
    assert!(!plugin.saw_kext);
    let right = sim.load_kext("com.example.Driver", "2.5.0", TEST_UUID);
    sim.deliver_kext_loaded(&mut plugin, right)
        .expect("deliver");
    assert!(plugin.saw_kext);
    let _ = hex_uuid_bytes(&TEST_UUID);
}

#[test]
fn disable_arg_makes_plugin_inert() {
    let mut sim = sim_with_target();
    sim.set_boot_arg("rilu.simtestoff", "1");
    assert_eq!(sim.register(PLUGIN_META), Err(Status::DISABLED));
}

#[test]
fn reserved_capability_is_unsupported() {
    let mut sim = sim_with_target();
    let mut meta = PLUGIN_META;
    meta.capabilities |= rilu_abi::CAP_USER_PATCH_RESERVED;
    assert_eq!(sim.register(meta), Err(Status::UNSUPPORTED));
}
