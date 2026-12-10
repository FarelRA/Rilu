//! Regression: empty `min_version` deps must generate null-ptr
//! `StrRef`s (ABI shape: null iff empty). Guest evidence: register
//! failed `INVALID_ARGUMENT` for an example plugin whose deps used
//! `""` `min_version` — the macro emitted a non-null ptr with len 0.

use rilu_plugin::prelude::*;

/// Dummy plugin exercising empty-min-version deps.
#[derive(Debug, Default)]
#[allow(dead_code)] // field only keeps the struct non-unit for lints
pub struct Dummy {
    ready: bool,
}

#[rilu_plugin(
    id = "dev.rilu.test.emptydep",
    name = "EmptyDep",
    capabilities = "symbol_read",
    deps = [
        ("com.example.AnyVersion", "", ""),
        ("com.example.Pinned", "1.2.3", ""),
    ],
    min_host = "1.0.0",
    max_host = "0",
    min_macos = "12.0.0",
    max_macos = "0",
    run_modes = "normal,recovery",
    disable_args = ["rilu.testoff"],
)]
impl Plugin for Dummy {
    fn init(_ctx: &Context<'_>) -> Result<Self> {
        Ok(Self::default())
    }
}

#[test]
#[allow(clippy::indexing_slicing)] // len asserted immediately above
fn empty_min_version_dep_is_abi_valid() {
    let deps = PLUGIN_DEPENDENCIES;
    assert_eq!(deps.len(), 2);
    for dep in &deps {
        assert_eq!(dep.validate_scalars(), Status::OK);
    }
    let first = &deps[0];
    assert_eq!(first.min_version.len, 0);
    assert!(first.min_version.ptr.is_null());
}

#[test]
fn meta_dependencies_match_generated_table() {
    assert_eq!(PLUGIN_META.dependencies.len(), PLUGIN_DEPENDENCIES.len());
    for (want, got) in PLUGIN_META
        .dependencies
        .iter()
        .zip(PLUGIN_DEPENDENCIES.iter())
    {
        assert_eq!(want.validate_scalars(), Status::OK);
        assert_eq!(got.identifier.len, want.identifier.len);
    }
}
