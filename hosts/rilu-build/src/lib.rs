//! Host-side build helper used by plugin `build.rs` files (M2) and by
//! `cargo xtask package` (M0): generates the kext `Info.plist` from a small
//! metadata struct so the descriptor and the plist cannot drift.
//!
//! The generated plist always carries `CFBundleExecutable`, uses an
//! `IOResources`/`IOBSD` personality with `IOClass = RiluService` for the
//! host kext, and **never** sets `OSKernelResource=true` (that flag makes
//! XNU skip `kmod_start`; see `docs/src/guide/plugin-handbook.md` §8).

// Host tool: runs at build time on the developer machine, never in the kext.
#![allow(clippy::print_stdout)]
#![allow(clippy::pedantic)]
#![allow(clippy::print_stderr)]
#![deny(missing_docs)]

/// Bundle metadata rendered into `Info.plist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlistMeta {
    /// `CFBundleIdentifier`.
    pub identifier: String,
    /// `CFBundleExecutable` (the Mach-O name in `Contents/MacOS/`).
    pub executable: String,
    /// `CFBundleVersion` / `CFBundleShortVersionString`.
    pub version: String,
    /// `IOProviderClass` for the personality (`IOResources` for the host).
    pub provider_class: String,
    /// `IOClass` for the personality (`RiluService` for the host kext).
    pub io_class: String,
    /// Whether to declare `dev.rilu.Rilu` in `OSBundleLibraries_x86_64`.
    /// Plugins need it; the host bundle itself must not list itself.
    pub include_self_library: bool,
}

impl Default for PlistMeta {
    fn default() -> Self {
        Self {
            identifier: "dev.rilu.Rilu".to_string(),
            executable: "Rilu".to_string(),
            version: "1.0.0".to_string(),
            provider_class: "IOResources".to_string(),
            io_class: "RiluService".to_string(),
            include_self_library: false,
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

const KPI_BUNDLES: &[&str] = &[
    "com.apple.kpi.bsd",
    "com.apple.kpi.dsep",
    "com.apple.kpi.iokit",
    "com.apple.kpi.libkern",
    "com.apple.kpi.mach",
    "com.apple.kpi.unsupported",
];

/// Render a complete `Info.plist`. Deterministic: no timestamps, no host
/// data. Callers must generate it **before** signing (signing seals it).
#[must_use]
pub fn render_plist(meta: &PlistMeta) -> String {
    let mut libs = String::new();
    if meta.include_self_library {
        use std::fmt::Write as _;
        let _ = writeln!(libs, "\t\t<key>dev.rilu.Rilu</key><string>1.0.0</string>");
    }
    for bundle in KPI_BUNDLES {
        use std::fmt::Write as _;
        let _ = writeln!(libs, "\t\t<key>{bundle}</key><string>10.0.0</string>");
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n\
\t<key>CFBundleIdentifier</key><string>{id}</string>\n\
\t<key>CFBundleExecutable</key><string>{exe}</string>\n\
\t<key>CFBundlePackageType</key><string>KEXT</string>\n\
\t<key>CFBundleVersion</key><string>{ver}</string>\n\
\t<key>CFBundleShortVersionString</key><string>{ver}</string>\n\
\t<key>OSBundleCompatibleVersion</key><string>1.0.0</string>\n\
\t<key>OSBundleRequired</key><string>Root</string>\n\
\t<key>OSBundleLibraries_x86_64</key>\n\t<dict>\n\
{libs}\t</dict>\n\
\t<key>IOKitPersonalities</key>\n\t<dict>\n\
\t\t<key>{id}</key>\n\t\t<dict>\n\
\t\t\t<key>CFBundleIdentifier</key><string>{id}</string>\n\
\t\t\t<key>IOClass</key><string>{cls}</string>\n\
\t\t\t<key>IOMatchCategory</key><string>Rilu</string>\n\
\t\t\t<key>IOProviderClass</key><string>{prov}</string>\n\
\t\t\t<key>IOResourceMatch</key><string>IOBSD</string>\n\
\t\t</dict>\n\t</dict>\n\
</dict>\n</plist>\n",
        id = xml_escape(&meta.identifier),
        exe = xml_escape(&meta.executable),
        ver = xml_escape(&meta.version),
        cls = xml_escape(&meta.io_class),
        prov = xml_escape(&meta.provider_class),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_has_executable_and_no_os_kernel_resource() {
        let plist = render_plist(&PlistMeta::default());
        assert!(plist.contains("<key>CFBundleExecutable</key><string>Rilu</string>"));
        assert!(plist.contains("<key>IOProviderClass</key><string>IOResources</string>"));
        assert!(!plist.contains("OSKernelResource"));
    }
}
