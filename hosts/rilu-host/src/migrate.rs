//! Lilu → Rilu migration report (M5 tooling).
//!
//! Diffs the undefined-symbol sets of a Lilu kext binary and a Rilu kext
//! binary using the same Mach-O parser as the audit gate. Output is a
//! deterministic Markdown report a migration engineer can paste into a
//! tracking issue.

use std::collections::BTreeSet;
use std::path::Path;

use crate::macho::MachO;

fn undefined_set(path: &Path) -> Result<BTreeSet<String>, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parsed = MachO::parse(&data)?;
    let mut set = BTreeSet::new();
    for sym in parsed.symbols()? {
        if sym.is_undefined() {
            set.insert(sym.name);
        }
    }
    Ok(set)
}

fn section(title: &str, items: &BTreeSet<String>) -> String {
    let mut out = format!("## {title} ({})\n\n", items.len());
    if items.is_empty() {
        out.push_str("_none_\n\n");
    } else {
        for item in items {
            out.push_str(&format!("- `{item}`\n"));
        }
        out.push('\n');
    }
    out
}

/// Build the migration report comparing `from` (Lilu) to `to` (Rilu).
pub fn report(from: &Path, to: &Path) -> Result<String, String> {
    let from_set = undefined_set(from)?;
    let to_set = undefined_set(to)?;
    let shared: BTreeSet<String> = from_set.intersection(&to_set).cloned().collect();
    let only_from: BTreeSet<String> = from_set.difference(&to_set).cloned().collect();
    let only_to: BTreeSet<String> = to_set.difference(&from_set).cloned().collect();
    let mut out = String::new();
    out.push_str("# Lilu → Rilu migration report\n\n");
    out.push_str(&format!(
        "- From (Lilu): `{}` ({} undefined symbols)\n",
        from.display(),
        from_set.len()
    ));
    out.push_str(&format!(
        "- To (Rilu): `{}` ({} undefined symbols)\n\n",
        to.display(),
        to_set.len()
    ));
    out.push_str("Shared imports are already on Rilu's allowlist path. ");
    out.push_str("Lilu-only imports must be replaced by SDK calls ");
    out.push_str("(`Context::symbol`, patches, services) during migration — ");
    out.push_str("direct KPI imports are rejected by the plugin audit.\n\n");
    out.push_str(&section("Shared undefined symbols", &shared));
    out.push_str(&section("Only in Lilu (migration work)", &only_from));
    out.push_str(&section("Only in Rilu (new surface to review)", &only_to));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/golden")
            .join(name)
    }

    #[test]
    fn report_diffs_golden_fixtures() {
        let report = report(
            &fixture("Lilu-1.7.2-x86_64"),
            &fixture("lld-preview-x86_64"),
        )
        .expect("report");
        assert!(report.contains("# Lilu → Rilu migration report"));
        assert!(
            report.contains("_IOLog"),
            "shared symbol listed: {report:.200}"
        );
        assert!(report.contains("## Shared undefined symbols"));
        assert!(report.contains("## Only in Lilu"));
    }
}
