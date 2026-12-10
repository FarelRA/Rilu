//! `rilu-host` CLI: hexagonal host tools (testing-and-ci §8.2).
//!
//! Subcommands:
//! - `macho audit [--allowlist FILE] [--kind host|plugin|generic]
//!   [--instructions|--no-instructions] <Mach-O>`
//! - `abi snapshot [--out FILE]` / `abi check --snapshot FILE` / `abi print`
//! - `plist generate [--out FILE] [--identifier ID] [--executable NAME]
//!   [--version V] [--io-class C] [--provider-class P]`

#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![allow(clippy::pedantic)]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use rilu_host::abi;
use rilu_host::instr;
use rilu_host::macho::{self, AuditOptions};

// Minimal hand-rolled arg parsing: this is a host tool with four verbs;
// a full parser crate would be a host-only dependency with no payoff here.
type ParsedArgs = (
    Vec<String>,
    std::collections::HashMap<String, String>,
    Vec<String>,
);

fn parse(args: &[String]) -> Result<ParsedArgs, String> {
    let mut positional = Vec::new();
    let mut valued: std::collections::HashMap<String, String> = Default::default();
    let mut flags = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(eq) = arg.find('=')
            && arg.starts_with("--")
        {
            valued.insert(arg[2..eq].to_string(), arg[eq + 1..].to_string());
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            let key = arg.strip_prefix("--").unwrap_or(arg);
            match next_is_value(args, i + 1) {
                true => {
                    let v = args.get(i + 1).ok_or("missing value")?;
                    valued.insert(key.to_string(), v.clone());
                    i += 2;
                }
                false => {
                    flags.push(key.to_string());
                    i += 1;
                }
            }
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }
    Ok((positional, valued, flags))
}

fn next_is_value(args: &[String], idx: usize) -> bool {
    // Value flags are known by name; bare flags never consume the next arg.
    matches!(
        args.get(idx - 1).map(String::as_str),
        Some(
            "--allowlist"
                | "--kind"
                | "--out"
                | "--snapshot"
                | "--identifier"
                | "--executable"
                | "--version"
                | "--io-class"
                | "--provider-class"
                | "--from"
                | "--to"
        )
    )
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rilu-host: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "--help" || argv[0] == "-h" {
        println!(
            "usage:\n  rilu-host macho audit [--allowlist F] [--kind host|plugin|generic] [--instructions] <Mach-O>\n  rilu-host abi snapshot [--out F] | abi check --snapshot F | abi print\n  rilu-host plist generate [--out F] [--identifier ID] [--executable NAME] [--version V]"
        );
        return Ok(ExitCode::SUCCESS);
    }
    match argv[0].as_str() {
        "macho" => macho_cmd(&argv[1..]),
        "abi" => abi_cmd(&argv[1..]),
        "plist" => plist_cmd(&argv[1..]),
        "vm" => vm_cmd(&argv[1..]),
        "migrate-lilu" => migrate_cmd(&argv[1..]),
        other => Err(format!("unknown command {other} (try macho|abi|plist|vm)")),
    }
}

fn macho_cmd(args: &[String]) -> Result<ExitCode, String> {
    if args.first().map(String::as_str) != Some("audit") {
        return Err("usage: rilu-host macho audit [options] <Mach-O>".into());
    }
    let (pos, valued, flags) = parse(&args[1..])?;
    let path = pos.first().ok_or("missing Mach-O path")?;
    let kind = valued.get("kind").map(String::as_str).unwrap_or("host");
    let allowlist = match valued.get("allowlist") {
        Some(p) => Some(read_allowlist(Path::new(p))?),
        None => None,
    };
    let instructions = !flags.iter().any(|f| f == "no-instructions")
        && (flags.iter().any(|f| f == "instructions") || kind == "host" || kind == "plugin");
    let opts = match kind {
        "host" => AuditOptions {
            allowlist,
            require_host_api: true,
            require_kmod_info: true,
            require_stack_protector: true,
            ..Default::default()
        },
        "plugin" => AuditOptions {
            allowlist,
            require_plugin_api: true,
            require_kmod_info: true,
            require_stack_protector: true,
            ..Default::default()
        },
        "generic" => AuditOptions {
            allowlist,
            require_kmod_info: true,
            ..Default::default()
        },
        other => return Err(format!("unknown --kind {other} (host|plugin|generic)")),
    };

    let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let report = macho::audit(&data, &opts)?;
    println!("file: {path}");
    println!("undefined symbols: {}", report.undefined.len());
    for u in &report.undefined {
        println!("  undef {u}");
    }
    let mut errors = report.errors.clone();
    for w in &report.warnings {
        println!("WARN: {w}");
    }
    if instructions {
        let parsed = macho::MachO::parse(&data)?;
        let violations = instr::scan_macho(&parsed);
        for v in &violations {
            errors.push(format!(
                "banned instruction {} at {:#x} in {}: {}",
                v.mnemonic, v.addr, v.section, v.reason
            ));
        }
        println!("instruction violations: {}", violations.len());
    }
    for e in &errors {
        println!("ERROR: {e}");
    }
    if errors.is_empty() {
        println!("OK: kext structure looks loadable by kxld");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("FAIL: {} error(s)", errors.len());
        Ok(ExitCode::FAILURE)
    }
}

fn read_allowlist(path: &Path) -> Result<BTreeSet<String>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

fn abi_cmd(args: &[String]) -> Result<ExitCode, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (pos, valued, _flags) = parse(&args[1.min(args.len())..])?;
    let _ = pos;
    match sub {
        "snapshot" => {
            let text = abi::snapshot_json();
            match valued.get("out") {
                Some(out) => {
                    std::fs::write(out, &text).map_err(|e| format!("write {out}: {e}"))?;
                    println!("wrote {out}");
                }
                None => print!("{text}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        "check" => {
            let path = valued
                .get("snapshot")
                .ok_or("--snapshot FILE is required")?;
            let committed =
                std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            let generated = abi::snapshot_json();
            if committed == generated {
                println!("abi snapshot OK: {path} matches generated layout");
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!("abi snapshot MISMATCH: {path} differs from generated layout");
                eprintln!("regenerate with: rilu-host abi snapshot --out {path}");
                Ok(ExitCode::FAILURE)
            }
        }
        "print" => {
            print!("{}", abi::print_lines());
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(format!(
            "usage: rilu-host abi snapshot [--out F] | abi check --snapshot F | abi print (got {sub:?})"
        )),
    }
}

/// VM rig controller (testing-and-ci §8.2): this code runs *outside* the
/// VM (controller); the DUT (VM) runs only `Rilu.kext` + scenario.
/// Configuration via env: `RILU_VM_HOST` (ssh target), `RILU_VM_USER`.
/// Without a configured self-hosted Intel Mac / QEMU rig this reports
/// the missing pieces and fails — kernel behavior is never faked here.
fn vm_target() -> Result<String, String> {
    match std::env::var("RILU_VM_HOST") {
        Ok(host) if !host.is_empty() => {
            let user = std::env::var("RILU_VM_USER").unwrap_or_default();
            Ok(if user.is_empty() {
                host
            } else {
                format!("{user}@{host}")
            })
        }
        _ => Err(
            "VM rig not configured: set RILU_VM_HOST (and RILU_VM_USER) to a \
             self-hosted Intel Mac or QEMU/OpenCore DUT with restricted SSH. \
             See docs/src/guide/testing-and-ci.md §8."
                .to_string(),
        ),
    }
}

fn vm_ssh(target: &str, remote: &str) -> Result<String, String> {
    let out = std::process::Command::new("ssh")
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=accept-new",
            target,
            remote,
        ])
        .output()
        .map_err(|e| format!("spawn ssh: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!(
            "ssh {target} `{remote}` failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn vm_cmd(args: &[String]) -> Result<ExitCode, String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "status" => {
            let target = vm_target()?;
            let uname = vm_ssh(&target, "uname -a")?;
            println!("DUT {target}: {}", uname.trim());
            let loaded = vm_ssh(
                &target,
                "kmutil showloaded 2>/dev/null | grep -i rilu || true",
            )?;
            println!("rilu kexts:\n{}", loaded.trim());
            Ok(ExitCode::SUCCESS)
        }
        "collect" => {
            let target = vm_target()?;
            let (_pos, valued, _flags) = parse(&args[1..])?;
            let out_dir = valued
                .get("out")
                .cloned()
                .unwrap_or_else(|| "vm-logs".to_string());
            std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
            let log = vm_ssh(
                &target,
                "log show --last 30m --predicate 'eventMessage CONTAINS \"rilu\"' 2>/dev/null || true",
            )?;
            let path = Path::new(&out_dir).join("rilu.log");
            std::fs::write(&path, &log).map_err(|e| e.to_string())?;
            println!("wrote {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(
            "usage: rilu-host vm status | vm collect [--out DIR] (env RILU_VM_HOST/RILU_VM_USER)"
                .to_string(),
        ),
    }
}

/// Migration report (M5): diff undefined-symbol sets of a Lilu kext
/// binary against a Rilu kext binary. Shared imports are candidates for
/// the host allowlist; Lilu-only names list what a migration must solve
/// through the SDK instead of direct imports.
fn migrate_cmd(args: &[String]) -> Result<ExitCode, String> {
    let (_pos, valued, _flags) = parse(args)?;
    let from = valued
        .get("from")
        .ok_or("--from <Lilu binary> is required")?;
    let to = valued.get("to").ok_or("--to <Rilu binary> is required")?;
    let report = rilu_host::migrate::report(Path::new(from), Path::new(to))?;
    match valued.get("out") {
        Some(out) => {
            std::fs::write(out, &report).map_err(|e| format!("write {out}: {e}"))?;
            println!("wrote {out}");
        }
        None => print!("{report}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn plist_cmd(args: &[String]) -> Result<ExitCode, String> {
    if args.first().map(String::as_str) != Some("generate") {
        return Err("usage: rilu-host plist generate [--out F] [options]".into());
    }
    let (_pos, valued, flags) = parse(&args[1..])?;
    let mut meta = rilu_build::PlistMeta::default();
    if flags.iter().any(|f| f == "include-host-library") {
        meta.include_self_library = true;
    }
    if let Some(v) = valued.get("identifier") {
        meta.identifier = v.clone();
    }
    if let Some(v) = valued.get("executable") {
        meta.executable = v.clone();
    }
    if let Some(v) = valued.get("version") {
        meta.version = v.clone();
    }
    if let Some(v) = valued.get("io-class") {
        meta.io_class = v.clone();
    }
    if let Some(v) = valued.get("provider-class") {
        meta.provider_class = v.clone();
    }
    let text = rilu_build::render_plist(&meta);
    match valued.get("out") {
        Some(out) => {
            std::fs::write(out, &text).map_err(|e| format!("write {out}: {e}"))?;
            println!("wrote {out}");
        }
        None => print!("{text}"),
    }
    Ok(ExitCode::SUCCESS)
}
