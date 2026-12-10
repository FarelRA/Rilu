//! `#[rilu_plugin]` proc-macro.
//!
//! Expands an `impl Plugin for X` block into itself plus safe manifest
//! statics in the author crate:
//! - `PLUGIN_META: rilu_plugin::PluginMeta`
//! - `PLUGIN_DEPENDENCIES: [rilu_abi::KextDependencyV1; N]`
//! - `PLUGIN_DISABLE_ARGS: [rilu_abi::StrRef; M]`
//!
//! The macro never generates exported symbols, a panic handler, an
//! allocator, or callback shims (ADR-0006) — `rilu-plugin-sys` owns those
//! in the generated glue crate. Capability/run-mode/version strings are
//! parsed and packed at expansion time; malformed input is a compile
//! error, never a silent default.
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::pedantic)]

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::{Expr, ItemImpl, Lit, Meta, Token};

fn err(msg: &str) -> syn::Error {
    syn::Error::new(proc_macro2::Span::call_site(), msg.to_string())
}

fn get_str(args: &Punctuated<Meta, Token![,]>, key: &str) -> Result<Option<String>, syn::Error> {
    for item in args {
        if let Meta::NameValue(nv) = item
            && nv.path.is_ident(key)
        {
            if let Expr::Lit(syn::ExprLit {
                lit: Lit::Str(s), ..
            }) = &nv.value
            {
                return Ok(Some(s.value()));
            }
            return Err(err(&format!("{key} must be a string literal")));
        }
    }
    Ok(None)
}

fn parse_capabilities(s: &str) -> Result<u64, syn::Error> {
    let mut bits: u64 = 0;
    for name in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        bits |= match name {
            "kernel_patch" => 1 << 0,
            "kext_patch" => 1 << 1,
            "kext_watch" => 1 << 2,
            "symbol_read" => 1 << 3,
            "user_patch" => 1 << 4,
            "process_events" => 1 << 5,
            "device_info" => 1 << 6,
            "efi_runtime" => 1 << 7,
            "nvram_read" => 1 << 8,
            "nvram_write" => 1 << 9,
            "file_read" => 1 << 10,
            "boot_args" => 1 << 11,
            other => return Err(err(&format!("unknown capability {other:?}"))),
        };
    }
    Ok(bits)
}

fn parse_run_modes(s: &str) -> Result<u32, syn::Error> {
    let mut bits: u32 = 0;
    for name in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        bits |= match name {
            "normal" => 1,
            "recovery" => 2,
            "safe" => 4,
            other => return Err(err(&format!("unknown run mode {other:?}"))),
        };
    }
    Ok(bits)
}

fn pack_version(s: &str, key: &str) -> Result<u32, syn::Error> {
    if s == "0" || s == "0.0.0" {
        return Ok(0);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(err(&format!(
            "{key} must be \"major.minor.patch\" or \"0\""
        )));
    }
    let mut packed: u32 = 0;
    for (i, part) in parts.iter().enumerate() {
        let v: u32 = part
            .parse()
            .map_err(|_| err(&format!("{key} component {part:?} is not a number")))?;
        if v > 255 {
            return Err(err(&format!("{key} component {part:?} exceeds 255")));
        }
        packed |= v << (16 - 8 * i);
    }
    Ok(packed)
}

fn hex_uuid(s: &str) -> Result<[u8; 16], syn::Error> {
    if s.is_empty() {
        return Ok([0u8; 16]);
    }
    if s.len() != 32 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(err("dependency uuid must be \"\" (any) or 32 hex digits"));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| err("dependency uuid is not valid hex"))?;
        out[i] = byte;
    }
    Ok(out)
}

struct Dep {
    identifier: String,
    min_version: String,
    uuid: [u8; 16],
    require_uuid: bool,
}

fn parse_deps(args: &Punctuated<Meta, Token![,]>) -> Result<Vec<Dep>, syn::Error> {
    let mut deps = Vec::new();
    for item in args {
        if let Meta::NameValue(nv) = item {
            if !nv.path.is_ident("deps") {
                continue;
            }
            let inner: Expr = nv.value.clone();
            let Expr::Array(arr) = inner else {
                return Err(err(
                    "deps must be an array of (id, min_version, uuid) tuples",
                ));
            };
            for elem in arr.elems {
                let Expr::Tuple(tuple) = elem else {
                    return Err(err("each dep must be a 3-tuple (id, min_version, uuid)"));
                };
                if tuple.elems.len() != 3 {
                    return Err(err("each dep must be a 3-tuple (id, min_version, uuid)"));
                }
                let mut lits = Vec::new();
                for e in &tuple.elems {
                    let Lit::Str(s) = (match e {
                        Expr::Lit(syn::ExprLit { lit, .. }) => lit,
                        _ => return Err(err("dep fields must be string literals")),
                    }) else {
                        return Err(err("dep fields must be string literals"));
                    };
                    lits.push(s.value());
                }
                let uuid = hex_uuid(&lits[2])?;
                deps.push(Dep {
                    identifier: lits[0].clone(),
                    min_version: lits[1].clone(),
                    require_uuid: !lits[2].is_empty(),
                    uuid,
                });
            }
        }
    }
    Ok(deps)
}

fn parse_disable_args(args: &Punctuated<Meta, Token![,]>) -> Result<Vec<String>, syn::Error> {
    let mut out = Vec::new();
    for item in args {
        if let Meta::NameValue(nv) = item {
            if !nv.path.is_ident("disable_args") {
                continue;
            }
            let inner: Expr = nv.value.clone();
            let Expr::Array(arr) = inner else {
                return Err(err("disable_args must be an array of strings"));
            };
            for elem in arr.elems {
                if let Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(s), ..
                }) = elem
                {
                    out.push(s.value());
                } else {
                    return Err(err("disable_args entries must be string literals"));
                }
            }
        }
    }
    Ok(out)
}

/// `#[rilu_plugin(...)] impl Plugin for X { ... }` — see
/// `docs/src/guide/plugin-handbook.md` §3 for the attribute grammar.
#[proc_macro_attribute]
pub fn rilu_plugin(attr: TokenStream, item: TokenStream) -> TokenStream {
    match expand(attr.into(), item.into()) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

fn expand(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
) -> syn::Result<proc_macro2::TokenStream> {
    let args = Punctuated::<Meta, Token![,]>::parse_terminated.parse2(attr)?;
    let impl_block: ItemImpl = syn::parse2(item.clone())?;

    // Watch-unload is wired only when the plugin actually handles it.
    let watches_unload = impl_block
        .items
        .iter()
        .any(|it| matches!(it, syn::ImplItem::Fn(m) if m.sig.ident == "on_kext_unloaded"));

    let id = get_str(&args, "id")?.ok_or_else(|| err("rilu_plugin requires id = \"...\""))?;
    let name = get_str(&args, "name")?.ok_or_else(|| err("rilu_plugin requires name = \"...\""))?;
    let caps = parse_capabilities(&get_str(&args, "capabilities")?.unwrap_or_default())?;
    let min_host = pack_version(
        &get_str(&args, "min_host")?.unwrap_or_else(|| "0".into()),
        "min_host",
    )?;
    let max_host = pack_version(
        &get_str(&args, "max_host")?.unwrap_or_else(|| "0".into()),
        "max_host",
    )?;
    let min_macos = pack_version(
        &get_str(&args, "min_macos")?.unwrap_or_else(|| "0".into()),
        "min_macos",
    )?;
    let max_macos = pack_version(
        &get_str(&args, "max_macos")?.unwrap_or_else(|| "0".into()),
        "max_macos",
    )?;
    let run_modes =
        parse_run_modes(&get_str(&args, "run_modes")?.unwrap_or_else(|| "normal".into()))?;
    let deps = parse_deps(&args)?;
    let disable_args = parse_disable_args(&args)?;
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());

    let dep_items = deps.iter().map(|d| {
        let ident = &d.identifier;
        let minv = &d.min_version;
        let uuid_bytes = d.uuid;
        let uuid = quote! { [#(#uuid_bytes),*] };
        let mut flags: u32 = 1; // REQUIRED
        if d.require_uuid {
            flags |= 2;
        }
        if watches_unload {
            flags |= 4;
        }
        quote! {
            ::rilu_plugin::KextDependencyV1 {
                size: 64,
                abi: ::rilu_plugin::AbiVersion { major: 1, minor: 0 },
                flags: #flags,
                reserved: 0,
                identifier: ::rilu_plugin::StrRef { ptr: if #ident.is_empty() { ::core::ptr::null() } else { #ident.as_ptr() }, len: #ident.len() as u64 },
                min_version: ::rilu_plugin::StrRef { ptr: if #minv.is_empty() { ::core::ptr::null() } else { #minv.as_ptr() }, len: #minv.len() as u64 },
                uuid: #uuid,
            }
        }
    });
    let dep_count = deps.len();
    let disable_items = disable_args.iter().map(|a| {
        quote! {
            ::rilu_plugin::StrRef { ptr: if #a.is_empty() { ::core::ptr::null() } else { #a.as_ptr() }, len: #a.len() as u64 }
        }
    });
    let disable_count = disable_args.len();
    let meta_ident = format_ident!("PLUGIN_META");
    let deps_ident = format_ident!("PLUGIN_DEPENDENCIES");
    let disable_ident = format_ident!("PLUGIN_DISABLE_ARGS");

    Ok(quote! {
        #impl_block

        #[doc(hidden)]
        #[allow(clippy::as_conversions)]
        pub const #deps_ident: [::rilu_plugin::KextDependencyV1; #dep_count] = [
            #(#dep_items),*
        ];

        #[doc(hidden)]
        #[allow(clippy::as_conversions)]
        pub const #disable_ident: [::rilu_plugin::StrRef; #disable_count] = [
            #(#disable_items),*
        ];

        /// Plugin manifest (generated by `#[rilu_plugin]`; do not edit).
        pub const #meta_ident: ::rilu_plugin::PluginMeta = ::rilu_plugin::PluginMeta {
            identifier: #id,
            name: #name,
            version: #version,
            capabilities: #caps,
            min_host: #min_host,
            max_host: #max_host,
            min_macos: #min_macos,
            max_macos: #max_macos,
            run_modes: #run_modes,
            dependencies: &#deps_ident,
            disable_args: &#disable_ident,
        };
    })
}
