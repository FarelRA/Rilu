# examples/

The reference plugin, in two crates (see `docs/src/guide/plugin-handbook.md` §2):

| Crate | Role |
|---|---|
| [rilu-plugin-example](rilu-plugin-example/) | author crate — `#![forbid(unsafe_code)]`, the only code a plugin author writes |
| [rilu-plugin-example-kext](rilu-plugin-example-kext/) | generated glue — one `export_kext!` invocation, never edit |

Real plugins live in their own repositories, not here.
