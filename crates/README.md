# crates/

Shipped kernel crates and the plugin SDK. Directory name always equals package name; manifests land at M0.

| Crate | Layer | Publish |
|---|---|---|
| [rilu](rilu/) | entry glue | no |
| [rilu-abi](rilu-abi/) | leaf ABI | yes |
| [rilu-pristine](rilu-pristine/) | kernel (pure) | no |
| [rilu-murky](rilu-murky/) | kernel (unsafe bridge) | no |
| [rilu-hack](rilu-hack/) | kernel (technique) | no |
| [rilu-plugin](rilu-plugin/) | plugin SDK | yes |
| [rilu-plugin-macros](rilu-plugin-macros/) | plugin SDK | yes |
| [rilu-plugin-sys](rilu-plugin-sys/) | plugin glue | no |

Dependency direction: `rilu-pristine` ← `rilu-murky` ← `rilu-hack` ← `rilu`; `rilu-abi` is a leaf; SDK crates depend only on `rilu-abi` (+ `rilu-plugin-sys` for glue).
