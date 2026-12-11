# Rilu plugin ABI v1

Status: **draft specification for ABI 1.0**. Layout numbers below were generated from the
prototype Rust structs on 2026-12-06 and are committed as the starting point. Any change
must go through the snapshot process in §9.

This document is normative for the C boundary. If a Rust type and this document disagree,
the document wins until both are fixed and the version is bumped.

---

## 1. Goals

- A plugin written in Rust (the supported path) or C can call Rilu without knowing any Rust
  layout rule.
- A plugin cannot forge a pointer, call an arbitrary kernel function, or write arbitrary
  memory.
- A newer host can run an older plugin. An older host rejects a newer plugin with a clear
  status, not undefined behavior.
- Every field is size-prefixed or append-only. Nothing is reordered or reused.
- The ABI is small enough to audit by hand.

Non-goals: a stable Rust ABI (`abi_stable`), C++ compatibility, generic callbacks, or a
sandbox for malicious kexts.

---

## 2. Type inventory

All types are `#[repr(C)]` unless noted. Sizes are for x86_64. `u64` is used for lengths and
addresses even though `usize` is 64-bit, so a future port cannot silently change layout.

| Type | Size | Align | Notes |
|---|---:|---:|---|
| `AbiVersion { major: u16, minor: u16 }` | 4 | 2 | semantic ABI version |
| `StrRef { ptr: *const u8, len: u64 }` | 16 | 8 | non-owning UTF-8 bytes, not NUL-terminated |
| `SliceRef<T> { ptr: *const T, len: u64 }` | 16 | 8 | count, not bytes |
| `Status(u32)` | 4 | 4 | transparent newtype, not an enum |
| `Level(u32)` | 4 | 4 | log level |
| `Capability(u64)` | 8 | 8 | bitset |
| `SymbolId(u64)` | 8 | 8 | opaque host handle, not an address |
| `KextId(u64)` | 8 | 8 | opaque host handle |
| `PatchId(u32)` | 4 | 4 | host-assigned |
| `PluginToken(u32)` | 4 | 4 | host-assigned, never reused in a boot |
| `OsVersion` | 8 | 2 | marketing + Darwin version |
| `KextVersion` | 16 | 4 | major/minor/patch/build |
| `KextInfoV1` | 80 | 8 | copied by the host; opaque `KextId`, no raw address |
| `KextDependencyV1` | 64 | 8 | declared by the plugin; optional expected UUID |
| `PluginCallbacksV1` | 56 | 8 | six optional callbacks |
| `PluginDescriptorV1` | 184 | 8 | the plugin's manifest |
| `RegisterResultV1` | 24 | 8 | out-parameter for `register` |
| `HostApiV1` | 144 | 8 | the root table |
| `PatchRequestV1` | 104 | 8 | declarative patch |
| `ProcessEventV1` | 48 | 8 | exec event payload |
| `UserPatchRequestV1` | 104 | 8 | reserved for ABI 1.1; v1 returns `UNSUPPORTED` |

No other **top-level** types cross the boundary; the sub-tables in §7 and the
`TableHeader` prefix are the only additional shapes. If a new type is needed, it is added
with a new `...V1` name and a new size, never by changing an existing one.

### 2.1 String validation

A `StrRef` is valid when:

- `ptr.is_null() == (len == 0)`;
- `len <= MAX_STR` (4096 bytes for manifest strings, 256 for boot-arg names);
- the bytes are valid UTF-8 for manifest strings; filesystem paths use `PathRef` semantics
  where a future path type is defined, and v1 accepts UTF-8 only;
- the SDK canonicalizes an empty `""`/`&[]` to `{ null, 0 }`; a non-null pointer with
  `len == 0` is rejected;
- interior NUL is rejected in identifiers and boot-arg names; other strings may contain it
  but the host copies the bytes and adds a NUL when it needs a C string.

The host copies descriptor strings, slices, and dependencies into host-owned memory before
use. The plugin itself must stay loaded until `unregister` completes: its callbacks are
function pointers into the plugin, and calling them after unload is a kernel fault.

### 2.2 Slice validation

A `SliceRef<T>` is valid when:

- `ptr.is_null() == (len == 0)`;
- `len <= MAX_ITEMS` for the specific type (dependencies: 64; disable args: 16; expected
  bytes: 4096; replacement bytes: 4096);
- `len * size_of::<T>()` does not overflow;
- the pointer is aligned for `T`.

---

## 3. Versions and status codes

```rust
pub const RILU_ABI_MAJOR: u16 = 1;
pub const RILU_ABI_MINOR: u16 = 0;
```

Host acceptance rule:

```
plugin.abi.major == HOST_MAJOR
&& plugin.abi.minor <= HOST_MINOR
```

If the plugin is newer: `Status::INCOMPATIBLE`. If the plugin is older: accept, but the
plugin must check host capability/size fields before use. If the major differs:
`Status::INCOMPATIBLE` and a log line naming both versions.

Status values:

| Value | Name | Meaning |
|---:|---|---|
| 0 | `OK` | success |
| 1 | `INVALID_ARGUMENT` | null/length/UTF-8/alignment/size violation |
| 2 | `UNSUPPORTED` | capability/function not compiled in or not available |
| 3 | `NOT_FOUND` | symbol/kext/image/file/variable not found |
| 4 | `NO_MEMORY` | allocation failed |
| 5 | `BUSY` | lock/reentrancy/live patches prevent the operation |
| 6 | `WRONG_CONTEXT` | callback ran in an unsupported context |
| 7 | `TOO_LATE` | registration window closed |
| 8 | `INCOMPATIBLE` | ABI/OS/kext version mismatch |
| 9 | `DISABLED` | boot arg/policy disabled the plugin or capability |
| 10 | `MISMATCH` | expected bytes/UUID/version did not match |
| 11 | `IO` | file/EFI/NVRAM/device I/O failed |
| 12 | `INTERNAL` | host bug; safe fallback taken |

Unknown values from a newer plugin are logged as `INTERNAL(raw)`; they are never
transmuted into a Rust enum.

### 3.1 Bootstrap and linkage

Rilu exports exactly one data symbol, `RILU_HOST_API_V1` (Mach-O `_RILU_HOST_API_V1`), in
read-only data. A plugin imports it as an undefined symbol and resolves it through
`kxld` at kext load. The plugin's `Info.plist` must declare:

```xml
<key>CFBundleExecutable</key><string>Example</string>
<key>OSBundleLibraries_x86_64</key>
<dict>
  <key>dev.rilu.Rilu</key><string>1.0.0</string>
  <!-- com.apple.kpi.* -->
</dict>
```

The plugin also exports `_kmod_info` (for XNU) and `_RILU_PLUGIN_V1` (the same descriptor,
for static audit and tooling). `_RILU_PLUGIN_V1` is not a second runtime channel.

A plugin must not take a reference to the full `HostApiV1` type before checking `size`: an
older host may have a smaller table. It reads the first eight bytes as
`{ size: u32, abi: AbiVersion }`, checks `size >= 144` and `abi.major == 1`, and only then
reads the fields it needs. The SDK does this once in `rilu-plugin-sys`.

A **major** version mismatch is a link/load failure, not a status code: a V2 plugin imports
`RILU_HOST_API_V2`, which a V1 Rilu does not export, so `kxld` fails the load. Only **minor**
mismatches can return `INCOMPATIBLE`. A V2 host that wants to run V1 plugins must keep
exporting `RILU_HOST_API_V1` as a shim that reports `abi.major == 1`.

### 3.2 Plugin export contract

| Symbol | Exported by | Consumed by |
|---|---|---|
| `_kmod_info` | every kext | XNU `kxld`/`OSKext` |
| `_RILU_HOST_API_V1` | Rilu only | every plugin at link/load |
| `_RILU_PLUGIN_V1` | every Rilu plugin | audit/tooling; not a runtime API |
| `_kmod_start` / `_kmod_stop` | every kext (via `kmod_info`) | XNU lifecycle |

`KextDependencyV1` is the only dependency channel; there is no `KextApi` setter. The host
checks version and optional UUID before the callback.

---

## 4. Root table: `HostApiV1`

```rust
#[repr(C)]
pub struct HostApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub host_version: u32,        // 0xMM_mm_pp
    pub build_id: StrRef,
    pub log: unsafe extern "C" fn(level: u32, msg: StrRef),
    pub register: unsafe extern "C" fn(
        desc: *const PluginDescriptorV1,
        out: *mut RegisterResultV1,
    ) -> Status,
    pub unregister: unsafe extern "C" fn(token: u32) -> Status,
    pub capabilities: *const CapabilityApiV1,
    pub kernel: *const KernelApiV1,
    pub symbols: *const SymbolApiV1,
    pub patches: *const PatchApiV1,
    pub kexts: *const KextApiV1,
    pub user: *const UserApiV1,
    pub device: *const DeviceApiV1,
    pub efi: *const EfiApiV1,
    pub nvram: *const NvramApiV1,
    pub files: *const FileApiV1,
    pub boot: *const BootApiV1,
}
```

Offsets (verified by the prototype):

| Field | Offset |
|---|---:|
| `size` | 0 |
| `abi` | 4 |
| `host_version` | 8 |
| `build_id` | 16 |
| `log` | 32 |
| `register` | 40 |
| `unregister` | 48 |
| `capabilities` | 56 |
| `kernel` | 64 |
| `symbols` | 72 |
| `patches` | 80 |
| `kexts` | 88 |
| `user` | 96 |
| `device` | 104 |
| `efi` | 112 |
| `nvram` | 120 |
| `files` | 128 |
| `boot` | 136 |
| total | 144 |

Rules:

- `size` is the full table size. A plugin must check `size >= offset + sizeof(field)` before
  reading an optional tail field.
- `abi` is the host's ABI. A plugin checks major/minor.
- `build_id` is informational; do not parse it for compatibility.
- `log`, `register`, and `unregister` are required. They are non-optional function
  pointers. A missing root table is a hard load failure.
- Every sub-table pointer may be null. A null table means the capability is not compiled
  in; the SDK returns `UNSUPPORTED`.
- The table is immutable. The host never writes through the plugin's copy.

### 4.1 `log`

```rust
pub log: unsafe extern "C" fn(level: u32, msg: StrRef)
```

- `level`: 0 error, 1 warn, 2 info, 3 debug, 4 trace.
- The host validates the string, copies at most 4096 bytes, prefixes `Rilu: [sdk]`, and
  rate-limits.
- The plugin must not pass a pointer that can disappear while the call runs. A string
  literal or stack buffer is fine.
- The SDK's `ctx.log_info(format_args!(...))` formats into a fixed buffer and passes a
  valid `StrRef`.

### 4.2 `register`

```rust
pub register: unsafe extern "C" fn(
    desc: *const PluginDescriptorV1,
    out: *mut RegisterResultV1,
) -> Status
```

- Validates the descriptor, copies strings/dependencies, resolves the token, applies
  capability policy, and may call `on_patcher_ready` synchronously if the host is ready.
  The plugin must be prepared for this re-entrancy: it may be called before `register`
  returns, and it may not assume the token is stored yet.
- `out` is required. A null `out` returns `INVALID_ARGUMENT`; the return value wins if it
  disagrees with `out.status`.
- On success, fills `out` and returns `OK`.
- On failure, `out.status` is also set; the plugin must not use a token. If
  `on_patcher_ready` fails, registration is rolled back and the token is not valid.
- A second successful registration for the same plugin returns `BUSY`; this is not
  idempotent.
- The host releases its registry lock before calling `on_patcher_ready`.
- If a `disable_args` boot arg is present, `register` returns `DISABLED`, no callbacks run,
  and the plugin is loaded inert.

### 4.3 `unregister`

```rust
pub unregister: unsafe extern "C" fn(token: u32) -> Status
```

- Calls `on_stop` exactly once per registration, then reverts the plugin's patches in
  reverse order and releases the token.
- If `on_stop` returns `Err`, the host still attempts the revert and logs the callback
  status. On a retry, `on_stop` is not called again.
- Returns `BUSY` if any patch cannot be reverted or another callback is running. A plugin
  that receives `BUSY` must return `KERN_FAILURE` from `kmod_stop`, keeping the kext loaded.
- After success, the token is invalid. A quarantined plugin still follows this cleanup
  path; quarantine suppresses ordinary callbacks, not unregister.

---

## 5. Plugin manifest

```rust
#[repr(C)]
pub struct PluginDescriptorV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub flags: u32,
    pub capabilities: u64,
    pub min_host: u32,
    pub max_host: u32,
    pub min_macos: u32,
    pub max_macos: u32,
    pub run_modes: u32,
    pub identifier: StrRef,
    pub name: StrRef,
    pub version: StrRef,
    pub dependencies: SliceRef<KextDependencyV1>,
    pub disable_args: SliceRef<StrRef>,
    pub callbacks: PluginCallbacksV1,
}
```

Offsets:

| Field | Offset |
|---|---:|
| `size` | 0 |
| `abi` | 4 |
| `flags` | 8 |
| `capabilities` | 16 |
| `min_host` | 24 |
| `max_host` | 28 |
| `min_macos` | 32 |
| `max_macos` | 36 |
| `run_modes` | 40 |
| `identifier` | 48 |
| `name` | 64 |
| `version` | 80 |
| `dependencies` | 96 |
| `disable_args` | 112 |
| `callbacks` | 128 |
| total | 184 |

### 5.1 Field semantics

- `size`: must be at least the v1 size; larger values are accepted if the extra tail is
  recognized in a future minor.
- `abi`: the ABI the plugin was built against.
- `flags`: reserved, must be 0 in 1.0. Unknown flags cause `INVALID_ARGUMENT` (fail closed).
- `capabilities`: requested capabilities (see §6).
- `min_host`/`max_host`: packed `0xMM_mm_pp`; `0` means unbounded. The host compares its
  own version. `min_host` is usually the Rilu version the plugin was built for.
- `min_macos`/`max_macos`: packed marketing version (`26.0.0` = `0x1A_00_00`).
  `max = 0` means unbounded. The host compares the running macOS.
- `run_modes`: bitmask: 1 normal, 2 recovery/installer, 4 safe mode. The host grants only
  modes that are active and allowed.
- `identifier`: reverse-DNS, ASCII, 1–128 chars, unique per boot.
- `name`: human-readable, UTF-8, 1–64 chars.
- `version`: SemVer, 1–64 chars.
- `dependencies`: up to 64 kext dependencies.
- `disable_args`: up to 16 boot args; if any is present, the plugin is inert.
- `callbacks`: versioned callback table.

### 5.2 `KextDependencyV1` (size 64)

```rust
#[repr(C)]
pub struct KextDependencyV1 {
    pub size: u32,             // 64
    pub abi: AbiVersion,
    pub flags: u32,
    pub reserved: u32,         // 0
    pub identifier: StrRef,
    pub min_version: StrRef,
    pub uuid: [u8; 16],        // expected UUID when REQUIRE_UUID
}
```

- `identifier`: exact kext bundle identifier (`com.apple.driver...`).
- `min_version`: SemVer string, or empty for “any”.
- `flags`: bit 0 `REQUIRED`, bit 1 `REQUIRE_UUID`, bit 2 `WATCH_UNLOAD`. Reserved bits must
  be 0.
- `uuid`: the expected `LC_UUID` when `REQUIRE_UUID` is set. All-zero is invalid with the
  flag; all-zero without the flag means “identifier and version only”.
- `reserved`: must be 0.
- The host verifies the version and, when requested, the UUID **before** calling
  `on_kext_loaded`. A mismatch is `MISMATCH`; the dependency is not delivered.
- This type has a `size`/`abi` header because it is growing. The host reads it through
  `size` only after checking `size >= 64`; a smaller entry is `INVALID_ARGUMENT`.

### 5.3 `PluginCallbacksV1`

```rust
#[repr(C)]
pub struct PluginCallbacksV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub on_patcher_ready: Option<unsafe extern "C" fn(u32) -> Status>,
    pub on_kext_loaded: Option<unsafe extern "C" fn(
        u32, *const KextInfoV1,
    ) -> Status>,
    pub on_kext_unloaded: Option<unsafe extern "C" fn(
        u32, u64, // KextId
    ) -> Status>,
    pub on_user_ready: Option<unsafe extern "C" fn(u32) -> Status>,
    pub on_process_exec: Option<unsafe extern "C" fn(
        u32, *const ProcessEventV1,
    ) -> Status>,
    pub on_stop: Option<unsafe extern "C" fn(u32) -> Status>,
}
```

- Size 56, align 8.
- A null callback is absent.
- `on_patcher_ready` is called once, after registration, when Phase A is ready.
- `on_kext_loaded` is called for each declared dependency, including already-loaded ones.
- `on_kext_unloaded` is called when a declared dependency unloads; the second argument is
  the same opaque `KextId` delivered in `KextInfoV1.kext_id`, not an address or load tag.
- `on_user_ready` is called once after Phase B (device/EFI/NVRAM/FileIO services;
  v1 has no user patcher).
- `on_process_exec` is **reserved for ABI 1.1** and is never called in v1; the
  `PROCESS_EVENTS` capability bit (5) likewise returns `UNSUPPORTED` at register time.
- `on_stop` is called before unregister; it must not apply new patches.
- A callback returning an error causes the host to quarantine the plugin and revert its
  patches from that callback. No further callbacks are made.

### 5.4 `KextInfoV1` (size 80)

```rust
#[repr(C)]
pub struct KextInfoV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub load_tag: u32,
    pub size_bytes: u64,
    pub kext_id: u64,          // opaque KextId
    pub identifier: StrRef,
    pub version: StrRef,
    pub uuid: [u8; 16],
}
```

The host copies this struct and owns the string memory for the duration of the callback.
`kext_id` is the opaque `KextId` used by `PatchRequestV1.kext` and passed back in
`on_kext_unloaded`; `load_tag` is diagnostic only. It deliberately contains **no raw
address** and no symbol table; plugins resolve symbols through `SymbolApiV1`.

### 5.5 Lifecycle and callback context

The registration state machine is:

```
unloaded -> register -> (DISABLED | registered)
registered -> on_patcher_ready -> on_kext_loaded* -> on_user_ready -> on_stop -> unregistered
                     |                    |
                     +-> error -> quarantine -> on_stop -> unregistered
```

| Callback | Context | May allocate? | May sleep? | May patch? |
|---|---|---|---|---|
| `on_patcher_ready` | kernel thread, after Phase A | yes, bounded | yes | yes |
| `on_kext_loaded` | kext load path, XNU kext lock released | no | no | yes, data/text with rendezvous |
| `on_kext_unloaded` | kext unload path | no | no | no new patches; revert only |
| `on_user_ready` | Phase B kernel thread | yes, bounded | yes | yes |
| `on_process_exec` | exec path (reserved, ABI 1.1) | no | no | no |
| `on_stop` | unregister path | no | no | no new patches |

Callbacks are short and non-blocking. The host releases its registry lock before every
callback. A callback that needs long work must not be a v1 plugin; there is no plugin thread
API. The plugin must not retain a `KextInfoV1` pointer or its strings after the callback.

---

## 6. Capabilities

A `u64` bitset. The host publishes which bits it implements in `CapabilityApiV1`; the plugin
still declares what it needs.

| Bit | Name | Host module | Notes |
|---:|---|---|---|
| 0 | `KERNEL_PATCH` | `hack::patch` | kernel text/data |
| 1 | `KEXT_PATCH` | `hack::patch` | kext text/data |
| 2 | `KEXT_WATCH` | `hack::kext` | declared deps only |
| 3 | `SYMBOL_READ` | `hack::symbols` | resolve + bounded read |
| 4 | *(reserved)* | — | user patching; ABI 1.1 |
| 5 | *(reserved)* | — | process events; ABI 1.1 |
| 6 | `DEVICE_INFO` | `hack::device` | IORegistry properties |
| 7 | `EFI_RUNTIME` | `hack::efi` | read-only EFI variables |
| 8 | `NVRAM_READ` | `hack::nvram` | allowlist |
| 9 | `NVRAM_WRITE` | `hack::nvram` | allowlist + `rilu.nvram=1` policy |
| 10 | `FILE_READ` | `hack::file` | config root, 1 MiB max |
| 11 | `BOOT_ARGS` | `hack::boot` | read-only |

Bits 12–63 are reserved. A plugin that sets a reserved bit gets `INVALID_ARGUMENT`. A host
that does not implement a requested bit returns `UNSUPPORTED`. There is no debug downgrade:
a missing capability is fail closed.

---

## 7. Sub-tables

Every sub-table starts with:

```rust
pub struct TableHeader {
    pub size: u32,
    pub abi: AbiVersion,
}
```

A function field is readable only when `table.size >= offset_of(field) + 8`. The SDK
provides `has_field!(table, field)`.

### 7.1 `CapabilityApiV1` (size 16)

```rust
pub struct CapabilityApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub has: Option<unsafe extern "C" fn(token: u32, cap: u64) -> u8>,
}
```

`has` returns 1 if the plugin's granted set contains `cap`, else 0.

### 7.2 `KernelApiV1` (size 32)

```rust
pub struct KernelApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub os_version: Option<unsafe extern "C" fn(*mut OsVersion) -> Status>,
    pub run_mode: Option<unsafe extern "C" fn() -> u32>,
    pub kernel_collection: Option<unsafe extern "C" fn() -> u8>,
}
```

`os_version` writes `OsVersion`; the plugin passes a valid pointer. `run_mode` returns the
active bitmask. `kernel_collection` returns 1 on macOS 11+.

### 7.3 `SymbolApiV1` (size 40)

```rust
pub struct SymbolApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub resolve: Option<unsafe extern "C" fn(
        token: u32,
        names: SliceRef<StrRef>,
        out: *mut u64,
    ) -> Status>,
    pub resolve_in_kext: Option<unsafe extern "C" fn(
        token: u32,
        kext: u64,                 // KextId from KextInfoV1
        names: SliceRef<StrRef>,
        out: *mut u64,
    ) -> Status>,
    pub read: Option<unsafe extern "C" fn(
        token: u32,
        symbol: u64,
        offset: u64,
        out: *mut u8,
        len: u64,
    ) -> Status>,
    pub symbol_size: Option<unsafe extern "C" fn(
        token: u32,
        symbol: u64,
        out: *mut u64,
    ) -> Status>,
}
```

- `resolve` tries names in order in kernel and allowed kext regions, returns the first valid
  symbol as an opaque `SymbolId`. The symbol must be in a known region and have a valid
  section/type.
- `resolve_in_kext` is the same, restricted to the named `KextId`. It requires
  `SYMBOL_READ` and a declared dependency.
- `read` copies at most `len` bytes from `symbol + offset`; `offset + len` must be within
  the symbol's region. It never accepts a raw address.
- `symbol_size` writes the symbol's size (or 0 if unknown).
- A symbol handle is valid until the owning image unloads and carries a generation. After
  unload, operations return `NOT_FOUND`, never a stale address.

### 7.4 `PatchApiV1` (size 32)

```rust
pub struct PatchApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub apply: Option<unsafe extern "C" fn(
        token: u32,
        request: *const PatchRequestV1,
        out: *mut u32,
    ) -> Status>,
    pub revert: Option<unsafe extern "C" fn(token: u32, patch: u32) -> Status>,
    pub revert_all: Option<unsafe extern "C" fn(token: u32) -> Status>,
}
```

`apply` validates and commits a patch, returning a `PatchId`. `revert` restores one.
`revert_all` reverts the plugin's patches in reverse order. All are transactional per
callback.

### 7.5 `PatchRequestV1` (size 104)

```rust
pub struct PatchRequestV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub kind: u32,            // 0 bytes, 1 pointer, 2 jump, 3 nop, 4 fill
    pub flags: u32,           // reserved, 0
    pub target_kind: u32,     // 0 symbol, 1 kext
    pub reserved0: u32,
    pub symbol: u64,          // SymbolId
    pub kext: u64,            // KextId
    pub offset: u64,
    pub expected: SliceRef<u8>,
    pub replacement: SliceRef<u8>,
    pub replacement_symbol: u64,
    pub description: StrRef,
}
```

Offsets: `kind` 8, `symbol` 24, `expected` 48, `replacement` 64,
`replacement_symbol` 80, `description` 88.

Rules:

- `kind = 0` (`Bytes`): `expected` and `replacement` are non-empty and equal length; the
  range must start/end on instruction boundaries for text.
- `kind = 1` (`PointerToSymbol`): `expected` is exactly 8 bytes containing the current
  pointer; `replacement_symbol` must be a live `SymbolId` owned by this plugin. The host
  resolves it to an address; the request never contains an address. The target must be
  8-byte aligned in data.
- `kind = 2` (`JumpToSymbol`): `expected` must cover the whole decoded overwritten sequence
  (at least 5 bytes); the target must be a function entry resolved to a live `SymbolId`.
  Rilu writes a 5-byte `E9 rel32` if in range, NOP-pads the remainder, and returns
  `UNSUPPORTED` outside ±2 GiB. This is a one-way redirect; it cannot call the original.
- `kind = 3` (`Nop`): `expected` is non-empty; `replacement` is empty; the host fills with
  `0x90`.
- `kind = 4` (`Fill`): `expected` is non-empty; `replacement` is exactly one byte, repeated
  over the expected range.
- `description` is copied into host-owned journal memory; max 128 bytes.
- `symbol`, `kext`, and `replacement_symbol` are per-plugin, generation-checked opaque
  handles. Unknown, foreign, or expired handles return `NOT_FOUND`; they are never written
  as addresses.

### 7.6 `KextApiV1` (size 32)

```rust
pub struct KextApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub version: Option<unsafe extern "C" fn(
        token: u32, id: StrRef, out: *mut KextVersion,
    ) -> Status>,
    pub is_loaded: Option<unsafe extern "C" fn(token: u32, id: StrRef) -> u8>,
    pub uuid: Option<unsafe extern "C" fn(
        token: u32, id: StrRef, out: *mut u8,
    ) -> Status>,
}
```

`KextVersion` is 16 bytes (four `u32`s). `uuid` writes 16 bytes. Only declared dependencies
are visible. `KextId` is obtained from `KextInfoV1.kext_id`; the API above resolves by
identifier for diagnostics, not for arbitrary kext enumeration.

### 7.6b `ProcessEventV1` (size 48, reserved for ABI 1.1)

```rust
pub struct ProcessEventV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub pid: u32,
    pub flags: u32,
    pub image_uuid: [u8; 16],
    pub path: StrRef,
}
```

`flags` bit 0 means the image is restricted; bit 1 means the exec is a replacement. The
host owns the memory and the slice is valid only for the callback. `path` is the resolved
executable path, truncated to 4096 bytes.

### 7.7 `UserApiV1` (size 24, reserved)

`UserApiV1` and `UserPatchRequestV1` are reserved for ABI 1.1. **v1 always returns
`UNSUPPORTED`.** Lilu's own user patcher is disabled on Big Sur and newer, so there is no
macOS 26 parity behavior to preserve. A future version must define explicit process
identity, shared-cache copy-on-write semantics, and per-process rollback.

### 7.8 `DeviceApiV1` (size 16)

```rust
pub struct DeviceApiV1 {
    pub size: u32,
    pub abi: AbiVersion,
    pub get_property: Option<unsafe extern "C" fn(
        token: u32,
        device_path: StrRef,
        key: StrRef,
        out: *mut u8,
        out_len: *mut u64,
    ) -> Status>,
}
```

The caller provides a buffer; `out_len` is in/out. A too-small buffer returns
`INVALID_ARGUMENT` with the required length in `out_len`.

### 7.9 `EfiApiV1` (size 16), `NvramApiV1` (size 24), `FileApiV1` (size 16), `BootApiV1` (size 16)

- EFI: read-only variables. No writes or time in v1.
- NVRAM: `get` and `set`; `set` requires `NVRAM_WRITE`, an allowlist, and the
  `rilu.nvram=1` policy. There is no per-call confirmation token.
- File: `read` from the Rilu config root; 1 MiB max; no writes.
- Boot: `get` a boot arg by name; 256 bytes max.

All use the same `(buffer, in/out length)` convention.

---

## 8. Callbacks and context

Every callback receives the plugin's `u32` token. The host validates it before calling the
plugin's function. The callback runs on a kernel thread, not in interrupt context, unless a
future API says otherwise.

Callback rules:

- Do not block on an `IOLock` held by Rilu; the host does not hold its registry lock while
  calling.
- Do not call `register` again; use the existing token.
- Do not call `unregister` from a callback; return an error instead.
- A callback must return within a bounded time. Long work belongs in a kernel thread owned
  by the plugin (future API).
- A callback that returns an error is quarantined; its patches from that callback are
  reverted.

---

## 9. Layout snapshot and change process

1. `rilu-host abi snapshot` prints a JSON object with every type's size, align, and field
   offsets.
2. CI compares it to `abi.json` (committed).
3. A difference requires:
   - a version bump (`RILU_ABI_MINOR` for append-only, `MAJOR` for anything else);
   - a changelog entry under `ABI`;
   - a docs update (this file);
   - a C oracle update (`tests/abi-c`);
   - a plugin compatibility test (old plugin against new host, new plugin against old host).
4. `cargo semver-checks` runs for the Rust SDK, but the JSON snapshot is the C ABI
   authority.
5. The release pipeline refuses to publish a dirty snapshot.

### 9.1 Const assertions

`rilu-abi` contains:

```rust
const _: () = {
    assert!(size_of::<StrRef>() == 16);
    assert!(size_of::<PluginDescriptorV1>() == 184);
    assert!(offset_of!(PluginDescriptorV1, capabilities) == 16);
    assert!(offset_of!(PluginDescriptorV1, identifier) == 48);
    assert!(size_of::<HostApiV1>() == 144);
    assert!(offset_of!(HostApiV1, boot) == 136);
};
```

A compile failure here is a feature: it stops an accidental layout change before it can
ship.

### 9.2 C oracle

`tests/abi-c/layout.c` defines the same structs with `stdint.h`, `stddef.h`, and
`_Static_assert`, then prints sizes/offsets. The Rust test compares the output. This catches
compiler/ABI assumptions that Rust's own const asserts cannot.

### 9.3 `bindgen` for XNU types

`kmod_info_t` and the IOKit C++ layouts are generated/diffed from MacKernelSDK:

- `bindgen` for C structs (`kmod_info`, `OSKextLoadedKextSummary`, etc.);
- `hosts/rilu-rilu-cpp-abi-gen` (libclang) for C++ vtables/mangled names;
- CI fails if the generated manifest differs from the committed one without a review.

---

## 10. What is deliberately missing

- No raw addresses. `SymbolId`/`KextId` are opaque.
- No arbitrary kernel function calls. `JumpToSymbol` targets must be resolved symbols.
- No arbitrary plugin-authored code in a hot path. Typed hooks (ADR-0014,
  ABI 1.2+) run plugin callbacks only at curated registry targets
  (`HookApiV1`), with call-original trampolines built host-side; the
  1.3 `vnode_path` helper exists solely so page-hook shims can resolve
  a vnode path without handing authors a raw pointer.
- No user-space code injection. Only byte patches to existing images.
- No file writes, NVRAM writes by default, or EFI writes.
- No dynamic memory ownership across the boundary. The host copies everything.
- No C++ ABI compatibility.

These omissions are the safety model. Adding any of them requires an ADR, a new capability,
and a new table version.
