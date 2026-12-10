//! `MockKernel` integration tests: the full M1 hack pipeline (image parse,
//! symbol resolution, patch apply/revert, kext enumeration + dependency
//! UUID checks) against an in-memory synthetic kernel image.
//!
//! This is the host-side proof for M1's logic layers; the same code runs
//! in the kext against real kernel memory (VM gate in the roadmap).

// Test crate: expect/indexing are assertion mechanisms here.
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

extern crate alloc;

use std::cell::RefCell;

use rilu_abi::Status;
use rilu_hack::{HostState, image, kext, patch, symbols};
use rilu_pristine::journal::{MemoryAccess, PatchKind, RendezvousGuard, TextRendezvous};

const BASE: u64 = 0x10_0000;
const TEST_UUID: [u8; 16] = [
    0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
];

struct MockMem {
    base: u64,
    storage: RefCell<Vec<u8>>,
}

impl MockMem {
    fn new(size: usize) -> Self {
        Self {
            base: BASE,
            storage: RefCell::new(vec![0u8; size]),
        }
    }
    fn put(&self, addr: u64, bytes: &[u8]) {
        let off = usize::try_from(addr - self.base).expect("put in range");
        self.storage.borrow_mut()[off..off + bytes.len()].copy_from_slice(bytes);
    }
    fn put_u32(&self, addr: u64, v: u32) {
        self.put(addr, &v.to_le_bytes());
    }
    fn put_u64(&self, addr: u64, v: u64) {
        self.put(addr, &v.to_le_bytes());
    }
    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        let off = usize::try_from(addr - self.base).expect("get in range");
        self.storage.borrow()[off..off + len].to_vec()
    }
}

impl MemoryAccess for MockMem {
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), Status> {
        let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let storage = self.storage.borrow();
        let slice = storage
            .get(off..off.checked_add(out.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        out.copy_from_slice(slice);
        Ok(())
    }
    fn write_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), Status> {
        let off = usize::try_from(addr.checked_sub(self.base).ok_or(Status::NOT_FOUND)?)
            .map_err(|_| Status::NOT_FOUND)?;
        let mut storage = self.storage.borrow_mut();
        let slice = storage
            .get_mut(off..off.checked_add(bytes.len()).ok_or(Status::NOT_FOUND)?)
            .ok_or(Status::NOT_FOUND)?;
        slice.copy_from_slice(bytes);
        Ok(())
    }
}

fn name16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..s.len()].copy_from_slice(s.as_bytes());
    out
}

/// Build a synthetic Mach-O:
// linked __TEXT vmaddr 0 (fileoff 0, size 0x4000) with section __text@0x1000
/// linked `__LINKEDIT` vmaddr 0x4000 (fileoff 0x4000, size 0x2000)
/// `LC_SYMTAB`: symoff 0x4100 (2 symbols), stroff 0x4200
/// `__text` bytes at fileoff 0x1000: 55 48 89 e5 c3 (push rbp; mov rbp,rsp; ret)
fn build_image(mem: &MockMem) {
    // mach_header_64
    mem.put_u32(BASE, 0xfeed_facf);
    mem.put_u32(BASE + 4, 0x0100_0007);
    mem.put_u32(BASE + 8, 3);
    mem.put_u32(BASE + 12, 0xb);
    mem.put_u32(BASE + 16, 4);
    mem.put_u32(BASE + 20, 152 + 72 + 24 + 24);
    mem.put_u32(BASE + 24, 0);
    let mut at = BASE + 32;
    // LC_SEGMENT_64 __TEXT (152 bytes incl. one section)
    mem.put_u32(at, 0x19);
    mem.put_u32(at + 4, 152);
    mem.put(at + 8, &name16("__TEXT"));
    mem.put_u64(at + 24, 0);
    mem.put_u64(at + 32, 0x4000);
    mem.put_u64(at + 40, 0);
    mem.put_u64(at + 48, 0x4000);
    mem.put_u32(at + 64, 1);
    let sect = at + 72;
    mem.put(sect, &name16("__text"));
    mem.put(sect + 16, &name16("__TEXT"));
    mem.put_u64(sect + 32, 0x1000);
    mem.put_u64(sect + 40, 0x100);
    mem.put_u32(sect + 48, 0x1000);
    mem.put_u32(sect + 64, 0x8000_0400);
    at += 152;
    // LC_SEGMENT_64 __LINKEDIT (72 bytes, no sections)
    mem.put_u32(at, 0x19);
    mem.put_u32(at + 4, 72);
    mem.put(at + 8, &name16("__LINKEDIT"));
    mem.put_u64(at + 24, 0x4000);
    mem.put_u64(at + 32, 0x2000);
    mem.put_u64(at + 40, 0x4000);
    mem.put_u64(at + 48, 0x2000);
    mem.put_u32(at + 64, 0);
    at += 72;
    // LC_SYMTAB
    mem.put_u32(at, 0x2);
    mem.put_u32(at + 4, 24);
    mem.put_u32(at + 8, 0x4100);
    mem.put_u32(at + 12, 2);
    mem.put_u32(at + 16, 0x4200);
    mem.put_u32(at + 20, 64);
    at += 24;
    // LC_UUID
    mem.put_u32(at, 0x1b);
    mem.put_u32(at + 4, 24);
    mem.put(at + 8, &TEST_UUID);
    // __text code at linked 0x100 -> runtime BASE+0x100
    mem.put(BASE + 0x1000, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);
    // symtab at linked 0x4100
    let sym = BASE + 0x4100;
    // [0] _test_target: n_strx=1, N_SECT|N_EXT, sect 1, value 0x100
    mem.put_u32(sym, 1);
    mem.put(sym + 4, &[0x0f, 1]);
    mem.put_u64(sym + 8, 0x1000);
    // [1] _test_data: n_strx=14, sect 1, value 0x200
    mem.put_u32(sym + 16, 14);
    mem.put(sym + 20, &[0x0f, 1]);
    mem.put_u64(sym + 24, 0x200);
    // string table at linked 0x4200
    mem.put(BASE + 0x4200, b"\0_test_target\0_test_data\0");
}

struct TestGuard;
impl RendezvousGuard for TestGuard {
    fn release(&mut self) {}
}
struct TestRendezvous;
impl TextRendezvous for TestRendezvous {
    fn quiesce(&self) -> Result<Box<dyn RendezvousGuard + '_>, Status> {
        Ok(Box::new(TestGuard))
    }
}

#[test]
fn parse_image_validates_and_slides() {
    let mem = MockMem::new(0x8000);
    build_image(&mem);
    let img = image::parse_image(&mem, BASE).expect("parse synthetic image");
    assert_eq!(img.slide, BASE);
    assert_eq!(img.uuid, TEST_UUID);
    assert_eq!(img.segments.len(), 2);
    assert!(img.is_text_range(BASE + 0x1000, 5));
    assert!(!img.is_text_range(BASE + 0x4000, 5));

    let bad = MockMem::new(0x100);
    assert_eq!(
        image::parse_image(&bad, BASE).err(),
        Some(Status::NOT_FOUND)
    );
}

#[test]
fn symbols_resolve_and_read_bounded() {
    let mem = MockMem::new(0x8000);
    build_image(&mem);
    let img = image::parse_image(&mem, BASE).expect("parse");
    let kinds: Vec<symbols::SymbolKind> = img
        .section_names()
        .iter()
        .map(|n| {
            if *n == b"__text" {
                symbols::SymbolKind::Function
            } else {
                symbols::SymbolKind::Data
            }
        })
        .collect();
    let loc = img.symtab.expect("symtab loc");
    let table = symbols::SymbolTable::load(&mem, &img, &loc, &kinds, 1).expect("load symbols");
    let sym = table
        .resolve(&img, &["_test_target"])
        .expect("resolve exact");
    assert_eq!(sym.addr, BASE + 0x1000);
    assert_eq!(sym.kind, symbols::SymbolKind::Function);
    let sym2 = table
        .resolve(&img, &["test_target"])
        .expect("resolve stripped");
    assert_eq!(sym.addr, sym2.addr);
    let mut out = [0u8; 5];
    table.read(&mem, &img, &sym, 0, &mut out).expect("read");
    assert_eq!(out, [0x55, 0x48, 0x89, 0xe5, 0xc3]);
    // Out-of-region read is refused.
    let mut big = [0u8; 16];
    assert_eq!(
        table.read(&mem, &img, &sym, 0x6000, &mut big),
        Err(Status::NOT_FOUND)
    );
    // Missing symbol fails closed.
    assert_eq!(
        table.resolve(&img, &["_no_such_symbol"]),
        Err(Status::NOT_FOUND)
    );
}

#[test]
fn patch_apply_and_revert_via_engine() {
    let mem = MockMem::new(0x8000);
    build_image(&mem);
    let img = image::parse_image(&mem, BASE).expect("parse");
    let mut state = HostState::new();
    let addr = BASE + 0x1000;
    let id = patch::apply_in(
        &mut state,
        42,
        addr,
        PatchKind::Bytes,
        &[0x55],
        &[0x90],
        b"nop push rbp (mock kernel test)",
        true,
        &mem,
        Some(&TestRendezvous),
    )
    .expect("apply");
    assert_eq!(mem.get(addr, 1), vec![0x90]);
    assert_eq!(state.journal.live_count(), 1);
    state.journal.revert(id, &mem).expect("revert");
    assert_eq!(mem.get(addr, 1), vec![0x55]);
    assert_eq!(state.journal.live_count(), 0);
    let _ = img;
}

#[test]
fn dependency_uuid_checked_before_delivery() {
    let decode = |b: &[u8]| -> alloc::vec::Vec<u8, rilu_murky::KernelAlloc> {
        let mut v = alloc::vec::Vec::new_in(rilu_murky::KernelAlloc);
        v.extend_from_slice(b);
        v
    };
    let info = kext::LoadedKextInfo {
        kext_id: 7,
        load_tag: 3,
        identifier: decode(b"com.example.Test"),
        version: decode(b"2.3.4"),
        uuid: TEST_UUID,
        size_bytes: 0x8000,
        addr: BASE,
    };
    let good = kext::DeclaredDependency {
        identifier: decode(b"com.example.Test"),
        min_version: decode(b"2.0.0"),
        uuid: TEST_UUID,
        require_uuid: true,
        watch_unload: true,
    };
    assert_eq!(kext::check_dependency(&good, &info), Ok(()));
    let wrong_uuid = kext::DeclaredDependency {
        uuid: [0xaa; 16],
        ..good.clone()
    };
    assert_eq!(
        kext::check_dependency(&wrong_uuid, &info),
        Err(Status::MISMATCH)
    );
    let too_new = kext::DeclaredDependency {
        min_version: decode(b"3.0.0"),
        ..good
    };
    assert_eq!(
        kext::check_dependency(&too_new, &info),
        Err(Status::INCOMPATIBLE)
    );
}

#[test]
fn enumerate_loaded_kexts_walks_kmod_list() {
    let mem = MockMem::new(0x9000);
    build_image(&mem); // kext header at BASE with TEST_UUID
    // head variable at BASE+0x5000 -> node0 at BASE+0x5100 -> node1 at BASE+0x5200 -> 0
    let head = BASE + 0x5000;
    let node0 = BASE + 0x5100;
    let node1 = BASE + 0x5200;
    mem.put_u64(head, node0);
    // node0 fields per KmodInfo offsets
    mem.put_u64(node0, node1);
    mem.put_u32(node0 + 12, 5);
    mem.put(node0 + 16, b"com.example.Test\0");
    mem.put(node0 + 80, b"2.3.4\0");
    mem.put_u64(node0 + 156, BASE);
    mem.put_u64(node0 + 164, 0x8000);
    // node1
    mem.put_u64(node1, 0);
    mem.put_u32(node1 + 12, 6);
    mem.put(node1 + 16, b"com.example.Other\0");
    mem.put(node1 + 80, b"1.0.0\0");
    mem.put_u64(node1 + 156, 0);
    mem.put_u64(node1 + 164, 0x1000);

    let loaded = kext::enumerate_loaded(&mem, head).expect("enumerate");
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].identifier.as_slice(), b"com.example.Test");
    assert_eq!(loaded[0].uuid, TEST_UUID);
    assert_eq!(loaded[0].load_tag, 5);
    assert_eq!(loaded[1].identifier.as_slice(), b"com.example.Other");
}

fn compat_descriptor(
    abi: rilu_abi::AbiVersion,
    identifier: &'static str,
) -> rilu_abi::PluginDescriptorV1 {
    rilu_abi::PluginDescriptorV1 {
        size: 184,
        abi,
        flags: 0,
        capabilities: rilu_abi::CAP_KERNEL_PATCH,
        min_host: 0,
        max_host: 0,
        min_macos: 0,
        max_macos: 0,
        run_modes: 1,
        identifier: rilu_abi::StrRef {
            ptr: identifier.as_ptr(),
            len: u64::try_from(identifier.len()).unwrap_or(u64::MAX),
        },
        name: rilu_abi::StrRef {
            ptr: b"x".as_ptr(),
            len: 1,
        },
        version: rilu_abi::StrRef {
            ptr: b"1".as_ptr(),
            len: 1,
        },
        dependencies: rilu_abi::SliceRef::EMPTY,
        disable_args: rilu_abi::SliceRef::EMPTY,
        callbacks: rilu_abi::PluginCallbacksV1 {
            size: 56,
            abi,
            on_patcher_ready: None,
            on_kext_loaded: None,
            on_kext_unloaded: None,
            on_user_ready: None,
            on_process_exec: None,
            on_stop: None,
        },
    }
}

#[test]
fn registry_rejects_future_minor_and_major() {
    let future_minor = compat_descriptor(
        rilu_abi::AbiVersion { major: 1, minor: 1 },
        "dev.rilu.plugin.futureminor",
    );
    assert_eq!(
        rilu_hack::registry::register(future_minor).status,
        Status::INCOMPATIBLE
    );
    let future_major = compat_descriptor(
        rilu_abi::AbiVersion { major: 2, minor: 0 },
        "dev.rilu.plugin.futuremajor",
    );
    assert_eq!(
        rilu_hack::registry::register(future_major).status,
        Status::INCOMPATIBLE
    );
}
