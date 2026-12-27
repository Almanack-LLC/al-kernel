// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// no_std shim: links armuser-core (built with cfg(armuser_embedder_alloc)) into
// a static library for wasm64-unknown-unknown and re-exports its C API. The C
// harness that links it defines armu_embedder_calloc and armu_embedder_free.
#![no_std]

pub use armuser_core::ffi::*;

// A panic goes to the embedder, which must not return: the harness traps
// (__builtin_trap), a kernel would call panic(9). The symbol is resolved in
// the same module, so the shim adds no import.
extern "C" {
    fn armu_embedder_panic() -> !;
}

// The core has no panicking path (crates/core/Cargo.toml); this handler is
// for anything that does panic, and poc_shim_panic below proves it is wired.
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { armu_embedder_panic() }
}

/// Test hook: panics through the handler above.
#[no_mangle]
pub extern "C" fn poc_shim_panic() -> ! {
    panic!()
}
