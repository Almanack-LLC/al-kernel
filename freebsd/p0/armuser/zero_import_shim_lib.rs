// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Minimal freestanding Rust shim that re-exports armuser-core's C FFI without
// enabling cfg(armuser_freestanding) on armuser-core. This lets armuser-core's
// extern "C" calloc/free link internally against the embedder's C allocator in
// the same WebAssembly module, yielding zero WebAssembly host imports.
#![no_std]

pub use armuser_core::ffi::*;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
