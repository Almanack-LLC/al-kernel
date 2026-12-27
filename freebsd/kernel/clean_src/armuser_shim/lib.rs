// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Production no_std staticlib shim that embeds armuser-core (compiled with
// --cfg=armuser_embedder_alloc) into the FreeBSD/Wasm kernel. Any Rust panic
// delegates to armu_embedder_panic(), implemented in armuser_glue.c via
// FreeBSD panic(9). No test entry points are exported.

#![no_std]

pub use armuser_core;

extern "C" {
    fn armu_embedder_panic() -> !;
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { armu_embedder_panic() }
}
