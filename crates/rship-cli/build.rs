//! Gives the `rship` binary an 8 MiB main-thread stack on Windows.
//!
//! Windows executables get a 1 MiB main-thread stack unless the linker is told otherwise;
//! Linux and macOS give the main thread 8 MiB. Argument parsing and command setup run on
//! the main thread, and in unoptimized builds they need more than 1 MiB: every command
//! ended with "thread 'main' has overflowed its stack" on Windows.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    const STACK_BYTES: u32 = 8 * 1024 * 1024;
    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo:rustc-link-arg-bins=/STACK:{STACK_BYTES}"),
        _ => println!("cargo:rustc-link-arg-bins=-Wl,--stack,{STACK_BYTES}"),
    }
}
