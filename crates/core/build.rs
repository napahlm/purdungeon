//! With the `capture` feature on Windows (MSVC), the core's own test
//! binaries delay-load Npcap's `wpcap.dll`, as the app does, so they start
//! on a machine without Npcap and can check that capture says so. Why, and
//! what makes it safe: `src/live/npcap.rs`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let capture = std::env::var_os("CARGO_FEATURE_CAPTURE").is_some();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if capture && target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-tests=/DELAYLOAD:wpcap.dll");
        println!("cargo:rustc-link-arg-tests=delayimp.lib");
    }
}
