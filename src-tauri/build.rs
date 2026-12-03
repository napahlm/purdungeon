fn main() {
    // Npcap's wpcap.dll is delay-loaded so the app starts, imports files and
    // explains how to enable capture on a machine without Npcap; see
    // crates/core/src/live/npcap.rs for what makes that safe.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
    }
    tauri_build::build();
}
