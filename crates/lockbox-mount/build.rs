//! WinFsp's DLL is delay-loaded: Windows only looks for it the first time a
//! vault is opened as a drive, so the rest of Lockbox runs without WinFsp
//! installed, and the mount loads it from WinFsp's install folder first.
//! (`winfsp::build::winfsp_link_delayload` does the same; it's written out
//! here to avoid building the `winfsp` crate for the build machine too.)
//! These link flags only reach this package's own binaries and tests.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" || var("CARGO_CFG_TARGET_ENV") != "msvc" {
        return;
    }
    let dll = match var("CARGO_CFG_TARGET_ARCH").as_str() {
        "x86" => "winfsp-x86.dll",
        "aarch64" => "winfsp-a64.dll",
        _ => "winfsp-x64.dll",
    };
    println!("cargo:rustc-link-lib=dylib=delayimp");
    println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
}
