// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

#[cfg(target_os = "macos")]
fn main() {
    println!("cargo:rerun-if-changed=src/macos_fsevents.h");
    println!("cargo:rerun-if-changed=src/macos_fsevents.c");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    // Mounts need macOS 27.
    let deployment_target =
        std::env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| String::from("27.0"));
    cc::Build::new()
        .file("src/macos_fsevents.c")
        .flag(format!("-mmacosx-version-min={deployment_target}"))
        .compile("zerotrust_drive_macos_fsevents");

    println!("cargo:rustc-link-lib=framework=CoreServices");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
