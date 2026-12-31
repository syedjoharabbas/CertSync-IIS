fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    // The desktop app manages IIS and the service, so Windows should elevate it at launch.
    println!("cargo:rustc-link-arg-bin=CertSyncManager=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bin=CertSyncManager=/MANIFESTUAC:level='requireAdministrator'");
    println!("cargo:rerun-if-changed=build.rs");
}
