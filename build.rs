fn main() {
    // The desktop app manages IIS and the service, so Windows should elevate it at launch.
    println!("cargo:rustc-link-arg-bin=CertSyncIIS=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bin=CertSyncIIS=/MANIFESTUAC:level='requireAdministrator'");
    println!("cargo:rerun-if-changed=build.rs");
}
