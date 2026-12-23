fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_FDB");
    #[cfg(target_os = "macos")]
    if std::env::var_os("CARGO_FEATURE_FDB").is_some()
        && std::path::Path::new("/usr/local/lib/libfdb_c.dylib").exists()
    {
        println!("cargo:rustc-link-search=native=/usr/local/lib");
    }
}
