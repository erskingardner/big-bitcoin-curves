use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let src = repo_root.join("extern/p521-schnorr");

    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("extern/PINS").display()
    );

    if !src.join("CMakeLists.txt").exists() {
        panic!(
            "extern/p521-schnorr not found at {}. Run `./scripts/fetch-extern.sh` first.",
            src.display()
        );
    }

    let dst = cmake::Config::new(&src)
        .profile("Release")
        .define("P521_BUILD_TESTS", "OFF")
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .build_target("p521_schnorr")
        .build();

    println!("cargo:rustc-link-search=native={}/build", dst.display());
    println!("cargo:rustc-link-lib=static=p521_schnorr");

    // Link OpenSSL libcrypto (used by p521-schnorr's backend).
    if pkg_config::Config::new().probe("libcrypto").is_err() {
        println!("cargo:rustc-link-lib=dylib=crypto");
    }
}
