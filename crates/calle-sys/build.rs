use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("extern/PINS").display()
    );

    let build_one = |dir_name: &str, prefix: &str, lib_name: &str| {
        let src = repo_root.join("extern").join(dir_name);
        if !src.join("CMakeLists.txt").exists() {
            panic!(
                "extern/{dir_name} not found at {}. Run `./scripts/fetch-extern.sh` first.",
                src.display()
            );
        }

        let dst = cmake::Config::new(&src)
            .profile("Release")
            .define("BUILD_SHARED_LIBS", "OFF")
            .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
            .define(format!("{prefix}_ENABLE_MODULE_EXTRAKEYS"), "ON")
            .define(format!("{prefix}_ENABLE_MODULE_SCHNORRSIG"), "ON")
            .define(format!("{prefix}_ENABLE_MODULE_ECDH"), "ON")
            .define(format!("{prefix}_ENABLE_MODULE_MUSIG"), "ON")
            .define(format!("{prefix}_ENABLE_MODULE_ELLSWIFT"), "ON")
            .define(format!("{prefix}_ENABLE_MODULE_SILENTPAYMENTS"), "OFF")
            .define(format!("{prefix}_BUILD_BENCHMARK"), "OFF")
            .define(format!("{prefix}_BUILD_TESTS"), "OFF")
            .define(format!("{prefix}_BUILD_EXHAUSTIVE_TESTS"), "OFF")
            .define(format!("{prefix}_BUILD_CTIME_TESTS"), "OFF")
            .define(format!("{prefix}_BUILD_EXAMPLES"), "OFF")
            .build();

        println!("cargo:rustc-link-search=native={}/lib", dst.display());
        println!("cargo:rustc-link-search=native={}/lib64", dst.display());
        println!("cargo:rustc-link-lib=static={lib_name}");
    };

    build_one("secp384k1", "SECP384K1", "secp384k1");
    build_one("libsecp512k1", "SECP512K1", "secp512k1");
}
