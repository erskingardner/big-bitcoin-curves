use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let src_root = repo_root.join("extern/shrincs-cpp");

    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("extern/PINS").display()
    );
    println!("cargo:rerun-if-changed=src/shim.cpp");

    if !src_root.join("src/shrincs.cpp").exists() {
        panic!(
            "extern/shrincs-cpp not found at {}. Run `./scripts/fetch-extern.sh` first.",
            src_root.display()
        );
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .opt_level(3)
        .flag_if_supported("-std=c++17")
        .flag_if_supported("-Wno-deprecated-declarations")
        .define("SHRINCS_B32", None)
        .include(src_root.join("include"));

    if let Ok(lib) = pkg_config::Config::new().probe("libcrypto") {
        for inc in lib.include_paths {
            build.include(inc);
        }
    } else {
        println!("cargo:rustc-link-lib=dylib=crypto");
    }

    for f in [
        "src/address.cpp",
        "src/hash.cpp",
        "src/pors_fp.cpp",
        "src/shrincs.cpp",
        "src/uxmss.cpp",
        "src/wots_c.cpp",
        "src/xmss.cpp",
    ] {
        let p = src_root.join(f);
        println!("cargo:rerun-if-changed={}", p.display());
        build.file(p);
    }

    build.file("src/shim.cpp");
    build.compile("shrincs_cpp_shim");
}
