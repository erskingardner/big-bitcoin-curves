use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let bk_root = repo_root.join("extern/libbkcurves");
    let bk_dir = bk_root.join("bk");

    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("extern/PINS").display()
    );

    if !bk_dir.join("src/bk383.c").exists() {
        panic!(
            "extern/libbkcurves not found at {}. Run `./scripts/fetch-extern.sh` first.",
            bk_root.display()
        );
    }

    let ecmult_window_size = std::env::var("BKCURVES_ECMULT_WINDOW_SIZE")
        .unwrap_or_else(|_| "15".to_owned());

    let configure = |name: &str, files: &[&str]| {
        let mut build = cc::Build::new();
        build
            .opt_level(3)
            .flag_if_supported("-std=c89")
            .flag_if_supported("-Wno-long-long")
            .flag_if_supported("-Wno-unused-function")
            .include(bk_dir.join("src"))
            .include(bk_root.join("src"))
            .define("ECMULT_WINDOW_SIZE", Some(ecmult_window_size.as_str()))
            .define("ENABLE_MODULE_EXTRAKEYS", None)
            .define("ENABLE_MODULE_SCHNORRSIG", None)
            .define("ENABLE_MODULE_ECDH", None)
            .define("ENABLE_MODULE_MUSIG", None)
            .define("ENABLE_MODULE_ELLSWIFT", None);

        for f in files {
            let p = bk_dir.join(f);
            println!("cargo:rerun-if-changed={}", p.display());
            build.file(p);
        }

        build.compile(name);
    };

    configure(
        "bk383",
        &[
            "src/bk383.c",
            "src/precomputed_ecmult_bk383.c",
            "src/precomputed_ecmult_gen_bk383.c",
        ],
    );

    configure(
        "bk511",
        &[
            "src/bk511.c",
            "src/precomputed_ecmult_bk511.c",
            "src/precomputed_ecmult_gen_bk511.c",
        ],
    );
}
