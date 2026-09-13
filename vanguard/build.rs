

const TOOLCHAIN_VAR: &str = "VANGUARD_EBPF_TOOLCHAIN";
const SKIP_VAR: &str = "AYA_BUILD_SKIP";

fn main() -> aya_build::Result<()> {

    println!("cargo:rerun-if-changed=../vanguard-common/src");
    println!("cargo:rerun-if-changed=../vanguard-ebpf/Cargo.toml");
    println!("cargo:rerun-if-env-changed={TOOLCHAIN_VAR}");
    println!("cargo:rerun-if-env-changed={SKIP_VAR}");

    // `aya_build` honours AYA_BUILD_SKIP by doing nothing at all, which leaves
    // `include_bytes_aligned!` in lib.rs with no file to include and turns the
    // documented "cargo check without a BPF toolchain" into a hard error. An
    // empty placeholder makes that workflow real; the binary it produces cannot
    // load, which is exactly what `the_embedded_object_looks_like_a_bpf_elf`
    // exists to catch before one ever ships.
    if std::env::var_os(SKIP_VAR).is_some() {
        let out_dir = std::path::PathBuf::from(
            std::env::var_os("OUT_DIR").expect("cargo always sets OUT_DIR"),
        );
        std::fs::write(out_dir.join("vanguard-xdp"), []).expect("cannot write the placeholder");
        println!("cargo:warning={SKIP_VAR} is set: embedding an empty placeholder, not bytecode");
        return Ok(());
    }

    let toolchain = std::env::var(TOOLCHAIN_VAR).unwrap_or_else(|_| "stable".to_string());
    if std::env::var_os("RUSTC_BOOTSTRAP").is_none() {
        unsafe { std::env::set_var("RUSTC_BOOTSTRAP", "1") };
    }

    aya_build::build_ebpf(
        [aya_build::Package {
            name: "vanguard-ebpf",
            root_dir: "../vanguard-ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::Custom(&toolchain),
    )
}
