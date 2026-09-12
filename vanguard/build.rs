

const TOOLCHAIN_VAR: &str = "VANGUARD_EBPF_TOOLCHAIN";

fn main() -> aya_build::Result<()> {
 
    println!("cargo:rerun-if-changed=../vanguard-common/src");
    println!("cargo:rerun-if-changed=../vanguard-ebpf/Cargo.toml");
    println!("cargo:rerun-if-env-changed={TOOLCHAIN_VAR}");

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
