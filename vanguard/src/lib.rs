//! Vanguard: edge-level DDoS mitigation on XDP.
//!
//! The control plane. Its job is to get the data plane into the kernel, keep its
//! maps in sync with the operator's intent, and report what it is doing.
//!
//! The split is deliberate and sharp: the data plane in `vanguard-ebpf` makes
//! per-packet decisions and holds no policy of its own, while everything here
//! decides policy and never sees a packet. All communication is through BPF
//! maps, which is what makes a rule change take effect on the next packet
//! without a reload.

pub mod clock;
pub mod config;
pub mod events;
pub mod loader;
pub mod maps;
pub mod net;
pub mod state;
pub mod stats;

/// The compiled XDP data plane, embedded in this binary.
///
/// `vanguard/build.rs` compiled `vanguard-ebpf` for `bpfel-unknown-none` and
/// left the linked ELF in `OUT_DIR`; this pulls it in at 8-byte alignment,
/// which the loader needs to parse it in place. The result is a single
/// self-contained executable: there is no `.o` file to ship next to it and no
/// way for the bytecode and the loader to fall out of version step.
pub static EBPF_OBJ: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/vanguard-xdp"));

#[cfg(test)]
mod tests {
    /// A stale or skipped eBPF build would otherwise surface as a confusing
    /// loader error much later.
    #[test]
    fn the_embedded_object_looks_like_a_bpf_elf() {
        let obj = super::EBPF_OBJ;
        assert!(
            obj.len() > 1024,
            "embedded object is only {} bytes; was AYA_BUILD_SKIP set?",
            obj.len()
        );
        assert_eq!(&obj[..4], b"\x7fELF", "embedded object is not an ELF file");
        // ELFCLASS64, little-endian -- which is what `bpfel-unknown-none` emits.
        assert_eq!(obj[4], 2, "not a 64-bit ELF");
        assert_eq!(obj[5], 1, "not little-endian; expected bpfel, not bpfeb");
        // e_machine == EM_BPF (247), at offset 18.
        assert_eq!(
            u16::from_le_bytes([obj[18], obj[19]]),
            247,
            "e_machine is not EM_BPF"
        );
    }

    #[test]
    fn the_embedded_object_is_aligned_for_in_place_parsing() {
        assert_eq!(super::EBPF_OBJ.as_ptr() as usize % 8, 0);
    }
}
