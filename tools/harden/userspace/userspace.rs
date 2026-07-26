// userspace.rs — Structured Safe Rust twin of userspace.c for the hardening tutorial.
//
// Same lesson: a logic/bounds bug hidden behind layered protocol guards, where
// coverage-guided fuzzing climbs the funnel quickly while blind fuzzing stalls.
// Encapsulating the wire header in `Hdr::parse` keeps the parser idiomatic
// without hiding branches from LLVM's SanitizerCoverage instrumentation.
//
// Because this target uses 100% safe Rust, trusting `h.len` triggers an
// immediate runtime slice bounds-check panic instead of silent heap corruption,
// which libFuzzer captures as a deterministic crash reproducer.
//
// Build and run with `cargo-fuzz` (links libFuzzer + AddressSanitizer):
//
//   cargo install cargo-fuzz
//   cargo new --lib userspace-fuzz
//   cd userspace-fuzz
//   cargo fuzz init                                  # once, in a crate
//   cargo fuzz add userspace                         # register target in fuzz/Cargo.toml
//   cp ../userspace.rs fuzz/fuzz_targets/userspace.rs
//   cargo fuzz run userspace -- -runs=2000000
//
// Expected result: within ~50k executions (< 1 second from an empty corpus),
// a runtime bounds-check panic ("range end index ... out of range for slice
// of length ...") and a saved reproducer under `fuzz/artifacts/userspace/`.

#![no_main]

use libfuzzer_sys::fuzz_target;

/// Fixed-size 8-byte wire protocol header preceding a variable-length payload.
struct Hdr {
    magic: [u8; 4], // Protocol identifier; must equal b"HARD"
    version: u8,    // Protocol version; must equal 2
    kind: u8,       // Message type; must equal 0x7
    len: u16,       // Attacker-claimed payload length in bytes (little-endian)
}

impl Hdr {
    const SIZE: usize = 8;

    /// Parses an 8-byte header from `data`, returning `(header, remaining_payload)`.
    /// Returns `None` if `data` is shorter than `Hdr::SIZE`.
    fn parse(data: &[u8]) -> Option<(Self, &[u8])> {
        // Step 1: Reject truncated inputs so all fixed header slices stay in bounds.
        if data.len() < Self::SIZE {
            return None;
        }

        let h = Self {
            magic: data[0..4].try_into().unwrap(),
            version: data[4],
            kind: data[5],
            len: u16::from_le_bytes([data[6], data[7]]),
        };

        Some((h, &data[Self::SIZE..]))
    }
}

fuzz_target!(|data: &[u8]| {
    // Step 1: Extract the fixed header and trailing payload slice.
    let Some((h, payload)) = Hdr::parse(data) else {
        return;
    };

    // Step 2 & 3: Layered protocol gates.
    // - `&h.magic != b"HARD"` is a 32-bit gate (~1 in 2^32 by random chance),
    //   which LLVM `trace-cmp` records and injects into libFuzzer's dictionary.
    // - `version` and `kind` add scalar branches forming a narrow funnel.
    if &h.magic != b"HARD" || h.version != 2 || h.kind != 0x7 {
        return;
    }

    // Step 4: Allocate a destination buffer sized to the payload we ACTUALLY
    // received (the safe allocation size).
    let claimed_len = h.len as usize;
    let mut buf = vec![0u8; payload.len().max(1)];

    // Step 5: THE BUG. Trusting the attacker-supplied `claimed_len` without
    // verifying `claimed_len <= payload.len()` and `claimed_len <= buf.len()`.
    // Safe Rust inserts a runtime bounds check on `buf[..claimed_len]`,
    // aborting with a clear panic instead of corrupting adjacent heap memory.
    if claimed_len > payload.len() {
        buf[..claimed_len].copy_from_slice(&payload[..claimed_len]); // <-- bounds-check panic
    } else {
        buf[..payload.len()].copy_from_slice(payload);
    }

    // Prevent LLVM from dead-store eliminating the allocation and slice copy.
    core::hint::black_box(&buf);
});
