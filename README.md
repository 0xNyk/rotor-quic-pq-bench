# rotor-quic-pq-bench

Reproducible C reproducer, Rust benchmark harness, and Lean 4 formal proofs evaluating Solana post-quantum QUIC handshakes (ML-KEM-768 + Falcon-512 / ML-DSA-44) and Rotor 32:32 shred fanout under a 200 ms slot budget.

Pinned primary-source commits:
- `firedancer-io/firedancer`: `f37f01eb7ed165e35c0dbbd06f426d6a92579061`
- `anza-xyz/agave`: `d5ccbf3addbf4864a4a415302ba038e0a19151ea`

![Rotor & QUIC PQ Receipt Card](assets/rotor-quic-pq-card.png)

## Summary of Findings

### 1. Firedancer `fd_quic_tls` Double 2,048 B Overflow (Directly Verified in C)
In `src/waltz/quic/tls/fd_quic_tls.h`, Firedancer hardcodes both the TX handshake buffer (`FD_QUIC_TLS_HS_DATA_SZ = 2048UL`, line 36) and the RX reassembly buffer (`FD_QUIC_TLS_RX_DATA_SZ = 2048UL`, line 161) to 2,048 bytes.

Every post-quantum TLS 1.3 suite overflows upstream `2048UL`:

| Suite | Server Flight TLS (B) | QUIC Wire (B) | Firedancer TX Aligned (B) | Firedancer RX L2 (B) | Upstream 2,048 B TX / RX | Patched 16,384 B TX / RX |
| --- | ---: | ---: | ---: | ---: | :---: | :---: |
| X25519 + Ed25519 (X.509) | 666 | 721 | 768 | 544 | PASS / PASS | PASS / PASS |
| ML-KEM-768 + Falcon-512 (RPK) | 2,894 | 3,059 | 3,008 | 1,716 | FAIL / PASS | PASS / PASS |
| ML-KEM-768 + Falcon-512 (X.509) | 3,783 | 3,948 | 3,872 | 2,605 | FAIL / FAIL | PASS / PASS |
| ML-KEM-768 + ML-DSA-44 (RPK) | 5,063 | 5,283 | 5,152 | 3,885 | FAIL / FAIL | PASS / PASS |
| ML-KEM-768 + ML-DSA-44 (X.509) | 7,706 | 8,036 | 7,776 | 6,528 | FAIL / FAIL | PASS / PASS |

Raising both constants to `4096UL` still fails ML-DSA-44 RPK (`5,152 B` aligned). Raising to `8192UL` leaves only `416 B` of headroom on 1-way ML-DSA-44 X.509 and fails mTLS. Patching both constants to `16384UL` passes all 1-way and mTLS flights (`14,208 B` aligned) with over 50% headroom, while staying within `ushort rx_off` / `ushort rx_sz` (`<= 65,535 B`).

### 2. Direct Measurements on 8-Core Intel Xeon
- **Localhost 127.0.0.1 UDP handshake flight latency (200 iterations each):**
  - X25519 + Ed25519 (X.509): `6.93 us` mean (`3` datagrams)
  - ML-KEM-768 + Falcon-512 (RPK): `13.57 us` mean (`6` datagrams)
  - ML-KEM-768 + Falcon-512 (X.509): `13.47 us` mean (`6` datagrams)
  - ML-KEM-768 + ML-DSA-44 (RPK): `16.18 us` mean (`7` datagrams)
  - ML-KEM-768 + ML-DSA-44 (X.509): `22.42 us` mean (`10` datagrams)
- **GF(2^8) 32:32 Reed-Solomon CPU (`reed-solomon-erasure 6.0.0`, 1,203 B Merkle shreds, 500 iterations):**
  - Encode: `353.5 us` mean (`336.3 us` p50, `407.9 us` p99)
  - Reconstruct 1 / 8 / 16 / 32 erasures: `11.3 / 85.6 / 179.1 / 355.0 us` mean

### 3. Modeled WAN QUIC Handshakes (5,000 Trials/Cell, Explicitly Modeled)
Using RFC 9000 Section 8.1 (3x anti-amplification cap) and Firedancer's 200 ms PTO:
- ML-KEM-768 + ML-DSA-44 X.509 (`8,036 B` wire) exceeds the `7,200 B` 2-Initial anti-amplification cap, forcing a guaranteed +1 RTT stall (`2` base RTTs). At 5% packet loss: `37.3%` miss 200 ms at 80 ms RTT (`160 ms` p50) and `100.0%` miss 200 ms at 120 ms RTT (`240 ms` p50).
- Switching to RFC 7250 Raw Public Keys (RPK) cuts ML-DSA-44 wire size to `5,283 B` (`< 7,200 B`), eliminating the anti-amplification stall: `10.9%` miss at 80 ms RTT / 5% loss and `26.0%` miss at 120 ms RTT / 5% loss.

### 4. Exact Shred Geometry & Modeled 2-Hop Rotor 32:32 Fanout (Explicitly Modeled)
For a 500-tx block at 1 Gbps validator egress plus measured RS CPU (2,000 trials/cell, 80 ms RTT, 2% loss):

| Transaction Size | Chained / Resigned Shreds per Tx | Max Txs per 32-Shred Chained FEC Set | FEC Sets (500-tx Block) | Wire Volume (MiB) | 1 Gbps Serialization (ms) | Modeled p50 Bernoulli / Burst-16 (ms) | Modeled 200 ms Slot Miss (Bernoulli / Burst-16) |
| --- | :---: | ---: | ---: | ---: | ---: | :---: | :---: |
| Legacy v0 (1,232 B) | 2 / 2 | 25 | 20 | 1.48 | 12.9 | 94.5 / 95.0 | 0.0% / 0.0% |
| Tx v1 (4,096 B) | 5 / 5 | 7 | 67 | 4.97 | 43.1 | 129.0 / 130.6 | 0.0% / 31.1% |
| SIMD-0742 (8,192 B) | 9 / 10 | 3 | 133 | 9.87 | 85.6 | 177.1 / 253.9 | 0.0% / 55.4% |
| PQ v2 (12,288 B) | 13 / 14 | 2 | 200 | 14.84 | 128.8 | 225.8 / 303.9 | 100.0% / 100.0% |

Moving from 1,232 B legacy v0 transactions to 12,288 B PQ v2 transactions collapses 32-shred FEC packing **12.5x** (from 25 to 2 txs/set), driving burst-16 FEC repair rate to `65.3%` and 200 ms slot misses to `100.0%` even under Bernoulli loss.

### 5. Lean 4.36.0 Formal Verification
`lean/RotorQuicBounds.lean` proves **32 theorems** with **0 `sorry`** and **0 custom axioms** covering exact chained/resigned shred counts, the 12.5x FEC packing collapse, 32:32 RS recovery bounds, Firedancer TX/RX overflow thresholds (`2048UL`, `4096UL`, `8192UL`, `16384UL`), and RFC 9000 3x anti-amplification stall thresholds. These are checks of constants. Only the `2048UL` theorems cover the RX side. At the larger sizes the proofs cover the TX flights and only the C reproducer checked RX, and the stall results assume a client that first sends exactly 1,200 B.

## Reproducing Locally

```bash
# 1. Firedancer fd_quic_tls C reproducer (upstream 2048UL vs patched 16384UL)
gcc -O2 -Wall -Wextra -Werror c-repro/fd_quic_tls_overflow_repro.c -o /tmp/repro_2048 && /tmp/repro_2048
gcc -O2 -Wall -Wextra -Werror -DFD_QUIC_TLS_HS_DATA_SZ=16384UL -DFD_QUIC_TLS_RX_DATA_SZ=16384UL c-repro/fd_quic_tls_overflow_repro.c -o /tmp/repro_16384 && /tmp/repro_16384

# 2. Rust QUIC + Rotor benchmark harness and unit tests
cd rust-harness && cargo +1.100.1 test --release
cargo +1.100.1 run --release

# 3. Lean 4.36.0 formal proofs
cd ../lean && lake build
```

## License

MIT. See [LICENSE](LICENSE).
