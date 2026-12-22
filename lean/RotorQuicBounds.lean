/-
  Formal Verification of Solana PQ Rotor Shred Expansion, Firedancer fd_quic_tls
  Buffer Overflow, and RFC 9000 Section 8.1 Anti-Amplification Bounds.

  Primary sources:
    - firedancer-io/firedancer @ f37f01eb7ed165e35c0dbbd06f426d6a92579061
      (src/waltz/quic/tls/fd_quic_tls.h:32,36,161; src/disco/shred/fd_shredder.h:78,81-82)
    - anza-xyz/agave @ d5ccbf3addbf4864a4a415302ba038e0a19151ea
    - RFC 9000 Section 8.1 (3x anti-amplification limit)
-/

namespace RotorQuicBounds

/-- Ceiling division for natural numbers with positive divisor. -/
def ceilDiv (a b : Nat) : Nat :=
  (a + b - 1) / b

/-- Align up to a 32-byte boundary, matching fd_uint_align_up(x, 32). -/
def alignUp32 (x : Nat) : Nat :=
  ((x + 31) / 32) * 32

-- Verified Firedancer / Agave shred & FEC constants
def shredPayloadChained : Nat := 963
def shredPayloadResigned : Nat := 899
def fecDataShreds : Nat := 32
def fecParityShreds : Nat := 32
def fecTotalShreds : Nat := fecDataShreds + fecParityShreds
def fecChainedSetPayload : Nat := 30816
def fecResignedSetPayload : Nat := 28768

-- Verified Firedancer fd_quic_tls constants (f37f01eb)
def fdQuicTlsHsDataSz : Nat := 2048
def fdQuicTlsRxDataSz : Nat := 2048
def fdQuicTlsPatchedSz : Nat := 16384

-- Verified RFC 9000 Section 8.1 constants
def quicInitialPayloadMax : Nat := 1200
def rfc9000AmpFactor : Nat := 3

def ampCap (clientInitialPkts : Nat) : Nat :=
  rfc9000AmpFactor * (clientInitialPkts * quicInitialPayloadMax)

/-! ## 1. Exact Shred Counts and 32:32 FEC Packing Bounds -/

theorem chained_shreds_v0_1232 : ceilDiv 1232 shredPayloadChained = 2 := by decide
theorem chained_shreds_v1_4096 : ceilDiv 4096 shredPayloadChained = 5 := by decide
theorem chained_shreds_0742_8192 : ceilDiv 8192 shredPayloadChained = 9 := by decide
theorem chained_shreds_pqv2_12288 : ceilDiv 12288 shredPayloadChained = 13 := by decide

theorem resigned_shreds_v0_1232 : ceilDiv 1232 shredPayloadResigned = 2 := by decide
theorem resigned_shreds_v1_4096 : ceilDiv 4096 shredPayloadResigned = 5 := by decide
theorem resigned_shreds_0742_8192 : ceilDiv 8192 shredPayloadResigned = 10 := by decide
theorem resigned_shreds_pqv2_12288 : ceilDiv 12288 shredPayloadResigned = 14 := by decide

theorem max_txs_fec_chained_v0 : fecChainedSetPayload / 1232 = 25 := by decide
theorem max_txs_fec_chained_v1 : fecChainedSetPayload / 4096 = 7 := by decide
theorem max_txs_fec_chained_0742 : fecChainedSetPayload / 8192 = 3 := by decide
theorem max_txs_fec_chained_pqv2 : fecChainedSetPayload / 12288 = 2 := by decide

/-- Exact 12.5x packing collapse: 25 / 2 = 12.5 (expressed in integers: 25 * 10 = 125 * 2). -/
theorem packing_collapse_12_5x :
    (fecChainedSetPayload / 1232) * 10 = 125 * (fecChainedSetPayload / 12288) := by
  decide

/-- 32:32 Reed-Solomon FEC recovery condition: recoverable iff lost ≤ 32 (received ≥ 32). -/
theorem fec_32_32_recovery_iff (lost : Nat) (h : lost ≤ fecTotalShreds) :
    fecTotalShreds - lost ≥ fecDataShreds ↔ lost ≤ fecParityShreds := by
  unfold fecTotalShreds fecDataShreds fecParityShreds at *
  omega

theorem fec_33_erasures_fails :
    fecTotalShreds - 33 < fecDataShreds := by decide

/-! ## 2. Firedancer fd_quic_tls 2,048 B TX/RX Buffer Overflow Proofs -/

def serverFlightAligned (sh ee cert cv fin : Nat) : Nat :=
  alignUp32 sh + alignUp32 ee + alignUp32 cert + alignUp32 cv + alignUp32 fin

def rxLevel2Bytes (ee cert cv fin : Nat) : Nat :=
  ee + cert + cv + fin

theorem fd_tx_x25519_ed25519_passes :
    serverFlightAligned 122 72 364 72 36 ≤ fdQuicTlsHsDataSz := by decide

theorem fd_tx_mlkem768_falcon512_rpk_overflows :
    serverFlightAligned 1178 72 934 674 36 > fdQuicTlsHsDataSz := by decide

theorem fd_tx_mlkem768_falcon512_x509_overflows :
    serverFlightAligned 1178 72 1823 674 36 > fdQuicTlsHsDataSz := by decide

theorem fd_tx_mlkem768_mldsa44_rpk_overflows :
    serverFlightAligned 1178 72 1349 2428 36 > fdQuicTlsHsDataSz := by decide

theorem fd_tx_mlkem768_mldsa44_x509_overflows :
    serverFlightAligned 1178 72 3992 2428 36 > fdQuicTlsHsDataSz := by decide

theorem fd_rx_mlkem768_falcon512_x509_overflows :
    rxLevel2Bytes 72 1823 674 36 > fdQuicTlsRxDataSz := by decide

theorem fd_rx_mlkem768_mldsa44_rpk_overflows :
    rxLevel2Bytes 72 1349 2428 36 > fdQuicTlsRxDataSz := by decide

theorem fd_rx_mlkem768_mldsa44_x509_overflows :
    rxLevel2Bytes 72 3992 2428 36 > fdQuicTlsRxDataSz := by decide

/-- Power-of-2 sizing proof: 4096 B fails ML-DSA-44 RPK; 8192 B leaves only 416 B; 16384 B passes 1-way & mTLS. -/
theorem fd_4096_insufficient_for_mldsa44_rpk :
    serverFlightAligned 1178 72 1349 2428 36 > 4096 := by decide

theorem fd_8192_headroom_only_416_bytes :
    8192 - serverFlightAligned 1178 72 3992 2428 36 = 416 := by decide

theorem fd_16384_passes_all_1way_and_mtls :
    serverFlightAligned 1178 72 3992 2428 36 + alignUp32 3992 + alignUp32 2428 ≤ fdQuicTlsPatchedSz := by
  decide

/-! ## 3. RFC 9000 Section 8.1 3x Anti-Amplification Proofs -/

theorem rfc9000_amp_cap_1_initial : ampCap 1 = 3600 := by decide
theorem rfc9000_amp_cap_2_initials : ampCap 2 = 7200 := by decide

theorem rfc9000_x25519_ed25519_no_stall :
    721 ≤ ampCap 1 := by decide

theorem rfc9000_falcon512_x509_stalls_on_pkt1_clears_on_pkt2 :
    3948 > ampCap 1 ∧ 3948 ≤ ampCap 2 := by decide

theorem rfc9000_mldsa44_x509_stalls_even_after_2_initials :
    8036 > ampCap 2 := by decide

/-- General RFC 9000 anti-amplification stall condition: any server flight > 3 * rx leaves positive remainder. -/
theorem rfc9000_amp_stall_positive_remainder (serverWire clientRx : Nat)
    (h : serverWire > rfc9000AmpFactor * clientRx) :
    serverWire - rfc9000AmpFactor * clientRx > 0 := by
  omega

end RotorQuicBounds
