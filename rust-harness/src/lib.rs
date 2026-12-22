use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::Serialize;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

/// Primary-source constants from firedancer-io/firedancer @ f37f01eb and anza-xyz/agave @ d5ccbf3a
pub const SLOT_BUDGET_MS: f64 = 200.0;
pub const FD_QUIC_MTU: usize = 1500;
pub const FD_QUIC_MAX_UDP_PAYLOAD: usize = 1472;
pub const FD_QUIC_INITIAL_PAYLOAD_MAX: usize = 1200;
pub const FD_QUIC_INITIAL_RTT_MS: f64 = 200.0;
pub const FD_QUIC_TLS_HS_DATA_SZ: usize = 2048;
pub const FD_QUIC_TLS_RX_DATA_SZ: usize = 2048;
pub const FD_QUIC_TLS_HS_DATA_ALIGN: usize = 32;
pub const RFC9000_AMP_FACTOR: usize = 3;

pub const MERKLE_DATA_SHRED_SZ: usize = 1203;
pub const CODING_SHRED_SZ: usize = 1228;
pub const FEC_DATA_SHREDS: usize = 32;
pub const FEC_PARITY_SHREDS: usize = 32;
pub const FEC_TOTAL_SHREDS: usize = 64;
pub const FEC_NORMAL_SET_PAYLOAD: usize = 31_840;
pub const FEC_CHAINED_SET_PAYLOAD: usize = 30_816;
pub const FEC_RESIGNED_SET_PAYLOAD: usize = 28_768;
pub const SHRED_PAYLOAD_CHAINED: usize = 963;
pub const SHRED_PAYLOAD_RESIGNED: usize = 899;

/// Deterministic SplitMix64 PRNG for 100% reproducible simulations.
#[derive(Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

pub fn ceil_div(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

pub fn align_up(x: usize, align: usize) -> usize {
    (x + (align - 1)) & !(align - 1)
}

#[derive(Debug, Clone, Serialize)]
pub struct QuicSuiteProfile {
    pub name: &'static str,
    pub client_hello_raw_bytes: usize,
    pub client_initial_pkts: usize,
    pub client_initial_wire_bytes: usize,
    pub server_flight_tls_bytes: usize,
    pub server_flight_quic_wire_bytes: usize,
    pub server_flight_pkts: usize,
    pub fd_hs_aligned_bytes: usize,
    pub fd_rx_l2_bytes: usize,
    pub fd_upstream_2048_tx_ok: bool,
    pub fd_upstream_2048_rx_ok: bool,
    pub rfc9000_amp_cap_after_pkt1: usize,
    pub rfc9000_amp_cap_after_all_initials: usize,
    pub stalls_even_after_all_initials: bool,
    pub stalls_if_reply_on_pkt1: bool,
}

pub fn quic_suite_profiles() -> Vec<QuicSuiteProfile> {
    struct RawSpec {
        name: &'static str,
        ch_raw: usize,
        sh: usize,
        ee: usize,
        cert: usize,
        cv: usize,
        fin: usize,
    }
    let specs = [
        RawSpec { name: "X25519 + Ed25519 (X.509)", ch_raw: 280, sh: 122, ee: 72, cert: 364, cv: 72, fin: 36 },
        RawSpec { name: "ML-KEM-768 + Falcon-512 (RPK)", ch_raw: 1430, sh: 1178, ee: 72, cert: 934, cv: 674, fin: 36 },
        RawSpec { name: "ML-KEM-768 + Falcon-512 (X.509)", ch_raw: 1430, sh: 1178, ee: 72, cert: 1823, cv: 674, fin: 36 },
        RawSpec { name: "ML-KEM-768 + ML-DSA-44 (RPK)", ch_raw: 1430, sh: 1178, ee: 72, cert: 1349, cv: 2428, fin: 36 },
        RawSpec { name: "ML-KEM-768 + ML-DSA-44 (X.509)", ch_raw: 1430, sh: 1178, ee: 72, cert: 3992, cv: 2428, fin: 36 },
    ];

    specs
        .iter()
        .map(|s| {
            let client_initial_pkts = ceil_div(s.ch_raw, 1140);
            let client_initial_wire_bytes = client_initial_pkts * FD_QUIC_INITIAL_PAYLOAD_MAX;
            let server_flight_tls_bytes = s.sh + s.ee + s.cert + s.cv + s.fin;
            let server_flight_pkts = ceil_div(server_flight_tls_bytes, FD_QUIC_MAX_UDP_PAYLOAD - 55);
            let server_flight_quic_wire_bytes = server_flight_tls_bytes + server_flight_pkts * 55;
            let fd_hs_aligned_bytes = align_up(s.sh, FD_QUIC_TLS_HS_DATA_ALIGN)
                + align_up(s.ee, FD_QUIC_TLS_HS_DATA_ALIGN)
                + align_up(s.cert, FD_QUIC_TLS_HS_DATA_ALIGN)
                + align_up(s.cv, FD_QUIC_TLS_HS_DATA_ALIGN)
                + align_up(s.fin, FD_QUIC_TLS_HS_DATA_ALIGN);
            let fd_rx_l2_bytes = s.ee + s.cert + s.cv + s.fin;
            let amp1 = RFC9000_AMP_FACTOR * FD_QUIC_INITIAL_PAYLOAD_MAX;
            let amp_all = RFC9000_AMP_FACTOR * client_initial_wire_bytes;
            QuicSuiteProfile {
                name: s.name,
                client_hello_raw_bytes: s.ch_raw,
                client_initial_pkts,
                client_initial_wire_bytes,
                server_flight_tls_bytes,
                server_flight_quic_wire_bytes,
                server_flight_pkts,
                fd_hs_aligned_bytes,
                fd_rx_l2_bytes,
                fd_upstream_2048_tx_ok: fd_hs_aligned_bytes <= FD_QUIC_TLS_HS_DATA_SZ,
                fd_upstream_2048_rx_ok: fd_rx_l2_bytes <= FD_QUIC_TLS_RX_DATA_SZ,
                rfc9000_amp_cap_after_pkt1: amp1,
                rfc9000_amp_cap_after_all_initials: amp_all,
                stalls_even_after_all_initials: server_flight_quic_wire_bytes > amp_all,
                stalls_if_reply_on_pkt1: server_flight_quic_wire_bytes > amp1,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectLocalhostUdpResult {
    pub suite: String,
    pub iterations: usize,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p99_us: f64,
    pub total_datagrams_per_hs: usize,
}

/// Directly measures localhost 127.0.0.1 UDP socket exchange of the exact QUIC Initial + Server Flight datagrams.
pub fn bench_direct_localhost_udp(
    profile: &QuicSuiteProfile,
    iterations: usize,
) -> DirectLocalhostUdpResult {
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    let server = UdpSocket::bind("127.0.0.1:0").expect("bind server udp");
    client.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
    server.set_read_timeout(Some(Duration::from_secs(2))).expect("set timeout");
    let server_addr = server.local_addr().expect("server addr");
    let client_addr = client.local_addr().expect("client addr");

    let init_pkt = vec![0xC0u8; FD_QUIC_INITIAL_PAYLOAD_MAX];
    let srv_pkt = vec![0xE0u8; FD_QUIC_MAX_UDP_PAYLOAD];
    let fin_pkt = vec![0xE1u8; 96];
    let mut rx_buf = [0u8; 2048];
    let mut samples_us = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        for _ in 0..profile.client_initial_pkts {
            client.send_to(&init_pkt, server_addr).expect("send init");
        }
        for _ in 0..profile.client_initial_pkts {
            let _ = server.recv_from(&mut rx_buf).expect("recv init");
        }

        let mut remaining = profile.server_flight_quic_wire_bytes;
        let cap = profile.rfc9000_amp_cap_after_all_initials;
        let first_burst = remaining.min(cap);
        let first_pkts = ceil_div(first_burst, FD_QUIC_MAX_UDP_PAYLOAD);
        for _ in 0..first_pkts {
            server.send_to(&srv_pkt, client_addr).expect("send srv");
        }
        for _ in 0..first_pkts {
            let _ = client.recv_from(&mut rx_buf).expect("recv srv");
        }
        remaining -= first_burst;

        if remaining > 0 {
            client.send_to(&init_pkt, server_addr).expect("send amp unblock");
            let _ = server.recv_from(&mut rx_buf).expect("recv amp unblock");
            let rem_pkts = ceil_div(remaining, FD_QUIC_MAX_UDP_PAYLOAD);
            for _ in 0..rem_pkts {
                server.send_to(&srv_pkt, client_addr).expect("send srv rem");
            }
            for _ in 0..rem_pkts {
                let _ = client.recv_from(&mut rx_buf).expect("recv srv rem");
            }
        }

        client.send_to(&fin_pkt, server_addr).expect("send fin");
        let _ = server.recv_from(&mut rx_buf).expect("recv fin");

        samples_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    samples_us.sort_by(|a, b| a.total_cmp(b));
    let mean_us = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
    let p50_us = percentile(&samples_us, 0.50);
    let p99_us = percentile(&samples_us, 0.99);
    let extra_pkts = usize::from(profile.stalls_even_after_all_initials);
    DirectLocalhostUdpResult {
        suite: profile.name.to_string(),
        iterations,
        mean_us,
        p50_us,
        p99_us,
        total_datagrams_per_hs: profile.client_initial_pkts + profile.server_flight_pkts + 1 + extra_pkts,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct QuicWanCellResult {
    pub suite: String,
    pub rtt_ms: f64,
    pub loss_pct: f64,
    pub trials: usize,
    pub base_rtts: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub mean_ms: f64,
    pub slot_miss_rate_200ms: f64,
}

/// Models RFC 9000 Sec 8.1 + RFC 9002 PTO (initial RTT = 200 ms) QUIC 1-RTT handshake over WAN RTT/loss.
pub fn simulate_quic_wan_cell(
    profile: &QuicSuiteProfile,
    rtt_ms: f64,
    loss_pct: f64,
    trials: usize,
    seed: u64,
) -> QuicWanCellResult {
    let mut rng = SplitMix64::new(seed);
    let p_loss = loss_pct / 100.0;
    let mut latencies = Vec::with_capacity(trials);
    let mut misses = 0usize;
    let base_rtts = if profile.stalls_even_after_all_initials { 2 } else { 1 };

    for _ in 0..trials {
        let mut elapsed_ms = 0.0;

        let mut remaining_initials = profile.client_initial_pkts;
        let mut pto = FD_QUIC_INITIAL_RTT_MS;
        let mut attempt = 0usize;
        while remaining_initials > 0 && attempt < 6 {
            let mut lost = 0usize;
            for _ in 0..remaining_initials {
                if rng.next_f64() < p_loss {
                    lost += 1;
                }
            }
            if lost == 0 {
                elapsed_ms += rtt_ms * 0.5;
                remaining_initials = 0;
            } else {
                elapsed_ms += pto;
                pto *= 2.0;
                remaining_initials = lost;
            }
            attempt += 1;
        }

        let cap = profile.rfc9000_amp_cap_after_all_initials;
        let burst1_bytes = profile.server_flight_quic_wire_bytes.min(cap);
        let burst1_pkts = ceil_div(burst1_bytes, FD_QUIC_MAX_UDP_PAYLOAD);
        let burst2_bytes = profile.server_flight_quic_wire_bytes.saturating_sub(cap);
        let burst2_pkts = if burst2_bytes > 0 {
            ceil_div(burst2_bytes, FD_QUIC_MAX_UDP_PAYLOAD)
        } else {
            0
        };

        let deliver_burst = |pkts: usize, rng: &mut SplitMix64| -> f64 {
            let mut t = rtt_ms * 0.5;
            let mut rem = pkts;
            let mut tries = 0usize;
            while rem > 0 && tries < 6 {
                let mut lost = 0usize;
                for _ in 0..rem {
                    if rng.next_f64() < p_loss {
                        lost += 1;
                    }
                }
                if lost == 0 {
                    break;
                }
                t += rtt_ms.max(40.0);
                rem = lost;
                tries += 1;
            }
            t
        };

        elapsed_ms += deliver_burst(burst1_pkts, &mut rng);
        if burst2_pkts > 0 {
            elapsed_ms += deliver_burst(1, &mut rng);
            elapsed_ms += deliver_burst(burst2_pkts, &mut rng);
        }

        if elapsed_ms > SLOT_BUDGET_MS {
            misses += 1;
        }
        latencies.push(elapsed_ms);
    }

    latencies.sort_by(|a, b| a.total_cmp(b));
    let mean_ms = latencies.iter().sum::<f64>() / latencies.len() as f64;
    QuicWanCellResult {
        suite: profile.name.to_string(),
        rtt_ms,
        loss_pct,
        trials,
        base_rtts,
        p50_ms: percentile(&latencies, 0.50),
        p95_ms: percentile(&latencies, 0.95),
        p99_ms: percentile(&latencies, 0.99),
        mean_ms,
        slot_miss_rate_200ms: misses as f64 / trials as f64,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RsCpuBenchResult {
    pub iterations: usize,
    pub shred_size_bytes: usize,
    pub encode_mean_us: f64,
    pub encode_p50_us: f64,
    pub encode_p99_us: f64,
    pub decode_1_erasure_mean_us: f64,
    pub decode_8_erasures_mean_us: f64,
    pub decode_16_erasures_mean_us: f64,
    pub decode_32_erasures_mean_us: f64,
}

/// Directly benchmarks real GF(2^8) 32:32 Reed-Solomon encode & erasure recovery on 1,203 B shreds.
pub fn bench_real_reed_solomon_32_32(iterations: usize) -> RsCpuBenchResult {
    let rs = ReedSolomon::new(FEC_DATA_SHREDS, FEC_PARITY_SHREDS).expect("valid RS 32:32");
    let mut rng = SplitMix64::new(0x501A_4A32_3200);

    let mut template_shards: Vec<Vec<u8>> = (0..FEC_TOTAL_SHREDS)
        .map(|i| {
            let mut v = vec![0u8; MERKLE_DATA_SHRED_SZ];
            if i < FEC_DATA_SHREDS {
                for b in &mut v {
                    *b = (rng.next_u64() & 0xFF) as u8;
                }
            }
            v
        })
        .collect();

    rs.encode(&mut template_shards).expect("rs encode warmup");

    let mut enc_us = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let mut shards = template_shards.clone();
        for s in shards.iter_mut().skip(FEC_DATA_SHREDS) {
            s.fill(0);
        }
        let t0 = Instant::now();
        rs.encode(&mut shards).expect("rs encode");
        enc_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    enc_us.sort_by(|a, b| a.total_cmp(b));

    let bench_decode = |missing: usize| -> f64 {
        let mut total_us = 0.0;
        for _ in 0..iterations {
            let mut opt_shards: Vec<Option<Vec<u8>>> = template_shards
                .iter()
                .enumerate()
                .map(|(idx, s)| if idx < missing { None } else { Some(s.clone()) })
                .collect();
            let t0 = Instant::now();
            rs.reconstruct(&mut opt_shards).expect("rs reconstruct");
            total_us += t0.elapsed().as_secs_f64() * 1e6;
            debug_assert_eq!(opt_shards[0].as_ref().unwrap(), &template_shards[0]);
        }
        total_us / iterations as f64
    };

    RsCpuBenchResult {
        iterations,
        shred_size_bytes: MERKLE_DATA_SHRED_SZ,
        encode_mean_us: enc_us.iter().sum::<f64>() / enc_us.len() as f64,
        encode_p50_us: percentile(&enc_us, 0.50),
        encode_p99_us: percentile(&enc_us, 0.99),
        decode_1_erasure_mean_us: bench_decode(1),
        decode_8_erasures_mean_us: bench_decode(8),
        decode_16_erasures_mean_us: bench_decode(16),
        decode_32_erasures_mean_us: bench_decode(32),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TxShredGeometry {
    pub label: &'static str,
    pub tx_wire_bytes: usize,
    pub chained_shreds_per_tx: usize,
    pub resigned_shreds_per_tx: usize,
    pub max_txs_per_32_shred_chained_fec_set: usize,
    pub max_txs_per_32_shred_resigned_fec_set: usize,
    pub fec_sets_for_500_tx_block: usize,
    pub total_wire_mb_for_500_tx_block: f64,
}

pub fn tx_shred_geometries() -> Vec<TxShredGeometry> {
    let cases = [
        ("Legacy v0 (1,232 B)", 1232usize),
        ("Tx v1 (4,096 B)", 4096usize),
        ("SIMD-0742 (8,192 B)", 8192usize),
        ("PQ v2 (12,288 B)", 12288usize),
    ];
    cases
        .iter()
        .map(|&(label, sz)| {
            let chained_shreds = ceil_div(sz, SHRED_PAYLOAD_CHAINED);
            let resigned_shreds = ceil_div(sz, SHRED_PAYLOAD_RESIGNED);
            let max_chained = FEC_CHAINED_SET_PAYLOAD / sz;
            let max_resigned = FEC_RESIGNED_SET_PAYLOAD / sz;
            let fec_sets_500 = ceil_div(500 * sz, FEC_CHAINED_SET_PAYLOAD);
            let wire_bytes = fec_sets_500 * (32 * MERKLE_DATA_SHRED_SZ + 32 * CODING_SHRED_SZ);
            TxShredGeometry {
                label,
                tx_wire_bytes: sz,
                chained_shreds_per_tx: chained_shreds,
                resigned_shreds_per_tx: resigned_shreds,
                max_txs_per_32_shred_chained_fec_set: max_chained,
                max_txs_per_32_shred_resigned_fec_set: max_resigned,
                fec_sets_for_500_tx_block: fec_sets_500,
                total_wire_mb_for_500_tx_block: wire_bytes as f64 / (1024.0 * 1024.0),
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct RotorWanCellResult {
    pub tx_label: String,
    pub tx_wire_bytes: usize,
    pub txs_per_block: usize,
    pub fec_sets: usize,
    pub loss_model: String,
    pub rtt_ms: f64,
    pub loss_pct: f64,
    pub trials: usize,
    pub serialization_ms_1gbps: f64,
    pub rs_cpu_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub fec_repair_rate: f64,
    pub slot_miss_rate_200ms: f64,
}

/// Simulates 2-hop Rotor 32:32 erasure-coded block propagation for txs_per_block transactions.
pub fn simulate_rotor_wan_cell(
    geom: &TxShredGeometry,
    txs_per_block: usize,
    rtt_ms: f64,
    loss_pct: f64,
    burst_mode: bool,
    rs_bench: &RsCpuBenchResult,
    trials: usize,
    seed: u64,
) -> RotorWanCellResult {
    let mut rng = SplitMix64::new(seed);
    let fec_sets = ceil_div(txs_per_block * geom.tx_wire_bytes, FEC_CHAINED_SET_PAYLOAD);
    let wire_bits_per_fec_set = (32 * (MERKLE_DATA_SHRED_SZ + 42) + 32 * (CODING_SHRED_SZ + 42)) as f64 * 8.0;
    let serialization_ms = (fec_sets as f64 * wire_bits_per_fec_set) / 1e9 * 1e3;
    let rs_cpu_ms = (fec_sets as f64 * (rs_bench.encode_mean_us + rs_bench.decode_8_erasures_mean_us)) / 1e3;

    let p_loss = loss_pct / 100.0;
    let p_bg = 1.0 / 16.0;
    let p_drop_bad = 0.85;
    let pi_bad = (p_loss / p_drop_bad).min(0.95);
    let p_gb = if pi_bad > 0.0 { (pi_bad * p_bg) / (1.0 - pi_bad) } else { 0.0 };

    let mut latencies = Vec::with_capacity(trials);
    let mut repairs = 0usize;
    let mut misses = 0usize;

    for _ in 0..trials {
        let mut needs_repair = false;
        let mut in_bad = false;
        let p_survive_bernoulli = (1.0 - p_loss) * (1.0 - p_loss);

        for _ in 0..fec_sets {
            let mut received = 0usize;
            for _ in 0..FEC_TOTAL_SHREDS {
                let delivered = if !burst_mode {
                    rng.next_f64() < p_survive_bernoulli
                } else {
                    if in_bad {
                        if rng.next_f64() < p_bg {
                            in_bad = false;
                        }
                    } else if rng.next_f64() < p_gb {
                        in_bad = true;
                    }
                    !(in_bad && (rng.next_f64() < p_drop_bad))
                };
                if delivered {
                    received += 1;
                }
            }
            if received < FEC_DATA_SHREDS {
                needs_repair = true;
            }
        }

        let mut total_ms = rtt_ms + serialization_ms + (fec_sets as f64 * rs_bench.decode_8_erasures_mean_us) / 1e3;
        let jitter = (rng.next_f64() - 0.5) * 0.10 * rtt_ms;
        total_ms = (total_ms + jitter).max(0.0);

        if needs_repair {
            repairs += 1;
            total_ms += rtt_ms;
        }
        if total_ms > SLOT_BUDGET_MS {
            misses += 1;
        }
        latencies.push(total_ms);
    }

    latencies.sort_by(|a, b| a.total_cmp(b));
    RotorWanCellResult {
        tx_label: geom.label.to_string(),
        tx_wire_bytes: geom.tx_wire_bytes,
        txs_per_block,
        fec_sets,
        loss_model: if burst_mode {
            "gilbert_elliott_burst16".to_string()
        } else {
            "bernoulli_2hop".to_string()
        },
        rtt_ms,
        loss_pct,
        trials,
        serialization_ms_1gbps: serialization_ms,
        rs_cpu_ms,
        p50_ms: percentile(&latencies, 0.50),
        p95_ms: percentile(&latencies, 0.95),
        p99_ms: percentile(&latencies, 0.99),
        fec_repair_rate: repairs as f64 / trials as f64,
        slot_miss_rate_200ms: misses as f64 / trials as f64,
    }
}

pub fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shred_geometry_exact_counts() {
        let geoms = tx_shred_geometries();
        assert_eq!(geoms.len(), 4);
        assert_eq!(geoms[0].chained_shreds_per_tx, 2);
        assert_eq!(geoms[0].resigned_shreds_per_tx, 2);
        assert_eq!(geoms[0].max_txs_per_32_shred_chained_fec_set, 25);
        assert_eq!(geoms[1].chained_shreds_per_tx, 5);
        assert_eq!(geoms[1].resigned_shreds_per_tx, 5);
        assert_eq!(geoms[1].max_txs_per_32_shred_chained_fec_set, 7);
        assert_eq!(geoms[2].chained_shreds_per_tx, 9);
        assert_eq!(geoms[2].resigned_shreds_per_tx, 10);
        assert_eq!(geoms[2].max_txs_per_32_shred_chained_fec_set, 3);
        assert_eq!(geoms[3].chained_shreds_per_tx, 13);
        assert_eq!(geoms[3].resigned_shreds_per_tx, 14);
        assert_eq!(geoms[3].max_txs_per_32_shred_chained_fec_set, 2);
    }

    #[test]
    fn test_firedancer_2048_overflow_and_rfc9000_amp() {
        let suites = quic_suite_profiles();
        assert!(suites[0].fd_upstream_2048_tx_ok);
        assert!(suites[0].fd_upstream_2048_rx_ok);
        assert!(!suites[0].stalls_even_after_all_initials);
        assert!(!suites[0].stalls_if_reply_on_pkt1);
        for s in &suites[1..] {
            assert!(!s.fd_upstream_2048_tx_ok, "{} should overflow TX 2048 B", s.name);
            assert_eq!(s.client_initial_pkts, 2);
        }
        assert!(suites[2].stalls_if_reply_on_pkt1);
        assert!(!suites[2].stalls_even_after_all_initials);
        assert!(suites[4].stalls_if_reply_on_pkt1);
        assert!(suites[4].stalls_even_after_all_initials);
    }

    #[test]
    fn test_real_localhost_udp_handshake_exchange() {
        let suites = quic_suite_profiles();
        for s in &suites {
            let res = bench_direct_localhost_udp(s, 10);
            assert!(res.mean_us > 0.0);
            assert_eq!(res.iterations, 10);
        }
    }

    #[test]
    fn test_real_reed_solomon_32_32_encode_and_32_erasure_recovery() {
        let res = bench_real_reed_solomon_32_32(10);
        assert!(res.encode_mean_us > 0.0);
        assert!(res.decode_32_erasures_mean_us > 0.0);
    }
}