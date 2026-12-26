use pq_exp3_rotor_quic::*;
use serde::Serialize;
use std::fs;

#[derive(Serialize)]
struct FullExperimentResults {
    metadata: Metadata,
    quic_suite_profiles: Vec<QuicSuiteProfile>,
    direct_localhost_udp_benchmarks: Vec<DirectLocalhostUdpResult>,
    modeled_quic_wan_results: Vec<QuicWanCellResult>,
    direct_reed_solomon_32_32_cpu_benchmark: RsCpuBenchResult,
    tx_shred_geometries: Vec<TxShredGeometry>,
    modeled_rotor_wan_results: Vec<RotorWanCellResult>,
}

#[derive(Serialize)]
struct Metadata {
    experiment: String,
    firedancer_commit: String,
    agave_commit: String,
    slot_budget_ms: f64,
    notes: String,
}

fn main() {
    let suites = quic_suite_profiles();

    println!("=== 1. QUIC TLS 1.3 Flight Sizes, Firedancer 2048 B Check & RFC 9000 3x Cap ===");
    for s in &suites {
        println!(
            "{:<33} | CH_pkts={} | SrvTLS={:4} B | SrvWire={:4} B ({} pkts) | FD_TX2048={} | FD_RX2048={} | AmpStall(all)={}",
            s.name,
            s.client_initial_pkts,
            s.server_flight_tls_bytes,
            s.server_flight_quic_wire_bytes,
            s.server_flight_pkts,
            if s.fd_upstream_2048_tx_ok { "PASS" } else { "FAIL" },
            if s.fd_upstream_2048_rx_ok { "PASS" } else { "FAIL" },
            if s.stalls_even_after_all_initials { "YES (+1 RTT)" } else { "NO" },
        );
    }

    println!("\n=== 2. Directly Measured Localhost 127.0.0.1 UDP Flight Latency (200 iters/suite) ===");
    let mut direct_udp = Vec::new();
    for s in &suites {
        let r = bench_direct_localhost_udp(s, 200);
        println!(
            "{:<33} | pkts={:2} | mean={:6.1} us | p50={:6.1} us | p99={:6.1} us",
            r.suite, r.total_datagrams_per_hs, r.mean_us, r.p50_us, r.p99_us
        );
        direct_udp.push(r);
    }

    println!("\n=== 3. Modeled QUIC Handshake WAN Latency (RFC 9000 3x + 200 ms Initial PTO, 5,000 trials/cell) ===");
    let rtts = [40.0, 80.0, 120.0];
    let losses = [0.0, 1.0, 2.0, 5.0];
    let mut quic_wan = Vec::new();
    for (si, s) in suites.iter().enumerate() {
        for (ri, &rtt) in rtts.iter().enumerate() {
            for (li, &loss) in losses.iter().enumerate() {
                let seed = 0x1000 + (si as u64) * 100 + (ri as u64) * 10 + (li as u64);
                let r = simulate_quic_wan_cell(s, rtt, loss, 5000, seed);
                if rtt == 80.0 || (rtt == 120.0 && loss == 5.0) {
                    println!(
                        "{:<33} | RTT={:3.0}ms | loss={:3.0}% | p50={:5.1}ms | p95={:5.1}ms | p99={:5.1}ms | miss(>200ms)={:5.1}%",
                        r.suite, r.rtt_ms, r.loss_pct, r.p50_ms, r.p95_ms, r.p99_ms, r.slot_miss_rate_200ms * 100.0
                    );
                }
                quic_wan.push(r);
            }
        }
    }

    println!("\n=== 4. Directly Measured Reed-Solomon 32:32 CPU Benchmark (1,203 B Merkle shreds, 500 iters) ===");
    let rs_bench = bench_real_reed_solomon_32_32(500);
    println!(
        "Encode 32:32: mean={:.1} us (p50={:.1} us, p99={:.1} us) | Decode 1={:.1} us, 8={:.1} us, 16={:.1} us, 32={:.1} us",
        rs_bench.encode_mean_us,
        rs_bench.encode_p50_us,
        rs_bench.encode_p99_us,
        rs_bench.decode_1_erasure_mean_us,
        rs_bench.decode_8_erasures_mean_us,
        rs_bench.decode_16_erasures_mean_us,
        rs_bench.decode_32_erasures_mean_us,
    );

    println!("\n=== 5. Exact Shred & 32:32 FEC Packing Geometry ===");
    let geoms = tx_shred_geometries();
    for g in &geoms {
        println!(
            "{:<21} | chained={:2} shreds | resigned={:2} shreds | max_txs/FEC(chained)={:2} | 500tx_FEC_sets={:3} ({:.2} MiB wire)",
            g.label,
            g.chained_shreds_per_tx,
            g.resigned_shreds_per_tx,
            g.max_txs_per_32_shred_chained_fec_set,
            g.fec_sets_for_500_tx_block,
            g.total_wire_mb_for_500_tx_block,
        );
    }

    println!("\n=== 6. Modeled 2-Hop Rotor 32:32 Propagation (500-tx block, 1 Gbps pacing + measured RS CPU, 2,000 trials/cell) ===");
    let mut rotor_wan = Vec::new();
    for (gi, g) in geoms.iter().enumerate() {
        for &burst in &[false, true] {
            for (ri, &rtt) in rtts.iter().enumerate() {
                for (li, &loss) in [1.0, 2.0, 5.0].iter().enumerate() {
                    let seed = 0x9000 + (gi as u64) * 1000 + (burst as u64) * 100 + (ri as u64) * 10 + (li as u64);
                    let r = simulate_rotor_wan_cell(g, 500, rtt, loss, burst, &rs_bench, 2000, seed);
                    if rtt == 80.0 || (rtt == 120.0 && loss == 5.0) {
                        println!(
                            "{:<21} | {:<23} | RTT={:3.0}ms | loss={:2.0}% | ser={:5.1}ms | p50={:5.1}ms | p99={:5.1}ms | repair={:5.1}% | miss(>200ms)={:5.1}%",
                            r.tx_label,
                            r.loss_model,
                            r.rtt_ms,
                            r.loss_pct,
                            r.serialization_ms_1gbps,
                            r.p50_ms,
                            r.p99_ms,
                            r.fec_repair_rate * 100.0,
                            r.slot_miss_rate_200ms * 100.0,
                        );
                    }
                    rotor_wan.push(r);
                }
            }
        }
    }

    let full = FullExperimentResults {
        metadata: Metadata {
            experiment: "Experiment #3: Rotor Shred Fanout & ML-KEM + Falcon/ML-DSA QUIC Fragmentation Under 200 ms Slots".to_string(),
            firedancer_commit: "f37f01eb7ed165e35c0dbbd06f426d6a92579061".to_string(),
            agave_commit: "d5ccbf3addbf4864a4a415302ba038e0a19151ea".to_string(),
            slot_budget_ms: SLOT_BUDGET_MS,
            notes: "Direct measurements: localhost 127.0.0.1 UDP flight latency and GF(2^8) 32:32 Reed-Solomon CPU encode/decode on 8-core Intel Xeon. Modeled parameters: WAN RTT (40/80/120 ms), packet loss (0/1/2/5% Bernoulli and Gilbert-Elliott burst-16), 1 Gbps validator egress pacing, and RFC 9000/9002 state machine.".to_string(),
        },
        quic_suite_profiles: suites,
        direct_localhost_udp_benchmarks: direct_udp,
        modeled_quic_wan_results: quic_wan,
        direct_reed_solomon_32_32_cpu_benchmark: rs_bench,
        tx_shred_geometries: geoms,
        modeled_rotor_wan_results: rotor_wan,
    };

    // Write results.json to the repository root by default; override with ROTOR_QUIC_RESULTS_OUT.
    let out_path = std::env::var("ROTOR_QUIC_RESULTS_OUT").unwrap_or_else(|_| {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../results.json")
            .to_string_lossy()
            .into_owned()
    });
    let json = serde_json::to_string_pretty(&full).expect("serialize results");
    fs::write(&out_path, json).expect("write results.json");
    println!("\nSaved structured receipts to {}", out_path);
}