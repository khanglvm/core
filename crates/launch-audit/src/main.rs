//! CLI runner for RFC-004 live `LEDGER.json` audit and 21M emission verification.

use launch_audit::emission::{
    asymptotic_pow_supply, block_subsidy, total_circulating_supply, BASE_UNITS_PER_COIN,
    GENESIS_WORK_CAP, HALVING_INTERVAL_120S, MAX_SUPPLY_CAP, TIMELOCK_CLIFF_HEIGHT,
    TIMELOCK_END_HEIGHT,
};
use launch_audit::merkle::{audit_and_build_genesis, parse_ledger_json};
use launch_audit::sha256::to_hex;

fn main() {
    let raw = include_str!("../../../LEDGER.json");
    let entries = parse_ledger_json(raw).expect("failed to parse LEDGER.json");
    let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit failed");

    println!("=== RFC-004 Launch Audit (Live LEDGER.json Snapshot) ===");
    println!("Entries audited:        {}", report.entry_count);
    println!("Raw credit points:      {}", report.total_raw_points);
    println!("Effective credit pts:   {}", report.total_effective_points);
    println!("Micro-task 10% clamped: {}", report.micro_task_clamped);
    println!(
        "Genesis allocated:      {:.8} coins ({} base units)",
        report.total_allocated_base_units as f64 / BASE_UNITS_PER_COIN as f64,
        report.total_allocated_base_units
    );
    println!(
        "Dust burned at genesis: {} base units",
        report.unallocated_burned_base_units
    );
    println!("Genesis Merkle Root:    {}", to_hex(&report.merkle_root));
    println!();
    println!("=== 21,000,000 Hard Cap & 120s PoW Emission Schedule ===");
    let pow_max = asymptotic_pow_supply();
    println!(
        "Asymptotic PoW supply:  {:.8} coins ({} base units)",
        pow_max as f64 / BASE_UNITS_PER_COIN as f64,
        pow_max
    );
    println!(
        "PoW + Genesis max:      {:.8} coins (<= {:.8} cap)",
        (pow_max + report.total_allocated_base_units) as f64 / BASE_UNITS_PER_COIN as f64,
        MAX_SUPPLY_CAP as f64 / BASE_UNITS_PER_COIN as f64
    );
    for (label, h) in [
        ("Block 0 (Genesis)", 0),
        ("Cliff (6 months)", TIMELOCK_CLIFF_HEIGHT),
        ("Year 1", 262_800),
        ("Year 4 (Full Vest)", TIMELOCK_END_HEIGHT),
        ("Epoch 1 Halving", HALVING_INTERVAL_120S),
        ("Epoch 2 Halving", HALVING_INTERVAL_120S * 2),
        ("Epoch 10 (~40 yr)", HALVING_INTERVAL_120S * 10),
    ] {
        let circ = total_circulating_supply(report.total_allocated_base_units, h).unwrap();
        println!(
            "{label:20} | height={h:10} | subsidy={:10} | circulating={:14.4} coins",
            block_subsidy(h),
            circ as f64 / BASE_UNITS_PER_COIN as f64
        );
    }
}
