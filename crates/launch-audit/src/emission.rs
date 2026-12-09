//! RFC-004 deterministic emission schedule, timelock vesting, and 21M hard-cap invariants.
//!
//! All monetary values are in atomic base units (`1 coin = 10^8 base units`).

/// Atomic base units per whole coin (`10^8`).
pub const BASE_UNITS_PER_COIN: u64 = 100_000_000;

/// Constitutional hard monetary supply cap: `21,000,000 * 10^8`.
pub const MAX_SUPPLY_CAP: u64 = 21_000_000 * BASE_UNITS_PER_COIN;

/// Hard ceiling for Model B zero-founder work-earned genesis allocation:
/// exact `2.50%` of `MAX_SUPPLY_CAP` (`525,000` coins = `52_500_000_000_000` base units).
pub const GENESIS_WORK_CAP: u64 = 525_000 * BASE_UNITS_PER_COIN;

/// Maximum PoW emission budget: exact `97.50%` of `MAX_SUPPLY_CAP` (`20,475,000` coins).
pub const POW_SUPPLY_BUDGET: u64 = MAX_SUPPLY_CAP - GENESIS_WORK_CAP;

/// Target block spacing aligned with RFC-001 (120 seconds per block).
pub const BLOCK_TIME_SECONDS: u64 = 120;

/// Halving interval at 120s blocks: `1,050,000` blocks (~3.995 years per halving epoch).
pub const HALVING_INTERVAL_120S: u64 = 1_050_000;

/// Initial PoW block subsidy at 120s blocks: `9.75` coins (`975_000_000` base units).
/// Geometric ceiling: `1_050_000 * 975_000_000 * 2 = 2_047_500_000_000_000 == POW_SUPPLY_BUDGET`.
pub const INITIAL_POW_SUBSIDY_120S: u64 = 975_000_000;

/// Terminal halving epoch where `INITIAL_POW_SUBSIDY_120S >> epoch == 0` (`2^30 > 975_000_000`).
pub const TERMINAL_EPOCH_120S: u64 = 30;

/// 6-month cliff height at 120s blocks (`182.5 days * 720 blocks/day = 131_400` blocks).
pub const TIMELOCK_CLIFF_HEIGHT: u64 = 131_400;

/// 4-year full-vesting height at 120s blocks (`4 * 365 * 720 = 1_051_200` blocks).
pub const TIMELOCK_END_HEIGHT: u64 = 1_051_200;

/// Deterministic integer-halving PoW subsidy for halving epoch `epoch`.
pub const fn epoch_subsidy(epoch: u64) -> u64 {
    if epoch >= TERMINAL_EPOCH_120S {
        0
    } else {
        INITIAL_POW_SUBSIDY_120S >> epoch
    }
}

/// Deterministic PoW subsidy at 0-indexed block `height`.
pub const fn block_subsidy(height: u64) -> u64 {
    epoch_subsidy(height / HALVING_INTERVAL_120S)
}

/// Cumulative PoW coins emitted across the first `epochs` complete halving epochs.
pub fn cumulative_pow_epoch_supply(epochs: u64) -> u64 {
    let capped = epochs.min(TERMINAL_EPOCH_120S);
    let mut total: u128 = 0;
    for e in 0..capped {
        total += (HALVING_INTERVAL_120S as u128) * (epoch_subsidy(e) as u128);
    }
    u64::try_from(total).expect("cumulative PoW supply must fit in u64")
}

/// Cumulative PoW coins emitted across block heights `0 .. height - 1`.
pub fn cumulative_pow_supply(height: u64) -> u64 {
    let full_epochs = height / HALVING_INTERVAL_120S;
    let rem_blocks = height % HALVING_INTERVAL_120S;
    let base = cumulative_pow_epoch_supply(full_epochs) as u128;
    let rem = (rem_blocks as u128) * (epoch_subsidy(full_epochs) as u128);
    u64::try_from(base + rem).expect("cumulative PoW supply must fit in u64")
}

/// Asymptotic total PoW emission over all time (`e = 0 .. TERMINAL_EPOCH_120S - 1`).
pub fn asymptotic_pow_supply() -> u64 {
    cumulative_pow_epoch_supply(TERMINAL_EPOCH_120S)
}

/// Total coins unlocked from a work-earned genesis allocation at block `height`.
///
/// - `height < TIMELOCK_CLIFF_HEIGHT`: `0` (zero Day-0 liquid supply; miners earn 100% of circulating coins for the first 6 months)
/// - `height >= TIMELOCK_END_HEIGHT`: `total_allocated` (100% vested at 4 years)
/// - Linearly unlocked between `TIMELOCK_CLIFF_HEIGHT` and `TIMELOCK_END_HEIGHT` using exact `u128` floor division.
pub fn unlocked_genesis_amount(total_allocated: u64, height: u64) -> u64 {
    if height < TIMELOCK_CLIFF_HEIGHT {
        return 0;
    }
    if height >= TIMELOCK_END_HEIGHT {
        return total_allocated;
    }
    let elapsed = (height - TIMELOCK_CLIFF_HEIGHT) as u128;
    let span = (TIMELOCK_END_HEIGHT - TIMELOCK_CLIFF_HEIGHT) as u128;
    let unlocked = ((total_allocated as u128) * elapsed) / span;
    u64::try_from(unlocked).expect("unlocked amount <= total_allocated")
}

/// Total circulating supply (PoW mined + unlocked genesis work allocation) at `height`.
pub fn total_circulating_supply(genesis_allocated: u64, height: u64) -> Result<u64, &'static str> {
    if genesis_allocated > GENESIS_WORK_CAP {
        return Err("genesis allocation exceeds 2.5% hard cap");
    }
    let pow = cumulative_pow_supply(height);
    let unlocked = unlocked_genesis_amount(genesis_allocated, height);
    let total = pow
        .checked_add(unlocked)
        .ok_or("circulating supply overflow")?;
    if total > MAX_SUPPLY_CAP {
        return Err("circulating supply exceeds 21M hard cap");
    }
    Ok(total)
}
