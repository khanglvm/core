# Tier T4 executable red-team audit of RFC-004 PR #47 (`crates/genesis-fair-launch`)

- **Target open RFC and PR:** `RFC-004`, PR #47 (`361b1bd3177c4879bd74d4f35a1b464f25c4201d`)
- **Reward tier:** `T4` executable red-team break (`INCENTIVES.md`, `SECURITY.md`)
- **Author:** `@khanglvm`
- **Assisted-by:** `Antigravity (Gemini)`
- **Base USDC payout address (EIP-55):** `0xd23CCDA942989D346D6b73DFa67126dd9fe74473`

PR #47's reference auditor (`crates/genesis-fair-launch`) has five deterministic breaks against its own `RFC-004` invariants, including two critical consensus and game-theoretic flaws: a missing commit deduplication check lets one merged Git commit mint 100.00% of `GENESIS_WORK_CAP` in `MainnetStrict` mode, and transitive Union-Find over unauthenticated public Base payout addresses lets eight 1-point `T0` PRs slash eight honest `T3` builders by 84.62% while lifting an attacker account by 6.15x. Every break reproduces on `GENESIS_WORK_CAP = 52,500,000,000,000` base units (`525,000` coins) in [`crates/redteam-rfc004-pr47/src/lib.rs`](../../crates/redteam-rfc004-pr47/src/lib.rs) alongside a verified fix that passes all workspace tests in debug and release builds.

## Summary of verified breaks

| # | Severity | Confidence | Finding | Location in PR #47 (`361b1bd`) | Measured impact (`GENESIS_WORK_CAP = 525,000` coins) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | CRITICAL | Deterministic | Duplicate commit and PR minting bypass | `lib.rs:131-198`, `216-258` | One commit mints `525,000.00` coins (`100.00%` of cap) in `MainnetStrict`; same-handle 3x replay lifts a `10.00%` builder to `15.00%` |
| 2 | CRITICAL | Deterministic | Union-Find griefing and 6.15x theft via public `payout_address_base` | `identity.rs:163-191`, `lib.rs:260-269` | Eight 1-pt `T0` PRs slash eight honest `T3` builders by `84.62%` (`64,024.39` to `9,843.75` coins) and lift `evil-core` from `12,804.88` to `78,750.00` coins (`6.15x`) |
| 3 | HIGH | Deterministic | Mixed-tier headroom spill breaks Theorem 3 by `6,667x` | `allocation.rs:180`, `426-460`, `552-565` | One 1-pt `T0` typo earns `52,500.00` coins (`6,666.67x` the `7.875` coins/pt `T3` rate), passing all 9 checks in `verify_allocation_invariants` |
| 4 | HIGH | Deterministic | Unabsorbed micro reservation burns `10.00%` from uncapped builders | `allocation.rs:400-401`, `458-467` | Capped whale adding `T1` points burns `52,500.00` coins out of 20 uncapped `T2` builders (`-11.76%` each) and lifts whale's minted share to `16.67%` |
| 5 | MEDIUM | Deterministic | Post-audit `Phase0Preview` key substitution doubles 15% PQ key cap | `lib.rs:261-307`, `allocation.rs:619-625` | Committed Merkle tree assigns `157,500.00` coins (`30.00%`, 2x cap) to a single `pq_pubkey_hash` digest while passing all 9 invariants |

## 1. Missing commit deduplication lets one merged commit mint 100% of `GENESIS_WORK_CAP`

`parse_ledger_json` (`lib.rs:131-198`) and `audit_and_build_genesis` (`lib.rs:216-258`) check uniqueness only on entry `id` (`seen_ids`). Both functions call `canonicalize_commit_sha`, yet neither tracks `commit_sha` or `(pr_number, commit_sha)`.

Because every distinct `id` is accepted, repeating the same merged PR and commit SHA (in matching lowercase or mixed hex case such as `"5d89a2..."` and `"5D89A2..."`) succeeds through JSON parsing, `audit_and_build_genesis`, `MainnetStrict` validation, and all 9 checks of `verify_allocation_invariants`:

- **Same-handle inflation (`break_1a_pr47_accepts_same_handle_duplicate_and_hexcase_commits`):** Among 10 `T2` builders with `100` points each, duplicating one builder's `pr_number = 19` commit across 3 `id` values lifts that builder from `52,500.00` coins (`10.00%`) to `78,750.00` coins (`15.00%`, stealing `26,250.00` coins from the other nine builders).
- **Cross-handle 100% capture (`break_1b_pr47_mainnet_strict_mints_100pct_cap_from_single_commit`):** Replaying one merged commit (`pr_number = 19`) across 7 handles with distinct `pq_pubkey_hash` values in `MainnetStrict` mode mints all `52,500,000,000,000` base units (`525,000.00` coins, `0` burned) from a single Git commit.

**Fix:** Maintain a `BTreeSet<String>` of canonical lowercase `commit_sha` values in both `parse_ledger_json` and `audit_and_build_genesis` and reject any duplicate commit SHA.

## 2. Transitive Union-Find over public `payout_address_base` enables 84.62% griefing and 6.15x profit

`cluster_economic_entities` (`identity.rs:163-191`) unions any two entries sharing `payout_address_base`, and RFC-004 Section 3.8 runs that merge over historical Base USDC addresses even in `MainnetStrict` mode. Every contributor's `payout_address_base` is public in `LEDGER.json` and carries no cryptographic proof of ownership when submitted on a PR.

A single throwaway GitHub account (`bridge-bot`) can submit trivial 1-point `T0` PRs that list the public Base addresses of independent core builders. Transitive closure then collapses every targeted builder into one economic entity capped at `15.00%` combined (`78,750.00` coins):

- **Profitable attack in `MainnetStrict` (`break_2a_pr47_union_find_griefing_slashes_honest_84pct_and_nets_attacker_6x_profit`):** Start with 8 honest `T3` builders (`1,000` points each, distinct public Base addresses and `SLH-DSA` keys) plus 1 attacker account `evil-core` (`200` `T2` points). Baseline payouts give `honest-core-1` `6,402,439,024,391` base units (`64,024.39` coins, `12.20%`) and `evil-core` `1,280,487,804,878` base units (`12,804.88` coins, `2.44%`). Adding 8 one-point `T0` PRs under `bridge-bot` copying the 8 public addresses collapses all 8 honest builders into 1 entity, slashing each honest builder to `984,375,000,000` base units (`9,843.75` coins, `-84.62%`). The displaced substantive budget floods into `evil-core`, which jumps to `7,875,000,000,000` base units (`78,750.00` coins, `15.00%`), a `6.15x` gain (`+65,945.12` coins).
- **Live `LEDGER.json` griefing (`break_2b_pr47_live_ledger_griefing_halves_all_existing_contributors`):** Appending 2 one-point `T0` entries under `griefer` that copy `khanglvm` and `seraphimchyk`'s real addresses from `LEDGER.json` halves both core builders (`78,750.00` to `39,375.00` coins), halves `alexbotlord` (`17,500.00` to `8,750.00` coins via `A_S / 9`), and burns an extra `87,500.00` coins.

**Fix:** Cluster strictly on authenticated identity anchors (`canonical_github` and proof-of-possession-verified `pq_pubkey_hash`). Never let an unauthenticated `payout_address_base` merge distinct accounts transitively.

## 3. Mixed-tier headroom spill violates Theorem 3 by 6,667x and lets colluding accounts take 25%

RFC-004 Section 3.4 Theorem 3 claims that a `T0` or `T1` credit point can never earn more coins than a `T2/T3/T4/SR` credit point. In `allocation.rs:426-460`, `b_m_final` uses global `total_mic_pts` (`P_M`), which includes micro-task points belonging to entities whose remaining Phase-2 headroom `entity_cap - sub_allocs[i]` is zero or smaller than their micro share. `water_fill_exact` (`allocation.rs:180`) then filters out zero-headroom items (`it.cap > 0`) and distributes the full inflated `b_m_final` across the remaining uncapped micro accounts.

`verify_allocation_invariants` (`allocation.rs:552-565`) misses this violation because it checks `A_M * P_S <= A_S * P_M` using global `P_M` rather than active earning micro points or per-entity rates:

- **Capped whale spill (`break_3a_pr47_violates_theorem3_by_6667x_and_allows_25pct_collusion_capture`):** Six `T3` builders hold `10,000` points each (`A_S = 472,500` coins, `7.875` coins/pt). One capped builder (`core-1`, Phase-2 headroom `0`) also holds `6,667` `T1` points, and `typo-bot` holds `1` `T0` point. `audit_and_build_genesis` awards `typo-bot` the full `5,250,000,000,000` base units (`52,500.00` coins) for 1 `T0` point, `6,666.67x` the per-point rate of every `T3` builder, while passing all 9 invariants. If `core-1` and `typo-bot` collude, they capture `131,250.00` coins (`25.00%` of `GENESIS_WORK_CAP`).
- **Zero Phase-1 caps (`break_3b_pr47_violates_theorem3_by_222x_with_zero_phase1_caps`):** With 10 uncapped `T3` builders at `500` points each (`94.50` coins/pt), where `dev-1` also holds `5,000` `T1` points and saturates its remaining `31,500.00` coin headroom in Phase 2, the leftover `21,000.00` coins spill onto `typo-bot`'s single `1`-point `T0` entry (`222.22x` per-point premium).

**Fix:** Cap every individual micro entity in Phase 2 by `min(entity_cap - sub_allocs[i], floor(A_S * mic_pts[i] / P_S))` and enforce `mic_allocs[i] * P_S <= A_S * mic_pts[i]` for every entity inside `verify_allocation_invariants`.

## 4. Unabsorbed micro-pool reservation burns 10% out of uncapped substantive builders

`allocation.rs:400-401` deducts `b_m_raw` (up to `52,500.00` coins) from `b_s_target` before Phase 1 without checking whether Pool `M` has remaining headroom to absorb it. Line 458 then discards `_mic_unabsorbed_burn` instead of returning unused micro reservation to uncapped substantive builders.

In `break_4_pr47_phantom_micro_burn_slashes_uncapped_builders_and_boosts_whale_share`, 1 capped `T3` whale (`10,000` points) and 20 uncapped honest `T2` builders (`500` points each) start with `0` burned, `446,250.00` coins for the 20 honest builders (`22,312.50` each), and `15.00%` of minted supply for the whale. When the already-capped whale adds `2,223` `T1` points on its own handle (earning `0` from Phase 2), `b_m_raw = 52,500.00` coins is deducted from `b_s_target` and burned in Phase 2. The 20 uncapped honest builders drop to `393,750.00` coins (`19,687.50` each, `-11.76%`), violating RFC-004 Section 4.2.3's claim that 7 or more substantive entities achieve full cap utilization, while the whale's share of realized minted supply rises from `15.00%` to `16.67%`.

**Fix:** When `A_M < b_m_raw`, re-run substantive water-filling over `genesis_cap - A_M` so only genuinely unabsorbable substantive cap surplus burns.

## 5. `Phase0Preview` placeholder substitution bypasses the 15% per-`pq_pubkey_hash` cap to 30%

`audit_and_build_genesis` (`lib.rs:261-307`) runs Union-Find and `verify_allocation_invariants` on raw `Option<[u8; 32]>` anchors before replacing `None` with `phase0_unbound_pubkey_placeholder(&canonical_github)` at line 290.

In `break_5_pr47_phase0_unbound_pq_key_collision_doubles_15pct_cap_to_30pct`, `alice` (`1,000` `T3` points, `pq_pubkey_hash: None`) and `bob` (`1,000` `T3` points, `pq_pubkey_hash: Some(phase0_unbound_pubkey_placeholder("alice"))`) pass Union-Find as two separate entities and pass all 9 checks of `verify_allocation_invariants`. In the emitted `GenesisAuditReport.leaves`, both leaves commit the exact same `pq_pubkey_hash` digest for a combined `15,750,000,000,000` base units (`157,500.00` coins, `30.00%` of `GENESIS_WORK_CAP`, 2x the per-key cap).

**Fix:** Reject any explicit `pq_pubkey_hash` that matches an unbound preview placeholder, and verify per-`pq_pubkey_hash` sums against the final leaf set rather than pre-substitution anchors.

## Scope and unchecked areas

This audit verified `crates/genesis-fair-launch` (`identity.rs`, `allocation.rs`, `merkle.rs`, `emission.rs`, `json.rs`, `sha256.rs`, `lib.rs`) at PR #47 commit `361b1bd3177c4879bd74d4f35a1b464f25c4201d`. No exploitable defects were reproduced in `sha256.rs`, `merkle.rs` domain separation or odd-promotion proof verification, `emission.rs` halving bounds, or `json.rs` duplicate-key and depth rejection.

## Reproduction and verification

All five breaks were verified directly against PR #47's `crates/genesis-fair-launch` at `361b1bd` and reproduced standalone with verified fixes in `crates/redteam-rfc004-pr47`:

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTFLAGS="-D warnings" cargo test --workspace --locked --release
cargo deny check licenses
```
