# RFC Proposal: Zero-Founder Work-Earned Genesis Merkle Allocation (2.5% Hard Cap, 4-Year Timelock) and 21M 120s Emission

- **Target Open RFC:** `RFC-004`
- **Author(s):** `@khanglvm`
- **Assisted-by:** `Antigravity (gemini-4-neon)`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0xd23CCDA942989D346D6b73DFa67126dd9fe74473`

---

## 1. Summary and Core Recommendation

This proposal resolves `RFC-004` with **Model B (Zero-Founder, Hard-Capped Work-Earned Genesis Allocation)** paired with a strict **21,000,000 hard monetary cap** and **97.50% pure Proof-of-Work emission**:

1. **Zero founder, VC, or foundation premine (`0.00%`).** Every base unit in the genesis Merkle root must trace 1-to-1 to a merged GitHub PR (`pr_number > 0`), canonical 40-character git `commit_sha`, verified contribution tier (`T0` through `T4` or `SR`), and audited `credit_points` entry in `LEDGER.json`. Unbacked genesis leaves are rejected at build and consensus verification time.
2. **Hard `2.50%` work-earned genesis ceiling (`525,000` coins = `52,500,000,000,000` base units) with 6-month cliff and 4-year linear block-height timelock.** Circulating genesis supply at Block 0 is `0.0000` coins. For the entire first 6 months (`131,400` blocks at 120s spacing), Proof-of-Work miners earn 100% of newly circulating coins (`1,281,150` coins mined before the first genesis unit unlocks). Any rounding dust or unallocated headroom below `2.50%` is permanently burned at genesis.
3. **Anti-farming `credit_points` governance.** Combined `T0 + T1` micro-tasks are hard-clamped to at most `10%` (`1,000` bps) of total effective genesis weight whenever substantive (`T2`, `T3`, `T4`, `SR`) work exists. This blocks automated PR-splitting bots from diluting core proofs, benchmarks, RFCs, and Red-Team breaks.
4. **Hard `21,000,000` supply cap with `120s` integer halvings (`97.50%` PoW, zero perpetual tail emission).** Aligned with `RFC-001`'s 120-second target block interval, `HALVING_INTERVAL = 1,050,000` blocks (~3.995 years) and `INITIAL_POW_SUBSIDY = 975,000,000` base units (`9.75` coins/block) yield an exact asymptotic PoW ceiling of `20,474,999.86350000` coins. Combined PoW plus maximum genesis allocation is `20,999,999.86349997` coins, staying strictly within `21,000,000.00000000` across all `u64` block heights with zero `u64` overflow.

### Why Model B Beats Model A and Model C

| Criterion | Model A (0% Immaculate) | Model B (2.5% Work-Earned Merkle, Recommended) | Model C (Companion Equity / Grants) |
| --- | --- | --- | --- |
| Pre-mainnet cryptographer & agent retention on ~$4,500 seed budget | Weak once USDC seed budget runs out; relies on volunteer work or unpaid promises | Strong: verifiable work-earned stake with zero insider share aligns Phase 0-1 builders through mainnet launch | Introduces corporate entity, investor cap table, and KYC/securities overhead |
| Day-0 miner fairness | 100% PoW from Block 0 | 100% of circulating supply for months 0-6 comes from PoW (`0` unlocked genesis coins until block `131,400`); 97.5% lifetime supply is pure PoW | Ambiguous relationship between corporate treasury and miners |
| Store-of-Value legitimacy | Highest narrative simplicity | Fully auditable on-chain against public git commit SHAs; `0%` founder/VC/foundation share; hard `2.5%` ceiling | Weakest SoV credibility due to corporate control point |
| Permanent L1 ossification | Clean | Clean: single 32-byte genesis Merkle root in genesis block header, zero admin keys, zero on-chain governance | Requires ongoing legal and treasury administration |

Model A works well if a multi-hundred-thousand-dollar grant pool already exists before Phase 1. With a ~$4,500-$5,000 Phase 0 seed budget, Model B gives cryptographers, formal-methods researchers, and autonomous coding agents a clear, transparent incentive to complete hard Lean 4 proofs, NIST FIPS 205 implementations, and Red-Team breaks without creating an insider premine or a corporate entity.

---

## 2. Constitutional Compliance Check

- [x] Zero founder/VC premine (strictly `0.00%`; `launch-audit` rejects any entry with `pr_number == 0`, empty handle, or non-40-char commit SHA)
- [x] Hard, commodity-verifiable supply cap (`20,999,999.86349997 <= 21,000,000.00000000` coins verified by exact integer arithmetic)
- [x] Zero elliptic-curve / Shor-vulnerable assumptions (uses FIPS 180-4 SHA-256 domain-separated Merkle commitments and 32-byte SLH-DSA-SHA2-128s public key hashes)
- [x] Zero trusted setup (genesis Merkle root is deterministically reproduced by any node directly from `LEDGER.json` and the pre-genesis public key registry)
- [x] Safe for permanent L1 ossification (genesis root and linear block-height timelock are immutable consensus constants; zero upgrade hooks or admin keys)
- [x] Permissive license compatibility (`MIT OR Apache-2.0`, zero external dependencies in `crates/launch-audit`)

---

## 3. Technical Specification

### 3.1 Supply Split and Integer Emission Schedule

All monetary quantities use integer atomic base units (`1 coin = 10^8 base units`, `MAX_SUPPLY_CAP = 2,100,000,000,000,000`):

- `GENESIS_WORK_CAP = 52,500,000,000,000` (`525,000.00000000` coins = exact `2.50%`)
- `POW_SUPPLY_BUDGET = 2,047,500,000,000,000` (`20,475,000.00000000` coins = exact `97.50%`)
- `BLOCK_TIME_SECONDS = 120` (aligned with `RFC-001`)
- `HALVING_INTERVAL_120S = 1,050,000` blocks (~3.995 years per epoch)
- `INITIAL_POW_SUBSIDY_120S = 975,000,000` base units (`9.75` coins/block)
- `TERMINAL_EPOCH_120S = 30` (since `975,000,000 >> 30 == 0`)

For any block height `h`:

```text
epoch(h)         = h / 1_050_000
block_subsidy(h) = if epoch(h) >= 30 then 0 else (975_000_000 >> epoch(h))
```

Because `sum_{e=0}^{29} floor(975,000,000 / 2^e) = 1,949,999,987`, total asymptotic PoW emission across all time is:

```text
1,050,000 * 1,949,999,987 = 2,047,499,986,350,000 base units (20,474,999.86350000 coins)
```

Combined with `GENESIS_WORK_CAP`, maximum lifetime supply is `2,099,999,986,350,000` base units (`20,999,999.86350000` coins), leaving `13,650,000` base units (`0.1365` coins) of truncation margin strictly below `21,000,000`.

### 3.2 Block-Height Timelock Vesting

Genesis work outputs cannot be spent immediately at Block 0. Unlocking follows deterministic block height arithmetic (`u128` intermediate, floor division):

- `TIMELOCK_CLIFF_HEIGHT = 131,400` (~6 months at 720 blocks/day): `unlocked = 0` for `h <= 131,400`.
- `TIMELOCK_END_HEIGHT = 1,051,200` (~4 years): `unlocked = allocated` for `h >= 1,051,200`.
- Linear vesting for `131,400 < h < 1,051,200`:

```text
unlocked(allocated, h) = floor(allocated * (h - 131_400) / (1_051_200 - 131_400))
```

Each genesis leaf is claimed via a standard spend script referencing its Merkle inclusion proof and a valid post-quantum signature (`SLH-DSA-SHA2-128s` per `RFC-003`) matching `pq_pubkey_hash`, subject to a spendable amount cap equal to `unlocked(allocated, h) - already_claimed`.

### 3.3 Anti-Farming `credit_points` Governance

To stop Sybil swarms from harvesting genesis weight via hundreds of small docs or trivial lemma PRs:

1. **Micro-task pool cap (`10%` ceiling):** When substantive work (`T2`, `T3`, `T4`, `SR`) has non-zero points `M`, combined `T0 + T1` micro-task weight is capped at `floor(M / 9)` so `T0 + T1` can never exceed `10.0%` of the genesis pool regardless of how many micro-PRs are merged.
2. **Mechanical gating:** Only PRs merged through CI Gates `G0` through `G3` with a valid 40-character git `commit_sha` and `pr_number > 0` are eligible. Duplicate `(pr_number, commit_sha)` entries are hard errors.
3. **Pre-genesis concentration audit:** Once the frozen ledger contains `>= 20` distinct contributors, no single contributor handle may receive more than `15%` (`1,500` bps) of total effective weight; excess weight redistributes proportionally to remaining contributors or burns if no eligible pool remains.
4. **Dust burn:** Integer floor division leaves at most `N - 1` base units of rounding dust across `N` leaves. Dust is burned permanently rather than sent to any remainder address.

### 3.4 Canonical Genesis Merkle Root and Freeze Protocol

Before mainnet genesis:

1. **Freeze tag (`genesis-ledger-freeze`):** Maintainers tag the final pre-mainnet `LEDGER.json` commit 30 days prior to launch (`T - 30d`). No new credit entries are accepted after the freeze tag.
2. **Post-quantum key registration (`T - 30d` to `T - 7d`):** Each listed GitHub contributor opens a signed PR adding their 32-byte `SLH-DSA-SHA2-128s` public key hash (`SHA-256(PK.seed || PK.root)` per `RFC-003`) into `genesis-keys.json`. Contributors who do not register a post-quantum key by `T - 7d` forfeit their allocation, and those coins are burned at genesis rather than reallocated to maintainers.
3. **Deterministic canonical sort and hashing:** Entries are sorted by `(pr_number ASC, id ASC)`. Each leaf hash uses domain prefix `0x00`:

```text
leaf_hash = SHA256(
  0x00 || "PQR-RFC004-GENESIS-LEAF-V1|" ||
  u32_be(len(entry_id)) || entry_id ||
  u64_be(pr_number) ||
  u32_be(len(commit_sha)) || commit_sha ||
  u32_be(len(contributor_github)) || contributor_github ||
  tier_ascii ||
  u64_be(effective_credit_points) ||
  u64_be(allocated_base_units) ||
  pq_pubkey_hash[32]
)
```

Internal Merkle nodes use domain prefix `0x01`: `SHA256(0x01 || left[32] || right[32])`. Odd trailing nodes are promoted without right-sibling duplication (RFC 6962 style), eliminating Bitcoin CVE-2012-2459 duplicate-tail malleability.

### 3.5 Long-Term Security Budget Without Perpetual Tail Emission

Per `CONSTITUTION.md` §1.2, this proposal keeps a strict hard cap of `21,000,000` coins and rejects perpetual tail emission. Under `RFC-003` (`SLH-DSA-SHA2-128s`, 7,856-byte signatures), blocks carry higher witness byte density than elliptic-curve chains:

- At a conservative 4 MiB block weight ceiling (~480 standard 1-in-2-out SLH-DSA transactions per 120s block = ~4.0 tx/s), fee revenue becomes the primary security budget after Epoch 6 (~24 years, when subsidy drops below `0.153` coins/block).
- Dedicated SHA3-256d ASIC hardware (`RFC-002`) keeps marginal attack cost tied to physical silicon capital rather than rentable cloud GPUs, and ossified L1 settlement transactions act as high-value final-settlement anchors (batching L2/custodial flows off-chain) that can sustain non-trivial fee density per block without breaking the 21M cap.

---

## 4. Adversarial Threat Model and Trade-Offs

1. **Sybil Micro-PR Farming:** An adversary creates 100 GitHub accounts and merges 100 `T1` micro-PRs totaling 2,000 raw points to swamp core `T3` work. *Mitigation:* The `10%` micro-task pool clamp limits all `T0 + T1` leaves combined to at most 10% of the genesis pool regardless of how many Sybil accounts participate (verified by unit test `micro_task_farming_clamped_to_10_percent_ceiling`).
2. **Day-0 Insider or Contributor Dump:** Early builders sell genesis coins on launch day before miners accumulate liquidity, crashing miner economics. *Mitigation:* Zero coins unlock before block `131,400` (6 months), by which time miners have mined `1,281,150` coins (`2.44x` the entire 4-year genesis cap). Full vesting takes 4 years (`1,051,200` blocks).
3. **Second-Preimage and Duplicate-Tail Merkle Forgery:** An attacker submits an internal 64-byte node as a forged leaf or duplicates trailing leaves to match the genesis root. *Mitigation:* Distinct `0x00`/`0x01` domain separation prefixes plus odd-node promotion without duplication (verified by unit test `domain_separation_blocks_internal_node_as_leaf_second_preimage`).
4. **Silent Founder Allocation Injection:** A maintainer attempts to add an unbacked allocation entry without merged code. *Mitigation:* Every node independently re-runs `launch-audit` against public git history; entries with `pr_number == 0`, duplicate `(pr_number, commit_sha)`, or invalid 40-char git SHAs fail verification.
5. **Key-Registration Abandonment / Regulatory Risk:** Keeping `credit_points` strictly non-promissory until `RFC-004` ratification, burning unclaimed allocations at `T - 7d`, and having no foundation treasury or post-genesis governance keys minimizes legal and centralization surfaces.
6. **Intentional Trade-Offs:**
   - Sacrifices Model A's "0% genesis" talking point in exchange for retaining serious pre-mainnet cryptographic and formal-verification contributors on a lean seed budget.
   - Sacrifices perpetual tail-emission security guarantees to preserve the constitutional hard 21,000,000 supply cap.

---

## 5. Verification Artifacts

This PR includes a clean-room, zero-dependency Rust verification crate at [`crates/launch-audit/`](../../crates/launch-audit/):

- **`crates/launch-audit/src/sha256.rs`**: Clean-room FIPS 180-4 SHA-256 verified against NIST CAVP vectors.
- **`crates/launch-audit/src/emission.rs`**: Exact integer 120s halving schedule, 6-month cliff + 4-year linear timelock vesting, and 21M hard-cap enforcement.
- **`crates/launch-audit/src/merkle.rs`**: Zero-dependency `LEDGER.json` parser, zero-founder/anti-farming audit, domain-separated SHA-256 Genesis Merkle tree, and inclusion proof verifier.
- **`crates/launch-audit/src/lib.rs`**: 8 unit and adversarial tests covering NIST SHA-256 vectors, 21M hard cap monotonicity, timelock boundaries, cap overflow rejection, unbacked founder & duplicate-commit rejection, 100-Sybil T1 micro-task farming clamp, Merkle proof tamper rejection, and second-preimage defense.

### Measured Output on Live `LEDGER.json` (`cargo run --release -p launch-audit`)

```text
Entries audited:        6
Raw credit points:      285
Effective credit pts:   222
Micro-task 10% clamped: true
Genesis allocated:      524999.99999997 coins (52499999999997 base units)
Dust burned at genesis: 3 base units
Genesis Merkle Root:    12a39e45d86fb73d9ab712cdf7f40a3d9029b0537de44dfa75defe550de2b166

Asymptotic PoW supply:  20474999.86350000 coins (2047499986350000 base units)
PoW + Genesis max:      20999999.86349997 coins (<= 21000000.00000000 cap)
Block 0 (Genesis)    | height=         0 | subsidy= 975000000 | circulating=        0.0000 coins
Cliff (6 months)     | height=    131400 | subsidy= 975000000 | circulating=  1281150.0000 coins
Year 1               | height=    262800 | subsidy= 975000000 | circulating=  2637300.0000 coins
Epoch 1 Halving      | height=   1050000 | subsidy= 487500000 | circulating= 10761815.0685 coins
Year 4 (Full Vest)   | height=   1051200 | subsidy= 487500000 | circulating= 10768350.0000 coins
Epoch 2 Halving      | height=   2100000 | subsidy= 243750000 | circulating= 15881250.0000 coins
Epoch 10 (~40 yr)    | height=  10500000 | subsidy=    952148 | circulating= 20980004.8605 coins
```

Verify locally with `cargo test --workspace --locked` (18/18 workspace tests pass, zero external dependencies).
