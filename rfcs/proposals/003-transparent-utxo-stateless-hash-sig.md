# RFC Proposal: Transparent UTXOs, Stateless Hash-Based Signatures (SLH-DSA), and Fixed L1 Spend Templates

- **Target Open RFC:** `RFC-003`
- **Author(s):** `@khanglvm`
- **Assisted-by:** `Antigravity (gemini-4-neon)`
- **Status:** Draft Proposal
- **Base USDC Payout Address (optional):** `0xd23ccda942989d346d6b73dfa67126dd9fe74473`

---

## 1. Summary & Core Recommendation

This proposal resolves all three design questions in [`RFC-003`](../003-pq-cryptography-and-privacy.md) for a permanently ossified, post-quantum Store of Value Layer 1 ([`CONSTITUTION.md`](../../CONSTITUTION.md)):

1. **Signature Scheme (Hash-Only, Stateless Baseline):** Adopt **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`32 B` public key, `7,856 B` signature, pure SHA-256 security with zero lattice or algebraic assumptions) as the mandatory ossified L1 signature scheme. Reject stateful schemes (WOTS+, XMSS) at L1 because wallet restore/backup state desynchronization causes catastrophic private-key compromise. Support **optional, non-consensus witness pruning** after confirmation depth and leave **per-block Mersenne31 STARK signature-only compression** strictly as an optional witness-compression layer whose soundness can never affect monetary supply.
2. **Supply Auditability Over Default Shielded Privacy:** Mandate **100% transparent UTXO amounts on L1** so every commodity node verifies `sum(outputs) == sum(inputs) + subsidy <= 21,000,000` using elementary checked integer arithmetic (`crates/core-types::verify_value_conservation`, formally proved in `lean/monetary-invariants`). Zero-knowledge shielded pools belong on opt-in Layer 2 or CoinJoin/PayJoin protocols, never inside L1 consensus where an AIR constraint bug enables undetectable inflation.
3. **Minimal Ossified L1 Spend Surface:** Replace general-purpose scripting with **four fixed, non-Turing-complete spend templates** (`P2PQH`, `P2PQH + CLTV`, `P2PQH + CSV`, and `HTLC / k-of-n` with `k <= n <= 15`). This gives trustless Lightning-style channels, vaults, and atomic swaps forever without any L1 opcodes, VM gas metering, or governance upgrades.

---

## 2. Constitutional Compliance Check

- [x] Zero founder/VC premine
- [x] Hard, commodity-verifiable supply cap (transparent UTXO conservation checked in `O(n)` integer additions; zero ZK inflation surface)
- [x] Zero elliptic-curve / Shor-vulnerable assumptions (pure SHA-256 hash-based signatures; no ECDSA, Schnorr, BLS, or lattice assumptions)
- [x] Zero trusted setup (hash-only signatures and optional FRI-based Mersenne31 STARKs require zero ceremonies)
- [x] Safe for permanent L1 ossification (4 fixed spend templates, zero admin keys, zero VM upgrades)
- [x] Permissive license compatibility (`deny.toml` compliant; backed by zero-dependency `crates/pq-bench` and `crates/core-types`)

---

## 3. Technical Specification

### 3.1 Empirical Justification from `crates/pq-bench`

Using the clean-room, zero-dependency benchmark harness merged in [`crates/pq-bench`](../../crates/pq-bench/README.md) (`cargo run --release -p pq-bench`, commodity `aarch64` CPU, pure FIPS 180-4 SHA-256 without SIMD/SHA-NI acceleration):

| Scheme | Stateful | PK (B) | Sig (B) | vs 64B ECDSA | Keygen (ms) | Sign (ms) | Verify (ms) | Verify 1,000 (ms) | Peak Verify Heap (B) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `WOTS+-SHA256 (w=16)` | Yes (1-time) | 64 | 2,144 | 33.5x | 5.06 | 1.043 | 0.619 | 618.9 | 3,768 |
| `WOTS+-SHA256 (w=256)` | Yes (1-time) | 64 | 1,088 | 17.0x | 7.32 | 3.665 | 3.914 | 3,913.9 | 1,904 |
| `XMSS-SHA2_10_256 (h=10)` | Yes (1,024) | 64 | 2,500 | 39.1x | 964.71 | 0.545 | 0.520 | 520.1 | 3,768 |
| `Toy-Hypertree (FORS k=14,a=6 + HT h=12,d=2; NOT FIPS 205)` | **No** | 64 | 7,840 | 122.5x | 62.90 | 63.090 | 0.879 | 878.9 | 4,408 |

*Parameter note:* Scheme 4 in `crates/pq-bench` uses a reduced-height `h=12, d=2` hypertree and `a=6` FORS forest to illustrate hash-based verification mechanics cleanly without external dependencies; it is **not** full NIST FIPS 205 security. Official **NIST FIPS 205 `SLH-DSA-SHA2-128s`** uses `h=63, d=7, k=14, a=12` (`32 B` PK, `7,856 B` signature). Because verification performs 7 WOTS+ chain checks (`~3.5x` the 2-layer toy hypertree) plus 14 height-12 FORS paths, full FIPS 205 `SLH-DSA-SHA2-128s` verification scales to **~2.5-3.5 ms/sig** in pure Rust (`~0.3-0.6 ms/sig` with SHA-NI / ARMv8 Crypto extensions), while signing is slower (`~150-350 ms/sig`) and occurs strictly off-chain on user wallets.

Three engineering facts follow directly from these measurements:

1. **Verification is already commodity-cheap without STARKs:** Even scaling the `crates/pq-bench` toy hypertree (`0.879 ms/sig`) by `~3.5x` to full FIPS 205 `SLH-DSA-SHA2-128s` (`~3 ms/sig` unoptimized pure Rust; `< 0.5 ms/sig` with hardware SHA-256), 1,000 stateless signatures verify in **`< 0.5 s` across 8 commodity CPU cores** using `< 12 KB` of peak heap per signature. Verification CPU is **not** the primary bottleneck; **witness bandwidth and historical disk growth** are.
2. **Stateful schemes fail Store-of-Value custody reality:** XMSS cuts signature size by `3.1x` (`2,500 B` vs `7,856 B`), but requires strictly monotonic persistent leaf-index tracking across cold storage, hardware backups, and multi-decade inheritance. Restoring an old wallet backup and reusing a single WOTS+ leaf index exposes the secret key. A 50-year Store of Value cannot rely on error-prone stateful custody at L1.
3. **Lattice schemes (ML-DSA / Falcon) carry unnecessary structural risk:** ML-DSA (`2,420 B` sig) and Falcon (`666 B` sig) are smaller than SLH-DSA, but rely on structured module-lattice assumptions (MLWE/MSIS/NTRU) and floating-point Gaussian sampling (Falcon) that are harder to formally verify and younger than SHA-256 preimage/second-preimage resistance. For an ossified L1 that can never soft-fork out of a broken algebraic assumption, hash-only security is worth the 3x-11x witness overhead.

### 3.2 Block Size, Fee Weight, and Witness Segregation

To keep full-node storage and bandwidth practical on commodity hardware while supporting `SLH-DSA-SHA2-128s` (`7,856 B` signatures):

- **Segregated Witness Structure:** Every transaction separates immutable **TxCore** (inputs outpoints, transparent `u64` output amounts, spend template tag + 32-byte `pk_hash`, locktime; ~160 B for a 1-in-2-out tx) from **TxWitness** (`pk (32 B) || sig (7,856 B)`). `txid = SHA256("PQR_TXID_V1" || TxCore)`, eliminating transaction malleability for L2 channels.
- **Concrete Block Budget (assuming 10-minute target block interval, coordinated with RFC-001):**
  - Core UTXO + header budget: `400 KB` max TxCore per block (~2,500 1-in-2-out transactions).
  - Raw witness ceiling: `16 MB` max raw witness per block (~2,000 SLH-DSA inputs).
  - Unpruned worst-case annual chain growth: `~840 GB/yr` (manageable on commodity SSDs).
  - **Pruned full-node storage** (retaining UTXO set + block headers + last 2,016 blocks of witnesses): **`< 40 GB` total disk**, keeping independent full verification accessible on a $100 mini-PC.
- **Witness-Discounted Weight Accounting:** Weight is calculated as `4 * core_bytes + 1 * witness_bytes` so UTXO-set growth (permanent RAM/SSD state) is priced strictly higher than prunable witness bytes.

### 3.3 Optional Signature-Only STARK Aggregation (Over `lean/mersenne31`)

Because `lean/mersenne31` (already verified in Gate `G2`) provides a proven-sound `P = 2^31 - 1` field suitable for Circle/FRI STARKs, this proposal defines a **strictly bounded** role for STARKs:

- **What a block STARK may prove:** Only that there exist `m` valid `SLH-DSA-SHA2-128s` signatures authorizing the already-transparent inputs of a block (compressing `~16 MB` of raw witnesses down to a `~120 KB` proof verifiable in `< 50 ms`).
- **What a block STARK may NEVER hide or replace:**
  1. Output amounts and input-to-output value conservation (`verify_value_conservation` stays 100% transparent in plain integer consensus code).
  2. Individual raw SLH-DSA witnesses remain unconditionally valid in consensus, so users can always broadcast raw transactions without relying on a centralized prover.
- **Deferral Gate for Mainnet Genesis:** If a Lean 4 verified STARK verifier for SHA-256 + SLH-DSA is not ready before mainnet freeze, L1 launches cleanly with raw `SLH-DSA-SHA2-128s` segregated witnesses alone. No consensus upgrade is required to launch safely.

### 3.4 Four Fixed Ossified L1 Spend Templates

Each UTXO locks value to a 1-byte `template_id` plus fixed-size 32-byte commitment parameters (`0` opcodes, `0` loops, `0` stack VM):

| Tag | Template | Commitment Payload | Witness Payload | Purpose |
| --- | --- | --- | --- | --- |
| `0x01` | `P2PQH` | `H(pk)` (32 B) | `pk (32 B) || sig (7,856 B)` | Standard single-key spend (quantum-safe until spend reveals `pk`) |
| `0x02` | `P2PQH_CLTV` | `H(pk) || unlock_height (u64)` | `pk || sig` (valid iff `height >= unlock_height`) | Timelocked vaults and inheritance locks |
| `0x03` | `P2PQH_CSV` | `H(pk) || rel_blocks (u32)` | `pk || sig` (valid iff `confirmations >= rel_blocks`) | L2 channel revocation & dispute windows |
| `0x04` | `HTLC_OR_MULTISIG` | `k (u8) || n (u8) || merkle_root(pk_1..pk_n) || optional_hashlock (32 B) || timeout_height (u64)` (`1 <= k <= n <= 15`) | `k` `(pk, merkle_proof, sig)` tuples + optional preimage | Cold-storage `k-of-n` custody, trustless atomic swaps, and Lightning/L2 channels |

Notice that `P2PQH` commits only to `SHA256(pk)` until spent, providing defense-in-depth (even public keys stay hidden for unspent cold storage).

---

## 4. Adversarial Threat Model & Trade-Offs

### 4.1 Supply-Inflation Failure Modes

| Model | Inflation Attack Vector | Blast Radius | Detection Latency |
| --- | --- | --- | --- |
| **Default Shielded STARK UTXOs** | Single under-constrained AIR polynomial or soundness bug in ZK balance proof | Unlimited undetectable counterfeit coins | Potentially months/years (unobservable in shielded pool) |
| **Transparent UTXOs (This Proposal)** | Integer overflow or conservation check bug in `verify_value_conservation` | Impossible under formally proved `lean/monetary-invariants` (`conservation_of_value`, `supply_cap_bound`, `no_double_spend`) | Immediate (block rejected by every node on first invalid output) |

Even if an optional signature-only STARK aggregator suffered a catastrophic soundness break, an attacker could at worst forge authorization for an existing UTXO during the proof window (never inflating total supply above 21,000,000), and raw-witness full nodes would immediately flag any divergence if dual-checked during staged rollout.

### 4.2 Quantum & AI Adversaries

- **Shor's Algorithm:** Completely neutralized; zero elliptic curves, RSA, or discrete-log groups exist anywhere in L1.
- **Grover's Algorithm:** `SLH-DSA-SHA2-128s` with 128-bit post-quantum security (256-bit internal SHA-256 digests where collision resistance is needed for `P2PQH` and Merkle bindings) resists Grover square-root speedups at NIST Level 1+ (`2^128` quantum work for preimage/collision margins).
- **Signature Flooding / CPU Verification DoS:** At `~3 ms/sig` pure Rust (`< 0.5 ms/sig` with hardware SHA-256) for full FIPS 205 `SLH-DSA-SHA2-128s`, a full worst-case 2,000-input block verifies in `< 1.0s` on an 8-core commodity CPU. Strict mempool max-ancestors and minimum relay fee per weight unit prevent witness-bloat DoS.
- **Address Reuse Risk:** `SLH-DSA` is stateless and remains secure across repeated spends from the same keypair (up to `2^64` signatures), eliminating the catastrophic XMSS state-loss cliff.

### 4.3 Intentional Trade-Offs (What This Proposal Sacrifices)

1. **No base-layer shielded amounts:** On-chain observers can see UTXO amounts and graph topology unless users coordinate CoinJoin/PayJoin or transact on L2. We accept this trade-off explicitly because undetectable supply inflation is existential for a Store of Value, whereas L2 privacy can evolve without L1 forks.
2. **Larger transaction bytes (~7.9 KB vs ~0.25 KB in Bitcoin):** Base-layer TPS is intentionally lower (~3-4 TPS at 16 MB witness cap every 10 minutes), positioning L1 strictly as a high-assurance settlement and custody layer feeding L2 payment networks.
3. **No general L1 smart contracts:** Expressive DeFi and programmable covenants beyond timelocks/HTLCs/multisig cannot run on L1.

---

## 5. Verification Artifacts & Lean 4 Formal-Verification Scope

### Existing Merged Artifacts Supporting This Proposal

1. **[`crates/pq-bench`](../../crates/pq-bench/README.md)** (merged in `#19`): Zero-dependency Rust implementation & empirical benchmark suite covering NIST CAVP SHA-256, `WOTS+ (w=16, w=256)`, `XMSS-SHA2_10_256`, and `SLH-DSA-Style (FORS + 2-layer Hypertree)` with exact `PeakAlloc` verify heap tracking and forgery rejection tests (`cargo test --workspace --locked`, 10/10 passing).
2. **[`lean/monetary-invariants`](../../lean/monetary-invariants)** (Gate `G2` verified): Machine-checked Lean 4 proofs of `conservation_of_value`, `supply_cap_bound`, `no_double_spend`, `cumulative_block_supply_le_cap`, `merkle_completeness`, and `merkle_binding_soundness` with Rust differential vector parity in `crates/core-types`.
3. **[`lean/mersenne31`](../../lean/mersenne31)** (merged in `#24`, Gate `G2` verified): Machine-checked Lean 4 formalization of `P = 2^31 - 1` Mersenne31 field arithmetic and fast reduction, providing the verified algebraic substrate if optional signature-only STARK compression is later added.

### Phase 1 Formal Verification Scope Upon Ratification

If ratified, Phase 1 freezes two minimal `*Spec.lean` packages:

1. `lean/spend-templates/SpendTemplatesSpec.lean`: Formalizes the 4 fixed spend template state transitions (`P2PQH`, `CLTV`, `CSV`, `HTLC_OR_MULTISIG`), proving bounded verification steps (`O(k)` signature checks, `k <= 15`), strict locktime monotonicity, and non-malleability of `txid`.
2. `lean/slh-dsa-spec/WotsChainSpec.lean`: Formalizes WOTS+ checksum-chain completeness and forgery-impossibility under hash collision/preimage resistance, plus Merkle hypertree path soundness connecting `FORS` root -> top `pk_root`.
