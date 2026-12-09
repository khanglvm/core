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

*Parameter note:* Scheme 4 in `crates/pq-bench` uses a reduced-height `h=12, d=2` hypertree and `a=6` FORS forest to measure hash-based verification mechanics cleanly without external dependencies; it is strictly a non-production benchmark harness, not full NIST FIPS 205 security. Red-team PR `#45` confirmed this empirically by finding a deterministic birthday collision in its 12-bit (`4,096`-slot) hypertree address space in under 1,000 messages. Official **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`n=16`, `w=16`, `len=35`, `h=63`, `d=7`, `h'=9`, `k=14`, `a=12`) uses a `32 B` public key (`PK.seed || PK.root`) and a `7,856 B` signature (`16 + 14*(1+12)*16 + 7*(35+9)*16`), providing a `2^63` FORS+hypertree slot space (`54`-bit `tree_idx` + `9`-bit `leaf_idx`). Because verification performs 7 WOTS+ chain checks (`~3.5x` the 2-layer toy hypertree) plus 14 height-12 FORS paths, full FIPS 205 `SLH-DSA-SHA2-128s` verification scales to **~2.5-3.5 ms/sig** in pure Rust (`~0.3-0.6 ms/sig` with SHA-NI / ARMv8 Crypto extensions), while signing is slower (`~150-350 ms/sig`) and occurs strictly off-chain on user wallets.

**Mandatory Consensus-Verifier Safety Invariants:** Red-team PR `#45` also demonstrated unchecked `usize` length overflow, `1usize << height` shift overflow, and `w = 0` underflow / release-loop DoS in `crates/pq-bench` (merged on `main` in `#19`). Production L1 consensus code for RFC-003 MUST enforce three rules:

1. Hardcode the single NIST FIPS 205 `SLH-DSA-SHA2-128s` parameter set (`PK_LEN = 32`, `SIG_LEN = 7,856`, `w = 16`, `h = 63`, `d = 7`, `h' = 9`, `k = 14`, `a = 12`). Consensus verification never accepts caller-supplied `height` or `w` parameters.
2. Any parameterized hash-signature helper (such as WOTS+ or XMSS utilities) MUST validate `matches!(w, 16 | 256)` and `1 <= height <= 31`, compute signature lengths with `checked_mul` and `checked_add`, compute leaf bounds with `checked_shl`, and return `Err` or `false` on malformed inputs in both debug and `--release` builds.
3. Never panic on untrusted witness bytes or header fields. Reference guards are implemented and tested in [`crates/rfc003-templates/src/sig_guards.rs`](../../crates/rfc003-templates/src/sig_guards.rs).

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
- **Canonical Field Element Deserialization Rule:** Red-team PR `#46` demonstrated that raw unvalidated `u32` inputs (`P`, `u32::MAX`) passed directly to `crates/core-types::mersenne31` panic in debug builds (`debug_assert!`) and silently break field laws in `--release` builds (`inv(P) == Some(0)`, truncated `add`, and non-canonical `neg`/`sub >= P`). Any optional RFC-003 STARK witness verifier MUST deserialize every field element through a canonical `#[repr(transparent)]` newtype (`CanonicalM31`) whose constructor rejects `x >= P` (`from_canonical(x) -> Option<CanonicalM31>`) with zero panics before field arithmetic runs, and whose total reduction path (`from_u32_reduced`) produces exact canonical residues in `[0, P - 1]` in both debug and `--release` builds (implemented in [`crates/rfc003-templates/src/canonical_m31.rs`](../../crates/rfc003-templates/src/canonical_m31.rs)).
- **Deferral Gate for Mainnet Genesis:** If a Lean 4 verified STARK verifier for SHA-256 + SLH-DSA is not ready before mainnet freeze, L1 launches cleanly with raw `SLH-DSA-SHA2-128s` segregated witnesses alone. No consensus upgrade is required to launch safely.

### 3.4 Four Fixed Ossified L1 Spend Templates

Each UTXO locks value to a 1-byte `template_id` plus fixed-size commitment parameters (`0` opcodes, `0` loops, `0` stack VM). Let `utxo_height: u64` be the height of the block that created the UTXO, `spend_height: u64` be the height of the block containing the spending transaction, `pk_hash(pk) = SHA256_DOM("PQR_PKH_V1", pk)`, and `sighash(txid, input_index, template_id, branch_tag) = SHA256_DOM("PQR_SIGHASH_V1", txid, u32_le(input_index), template_id, branch_tag)` where `SHA256_DOM` length-prefixes the domain tag and every input field with 8-byte big-endian lengths.

| Tag | Template | Commitment Payload | Witness Payload | Purpose |
| --- | --- | --- | --- | --- |
| `0x01` | `P2PQH` | `pk_hash (32 B)` | `pk (32 B) \|\| sig (7,856 B)` (`branch_tag = 0x00`) | Standard single-key spend (public key stays hidden until spent) |
| `0x02` | `P2PQH_CLTV` | `pk_hash (32 B) \|\| unlock_height (u64 LE)` | `pk (32 B) \|\| sig (7,856 B)` (`branch_tag = 0x00`), valid iff `spend_height >= unlock_height` | Absolute timelocked vaults and inheritance locks |
| `0x03` | `P2PQH_CSV` | `pk_hash (32 B) \|\| rel_blocks (u32 LE)` | `pk (32 B) \|\| sig (7,856 B)` (`branch_tag = 0x00`), valid iff `spend_height >= utxo_height` and `utxo_height.checked_add(rel_blocks as u64)` yields `unlock` with `spend_height >= unlock` | L2 channel revocation and dispute windows |
| `0x04` | `HTLC_OR_MULTISIG` | `mode (u8) \|\| k (u8) \|\| n (u8) \|\| claim_root (32 B) \|\| hashlock (32 B) \|\| refund_pk_hash (32 B) \|\| timeout_height (u64 LE)` (`1 <= k <= n <= 15`) | Explicit `branch_tag (u8)` selector (`0x01` Claim/Multisig or `0x02` HTLC Timeout Refund), defined below | Cold-storage `k-of-n` custody, trustless atomic swaps, and L2 channels |

#### Exact Timelock Boundary Rules (`0x02` and `0x03`)

- `P2PQH_CLTV (0x02)` uses inclusive height comparison: `spend_height >= unlock_height`.
- `P2PQH_CSV (0x03)` replaces the ambiguous term "confirmations" (flagged in PR `#44`) with an exact height-difference inequality: `spend_height >= utxo_height` and `spend_height >= utxo_height + rel_blocks` using checked `u64` addition (overflow is rejected as unspendable). For example, a UTXO confirmed at `utxo_height = 100` with `rel_blocks = 10` is invalid at `spend_height = 109` and first valid at `spend_height = 110`. Setting `rel_blocks = 0` permits spending at `spend_height == utxo_height`.

#### Exact `0x04 HTLC_OR_MULTISIG` Mode, Branch, and Keyset Merkle Rules

To eliminate tuple replay, branch ambiguity, and Merkle second-preimage attacks (PR `#44` and PR `#46`), template `0x04` enforces strict consensus rules:

1. **Commitment Mode Invariants (`1 <= k <= n <= 15`):**
   - `mode = 0x00` (`MULTISIG_ONLY`): `hashlock` MUST be `0x00^32`, `refund_pk_hash` MUST be `0x00^32`, and `timeout_height` MUST be `0`.
   - `mode = 0x01` (`HTLC`): `hashlock` MUST be non-zero, `refund_pk_hash` MUST be non-zero, and `timeout_height` MUST be `> 0`.
   - Any other `mode` or field combination is rejected unconditionally.
2. **Domain-Separated, Exact-Depth Keyset Merkle Tree (`claim_root`):**
   - Tree depth is fixed at `depth = ceil(log2(n))` (`0` for `n=1`, `1` for `n=2`, `2` for `n=3..4`, `3` for `n=5..8`, `4` for `n=9..15`), giving `width = 2^depth` slots.
   - Real key leaves (`0 <= idx < n`) bind `(k, n, idx, pk)` with a `0x00` leaf domain tag: `leaf_hash(k, n, idx, pk) = SHA256_DOM("PQR_MSIG_LEAF_V1\x00", k, n, idx, pk)`. All `n` public keys in a keyset MUST be pairwise distinct.
   - Unused power-of-two slots (`n <= pad_idx < width`) use a distinct `0x02` sentinel pad leaf: `pad_hash(k, n, pad_idx) = SHA256_DOM("PQR_MSIG_PAD_V1\x02", k, n, pad_idx)`. Last-leaf duplication is forbidden.
   - Internal nodes use a `0x01` node domain tag: `node_hash(left, right) = SHA256_DOM("PQR_MSIG_NODE_V1\x01", left, right)`.
   - Verification checks `leaf_index < n`, `proof.len() == depth` (rejecting truncated proofs, internal-node second preimages, and empty-proof root forgeries), derives sibling side at level `d` deterministically from `(leaf_index >> d) & 1`, hashes `pk` with `leaf_hash`, and checks constant-time equality with `claim_root`.
3. **Explicit Witness Branch Dispatch (`branch_tag`):**
   - `branch_tag = 0x01` (`CLAIM_OR_MULTISIG`):
     - Under `mode = 0x00`, `preimage` MUST be absent (`None`).
     - Under `mode = 0x01`, `preimage` MUST be present (`32 B`) and satisfy `SHA256_DOM("PQR_HTLC_PREIMAGE_V1", preimage) == hashlock`. Preimage-only witnesses with zero signatures are rejected, preventing mempool front-running once a preimage is revealed.
     - The witness MUST supply **exact count** `tuples.len() == k` tuples `(leaf_index: u8, pk: 32 B, proof: depth * 32 B, sig: 7,856 B)` with **strictly increasing leaf indices** (`0 <= idx_0 < idx_1 < ... < idx_{k-1} < n`) and **pairwise distinct public keys** (`pk_i != pk_j` for `i != j`). Every tuple MUST pass keyset Merkle verification and signature verification over `sighash(..., 0x04, 0x01)`.
   - `branch_tag = 0x02` (`HTLC_TIMEOUT_REFUND`):
     - Valid ONLY when `mode = 0x01` and `spend_height >= timeout_height`.
     - `preimage` MUST be absent and multisig tuples MUST be absent.
     - Witness supplies `(refund_pk: 32 B, refund_sig: 7,856 B)` satisfying `pk_hash(refund_pk) == refund_pk_hash` and valid signature verification over `sighash(..., 0x04, 0x02)`. Because `refund_pk_hash` is committed separately from `claim_root` and signatures bind `branch_tag`, claimant keys cannot execute the timeout refund path and cross-branch signature replay is impossible.
   - Any other `branch_tag` is rejected unconditionally.

Notice that `P2PQH` and `refund_pk_hash` commit only to `pk_hash(pk)` until spent, keeping unspent cold-storage public keys hidden on-chain.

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

### Reference Implementation & Existing Merged Artifacts Supporting This Proposal

1. **[`crates/rfc003-templates`](../../crates/rfc003-templates/src/lib.rs)** (included in this PR): Zero-dependency Rust reference verifier for all four ossified spend templates (`P2PQH`, `P2PQH_CLTV`, `P2PQH_CSV`, `HTLC_OR_MULTISIG`), domain-separated exact-depth Merkle trees, overflow-safe FIPS 205 parameter guards, and the canonical `CanonicalM31` deserialization newtype, with 13 deterministic unit and red-team regression tests covering every attack vector from PRs `#44`, `#45`, and `#46` in both debug and `--release` builds (`RUSTFLAGS="-D warnings" cargo test --workspace --locked`).
2. **[`crates/pq-bench`](../../crates/pq-bench/README.md)** (merged on `main` in `#19`, relabeled in `#37`): Clean-room benchmark harness supplying baseline pure-Rust hash-signature timings. Strictly non-production; the `XmssKeypair`/`WotsKeypair` overflow and toy-hypertree collision bugs reported in PR `#45` belong to `main`'s benchmark crate (left untouched by this PR) and are excluded by RFC-003's mandatory consensus-verifier rules in Section 3.1.
3. **[`lean/monetary-invariants`](../../lean/monetary-invariants)** (Gate `G2` verified): Machine-checked Lean 4 proofs of `conservation_of_value`, `supply_cap_bound`, `no_double_spend`, `cumulative_block_supply_le_cap`, `merkle_completeness`, and `merkle_binding_soundness`. Because `crates/core-types::merkle::verify_merkle_proof` on `main` omits leaf/node domain separation and tree-depth enforcement (PR `#46`), RFC-003 mandates domain-separated, exact-depth Merkle verification (Section 3.4) rather than reusing unguarded raw-hash proofs.
4. **[`lean/mersenne31`](../../lean/mersenne31)** (merged on `main` in `#24`, Gate `G2` verified): Machine-checked Lean 4 formalization of `P = 2^31 - 1` Mersenne31 field arithmetic and fast reduction. RFC-003 requires canonical newtype validation (`CanonicalM31`, Section 3.3) at any future STARK witness boundary so non-canonical `u32` inputs cannot trigger the `debug_assert!` panic or release-mode corruption reported against `crates/core-types::mersenne31` in PR `#46`.

### Phase 1 Formal Verification Scope Upon Ratification

If ratified, Phase 1 freezes two minimal `*Spec.lean` packages:

1. `lean/spend-templates/SpendTemplatesSpec.lean`: Formalizes the 4 fixed spend template state transitions (`P2PQH`, `CLTV`, `CSV`, `HTLC_OR_MULTISIG`), proving distinct-signer threshold soundness (`k` distinct indices and keys), HTLC branch disjointness (`0x01` vs `0x02`), domain-separated exact-depth Merkle binding soundness, strict height-difference timelock monotonicity, bounded verification steps (`O(k)` signature checks, `k <= 15`), and non-malleability of `txid`.
2. `lean/slh-dsa-spec/WotsChainSpec.lean`: Formalizes WOTS+ checksum-chain completeness and forgery-impossibility under hash collision/preimage resistance, FIPS 205 `SLH-DSA-SHA2-128s` 63-bit hypertree path soundness connecting `FORS` root to top `pk_root`, and canonical `CanonicalM31` boundary preservation.
