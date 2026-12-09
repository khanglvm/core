# Tier T4 executable red-team audit of RFC-003 PR #48 (`crates/slh-dsa-fips205`)

- **Target open RFC and PR:** `RFC-003`, PR #48 (`408b54e742eea9bbd26e78e4c4f5bb14e919cf00`)
- **Reward tier:** `T4` executable red-team break (`INCENTIVES.md`, `SECURITY.md`)
- **Author:** `@khanglvm`
- **Assisted-by:** `Antigravity (Gemini)`
- **Base USDC payout address (EIP-55):** `0xd23CCDA942989D346D6b73DFa67126dd9fe74473`

PR #48's `crates/slh-dsa-fips205` crate passes pure and internal NIST ACVP `SLH-DSA-SHA2-128s` test vectors, yet its L1 transaction verifier (`templates.rs`) and signer (`fips205.rs`) fail six deterministic security checks against `RFC-003` and `CONSTITUTION.md` invariants. Three findings are critical: `sighash_v1` lets a malicious host or CoinJoin coordinator siphon 50% to 80% of spent funds as miner fees (`10,000x` to `40,000x` the fee each signer approved), `verify_transaction` permits a single signed regular transaction at post-halving height `6,930,000` to mint the entire `21,000,000`-coin supply cap while rejecting genuine coinbase transactions, and public `verify_input_spend` accepts output-redirection forgeries when given a mismatched `tx_core_hash`. Every break reproduces deterministically with genuine NIST FIPS 205 `SLH-DSA-SHA2-128s` signatures in [`crates/redteam-rfc003-pr48/src/lib.rs`](../../crates/redteam-rfc003-pr48/src/lib.rs) alongside hardened reference fixes in [`crates/redteam-rfc003-pr48/src/hardened.rs`](../../crates/redteam-rfc003-pr48/src/hardened.rs).

## Summary of verified breaks

| # | Severity | Confidence | Finding | Location in PR #48 (`408b54e7`) | Measured impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | CRITICAL | Deterministic | Multi-input offline-signer fee-siphoning via BIP-143 `sighash_v1` omission | `templates.rs:117-134`, `376-399`, `647-692` | `10,000x` approved fee (`1.00` of `2.00` coins stolen) on 2 inputs; `40,000x` (`4.00` of `5.00` coins, `80.00%`) on 5 inputs |
| 2 | CRITICAL | Deterministic | Unbounded per-transaction supply minting and coinbase verification deadlock | `templates.rs:411-451`, `647-692` | One regular tx at post-halving height `6,930,000` (`block_subsidy == 0`) mints `2,099,999,999,999,900` atoms (`100%` of cap); 5 txs at height `100` mint `5x` block subsidy; 0-input coinbase fails with `EmptyTransaction` |
| 3 | CRITICAL | Deterministic | `verify_input_spend` trusts unverified caller-supplied `tx_core_hash` | `templates.rs:472-512`, `523-638` | Alice's real signature for `tx_honest` (paying Bob) returns `Ok(())` on `tx_stolen` (paying Attacker `99,990,000` atoms) |
| 4 | HIGH | Deterministic | Pre-confirmation time-travel spends and zero-timelock CLTV/HTLC templates | `templates.rs:162-196`, `472-643` | UTXO confirmed at block `10,000` spends validly at block `0` across `P2Pqh`, `P2PqhCltv`, `HtlcHashlock`, and `HtlcTimeoutMultisig`; `unlock_height = 0` and `timeout_height = 0` pass `validate()` |
| 5 | HIGH | Deterministic | Cross-chain signature replay, unvalidated `tx_core.version`, and zero-value UTXO bloat | `templates.rs:32-38`, `117-134`, `376-399`, `411-451`, `647-692` | Testnet/fork signatures replay identically on Mainnet; `version = u32::MAX` and `1,000` zero-atom outputs pass at `0` fee |
| 6 | MEDIUM | Deterministic | `slh_sign_chunks` discards freshly computed top XMSS root without checking `sk.pk_root` | `fips205.rs:98-142`, `665-714` | A 1-bit flip in `sk.pk_root` silently returns `Ok(sig)` with identical `R` that fails verification under both genuine and corrupted public keys |

## 1. Multi-input `sighash_v1` permits `10,000x` to `40,000x` fee siphoning against offline signers

`rfcs/proposals/003-fips205-slh-dsa-and-canonical-templates.md:109` claims `spent_amount_atoms` in `sighash_v1` protects offline signers from fee siphoning, and Section 4.2 line 205 relies on off-chain CoinJoin and PayJoin for transactional privacy. `TxCore::txid()` (`templates.rs:117-134`) hashes only input `(prevout, sequence)` and output `(amount_atoms, template_hash)`, and `sighash_v1` (`templates.rs:376-399`) commits only to the single spent input's `spent_amount_atoms` and `template_hash`. Neither hashes the amounts or template commitments of the remaining inputs in the transaction.

This reproduces the classic BIP-143 SegWit v0 fee-siphoning flaw resolved in Bitcoin by BIP-341 Taproot (`sha_amounts` and `sha_scriptpubkeys`):

- **2-input CoinJoin or 2-pass hardware wallet (`break_1a_pr48_bip143_2input_coinjoin_fee_siphoning_10000x`):** Two on-chain UTXOs hold `100,000,000` atoms (`1.00` coin) each, and `tx_core` pays `100,000,000` atoms in outputs. A compromised host or CoinJoin coordinator tells Signer 0 that Input 1 holds `10,000` atoms, and tells Signer 1 that Input 0 holds `10,000` atoms. Each signer verifies conservation (`100,000,000 + 10,000 - 100,000,000 = 10,000` atoms fee) and signs with real `SLH-DSA-SHA2-128s`. Combining both signatures passes PR #48's `verify_transaction` with `fee_atoms = 100,000,000` (`10,000x` the approved fee, `50.00%` of spent funds siphoned to the miner).
- **5-input hardware wallet scaling (`break_1b_pr48_bip143_5input_hardware_wallet_fee_siphoning_40000x`):** With five `1.00`-coin inputs and a `1.00`-coin output, lying that the four peer inputs hold `2,500` atoms each makes every signing call display a `10,000`-atom fee while PR #48 accepts the combined transaction and siphons `400,000,000` atoms (`4.00` coins, `80.00%` of funds, `40,000x` the approved fee).

**Fix:** Hash all spent inputs' amounts (`sha_amounts`) and template hashes (`sha_templates`) into `sighash_v2` (`hardened.rs:111-140`). Any host lie about a peer input invalidates the signature (`HardenedError::InvalidSignature`).

## 2. `verify_transaction` permits `21,000,000`-coin supply minting and deadlocks genuine coinbase transactions

`verify_transaction` (`templates.rs:647-692`) accepts `spend_height: BlockHeight` and `subsidy: Amount` and imports `core_types::emission`, yet never enforces `subsidy == 0` for non-coinbase spends and never checks `subsidy <= core_types::emission::block_subsidy(spend_height)`. At the same time, line 654 rejects any transaction with `tx_core.inputs.is_empty()` (`TemplateError::EmptyTransaction`), making genuine 0-input coinbase transactions unverifiable while allowing arbitrary `subsidy` on regular input-spending transactions:

- **Full-cap inflation after terminal halving (`break_2a_pr48_post_halving_single_tx_mints_full_21m_supply_cap`):** At `spend_height = 6,930,000` (`core_types::emission::block_subsidy(6_930_000) == 0`), a single signed 1-input `P2Pqh` transaction spending `100` atoms passes `verify_transaction` with `subsidy = 2,099,999,999,999,900` and creates a `2,100,000,000,000,000`-atom (`21,000,000`-coin) output.
- **Per-block subsidy multiplication and coinbase rejection (`break_2b_pr48_multi_tx_subsidy_multiplication_and_coinbase_deadlock`):** At height `100` (`block_subsidy(100) == 5,000,000,000`), a genuine 0-input coinbase transaction fails with `Err(TemplateError::EmptyTransaction)`, while five regular signed transactions in the same block each pass `verify_transaction` and mint `5 * 50 = 250` coins.

**Fix:** Separate `verify_regular_transaction` (enforcing `subsidy == 0` unconditionally) from `verify_coinbase_transaction` (requiring 0 inputs and `claimed_subsidy <= core_types::emission::block_subsidy(block_height)` with `claimed_subsidy + block_fees <= MAX_SUPPLY_CAP`, `hardened.rs:453-559`).

## 3. Public `verify_input_spend` accepts output-redirection forgeries via unverified `tx_core_hash`

`pub fn verify_input_spend` (`templates.rs:472-512`) takes both `tx_core: &TxCore` and `tx_core_hash: &Hash32`. On lines 492 to 495, the function recomputes `utxo.template.template_hash()` rather than trusting `utxo.template_hash`. It skips the same check for `tx_core_hash` and hashes the caller-supplied digest directly into `sighash_v1` while reading `prevout`, `lock_time`, and `sequence` from `tx_core`.

In `break_3_pr48_verify_input_spend_unverified_tx_core_hash_output_theft`, Alice signs `tx_honest` paying `99,990,000` atoms to Bob. Passing `tx_stolen` (redirecting `99,990,000` atoms to an attacker address, with `tx_stolen.txid() != tx_honest.txid()`) alongside `&tx_honest.txid()` and Alice's real FIPS 205 witness returns `Ok(())`.

**Fix:** Recompute `tx_core.txid()` inside `verify_input_spend_hardened` and reject any mismatch with `HardenedError::TxCoreHashMismatch` (`hardened.rs:244-247`), or remove `tx_core_hash` from the public entry point.

## 4. `verify_input_spend` accepts pre-confirmation spends and zero-timelock CLTV/HTLC templates

`SpentUtxo` stores `confirm_height: BlockHeight`, yet `verify_input_spend` (`templates.rs:472-643`) enforces confirmation ordering only for `P2PqhCsv`. For `P2Pqh`, `P2PqhCltv`, `HtlcHashlock`, and `HtlcTimeoutMultisig`, `spend_height < utxo.confirm_height` is never checked. In addition, `SpendTemplate::validate()` (`templates.rs:162-196`) rejects `relative_blocks == 0` on `P2PqhCsv`, yet accepts `unlock_height == 0` on `P2PqhCltv` and `timeout_height == 0` on `HtlcOrMultisig`:

- **Future-UTXO time-travel spends (`break_4a_pr48_pre_confirmation_time_travel_spend_across_four_branches`):** UTXOs with `confirm_height = 10,000` pass `verify_transaction` at `spend_height = 0` across all four non-CSV branches.
- **Degenerate zero timelocks (`break_4b_pr48_zero_timelock_cltv_and_htlc_degenerate_acceptance`):** `SpendTemplate::P2PqhCltv { unlock_height: 0 }` and `SpendTemplate::HtlcOrMultisig { timeout_height: 0 }` both return `Ok(())` from `validate()`, letting an HTLC timeout fallback spend in the confirmation block itself.

**Fix:** Reject `spend_height < utxo.confirm_height` unconditionally in `verify_input_spend_hardened` (`HardenedError::SpendBeforeConfirmation`), reject `unlock_height < 1` and `timeout_height < 1` in `validate_template_hardened`, and require `timeout_height > utxo.confirm_height` on HTLC timeout spends (`hardened.rs:143-188`, `255-257`, `382-384`).

## 5. Missing chain domain separation, unchecked `tx_core.version`, and zero-value UTXO bloat

`TxCore::txid()`, `sighash_v1()`, and `L1_SLH_DSA_CONTEXT = b"PQR-L1-SIGHASH-V1"` (`templates.rs:32-38`, `117-134`, `376-399`) include no `chain_id` or genesis block hash, `verify_transaction` never validates `tx_core.version`, and `verify_transparent_conservation` permits arbitrary zero-value outputs (`amount_atoms == 0`):

- **Cross-chain replay (`break_5a_pr48_cross_chain_fork_signature_replay`):** A signed Testnet or minority-fork transaction verifies identically on Mainnet when sharing an outpoint.
- **Arbitrary version and dust UTXO bloat (`break_5b_pr48_unvalidated_tx_version_and_zero_value_dust_utxo_bloat`):** A single 100-atom input with `version = u32::MAX` validly creates `1,000` zero-value outputs (`40 KB` of permanent UTXO-set entries) at `0` fee.

**Fix:** Bind a 32-byte `chain_id` into both `sighash_v2` and the FIPS 205 context (`"PQR-L1-SIGHASH-V2:" || chain_id`, 50 bytes), enforce `tx_core.version == 1` (`HardenedError::UnsupportedVersion`), and reject `amount_atoms == 0` outputs (`HardenedError::ZeroValueOutput`).

## 6. `slh_sign_chunks` discards the top XMSS root without checking `sk.pk_root`

At `layer == D - 1`, `slh_sign_chunks` (`fips205.rs:693-713`) computes the exact top XMSS root `root` from `sk.sk_seed` and `sk.pk_seed` and then drops `root` without comparing it against `sk.pk_root`. Because `SecretKey::from_bytes` (`fips205.rs:123-141`) accepts any 64 bytes and `PRF_msg` omits `PK.root`, a 1-bit flip in `sk.pk_root` or a transient fault during hypertree signing goes undetected.

In `break_6_pr48_slh_sign_discards_top_xmss_root_and_emits_unverifiable_sig`, flipping one bit of `sk.pk_root` causes `slh_sign` to return `Ok(sig)` carrying the exact same `R` as the genuine signature while failing `slh_verify` under both the genuine `PublicKey` and `corrupted_sk.public_key()`. Comparing `ct_eq(&root, &sk.pk_root)` before returning costs zero extra hashes and blocks both corrupted secret keys and single-fault WOTS+ leakage during layers `0..6`.

## Scope and unchecked areas

This audit inspected all files in PR #48 (`408b54e742eea9bbd26e78e4c4f5bb14e919cf00`): `rfcs/proposals/003-fips205-slh-dsa-and-canonical-templates.md`, `src/sha256.rs`, `src/fips205.rs`, `src/templates.rs`, `src/alloc_tracker.rs`, `src/main.rs`, and both integration test suites. PR #48's `sha256.rs` and pure/internal `fips205.rs` paths were cross-checked against 19 official NIST ACVP `SLH-DSA-SHA2-128s` vectors (3 `keyGen`, 8 `sigGen`, 8 `sigVer`, including 255-byte contexts and 8,192-byte messages) and matched byte-for-byte. No defects were reproduced in `sha256.rs`, `alloc_tracker.rs`, or the pure-mode `slh_verify` path; pre-hash `HashSLH-DSA` (`0x01`) is out of scope because PR #48 implements pure external mode (`0x00`) only.

## Reproduction and verification

All six breaks were reproduced directly against PR #48's untouched `crates/slh-dsa-fips205` (`408b54e7`) and packaged standalone with hardened fixes in `crates/redteam-rfc003-pr48`:

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --locked
RUSTFLAGS="-D warnings" cargo test --workspace --locked --release
```
