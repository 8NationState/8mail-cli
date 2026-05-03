# 8mail Phase 2 Sealed-Sender — Mainnet Smoke Report

**Date:** May 4, 2026
**Contract:** `octDRHQfDyLaahN8cpuqqJdrHUYDr67PnWETA5iby3gqVZd` (mail_sealed.aml)
**RPC:** `http://46.101.86.250:8080/rpc`
**Result:** ✅ GREEN — full send → inclusion → recv → decrypt cycle on live mainnet.

## Summary

Validated the sealed-sender CLI end-to-end: alice registers, sends a message
to bob, the contract stores the opaque envelope, bob fetches and decrypts the
plaintext. No relay server, no trusted intermediary — fee paid directly to
contract, envelope lives on-chain.

## Wallets

| Role    | Address                                               | Alias hash          | Pubkey                     |
|---------|-------------------------------------------------------|---------------------|----------------------------|
| deploy  | `octGFAk1bC6sfAqWpX1DcosauQZ7pLy5zqWvZyrbzs8wbbW`    | (owner)             | —                          |
| alice   | `oct9BncXoeroRU7KPDu5AQvfsRm33UHPFVKuV54PWuubXX6`    | `88bcae14…f893c4`  | `7a24d1eb…19e1865`        |
| bob     | `octDpRVHoBfgiuGrgGoviCsqMwKA5jy2ZhomH78Bvd1XwXf`    | `4ff234ee…2d50ae`  | `ca250ad8…0b3274fe`       |

## Transaction log

| # | Actor  | Operation                    | Tx hash                              | Status    | Cost         |
|---|--------|------------------------------|--------------------------------------|-----------|--------------|
| 1 | deploy | Fund alice 2 OCT             | `ce9befa0…4a992`                    | confirmed | 0.01 OCT fee |
| 2 | deploy | Fund bob 2 OCT               | `d4a15e03…656ff`                    | confirmed | 0.01 OCT fee |
| 3 | deploy | record_leaf(0, alice_leaf)   | `ddea2617…24f1bb`                   | confirmed | 0.001 OCT    |
| 4 | deploy | record_leaf(1, bob_leaf)     | `26145f0f…7c8f91a`                  | confirmed | 0.001 OCT    |
| 5 | deploy | update_root(new_root, 2)     | `25c99386…de8e732`                  | confirmed | 0.001 OCT    |
| 6 | alice  | **send_sealed** (alice→bob)  | `8e67326d8783ecd2687fdb0b2f4b5419745a5c25b6cbc4cc9b9216b9eb3be559` | confirmed | 0.05 OCT fee |

## On-chain state verification

**After registration:**
- `current_root` = `a884f32fc04628b600838e16e0f52ca386543c03501c211cb5cf65296ad3e26b`
- `current_member_count` = 2
- `get_leaf(0)` = alice leaf ✓
- `get_leaf(1)` = bob leaf ✓

Client-computed root matches on-chain root exactly — the hex-native keccak256
fold in `merkle.py` is in perfect parity with the contract.

**After send_sealed:**
- `get_next_msg_id` = 1 (envelope recorded)
- `get_inbox_count(bob_alias_hash)` = 1 (indexed correctly)

## recv output (bob's side)

```
[sealed] inbox=1 scanned=1 decrypted=1 alias=4ff234eee7bf…
  1. ✔ msg_id=0 epoch=759433 bytes=31
     'hello bob from alice smoke test'
```

Plaintext recovered byte-for-byte.

## Bugs fixed during the smoke

### 1. Address encoder padding bug
`wallet.py::_octra_address_from_pubkey` was padding/truncating to 44 chars via
`.ljust(44, "1")[:44]`. Node rejects fixed-length addresses. Canonical format
is `"oct" + base58(sha256(pubkey))` with no padding (length ~44–48 chars).
Fixed + test range-assertion updated.

### 2. Hex-native merkle hash domain
Local tests passed but any live `send_sealed` would revert with invalid proof.
Contract hashes hex text (ASCII bytes, 128 bytes for two 64-char hex strings);
CLI was hashing raw 64 bytes. Rewrote `merkle.py`, `envelope.py`,
`registry_client.py`, `sealed_impl.py` to operate on hex strings end-to-end.
Added contract-parity test `test_path_fold_matches_contract_semantics`.

### 3. ABI method name drift
Client referenced four invented view names (`registry_root`, `envelopes_since`,
`resolve_alias`, `member_count`). Replaced with real ABI: `current_root`,
`current_member_count`, `get_leaf`, `get_inbox_count` + `get_inbox_msg_id` +
`fetch_envelope_*` (inbox walk pattern).

### 4. send_sealed submitted as read-only view
`sealed_impl.py::send` was calling `rpc.contract_call()` — a free view endpoint.
State-changing calls need a signed tx via `octra_submit`. Added
`src/eightmail/tx_signer.py` (`OctraTxSigner`) that signs with the local wallet
keypair using the same canonical JSON format as webcli / octra_signer.py.
Wired it into `sealed_impl.py::send`.

### 5. Contract call wire format
Signer lib's `call_contract` helper produces the wrong shape
(`op_type="call"`, `message=json.dumps({"method":…,"args":…})`). Node rejects
as "invalid contract call format". Canonical format per webcli:
- `op_type`: `"call"`
- `encrypted_data`: method name (e.g. `"record_leaf"`)
- `message`: `json.dumps([positional, args])`

Documented in `octra-deploy-lessons` skill (lesson 11c).

### 6. ALL_PROXY 405 on macOS RPC calls
Tailscale/VPN-set `ALL_PROXY` silently breaks all RPC calls with HTTP 405.
CLI's `rpc.py` now passes `trust_env=False` + empty `proxies` dict.

## Metrics

- **Tests:** 53/53 passing (unit + contract-parity)
- **Code delta:** +~900 LOC, -~450 LOC (hex refactor + tx_signer)
- **Deploy wallet balance before:** 109.953 OCT
- **Deploy wallet balance after:** ~105.883 OCT (funded wallets + 3 reg txs)
- **Alice balance after send:** 1.940 OCT (2 - 0.05 fee - 0.01 tx fee)

## What's now working

✓ Wallet bootstrap produces valid canonical Octra addresses
✓ Funding via signer oracle + octra_submit
✓ Member registration via owner-gated record_leaf + update_root
✓ Client merkle tree in byte-for-byte parity with on-chain tree
✓ `8mail sealed doctor` health check
✓ `8mail sealed sync-registry` mirror fetch
✓ `8mail sealed send` — locally signs, submits, pays fee, envelope lands
✓ `8mail sealed recv` — walks inbox, decrypts, returns plaintext

## What's not covered yet

- Tor routing (fail-closed disabled via `--allow-clearnet` for smoke)
- Nullifier reuse / replay rejection (contract enforces, untested by CLI)
- Multi-message / inbox pagination beyond msg_id=0
- Message size classes 1024 and 4096
- Owner-transfer flow (initiate/accept/cancel)
- Fee changes via `set_fee` and treasury sweeps
- FHE-layer / Phase 3 ZK membership proofs (groth16 bn254 support noted)

## Next steps

1. Phase 2.5: stress-test multi-message inbox walk (50+ msgs), replay rejection
2. Phase 3 design: Groth16 membership proofs — AML has native bn254 verifier
   (ref contract `oct3rzJZucw9BsS7LRWBNoKRoaBsXAhhSK4LmfRvg45ppSs`); VK =
   (alpha_g1, beta_g2, gamma_g2, delta_g2, ic[]), proofs via snarkjs
3. Tor fail-closed end-to-end test on clean box
4. Documentation pass: quickstart reflects actual ABI + signer pattern
