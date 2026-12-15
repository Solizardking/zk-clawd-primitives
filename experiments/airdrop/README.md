# SolanaOS Airdrop claim-receipt pilot

Use the native Airdrop ticket as an alternative to Light-backed **one-time claim
tracking** in a narrow, zero-payout experiment. Keep the existing Light/Groth16
paths unchanged. The ticket does not implement compressed accounts, encrypted
state, Groth16 verification, or certified model inference.

## Trust boundary

The pinned [Airdrop source](https://github.com/Solizardking/solana-os-lean-programs/blob/57d57b0a823b410ed138f365d7c0fa313f55cf58/Airdrop.lean)
stores the distributor admin and 32-byte root, but does **not** check Merkle
membership when the admin issues a ticket or when the recipient claims it.
One claim per ticket is not one claim per artifact. Pin one exact distributor
and one exact ticket in an independently authenticated pilot configuration; do
not accept an arbitrary caller-supplied campaign, and do not call this
permissionless eligibility. Eligibility and issue-time authorization are
admin-controlled. A trusted finalized RPC read is required; the offline fixture
has no RPC client and does not validate a chain proof.

The included single-leaf receipt binds program, distributor, ticket, recipient
and artifact digest under a versioned domain. Keys and digests are canonical
32-byte lowercase hex in the fixture. The consumer checks both account addresses,
owners, layouts, admin, root, ticket bindings, zero amount, and exact claimed
state. This is application-level receipt verification, not an on-chain change.
A plain SHA-256 commitment is not confidential.

## Next gate: disposable LiteSVM replay

1. Reproduce the exact Airdrop ELF and compare it to its published build hash.
   Execute a zero-amount claim with three distinct disposable accounts.
   Confirm no lamports move and exactly the claimed flag changes; if zero is
   rejected by the pinned ELF, stop rather than fall back to a funded claim.
2. Replay wrong-wallet, wrong-distributor, and duplicate-claim cases and confirm
   rollback. Feed the successful runtime account bytes to the receipt checker.
3. Use the [Lean Solana Client](https://github.com/Solizardking/lean-solana-client/tree/main/attest)
   for read-only bytecode and program-authority checks, and use shared vectors
   for a Lean statement about receipt encoding and the claim state transition.
   A matching deployed binary is not an executable correctness proof.
4. Require completed replay and independent review before any public network
   pilot. No mainnet, no payouts, no transactions in this PR.

Run the synthetic tests with:

```sh
node --test experiments/airdrop/airdrop-receipt.test.mjs
```

Synthetic fixture results do not demonstrate a zero-payout claim against the
actual ELF, Solana finality, an independent proof, or model registration.
