# Pinned Airdrop LiteSVM replay (2026-12-15)

The Lean Solana Client read-only attester matched the 4,208-byte devnet ELF
at finalized slot 533399744 to the published SHA-256
`f9582972e31c12d327a5b594e82a478bceb5adc8f88d0aadf7f1256da19d409d`.
Devnet upgrade authority was `9hwWf2DKJLrNgTs9vAAAJFiAE5UxuCpk9oFSn7h2tvN8`.
The same program ID did not exist on mainnet at finalized slot 481871134.

LiteSVM 0.18.2 with the pinned
[upstream Cargo lock](https://github.com/Solizardking/solana-os-lean-programs/blob/57d57b0a823b410ed138f365d7c0fa313f55cf58/tests/Cargo.lock)
accepted a zero-lamport claim against the exact **read-back ELF**. Among the
tracked accounts, only the ticket's claimed flag changed; their balances did
not. Local fee-payer simulation is separate. Wrong recipient, wrong distributor,
and duplicate claim all failed without changing tracked state. The JS checker
accepted the resulting distributor and ticket data. Account addresses and
owners for the JS check come from the local harness configuration; the JS check
is not independent RPC or chain-proof verification.

To reproduce, use a clean temporary directory. Copy the upstream
`tests/Cargo.toml` and `tests/Cargo.lock` from that commit and these replay
scripts into it. Copy `replay.rs` to `src/main.rs` and the matching parent
`airdrop-receipt.mjs` into the temporary directory. Use a verified copy of
the 4,208-byte ELF; check its SHA-256 before running
`cargo run --locked -- /path/to/verified/airdrop.so`. This writes disposable
fixture files in the current directory. It never contacts an RPC or uses an
operator wallet. No ELF or private keys are stored in this PR.

This is an execution test of the read-back ELF, not an independent compiler
rebuild, a Lean executable-refinement proof, or production approval. AirShip's
compressed SPL-token payouts are a distinct workflow; this native program
tracks admin-issued SOL claim tickets.
