# Tornado Cash label: 100 ETH pool, Ethereum

A hand-written CBOM of Tornado Cash's 100 ETH pool, made by reading the
contracts and the chain before any tool runs. It is the input to milestone A1
(`pqinv analyze`) and the label `pqinv scan` is scored against in M5.

`cbom.json` is written by `python3 make_cbom.py cbom.json`; every fact in it is
a constant in that script. It validates against the CycloneDX 1.6 schema.

## Facts and how each was checked

All chain reads are at Ethereum block **26,583,771** (2026-12-08).

| Fact | Value | Checked by |
|---|---|---|
| Pool | `0xA160cdAB225685dA1d56aa342Ad8841c3b53f291`, `denomination()` = 100 ETH, `levels()` = 20 | `cast call` |
| Pool balance | 249,400 ETH | `eth_getBalance` |
| Verifier | `verifier()` = `0xce172ce1F20EC0B3728c9965470eaf994A03557A` | `cast call` |
| Hasher | `0x83584f83f26af4edda9cbe8c730bc87c364b28fe`, a linked library: its address is pushed before the pool's two `DELEGATECALL`s (pc `0x0a8e`, `0x0b30`) | disassembly of the pool |
| No admin | `operator()` = zero address; `updateVerifier` (line 281) and `changeOperator` (line 286) are `onlyOperator` (lines 196–197), so nobody can call them | `cast call`, Sourcify source |
| Precompile calls | `staticcall(sub(gas(), 2000), N, …)` for N = 6, 7, 8 at `Verifier.sol` lines 74, 95, 138; in the bytecode, `PUSH1 0x0N, PUSH2 0x07d0, GAS, SUB, STATICCALL` at pc `0x08b2`, `0x0947`, `0x0c34` | Sourcify source, disassembly |
| Pairing gas | four pairs: 34,000 × 4 + 45,000 = 181,000 (EIP-1108) | source, EIP-1108 |
| Source | Both contracts are full matches on Sourcify; pool compiled with solc 0.5.11, verifier with 0.5.17 | Sourcify API |
| Leaves | `Pedersen(496)` over nullifier ‖ secret and `Pedersen(248)` over the nullifier, on Baby Jubjub | `tornado-core` `circuits/withdraw.circom` lines 12–13 at `1ef6a263ac6a` |
| Tree | MiMC-Sponge, `hashLeftRight` (pool source lines 56–63); `merkleTree.circom` line 9 | Sourcify source, `tornado-core` |

The verifier was compiled with a later solc than the pool, which suggests it was
installed through `updateVerifier` before the operator was set to zero. That is
an inference from the compiler versions; the transaction was not looked up.

## What a scan should and should not find

- **Should find:** the verifier's three precompile calls (`proof-verify`), the
  pool's `verifyProof` call, the hasher library (`dependency`), and that the
  pool is not upgradeable.
- **Should not find:** an `authority` finding. The operator is the zero
  address, so no key can upgrade or reconfigure the pool.
- **Cannot find from the chain:** the Pedersen leaves. They live in the circuit
  and the client, so the label marks them `evidence-source: published-document`.
  A scan that reports them as not visible in coverage is correct.
- **Out of scope:** user accounts (the protocol cannot migrate them), relayers,
  the other pools, the TORN governance contracts, and the trusted-setup
  ceremony.

## Bytecode check, for the M2 detector

A `PUSH20` in the pool decodes to ASCII from a revert string
(`0x75626d6974746564…`, "ubmittedpayment to _"), not an address. An
address-from-`PUSH20` heuristic must not follow it.
