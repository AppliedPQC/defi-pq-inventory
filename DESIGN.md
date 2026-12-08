# defi-pq-inventory: design

A command-line tool, `pqinv`, that builds the post-quantum inventory of an EVM
DeFi protocol:

- every place the protocol's contracts verify an elliptic-curve signature or a
  pairing-based proof;
- every key that can upgrade or administer those contracts, and whether that
  key's public key is already on chain;
- the external services the protocol trusts;
- what the scan could not see.

The inventory is one CycloneDX 1.6 CBOM per protocol, taken at pinned blocks,
with a Markdown report grouped by who can fix each surface and a coverage
record.

It implements Stages 1–3 of AppliedPQC's DeFi post-quantum inventory guide
(the guide) for the parts a machine can do, and gives the rest (off-chain
custody, proof-system assertions) a structured place to be filled in by hand.
The guide's nine surfaces are listed [below](#surfaces).

The tool has two stages. `pqinv scan` builds the CBOM from the chain and the
source (stages 1–7 below). `pqinv analyze` reads a CBOM offline and maps each
finding to a surface, a security margin, an owner and a rule (stage 8). The
analysis was designed separately, as DeFiPQ, until 2026-12-08, and is now this
tool's analysis stage.

## Two ways to generate a CBOM

The same pipeline and the same CBOM schema serve two users.

| | **Self-inventory** | **Ecosystem dataset** |
|---|---|---|
| Who runs it | A protocol team, on its own protocol | AppliedPQC, on many protocols at once |
| Command | `pqinv scan` (and `pqinv src` in CI) | `pqinv dataset` |
| Seeds | The team's own address list and source repositories | A seed registry in this repository, each entry with a source and a check date (see [Seeds](#seeds-for-the-dataset)) |
| Source | Local repositories, plus verified source on chain | Verified source on chain only |
| Off-chain keys | Filled in from the questionnaire | Not assessed, except what the protocol has published. Marked `not-assessed` in coverage |
| Shared infrastructure | Linked from the published infrastructure CBOMs, or scanned locally if the team prefers | Scanned once into infrastructure CBOMs and linked from every protocol |
| Output | Private files for the team | Public CBOMs, reports and a cross-protocol summary on appliedpqc.io |
| Evidence allowed | Anything the team supplies | Public chain data and public documents only; every claim cites one |

A team that runs the self-inventory can start from its published dataset CBOM:
`pqinv scan --base <dataset CBOM>` reuses the public findings and adds the
team's source, questionnaire and private notes. In the other direction, a team
can send its questionnaire answers to the dataset, and they then appear in the
public CBOM marked `source: protocol team`.

## Why a new tool

No existing tool covers the DeFi-specific parts (survey 2026-12-07, rechecked
2026-12-08):

| Need | Closest existing | What it lacks |
|---|---|---|
| Contract discovery, proxies, permissions | **L2BEAT `discovery`** (`l2beat/l2beat/packages/discovery`, MIT): follows addresses from seeds, resolves proxies, models upgrade and admin permissions with delays, spans chains, writes `discovered.json` and a diff history. Configs exist for hundreds of rollups and bridges | No key exposure, no CBOM. Few DeFi applications are configured |
| Solidity source detection | Slither PR crytic/slither#3093 (open, unmerged): `ecrecover` and OZ `ECDSA.recover`. quantakrypto's qScan (Apache-2.0): the same calls and `SignatureChecker`, as text patterns, and writes a CBOM | No ERC-1271, permit/EIP-712, ERC-4337, raw precompile `staticcall` or pairing verifiers |
| Deployed bytecode | l2beat/l2beat#14321 (open): lists the elliptic-curve precompiles a contract calls, read from its bytecode; run over 4,632 cached Ethereum contracts, 560 call them and 141 scans are flagged incomplete. #14323, stacked on it, writes the result into `discovered.json` | Not merged yet. No selector scan |
| Key exposure | QuillAudits Multisig Inspector reads Safe owners | Nobody checks whether those keys' public keys are revealed |
| CBOM | plysec, qrp-mcp, CBOMkit, pqc-readiness-action, qScan | Only qScan reads Solidity, and only for ECDSA; none reads chain state |
| Analysis by surface, owner and margin | Commercial platforms (SandboxAQ AQtive Guard, CRYPTAGION) | Not DeFi-aware; closed |

`pqinv` **builds on L2BEAT discovery** for contract discovery, proxy resolution,
the permission graph and, once #14321 merges, the precompile scan, rather than
reimplementing them, and imports the CBOMs of the general scanners for off-chain
code. What it adds is the source detectors, the selector scan, key exposure, the
DeFi properties, the CBOM, the analysis and the dataset.

## Scope

**v1 does:** EVM chains that L2BEAT discovery supports; verified and unverified
contracts; source repositories in Foundry or Hardhat layout; pinned blocks.

**v1 does not:**

- give a risk score. It reports what is there and who can change it. A number
  would imply a judgement the tool cannot make;
- inventory user accounts. The protocol cannot migrate them; the report states
  this limit once;
- scan off-chain code. Run plysec or qrp-mcp and pass their CBOMs in;
- decide what a proof verifier asserts. It finds pairing-based verifiers and
  leaves the assertion as a field to be completed by hand;
- cover Bitcoin, Solana or Move chains;
- send anything anywhere except RPC, explorer and source-registry reads. No
  telemetry.

## Surfaces

The guide sorts a DeFi protocol's cryptography into nine surfaces by who can
fix each one. `pqinv` uses the same nine, as the slugs below.

| # | Surface | Slug | Typical scheme | Who can fix it |
|---|---------|------|----------------|----------------|
| 1 | L1 settlement outputs | `settlement-outputs` | secp256k1 ECDSA, Schnorr | the base layer only |
| 2 | Bridge attestation / covenant keys | `bridge-covenant` | secp256k1, Schnorr, MuSig2, BLS | the protocol, within the base layer's output types |
| 3 | Proof system | `proof-system` | Groth16, PLONK (pairing-based) or STARK (hash-based) | the protocol, with its proof-system provider |
| 4 | Data commitments | `data-commitments` | Merkle, Winternitz, Lamport; Pedersen hashes on an embedded curve | the protocol |
| 5 | Consensus / sequencer keys | `consensus-sequencer` | ed25519, secp256k1, BLS12-381 | the protocol, through its consensus stack |
| 6 | Execution accounts | `execution-accounts` | secp256k1 ECDSA | the user, not the protocol |
| 7 | EVM cryptographic precompiles | `evm-precompiles` | ecrecover, BN254 pairing, BLS12-381, KZG | upstream, and not at all for immutable callers |
| 8 | Oracle / attestation signatures | `oracle-attestation` | secp256k1, ed25519 | the oracle provider |
| 9 | Cross-chain light clients | `light-clients` | depends on the source chain's scheme | the source chain |

Shor's algorithm breaks every row except hash-based proof systems and hash-based
commitments. A Pedersen commitment is a hash in name only: it rests on discrete
logarithms on its curve.

## Finding kinds

What the scan finds. Every finding carries one kind, as `appliedpqc:defi:finding`.
The analysis then places it on one of the guide's nine surfaces
(`appliedpqc:defi:surface`); the last column gives the rows a kind usually lands
on.

| Kind | What | Detected how | Guide row |
|---|---|---|---|
| `sig-verify` | Signature verification in a contract: `ecrecover`, OZ/Solady `ECDSA`, `SignatureChecker`, ERC-1271 `isValidSignature`, EIP-2612 `permit`, EIP-712 typed data, ERC-4337 `validateUserOp` | source, bytecode | 6, 7 |
| `proof-verify` | Pairing or KZG verification: BN254 (0x06–0x08), BLS12-381 (0x0b–0x11), point evaluation (0x0a) | source, bytecode | 3, 7 |
| `curve-other` | P-256 (`P256VERIFY` at 0x100, or a Solidity P-256 library) | source, bytecode | 7 |
| `authority` | A key that can upgrade, pause or reconfigure a contract: owner, proxy admin, role holder, Safe signer, timelock proposer | permission graph | the row of the contracts it controls |
| `dependency` | An external contract the protocol trusts: oracle, bridge, messaging layer | infrastructure link, traces | 8, 9 |
| `offchain` | Sequencer, oracle, committee, HSM/KMS keys and infrastructure | questionnaire, imported CBOMs, published documents | 2, 5, 8 |

## Pipeline

```
seeds ──► 1 discover ──► 2 fetch ──► 3 detect ──► 4 authority ──► 5 deps ──► 6 off-chain ──► 7 assemble ──► 8 analyze
          (L2BEAT        source       source +     permissions      link infra   questionnaire   CBOM,      (offline)
           discovery)    (Sourcify/   bytecode     + key exposure   CBOMs,       or published    report,    surfaces,
                          explorer)   detectors                     traces       documents       coverage   rules
```

Every RPC read is made at the pinned block and cached on disk keyed by
`(chain, block, method, params)`. A second run with the same inputs is offline
and produces a byte-identical CBOM. The cache doubles as the test fixture
format, and in dataset mode it is what lets anyone reproduce a published CBOM.

### 1. Discover

`pqinv` runs L2BEAT discovery as a library (or reads an existing
`discovered.json`) with the seeds as `initialAddresses`. From its output it
takes, for each address:

- `type` (EOA or contract), `proxyType` (including `immutable`),
  `implementationNames` and the implementation addresses;
- `values`, the contract's read-only state, which holds the addresses of
  oracles, verifiers and bridges;
- `sourceHashes`, and the block numbers used (`usedBlockNumbers`);
- the `permissions` graph: who can `upgrade`, `act` or `interact` with what,
  through which intermediaries (`via`), and with what delay.

When an L2BEAT config already exists for the project (most rollups and bridges),
the dataset uses it and records its commit. For DeFi applications we write the
config, and offer it upstream where it fits L2BEAT's scope.

Two additions on top of discovery:

- **EIP-7702**: an EOA whose code is `0xef0100 ‖ address` is recorded as
  delegated, and its delegate is scanned like a contract;
- **Precompile targets**: precompile addresses that appear as values are not
  followed as contracts.

### 2. Fetch

Discovery fetches verified source from the chain's explorer. `pqinv`
compiles it with crytic-compile at the recorded compiler settings, using
Sourcify when the explorer has no source. A contract whose source is missing or
fails to compile falls through to the bytecode detectors and is recorded in
coverage as `bytecode-only`.

In self-inventory mode, local repositories listed in the manifest are compiled
the same way. This is the path for teams running `pqinv src` in their own CI
before deploying.

### 3. Detect

**Source detectors** are a Slither plugin (`pq-*` detectors, also usable on
their own as `slither . --detect pq-sig-verify`). They work on Slither's IR, so
they see library calls through `using … for` and calls into inline assembly:

| Detector | Matches |
|---|---|
| `pq-ecrecover` | `SolidityCall ecrecover`, `staticcall` to address 1 in assembly |
| `pq-ecdsa-lib` | `recover`/`tryRecover` in contracts named `ECDSA` (OZ, Solady), `SignatureChecker.isValidSignatureNow` |
| `pq-erc1271` | implementations of `isValidSignature(bytes32,bytes)` and calls to it |
| `pq-permit` | `permit` with the EIP-2612 signature, EIP-712 domain separators |
| `pq-4337` | `validateUserOp` (v0.6 and v0.7 signatures) |
| `pq-precompile` | `staticcall`/`call` whose target is a constant in {1, 6, 7, 8, 0x0a, 0x0b–0x11, 0x100} |
| `pq-verifier` | contracts with `verifyProof`-style entry points that reach `pq-precompile` 8 or 0x0f (snarkjs, gnark and Halo2 verifier templates) |

A finding is reported only if it is reachable from an external or public
function, and it carries the call path. We offer the `ecrecover`/`ECDSA` part
upstream on #3093 instead of competing with it.

**Bytecode detectors** run on every contract, verified or not, as a cross-check
on the source detectors:

- **Precompile calls.** Read from discovery's output once l2beat#14321 and
  #14323 merge: they list the precompiles each contract calls, with bytecode
  offsets, and flag scans that may be incomplete, which go to coverage. Until
  then, and for chains discovery does not scan, `pqinv` does the same itself:
  disassemble, and flag a `PUSH` of a precompile address that reaches a
  `STATICCALL`/`CALL` address operand within the same basic block. Confidence is
  `high` when the push directly precedes the call's operand setup, `medium`
  otherwise.
- **Selectors.** Extract function selectors with evmole and match
  `isValidSignature` `0x1626ba7e`, `permit` `0xd505accf`, `validateUserOp`
  `0x19822f7c` / `0x3a871cdd`, and a selector list for known verifier and oracle
  interfaces.

A source finding with no bytecode match, or the reverse, is kept and flagged as
a disagreement in the report. These cases are where detector bugs show up.

### 4. Authority and key exposure

Discovery's permission graph gives, for each contract, the chain from the
contract to whoever can upgrade or administer it, with multisig thresholds and
timelock delays. `pqinv` walks it to the leaves, which are EOAs, contracts it
cannot interpret, and 7702-delegated EOAs, and adds the one thing discovery does
not have: for every EOA leaf, `exposure` is one of:

| Value | Evidence |
|---|---|
| `revealed-tx` | nonce > 0 at the pinned block: it has signed a transaction, so its public key is recoverable |
| `revealed-sig` | it is the recovered signer of a signature in on-chain calldata (for example a Safe `execTransaction` it did not submit), found by replaying the Safe's `ExecutionSuccess` transactions |
| `not-observed` | neither. This does **not** mean safe: off-chain signatures (permits, Snapshot votes) may have revealed it |

The report gives, per contract: the path to each leaf, the threshold at each
multisig, the timelock delay, and how many leaves are `revealed-*`. For a Safe,
what matters is whether at least `threshold` signers are revealed.

In the dataset, leaves are identified by address only. Names that L2BEAT or the
protocol has published are shown; we do not attribute keys to people.

### 5. Dependencies and shared infrastructure

Infrastructure that many protocols use is inventoried once, as its own CBOM, in
`infra/`. Examples: Chainlink aggregators and their proxies, Pyth, Wormhole core
(guardian set, secp256k1), LayerZero endpoints, CCIP, Permit2, the Safe
singletons, canonical rollup bridges.

- An infrastructure CBOM is built by the same pipeline from its own seeds, and
  versioned the same way.
- A protocol CBOM does not copy infrastructure findings. Its dependency on, for
  example, a Chainlink feed is an edge to a BOM-Link
  (`urn:cdx:<serial>/<version>#<bom-ref>`) into the Chainlink CBOM.
- An external contract that matches no infrastructure CBOM, by address or by
  interface fingerprint (for example `latestRoundData` + `aggregator()`), is
  labelled `unclassified` and listed in coverage.
- In self-inventory mode, a team can link to the published infrastructure CBOMs
  or pass `--scan-infra` to build them locally.

**Traces** (optional; needs `debug_traceTransaction` or `trace_filter`): sample
the last N transactions to each seed and add the external contracts they
actually call. Coverage records N and the block range.

### 6. Off-chain

**Self-inventory.** `pqinv init` writes `offchain.yaml`, a questionnaire with the
guide's Stage 2 fields (key type, usage, custody, rotation, exposure, owner) and
one entry template per typical DeFi key: sequencer, oracle signer, bridge
committee, deployer, keeper or relayer. Answers are merged into the CBOM as
`related-crypto-material` components. CBOMs from plysec, qrp-mcp or
pqc-readiness-action passed with `--import` are merged by `bom-ref`. The
questionnaire can hold sensitive custody details: it stays a local input file,
and `pqinv` never uploads it.

**Dataset.** Off-chain surfaces are recorded only from the protocol's published
documents (documentation, audits, security pages), each with its URL and the date
it was read. Everything else is `not-assessed`. A protocol team can send a
completed questionnaire; it is published only with the team's agreement and is
marked `source: protocol team`.

### 7. Assemble

Write the CBOM, the coverage record and the scan's report from stages 1–6.

### 8. Analyze

`pqinv analyze` reads a CBOM, from stage 7 or any other CycloneDX 1.6 CBOM, and
makes no network calls:

- **Surface mapper.** Places each finding on one of the guide's nine surfaces,
  from its kind and context: a `proof-verify` finding is `proof-system`, and the
  precompile it calls is `evm-precompiles`. A `role` decides where the kind
  does not. An `authority` key sits on the surface of the contracts it
  controls; if they span several surfaces, it is left for a person to place.
- **Margin table.** One cited entry per algorithm, written to CycloneDX's
  `classicalSecurityLevel` with `security-margin-source`. A margin can erode
  classically (BN254) as well as to a quantum computer, so each finding gets a
  `threat-class`: `classical`, `quantum` or `both`.
- **Rules.** YAML files: a condition on CBOM fields and properties, a severity
  and an action. A finding the protocol cannot fix gets no migration advice.
- **Concentration.** Several surfaces resting on one eroding primitive are
  reported as one risk, not as several warnings.
- **Owner router.** Groups the findings by who can act on them, as in the report
  below.

## Output

### CBOM

CycloneDX 1.6 JSON, validated against the official schema in CI. Both modes
write the same structure.

- **Algorithms** are shared components with `assetType: "algorithm"`, for
  example ECDSA-secp256k1 with `primitive: "signature"`, `curve: "secp256k1"`,
  `cryptoFunctions: ["verify"]` and `nistQuantumSecurityLevel: 0`.
- **Keys** are `assetType: "related-crypto-material"` with
  `relatedCryptoMaterialProperties.type: "public-key"`, an `algorithmRef` to the
  algorithm, and `id` set to the address.
- **Contracts** are components with `bom-ref` `evm:<chainId>:<address>`.
  Detection locations go in `evidence.occurrences` (source file and line, or
  bytecode offset).
- **Edges** go in `dependencies`: contract → the algorithm it verifies with,
  contract → implementation, contract → controlling key, and contract → BOM-Link
  into an infrastructure CBOM.
- **DeFi fields** are properties in the `appliedpqc:defi:` namespace. The scan
  writes `finding`, `owner` (`protocol`, `base-layer`, `third-party`, `user`),
  `upgradeable`, `exposure`, `confidence`, `detector`, `block`,
  `evidence-source` (`chain`, `published-document`, `protocol-team`), and
  `mode` (`self-inventory` or `dataset`); the questionnaire adds `custody` and
  `rotation`. The analysis adds `surface`, `threat-class`,
  `security-margin-source`, `margin-trend`, `migration-deadline` and `fallback`.
  Security margins go in CycloneDX's own `classicalSecurityLevel` field.
- **Metadata** records the pinned blocks, the L2BEAT discovery commit and config
  hash, the `pqinv` version, and the cache hash that reproduces the run.

#### The `appliedpqc:defi:` namespace

Documented here so that other tools can read and write it. The scan sets the
facts it can observe; the analysis adds the judgements and never overwrites a
value the CBOM already has.

| Property | Values | Set by |
|----------|--------|--------|
| `finding` | `sig-verify`, `proof-verify`, `curve-other`, `authority`, `dependency`, `offchain` | scan |
| `owner` | `protocol`, `base-layer`, `third-party`, `user` | scan, from the permission graph |
| `upgradeable` | `true`, `false` | scan |
| `exposure` | for a key: `revealed-tx`, `revealed-sig`, `not-observed` | scan |
| `role` | `user`, `oracle`, `bridge`, `committee`, `sequencer`, `validator`, `light-client`, `hasher`, `commitment`: decides the surface where the finding kind does not | scan, or by hand |
| `confidence` | `high`, `medium` | scan |
| `detector` | the detector's name, or `hand` | scan |
| `block` | `<chainId>:<block number>` | scan |
| `evidence-source` | `chain`, `published-document`, `protocol-team` | scan |
| `mode` | `self-inventory`, `dataset` (metadata) | scan |
| `custody`, `rotation` | for an off-chain key: where it is held, and how often it changes | questionnaire |
| `note` | free text | anyone |
| `surface` | one of the nine slugs above | analysis (surface mapper) |
| `threat-class` | `classical`, `quantum`, `both` | analysis (margin table) |
| `security-margin-source` | the citation for the algorithm's `classicalSecurityLevel` | analysis (margin table) |
| `margin-trend` | `stable`, `eroding`, `broken` | analysis (margin table) |
| `migration-deadline` | `immediate` (broken, or below 112 bits), `2030` (NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030), `none` | analysis |
| `fallback` | `bound-exposure`, `hybrid`, `withdraw`, `accept-risk` | analysis |

A contract or key that the protocol owns but cannot change gets `fallback`
instead of `migration-deadline`: a deadline would suggest a migration path that
does not exist.

### Report

Markdown, one section per guide row, with each finding under the party that can
fix it:

- **the protocol**: upgradeable, and the authority is known;
- **the protocol's authority**: upgradeable, but the authority is a multisig or
  governance, whose leaves are listed;
- **nobody, bounded only**: an immutable caller of a precompile or of
  `ecrecover`. Funds behind it can only be moved out, not protected in place;
- **a third party**: linked to an infrastructure CBOM.

After `pqinv analyze`, each finding also shows its surface, its threat class,
its margin with the source, the rule that fired and its severity, and the
concentration section lists primitives that several surfaces rest on.

### Coverage

`coverage.json`, also summarised in the report, lists:

- contracts read as source, as bytecode only, or not reached (discovery's
  `maxAddresses` cut-off is reported here);
- detector disagreements;
- unclassified dependencies;
- the trace window;
- off-chain items left blank or `not-assessed`.

An empty finding list with large gaps in coverage is shown as incomplete, never
as clean.

### Dataset summary

`pqinv dataset` also writes a cross-protocol table, which feeds a results page
on appliedpqc.io. For each protocol it gives:

- the number of contracts and the share read from source;
- findings per surface;
- the immutable callers;
- for each upgrade authority, its threshold, its delay and its revealed signers;
- the infrastructure it depends on.

A second table ranks shared infrastructure by how many protocols depend on it,
which shows where one migration would cover the most protocols.

### Chain sweep

`pqinv sweep` covers a whole chain rather than one protocol: every contract the
chain's Blockscout explorer lists (`listcontracts`, verified or not), read at
one pinned block. It runs only the bytecode detectors, so it needs no source,
no discovery config and no seeds:

- **Precompile calls**: the address operand must be a constant followed on a
  symbolic stack, first within each basic block, then breadth-first from the
  entry point across every jump to a known target (internal-function return
  addresses included), keeping only constants that can be jump targets,
  precompile addresses or masks, within a budget of 20,000 blocks per code. A
  call that only a single block shows, in code the finished search never
  reached, is set apart as unreached: most often a factory's embedded child
  creation code;
- **Signature selectors**: `isValidSignature`, `permit`, `validateUserOp`;
- **Proxies**: EIP-1167 clones from the code; EIP-1967, beacon, EIP-1822,
  ZeppelinOS and Safe proxies from their slot at the block. A slot constant
  with an empty slot is not a proxy: UUPS implementations carry the constant
  too.

It writes a CBOM of every contract with a finding and the proxies in front of
them, `contracts.csv` (one row per contract), every distinct runtime code, and
coverage with a recall check: verified contracts whose ABI has `permit()`
should be found calling `ecrecover`. A contract whose own code dispatches
`permit`, ERC-1271 or ERC-4337 gets `role: user` (an execution account), and a
proxy takes the role of the code it runs. `--reuse DIR` rebuilds a sweep from an
earlier run's `contracts.csv` and `code.jsonl.gz` at the same block, with no
network, re-running the current detectors.

The sweep says nothing about who controls a contract: `upgradeable: false` means
only that its own code cannot change, not that no caller can switch to a
replacement. The per-protocol scan reads that from the permission graph.
Metis Andromeda is the first chain.

## Seeds for the dataset

`seeds/<protocol>.toml` per protocol, reviewed by pull request:

```toml
protocol = "aave-v3"
selection = "DefiLlama TVL rank 2, 2026-12-01"
sources = ["https://github.com/bgd-labs/aave-address-book", "https://aave.com/docs/..."]
checked = "2026-12-07"
l2beat_config = ""                     # set when L2BEAT already covers it

[chains.ethereum]
seeds = ["eth:0x…Pool", "eth:0x…PoolAddressesProvider", "eth:0x…ACLManager"]
```

- **Which protocols:** the top N by TVL from DefiLlama at a stated date, plus
  every rollup and bridge L2BEAT covers. Selection is mechanical, so inclusion
  is not an editorial choice.
- **Where seeds come from:** the protocol's own address book or documentation,
  never an explorer label alone. Every seed file names its source and the date
  it was checked, as in awesome-pqc.
- **Refresh:** monthly, and on any upgrade that L2BEAT's diff history or the
  protocol announces. Each refresh is a new CBOM version, and `pqinv diff`
  shows what changed.

## Publication policy (dataset)

Every finding in the dataset comes from public chain data, but collected
together it describes a protocol's weak points. A large quantum computer does
not exist yet, so the findings are not exploitable today. Even so:

- before a protocol's first CBOM is published, the protocol is sent its report
  through its security contact, and given 14 days to correct errors or add
  published information;
- corrections are merged with their source; disagreements the protocol raises
  but we do not accept are noted in the report;
- no finding is published that depends on non-public information.

## Interface

```
pqinv init                          # write pqinv.toml and offchain.yaml templates
pqinv scan -m pqinv.toml -o out/    # self-inventory: cbom.json, report.md, coverage.json
           [--base DATASET_CBOM] [--scan-infra]
pqinv src ./contracts               # source only, no RPC: for a protocol's own CI (SARIF output)
pqinv dataset seeds/ -o dataset/    # every protocol in seeds/, plus infra/, plus the summary
pqinv infra infra/chainlink.toml    # one infrastructure CBOM
pqinv diff old.json new.json        # what changed between two inventories
pqinv sweep metis --block N -o out/ # every contract on a chain, bytecode detectors only
pqinv analyze cbom.json -o out/     # offline: enriched cbom.json, report.json, report.md
              [--rules DIR] [--margins FILE] [--no-validate]
```

Self-inventory manifest:

```toml
# pqinv.toml
protocol = "example-lending"
mode = "self-inventory"

[chains.ethereum]
rpc = "env:ETH_RPC_URL"
block = 23950000
seeds = ["eth:0x…pool", "eth:0x…oracleAdapter", "eth:0x…governor"]

[source]
repos = ["./contracts"]

[discover]
max_depth = 2
max_addresses = 300
traces = { enabled = false, last_n = 500 }

[infra]
link = "https://appliedpqc.io/cbom/infra/"   # or scan = true

[offchain]
questionnaire = "offchain.yaml"
import = ["plysec-cbom.json"]
```

## Implementation

`pqinv` is Python 3.11+, packaged with uv.
L2BEAT discovery is TypeScript; `pqinv` runs its `l2b discover` command as a
pinned subprocess and reads `discovered.json`, so the two do not share a
runtime.

| Dependency | Use |
|---|---|
| L2BEAT discovery (`l2b`, pinned commit) | discovery, proxies, permissions |
| slither-analyzer, crytic-compile, solc-select | source detectors |
| evmole | selector extraction from bytecode |
| httpx | JSON-RPC (exposure, traces), Sourcify |
| jsonschema + the CycloneDX 1.6 schema | CBOM validation |
| PyYAML | analysis rules and the margin table |

```
pqinv/
  manifest.py   rpc.py (cached client)   discovery.py (l2b wrapper, discovered.json reader)
  fetch.py      detect/source/ (Slither plugin)   detect/bytecode.py
  exposure.py   deps.py   offchain.py   explorer.py (Blockscout contract lists)   sweep.py
  cbom.py   report.py   dataset.py   cli.py
  analyze/  surfaces.py   margins.py   rules.py   concentration.py
  rules/        analysis rules, one YAML file each
  margins.yaml  the margin table: bits per algorithm, each with its source
  schema/       the CycloneDX 1.6 schema, with the SPDX and JSF schemas it references
seeds/          one file per protocol (dataset)
infra/          one file per shared infrastructure
tests/
  fixtures/sol/ small contracts, one per detector case, positive and negative
  cassettes/    recorded RPC responses for the evaluation protocols
```

## Evaluation

The README publishes precision and recall per detector on hand-labelled
protocols, re-measured in CI from the recorded cassettes:

| Target | Exercises |
|---|---|
| Uniswap Permit2 and UniswapX reactors | `ecrecover`, EIP-712, ERC-1271, immutable callers |
| Aave v3 (Ethereum) | upgradeable proxies, `permit` on aTokens, ACL roles, governance, Chainlink dependency |
| One ZK rollup's L1 contracts | BN254 PLONK verifier, upgrade multisig and timelock (with an existing L2BEAT config) |
| GOAT Network contracts | dogfooding, on a protocol we know end to end, in self-inventory mode with the questionnaire |
| Tornado Cash (one pool, its Verifier and hasher) | Groth16 verifier on `0x06`–`0x08`, immutable contracts, a MiMC hasher contract. The scan's CBOM is compared with A1's hand-written one; the Pedersen leaves live in the circuit, so the scan should report them as not visible |

Labels are made by reading the contracts by hand before looking at the tool's
output, and are kept in `eval/labels/`.

## Milestones

| | Deliverable | Rough size |
|---|---|---|
| M0 | Repository, manifest, cached RPC client, CBOM model with schema validation | 2–3 days |
| A1 | `pqinv analyze` on a hand-written Tornado Cash CBOM: surface mapper, margin table, rules, concentration, owner router, Markdown and JSON report. Independent of M1–M4, so it can run alongside them | 1–2 weeks |
| M1 | Source detectors with fixtures; `pqinv src`; comment on #3093 | 3–4 days |
| M2 | L2BEAT discovery wrapper, fetch, bytecode detectors, disagreement report | 2–3 days |
| M3 | Key exposure on the permission graph | 2 days |
| M4 | Infrastructure CBOMs and BOM-Links, optional traces, questionnaire and CBOM import, report: **self-inventory complete** | 3–4 days |
| A2 | Static HTML dashboard, SARIF for analysis findings, GitHub Action with a severity threshold | 1 week |
| M5 | Evaluation on the five targets; README with results; awesome-pqc entry | 1 week |
| M6 | `pqinv dataset`: seeds for the top 20 by TVL, summary tables, disclosure to protocols, results page: **dataset v1** | 2 weeks, plus the 14-day disclosure window |

## Risks

- **Compilation of fetched source fails** (multi-file layouts, old solc,
  remappings). Fallback: bytecode detectors, recorded in coverage.
- **L2BEAT discovery changes its output format.** Pin the commit; a reader test
  on a checked-in `discovered.json` catches changes when the pin moves.
- **Discovery's log queries** start from block 0 and need an RPC without a
  block-range limit. Document it; cache the results.
- **Traces need an archive node** with debug or trace APIs. They are optional
  and off by default.
- **Bytecode heuristics miss computed targets** (an address loaded from storage
  or calldata). These are reported as `medium` confidence or missed; the source
  detectors and the disagreement report are the check.
- **Dataset errors become public claims about named protocols.** Mitigated by
  the evaluation numbers, the disclosure window and the per-claim evidence
  source.
- **Infrastructure CBOMs go stale.** Each carries the blocks it was taken at and
  is refreshed with the dataset.

## Open questions

1. Chains for the v1 evaluation: Ethereum mainnet only, or also one L2 (and
   GOAT)?
2. Source registries: the explorer (an Etherscan key, as L2BEAT discovery
   already needs) plus Sourcify, or Sourcify only?
3. Detectors: contribute to Slither #3093 and depend on it, or ship our own
   plugin and offer it upstream later?
4. Dataset size for v1: top 20 by TVL, or top 50?
5. Disclosure window: 14 days, or longer?
