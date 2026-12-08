# defi-pq-inventory

`pqinv` builds the post-quantum inventory of an EVM DeFi protocol as a
CycloneDX 1.6 CBOM, and analyses it: which surface each finding sits on, its
security margin and where that number comes from, who can fix it, and what to
do when nobody can.

The tool has two stages:

- **`pqinv scan`** reads the chain and the contracts' source and writes the
  CBOM. Not built yet; [DESIGN.md](DESIGN.md) describes it.
- **`pqinv analyze`** reads any CycloneDX 1.6 CBOM offline and writes an
  enriched CBOM and a report. Works now.

## Run it

Needs [uv](https://docs.astral.sh/uv/) and Python 3.11 or later.

```
uv run pqinv analyze eval/labels/tornado-cash/cbom.json -o out/
```

This writes three files to `out/`:

- `cbom.json`: the input with the analysis properties added, validated again
  against the CycloneDX 1.6 schema;
- `report.json`: findings, concentrations, surface placements and margins;
- `report.md`: the same, grouped by surface and by who can act.

The input is checked against the CycloneDX 1.6 schema first. An invalid CBOM
exits with status 2. `--rules DIR` and `--margins FILE` replace the built-in
rules and margin table.

## What the analysis does

1. **Margins.** Fills each algorithm's `classicalSecurityLevel`,
   `nistQuantumSecurityLevel`, threat class and trend from
   [`pqinv/margins.yaml`](pqinv/margins.yaml), where every entry cites its
   source. A value the CBOM already gives is kept. If it differs from the
   table, the report says so.
2. **Surfaces.** Places each finding on one of nine surfaces, from L1
   settlement outputs to cross-chain light clients (see
   [DESIGN.md](DESIGN.md#surfaces)).
3. **Rules.** Runs the YAML rules in [`pqinv/rules/`](pqinv/rules/). Each rule
   has a condition on the CBOM's fields, a severity and an action.
4. **Owners.** Groups each finding by who can act on it: the protocol, the
   base layer, a third party or users. An immutable contract gets
   `fallback: bound-exposure` instead of a migration deadline.
5. **Concentration.** Several surfaces resting on one eroding primitive are
   reported as one risk.

The CBOM properties are in the `appliedpqc:defi:` namespace, documented in
[DESIGN.md](DESIGN.md#the-appliedpqcdefi-namespace).

## Example: Tornado Cash

[`eval/labels/tornado-cash/`](eval/labels/tornado-cash/) is a hand-written CBOM
of the 100 ETH pool at Ethereum block 26,583,771. Its README lists every fact
and how each was checked. The analysis finds:

- BN254 below an acceptable classical margin (about 100 bits) in the Groth16
  verifier and in the base layer's precompiles 0x06–0x08;
- a verifier nobody can change, so the fallback is to bound the exposure;
- Shor-vulnerable primitives: Groth16 over BN254, and the Pedersen commitments
  on Baby Jubjub;
- one concentration: BN254 underlies both the proof system and the precompiles,
  and both the verifier and the pool depend on it.

## Tests

```
uv run --group dev pytest
```

## License

Apache License 2.0; see [LICENSE](LICENSE). The CycloneDX schemas in
[`pqinv/schema/`](pqinv/schema/) are the CycloneDX project's, under the same
license.
