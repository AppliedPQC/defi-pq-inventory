"""The pqinv command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, cbom, report
from .analyze import run


def _analyze(args: argparse.Namespace) -> int:
    try:
        doc = cbom.load(args.cbom)
    except (OSError, json.JSONDecodeError) as e:
        print(f"pqinv: cannot read {args.cbom}: {e}", file=sys.stderr)
        return 2
    errors = [] if args.no_validate else cbom.validate(doc)
    if errors:
        print(f"pqinv: {args.cbom} is not a valid CycloneDX 1.6 BOM:", file=sys.stderr)
        for e in errors[:20]:
            print(f"  {e}", file=sys.stderr)
        if len(errors) > 20:
            print(f"  ... and {len(errors) - 20} more", file=sys.stderr)
        return 2
    try:
        a = run(doc, rules_dir=args.rules, margins_path=args.margins)
    except (OSError, ValueError, KeyError) as e:
        print(f"pqinv: {e}", file=sys.stderr)
        return 2
    out_errors = cbom.validate(a.doc)
    if out_errors and not args.no_validate:
        print("pqinv: the enriched CBOM failed schema validation (a bug in pqinv):", file=sys.stderr)
        for e in out_errors[:20]:
            print(f"  {e}", file=sys.stderr)
        return 1
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "cbom.json").write_text(cbom.dump(a.doc))
    (out / "report.json").write_text(report.dump_json(a))
    (out / "report.md").write_text(report.to_markdown(a))
    print(f"pqinv: {len(a.findings)} findings, {len(a.concentrations)} concentrations; wrote "
          f"{out / 'cbom.json'}, {out / 'report.json'}, {out / 'report.md'}")
    return 0


def _sweep(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from . import explorer, sweep
    from .rpc import RPC, Cache, RPCError

    info = sweep.CHAINS[args.chain]
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    if args.listed:
        listed = [explorer.Listed(**{**d, "abi_functions": tuple(d["abi_functions"])})
                  for d in map(json.loads, Path(args.listed).read_text().splitlines())]
    else:
        listed = explorer.list_contracts(args.explorer or info["explorer"])
        with open(out / "contracts.listed.jsonl", "w") as f:
            for r in listed:
                f.write(json.dumps(asdict(r)) + "\n")
    if args.reuse:
        s = sweep.reuse(args.chain, listed, args.reuse, args.block)
    else:
        rpc = RPC(None if args.offline else (args.rpc or info["rpc"]), info["chain_id"],
                  Cache(args.cache or out / "rpc-cache.sqlite"), workers=args.workers)
        try:
            s = sweep.run(args.chain, listed, rpc, args.block)
        except RPCError as e:
            print(f"pqinv: {e}", file=sys.stderr)
            return 2
    cov = sweep.write(s, out)
    errors = cbom.validate(cbom.load(out / "cbom.json"))
    if errors:
        print("pqinv: the sweep CBOM failed schema validation (a bug in pqinv):", file=sys.stderr)
        for e in errors[:20]:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(json.dumps({k: cov[k] for k in ("listed", "withCodeAtBlock", "uniqueCode", "findingKinds",
                                          "contractsByPrecompile", "rpcRequests")}))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pqinv", description="Post-quantum inventory for DeFi protocols.")
    p.add_argument("--version", action="version", version=f"pqinv {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyse a CycloneDX 1.6 CBOM offline")
    a.add_argument("cbom", type=Path, help="the CBOM to analyse")
    a.add_argument("-o", "--output", type=Path, required=True, help="directory for cbom.json and the reports")
    a.add_argument("--rules", type=Path, help="a directory of rule YAML files (default: the built-in rules)")
    a.add_argument("--margins", type=Path, help="a margin table YAML file (default: the built-in table)")
    a.add_argument("--no-validate", action="store_true", help="skip schema validation of input and output")
    a.set_defaults(func=_analyze)

    w = sub.add_parser("sweep", help="every contract on a chain, at one block, through the bytecode detectors")
    w.add_argument("chain", choices=["metis"], help="the chain")
    w.add_argument("--block", type=int, required=True, help="the pinned block")
    w.add_argument("-o", "--output", type=Path, required=True, help="directory for the CBOM and coverage")
    w.add_argument("--listed", type=Path, help="a contract list from an earlier run, instead of the explorer")
    w.add_argument("--rpc", help="JSON-RPC URL (default: the chain's public endpoint)")
    w.add_argument("--explorer", help="Blockscout URL (default: the chain's explorer)")
    w.add_argument("--cache", type=Path, help="the RPC cache file (default: OUTPUT/rpc-cache.sqlite)")
    w.add_argument("--offline", action="store_true", help="answer from the cache only")
    w.add_argument("--reuse", type=Path, help="rebuild from an earlier run's output at the same block, "
                                              "with no network, re-running the current detectors")
    w.add_argument("--workers", type=int, default=4, help="parallel RPC requests")
    w.set_defaults(func=_sweep)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
