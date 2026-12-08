"""`pqinv sweep`: every contract on a chain, read at one pinned block, through the bytecode detectors.

The contract list comes from the chain's explorer; the code, proxy slots and
beacon answers come from JSON-RPC at the pinned block, cached on disk.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .detect.bytecode import PROXY_SLOTS, SELECTORS, CodeFindings, analyse
from .explorer import Listed
from .rpc import RPC

CHAINS = {
    "metis": dict(chain_id=1088, name="Metis Andromeda", rpc="https://metis-rpc.publicnode.com",
                  explorer="https://andromeda-explorer.metis.io"),
}

SLOT_OF = {v: k for k, v in PROXY_SLOTS.items()}
UPGRADEABLE_PROXIES = {"eip1967", "eip1967-beacon", "eip1822", "zeppelinos"}
IMPLEMENTATION_SELECTOR = "0x5c60da1b"  # implementation(), asked of a beacon

# What a precompile call is evidence of: (finding kind, algorithm bom-ref).
KIND_OF = {
    "ecrecover": ("sig-verify", "algorithm:ecdsa-secp256k1"),
    "bn254-add": ("curve-other", "algorithm:bn254-precompiles"),
    "bn254-mul": ("curve-other", "algorithm:bn254-precompiles"),
    "bn254-pairing": ("proof-verify", "algorithm:bn254-precompiles"),
    "kzg-point-evaluation": ("proof-verify", "algorithm:kzg-bls12-381"),
    "bls12-381-pairing": ("proof-verify", "algorithm:bls12-381-precompiles"),
    "p256verify": ("curve-other", "algorithm:ecdsa-p256"),
}
for _p in ("g1-add", "g1-msm", "g2-add", "g2-msm", "map-fp-to-g1", "map-fp2-to-g2"):
    KIND_OF[f"bls12-381-{_p}"] = ("curve-other", "algorithm:bls12-381-precompiles")
PRIORITY = ("proof-verify", "curve-other", "sig-verify")

ALGORITHMS = {
    "algorithm:ecdsa-secp256k1": ("ECDSA secp256k1 (ecrecover, precompile 0x01)", "signature", "secp256k1"),
    "algorithm:bn254-precompiles": ("BN254 precompiles: ECADD 0x06, ECMUL 0x07, ECPAIRING 0x08", "other", "BN254"),
    "algorithm:bls12-381-precompiles": ("BLS12-381 precompiles 0x0b-0x11 (EIP-2537)", "other", "BLS12-381"),
    "algorithm:kzg-bls12-381": ("KZG point evaluation 0x0a (EIP-4844)", "other", "BLS12-381"),
    "algorithm:ecdsa-p256": ("ECDSA P-256 (P256VERIFY 0x100)", "signature", "P-256"),
}


def _address(word: str | None) -> str | None:
    if not word or len(word) < 42:
        return None
    a = "0x" + word[-40:].lower()
    return None if int(a, 16) == 0 else a


@dataclass
class Row:
    listed: Listed
    code_sha256: str | None = None
    size: int = 0
    findings: CodeFindings | None = None
    implementation: str | None = None
    proxy: str | None = None
    via: list[str] = field(default_factory=list)  # proxies that point here
    slot_empty: str | None = None  # a proxy slot constant in the code, but nothing in the slot


@dataclass
class Sweep:
    chain: str
    chain_id: int
    block: int
    rows: dict[str, Row]
    codes: dict[str, str]  # sha256 -> code
    rpc_requests: int


def run(chain: str, listed: list[Listed], rpc: RPC, block: int, processes: int | None = None) -> Sweep:
    tag = hex(block)
    rows = {r.address: Row(r) for r in listed}
    addrs = sorted(rows)
    code_of = dict(zip(addrs, rpc.call_many([("eth_getCode", [a, tag]) for a in addrs])))

    codes: dict[str, str] = {}
    hash_of: dict[str, str] = {}
    for a in addrs:
        code = (code_of[a] or "0x").lower()
        if code in ("0x", ""):
            continue
        h = hashlib.sha256(bytes.fromhex(code[2:])).hexdigest()
        codes.setdefault(h, code)
        hash_of[a] = h
    order = sorted(codes)
    with ProcessPoolExecutor(max_workers=processes) as pool:
        analysed = dict(zip(order, pool.map(analyse, [codes[h] for h in order], chunksize=8)))
    for a, h in hash_of.items():
        row = rows[a]
        row.code_sha256, row.findings = h, analysed[h]
        row.size = analysed[h].size
        row.proxy = analysed[h].proxy

    # Proxies: read the implementation each one points to, at the same block.
    slot_reads = [(a, r.proxy) for a, r in rows.items() if r.proxy in SLOT_OF or r.proxy == "safe"]
    answers = rpc.call_many([("eth_getStorageAt", [a, hex(SLOT_OF[p]) if p != "safe" else "0x0", tag])
                             for a, p in slot_reads])
    # A slot constant alone is not a proxy: UUPS implementations carry it too.
    # A contract counts as a proxy only if the slot holds an address at the block.
    beacons = []
    for (a, p), word in zip(slot_reads, answers):
        target = _address(word)
        if target is None:
            rows[a].proxy, rows[a].slot_empty = None, p
        elif p == "eip1967-beacon":
            beacons.append((a, target))
        else:
            rows[a].implementation = target
    impls = rpc.call_many([("eth_call", [{"to": b, "data": IMPLEMENTATION_SELECTOR}, tag]) for _, b in beacons])
    for (a, _), word in zip(beacons, impls):
        rows[a].implementation = _address(word)
    for a, r in rows.items():
        if r.proxy == "eip1167":
            r.implementation = r.findings.implementation
        if r.implementation and r.implementation in rows:
            rows[r.implementation].via.append(a)
    return Sweep(chain, CHAINS[chain]["chain_id"], block, rows, codes, rpc.requests)


def reuse(chain: str, listed: list[Listed], previous: Path, block: int, processes: int | None = None) -> Sweep:
    """Rebuild a sweep from an earlier run at the same block, with no network.

    The code comes from its code.jsonl.gz and is analysed again with the current
    detectors; which contracts are proxies, and their implementations, come from
    its contracts.csv, since those were read from the chain at the same block.
    """
    previous = Path(previous)
    codes: dict[str, str] = {}
    with gzip.open(previous / "code.jsonl.gz", "rt") as g:
        for line in g:
            d = json.loads(line)
            codes[d["sha256"]] = d["code"]
    old = {r["address"]: r for r in csv.DictReader(open(previous / "contracts.csv"))}
    order = sorted(codes)
    with ProcessPoolExecutor(max_workers=processes) as pool:
        analysed = dict(zip(order, pool.map(analyse, [codes[h] for h in order], chunksize=8)))
    rows = {r.address: Row(r) for r in listed}
    for a, row in rows.items():
        o = old.get(a)
        if o is None or not o["code_sha256"]:
            continue
        h = o["code_sha256"]
        row.code_sha256, row.findings, row.size = h, analysed[h], analysed[h].size
        row.proxy = o["proxy"] or None
        row.implementation = o["implementation"] or None
        if row.proxy is None and analysed[h].proxy in SLOT_OF:
            row.slot_empty = analysed[h].proxy
    for a, r in rows.items():
        if r.implementation and r.implementation in rows:
            rows[r.implementation].via.append(a)
    return Sweep(chain, CHAINS[chain]["chain_id"], block, rows, codes, 0)


def _kinds(f: CodeFindings | None) -> tuple[str | None, set[str]]:
    if f is None:
        return None, set()
    kinds, algos = set(), set()
    for c in f.calls:
        if c.precompile in KIND_OF:
            k, alg = KIND_OF[c.precompile]
            kinds.add(k)
            algos.add(alg)
    if any(v == "dispatch" for v in f.selectors.values()):
        kinds.add("sig-verify")
    kind = next((k for k in PRIORITY if k in kinds), None)
    return kind, algos


def _props(**kv: Any) -> list[dict[str, str]]:
    return [{"name": "appliedpqc:defi:" + k.replace("_", "-"), "value": str(v)}
            for k, v in kv.items() if v is not None]


def cbom(s: Sweep) -> dict[str, Any]:
    """A CycloneDX 1.6 CBOM of every contract with a finding, and of the proxies in front of them."""
    ref = lambda a: f"evm:{s.chain_id}:{a}"  # noqa: E731
    block = f"{s.chain_id}:{s.block}"
    components, deps, used = [], [], set()
    with_finding = {}
    for a, r in sorted(s.rows.items()):
        kind, algos = _kinds(r.findings)
        if kind:
            with_finding[a] = (kind, algos)
    for a, r in sorted(s.rows.items()):
        own = with_finding.get(a)
        behind = with_finding.get(r.implementation) if r.implementation else None
        if not own and not behind:
            continue
        f = r.findings
        if own:
            kind, algos = own
            detector = "bytecode-precompile" if any(c.precompile in KIND_OF for c in f.calls) else "bytecode-selector"
            confidence = "high" if detector == "bytecode-precompile" else "medium"
        else:
            kind, algos = behind[0], set()
            detector, confidence = "bytecode-proxy", "high"
        if r.proxy in UPGRADEABLE_PROXIES or any(s.rows[p].proxy in UPGRADEABLE_PROXIES for p in r.via):
            upgradeable = "true"
        elif r.proxy is None and not f.delegatecall and not f.selfdestruct:
            upgradeable = "false"
        else:
            upgradeable = None
        occurrences = [{"location": f"{ref(a)}#runtime", "offset": c.pc,
                        "additionalContext": f"{c.opcode} to precompile {hex(c.address)} ({c.precompile})"}
                       for c in f.calls if c.precompile in KIND_OF]
        occurrences += [{"location": f"{ref(a)}#runtime", "symbol": SELECTORS[sel],
                         "additionalContext": f"selector 0x{sel:08x}, {how}"}
                        for sel, how in sorted(f.selectors.items())]
        # permit, ERC-1271 and ERC-4337 check a user's own signature: an execution-account
        # surface. A proxy takes the role of the code it runs.
        code_row = r if own else s.rows[r.implementation]
        role = "user" if kind == "sig-verify" and any(
            v == "dispatch" for v in code_row.findings.selectors.values()) else None
        name = r.listed.name or ("unverified contract" if not r.listed.verified else a)
        c: dict[str, Any] = {
            "type": "application",
            "bom-ref": ref(a),
            "name": name,
            "properties": _props(finding=kind, owner="protocol", upgradeable=upgradeable, role=role,
                                 confidence=confidence,
                                 detector=detector, block=block, evidence_source="chain",
                                 note=(f"{r.proxy} proxy" if r.proxy else None)),
        }
        if occurrences:
            c["evidence"] = {"occurrences": occurrences}
        components.append(c)
        targets = sorted(algos)
        if behind and r.implementation:
            targets.append(ref(r.implementation))
        if targets:
            deps.append({"ref": ref(a), "dependsOn": targets})
        used.update(algos)
    algo_components = []
    for bref in sorted(used):
        name, primitive, curve = ALGORITHMS[bref]
        algo_components.append({
            "type": "cryptographic-asset",
            "bom-ref": bref,
            "name": name,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": primitive, "curve": curve,
                                                         "cryptoFunctions": ["verify"]}},
            "properties": _props(surface="evm-precompiles", owner="base-layer", detector="bytecode-precompile"),
        })
    # A proxy's implementation must exist as a component for its edge to resolve.
    present = {c["bom-ref"] for c in components}
    for d in deps:
        d["dependsOn"] = [t for t in d["dependsOn"] if t.startswith("algorithm:") or t in present]
    deps = [d for d in deps if d["dependsOn"]]
    info = CHAINS[s.chain]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "platform", "bom-ref": f"chain:{s.chain_id}",
                          "name": f"{info['name']} (chain {s.chain_id}), every contract its explorer lists"},
            "tools": {"components": [{"type": "application", "name": "pqinv", "version": __version__}]},
            "properties": _props(block=block, mode="dataset"),
        },
        "components": algo_components + components,
        "dependencies": deps,
    }


def coverage(s: Sweep) -> dict[str, Any]:
    rows = list(s.rows.values())
    live = [r for r in rows if r.code_sha256]
    proxies = Counter(r.proxy for r in live if r.proxy)
    resolved = Counter(r.proxy for r in live if r.proxy and r.implementation)
    kinds = Counter(k for r in live if (k := _kinds(r.findings)[0]))
    pre = Counter(p for r in live for p in r.findings.precompiles)
    sel = Counter(SELECTORS[k] for r in live for k, v in r.findings.selectors.items() if v == "dispatch")
    permit_abi = [r for r in live if "permit" in r.listed.abi_functions and r.proxy is None]
    permit_missed = [r.listed.address for r in permit_abi if "ecrecover" not in r.findings.precompiles]
    return {
        "chain": s.chain, "chainId": s.chain_id, "block": s.block, "pqinv": __version__,
        "listed": len(rows),
        "verified": sum(r.listed.verified for r in rows),
        "withCodeAtBlock": len(live),
        "noCodeAtBlock": len(rows) - len(live),
        "uniqueCode": len(s.codes),
        "searchUnfinished": len({r.code_sha256 for r in live if r.findings.explored is False}),
        "callsOnlyInUnreachedCode": len([r for r in live if r.findings.unreached and not r.findings.calls]),
        "proxies": dict(sorted(proxies.items())),
        "proxiesResolved": dict(sorted(resolved.items())),
        "slotConstantButEmptySlot": dict(sorted(Counter(r.slot_empty for r in live if r.slot_empty).items())),
        "findingKinds": dict(sorted(kinds.items())),
        "contractsByPrecompile": dict(sorted(pre.items())),
        "contractsBySelector": dict(sorted(sel.items())),
        "recallCheck": {
            "what": "verified, non-proxy contracts whose ABI has permit(); each should call ecrecover",
            "contracts": len(permit_abi),
            "ecrecoverFound": len(permit_abi) - len(permit_missed),
            "missed": permit_missed[:200],
        },
        "rpcRequests": s.rpc_requests,
    }


def contracts_csv(s: Sweep) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["address", "verified", "name", "compiler", "code_sha256", "size", "proxy", "implementation",
                "finding", "precompiles", "selectors", "unreached"])
    for a, r in sorted(s.rows.items()):
        f = r.findings
        w.writerow([a, int(r.listed.verified), r.listed.name, r.listed.compiler, r.code_sha256 or "", r.size,
                    r.proxy or "", r.implementation or "", _kinds(f)[0] or "",
                    " ".join(f.precompiles) if f else "",
                    " ".join(f"0x{k:08x}:{v}" for k, v in sorted(f.selectors.items())) if f else "",
                    " ".join(sorted({c.precompile for c in f.unreached})) if f else ""])
    return out.getvalue()


RARE = ("bn254-pairing", "bn254-add", "bn254-mul", "kzg-point-evaluation", "p256verify") + tuple(
    f"bls12-381-{x}" for x in ("pairing", "g1-add", "g1-msm", "g2-add", "g2-msm", "map-fp-to-g1", "map-fp2-to-g2"))


def summary(s: Sweep, cov: dict[str, Any]) -> str:
    info = CHAINS[s.chain]
    live = {a: r for a, r in s.rows.items() if r.code_sha256}
    lines = [f"# {info['name']}: every contract, block {s.block:,}", "",
             f"pqinv {__version__}, `pqinv sweep {s.chain} --block {s.block}`. Bytecode detectors only: "
             "a precompile call counts when its address is a constant the detector can follow on a symbolic "
             "stack, within a block or from the entry point across jumps to known targets. The counts are a "
             "lower bound.", "",
             "## Coverage", "",
             "| | Contracts |", "|---|---|",
             f"| Listed by the explorer | {cov['listed']:,} |",
             f"| Verified source | {cov['verified']:,} |",
             f"| Code at the block | {cov['withCodeAtBlock']:,} |",
             f"| No code at the block (self-destructed, failed, or created later) | {cov['noCodeAtBlock']:,} |",
             f"| Distinct runtime code | {cov['uniqueCode']:,} |", "",
             f"The cross-block search stopped at its budget in {cov['searchUnfinished']:,} distinct codes; "
             "calls in their unexplored paths are missed unless a single block shows them. "
             f"{cov['callsOnlyInUnreachedCode']:,} contracts have precompile calls only in code nothing jumps "
             "to, mostly factories carrying a child's creation code; they are not counted as findings.", ""]
    lines += ["Proxies, confirmed by a non-empty implementation slot: "
              + ", ".join(f"{k} {v:,}" for k, v in cov["proxies"].items()) + "."]
    if cov["slotConstantButEmptySlot"]:
        lines += ["A slot constant with an empty slot, not counted as a proxy (mostly UUPS implementations): "
                  + ", ".join(f"{k} {v:,}" for k, v in cov["slotConstantButEmptySlot"].items()) + "."]
    lines += ["", "`upgradeable: false` in the CBOM means only that a contract's own code cannot change. "
              "Whether a contract that calls it can switch to a replacement, as a light client can point "
              "to a new verifier, is not visible to a sweep; the per-protocol scan reads that from the "
              "permission graph. Read the `unupgradeable-*` findings with that in mind."]
    rc = cov["recallCheck"]
    lines += ["", f"Recall check: of {rc['contracts']:,} verified, non-proxy contracts whose ABI has `permit()`, "
              f"{rc['ecrecoverFound']:,} were found calling `ecrecover`.", "",
              "## Contracts by precompile", "",
              "Counted per contract address; a proxy counts only for its own code.", "",
              "| Precompile | Contracts |", "|---|---|"]
    lines += [f"| `{k}` | {v:,} |" for k, v in sorted(cov["contractsByPrecompile"].items(), key=lambda x: -x[1])]
    lines += ["", "`modexp` is a hint, not a finding: it serves RSA, and P-256 or other curves verified in "
              "Solidity.", "", "## Contracts by signature selector", "",
              "| Interface | Contracts that implement it |", "|---|---|"]
    lines += [f"| `{k}` | {v:,} |" for k, v in sorted(cov["contractsBySelector"].items(), key=lambda x: -x[1])]
    lines += ["", "## Pairing curves, BLS, KZG and P-256", "",
              "Every contract that calls one of these precompiles.", "",
              "| Contract | Name | Precompiles | Proxied by |", "|---|---|---|---|"]
    rare = [(a, r) for a, r in sorted(live.items()) if any(p in RARE for p in r.findings.precompiles)]
    for a, r in rare:
        name = r.listed.name or "(unverified)"
        lines.append(f"| `{a}` | {name} | {', '.join(p for p in r.findings.precompiles if p in RARE)} | "
                     f"{len(r.via)} |")
    if not rare:
        lines.append("| none | | | |")
    behind = sorted(((len(r.via), a, r) for a, r in live.items() if r.via and _kinds(r.findings)[0]),
                    key=lambda x: (-x[0], x[1]))
    lines += ["", "## Code behind the most proxies", "",
              "Implementations with a finding, by the number of proxies and clones that run them. "
              "Each proxy is a separate contract, often a user's wallet.", "",
              "| Implementation | Name | Finding | Precompiles | Selectors | Proxies |", "|---|---|---|---|---|---|"]
    for n, a, r in behind[:15]:
        sels = ", ".join(SELECTORS[k].split("(")[0].strip() for k, v in sorted(r.findings.selectors.items()) if v == "dispatch")
        lines.append(f"| `{a}` | {r.listed.name or '(unverified)'} | {_kinds(r.findings)[0]} | "
                     f"{', '.join(r.findings.precompiles)} | {sels} | {n:,} |")
    names = Counter(r.listed.name for r in live.values()
                    if r.listed.name and "ecrecover" in r.findings.precompiles)
    lines += ["", "## Most common verified contracts that call `ecrecover`", "",
              "| Name | Contracts |", "|---|---|"]
    lines += [f"| {n} | {c:,} |" for n, c in names.most_common(25)]
    return "\n".join(lines) + "\n"


def write(s: Sweep, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    doc = cbom(s)
    (out / "cbom.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    cov = coverage(s)
    (out / "coverage.json").write_text(json.dumps(cov, indent=2) + "\n")
    (out / "contracts.csv").write_text(contracts_csv(s))
    (out / "summary.md").write_text(summary(s, cov))
    with gzip.GzipFile(out / "code.jsonl.gz", "wb", mtime=0) as g:
        for h in sorted(s.codes):
            g.write((json.dumps({"sha256": h, "code": s.codes[h]}) + "\n").encode())
    return cov
