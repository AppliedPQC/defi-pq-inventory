"""The analysis report, as JSON and as Markdown. Both are deterministic: no clock, sorted output."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .analyze import GROUPS, Analysis, Finding
from .analyze.rules import SEVERITIES
from .analyze.surfaces import SURFACES

HOW = ("given", "role", "kind", "controls", "undetermined", "invalid")

# The guide's nine rows, in its order.
SURFACE_TITLES = {
    "settlement-outputs": "1. L1 settlement outputs",
    "bridge-covenant": "2. Bridge attestation / covenant keys",
    "proof-system": "3. Proof system",
    "data-commitments": "4. Data commitments",
    "consensus-sequencer": "5. Consensus / sequencer keys",
    "execution-accounts": "6. Execution accounts",
    "evm-precompiles": "7. EVM cryptographic precompiles",
    "oracle-attestation": "8. Oracle / attestation signatures",
    "light-clients": "9. Cross-chain light clients",
}


def _finding(f: Finding) -> dict[str, Any]:
    return {
        "rule": f.rule.id,
        "title": f.rule.title,
        "severity": f.severity,
        "ruleSeverity": f.rule.severity,
        "threatClass": f.threat_class,
        "subject": f.subject,
        "subjectName": f.subject_name,
        "algorithm": f.algorithm,
        "surface": f.surface,
        "owner": f.group,
        "migrationDeadline": f.deadline,
        "classicalSecurityLevel": f.margin,
        "securityMarginSource": f.margin_source,
        "action": f.rule.action,
        "references": list(f.rule.references),
    }


def to_json(a: Analysis) -> dict[str, Any]:
    severities = Counter(f.severity for f in a.findings)
    groups = Counter(f.group for f in a.findings)
    return {
        "pqinv": __version__,
        "subject": a.subject,
        "block": a.block,
        "inputSchemaErrors": a.input_errors,
        "summary": {
            "findings": len(a.findings),
            "bySeverity": {s: severities[s] for s in SEVERITIES if severities[s]},
            "byOwner": {g: groups[g] for g in GROUPS if groups[g]},
            "concentrations": len(a.concentrations),
        },
        "concentrations": [
            {
                "primitive": c.primitive,
                "trend": c.trend,
                "algorithms": list(c.algorithms),
                "surfaces": list(c.surfaces),
                "contracts": list(c.contracts),
            }
            for c in a.concentrations
        ],
        "findings": [_finding(f) for f in a.findings],
        "surfaces": [
            {"ref": p.ref, "surface": p.surface, "how": p.how, "candidates": list(p.candidates)}
            for p in a.placements
        ],
        "margins": {
            "algorithms": a.margin_rows,
            "disagreements": [
                {"ref": d.ref, "field": d.field, "cbom": d.cbom, "table": d.table, "entry": d.entry}
                for d in a.disagreements
            ],
            "noEntry": a.no_margin,
        },
        "rules": [r.id for r in a.rules],
        "componentsWithoutBomRef": a.unreferenced,
    }


def dump_json(a: Analysis) -> str:
    return json.dumps(to_json(a), indent=2, ensure_ascii=False) + "\n"


def _name(a: Analysis, ref: str) -> str:
    name = a.names.get(ref)
    return f"{name} (`{ref}`)" if name and name != ref else f"`{ref}`"


def _finding_md(a: Analysis, f: Finding) -> list[str]:
    head = f"- **{f.severity}** `{f.rule.id}`: {f.rule.title}."
    if f.severity != f.rule.severity:
        head += f" (Rule severity {f.rule.severity}; capped because users act on it.)"
    lines = [head, f"  - On {_name(a, f.subject)}"
             + (f", through {_name(a, f.algorithm)}" if f.algorithm and f.algorithm != f.subject else "")
             + "."]
    lines.append(f"  - Threat: {f.threat_class}.")
    if f.margin is not None:
        lines.append(f"  - Classical margin: {f.margin} bits (source under Margins).")
    if f.group == "bounded":
        lines.append("  - No migration path. Fallback: bound the exposure.")
    elif f.deadline:
        lines.append(f"  - Migration deadline: {f.deadline}.")
    lines.append(f"  - Action: {f.rule.action}")
    return lines


MANY = 5  # more findings than this for one rule, surface and owner are listed in short
SHOWN = 10


def _many_md(a: Analysis, fs: list[Finding]) -> list[str]:
    f = fs[0]
    sev = Counter(x.severity for x in fs)
    lines = [f"- `{f.rule.id}`: {f.rule.title}. **{len(fs):,} findings** ("
             + ", ".join(f"{sev[s]:,} {s}" for s in SEVERITIES if sev[s]) + ").",
             f"  - Action: {f.rule.action}"]
    for x in fs[:SHOWN]:
        lines.append(f"  - {_name(a, x.subject)}"
                     + (f", through `{x.algorithm}`" if x.algorithm and x.algorithm != x.subject else ""))
    if len(fs) > SHOWN:
        lines.append(f"  - and {len(fs) - SHOWN:,} more, listed in report.json.")
    return lines


def to_markdown(a: Analysis) -> str:
    title = a.subject["name"] if a.subject else "CBOM"
    out = [f"# Post-quantum analysis: {title}", ""]
    facts = [f"pqinv {__version__}", f"{len(a.rules)} rules"]
    if a.block:
        facts.insert(0, f"block {a.block}")
    out += [", ".join(facts) + ". Analysed offline from the CBOM.", ""]
    if a.input_errors:
        out += [f"**The input CBOM failed schema validation ({len(a.input_errors)} errors).** "
                "Results may be incomplete.", ""]

    sev = Counter(f.severity for f in a.findings)
    out += ["## Summary", ""]
    if a.findings:
        out.append(f"{len(a.findings)} findings: "
                   + ", ".join(f"{sev[s]} {s}" for s in SEVERITIES if sev[s]) + ".")
    else:
        out.append("No rule fired.")
    out.append("")
    groups = Counter(f.group for f in a.findings)
    if groups:
        out += ["| Who can act | Findings |", "|---|---|"]
        out += [f"| {GROUPS[g]} | {groups[g]} |" for g in GROUPS if groups[g]]
        out.append("")

    out += ["## Concentration", ""]
    if a.concentrations:
        out += ["Several surfaces rest on one eroding primitive. Read these as one risk each, "
                "not as separate warnings.", ""]
        for c in a.concentrations:
            out.append(f"- **{c.primitive}** ({c.trend}): "
                       + ", ".join(SURFACE_TITLES.get(s, s) for s in c.surfaces) + ".")
            out.append("  - Algorithms: " + ", ".join(f"`{r}`" for r in c.algorithms) + ".")
            if c.contracts:
                shown = ", ".join(_name(a, r) for r in c.contracts[:SHOWN])
                more = f", and {len(c.contracts) - SHOWN:,} more in report.json" if len(c.contracts) > SHOWN else ""
                out.append(f"  - {len(c.contracts):,} contracts depend on it: {shown}{more}.")
        out.append("")
    else:
        out += ["None found.", ""]

    out += ["## Findings by surface", ""]
    by_surface: dict[str | None, list[Finding]] = {}
    for f in a.findings:
        by_surface.setdefault(f.surface if f.surface in SURFACES else None, []).append(f)
    for s in [*SURFACES, None]:
        fs = by_surface.get(s)
        if not fs:
            continue
        out += [f"### {SURFACE_TITLES[s] if s else 'Surface not determined'}", ""]
        for g in GROUPS:
            gs = [f for f in fs if f.group == g]
            if not gs:
                continue
            out += [f"**{GROUPS[g]}**", ""]
            by_rule: dict[str, list[Finding]] = {}
            for f in gs:
                by_rule.setdefault(f.rule.id, []).append(f)
            for rule_findings in by_rule.values():
                if len(rule_findings) <= MANY:
                    for f in rule_findings:
                        out += _finding_md(a, f)
                else:
                    out += _many_md(a, rule_findings)
            out.append("")
    if not a.findings:
        out += ["None.", ""]

    undetermined = [p for p in a.placements if p.how in ("undetermined", "invalid")]
    out += ["## Surface placement", ""]
    derived = Counter(p.how for p in a.placements)
    if derived:
        out.append(", ".join(f"{derived[h]} {h}" for h in HOW if derived[h]) + ".")
    else:
        out.append("No component to place.")
    out.append("")
    if len(undetermined) > MANY * 4:
        groups: dict[tuple[str, ...], list] = {}
        for p in undetermined:
            groups.setdefault(p.candidates if p.how != "invalid" else ("invalid",), []).append(p)
        for cands, ps in sorted(groups.items(), key=lambda x: -len(x[1])):
            what = ("not one of the nine surfaces" if cands == ("invalid",) else
                    "an authority over nothing with a surface" if cands == SURFACES else
                    "one of " + ", ".join(f"`{c}`" for c in cands) if cands else "no candidate surface")
            out.append(f"- {len(ps):,} components, {what}: "
                       + ", ".join(f"`{p.ref}`" for p in ps[:SHOWN])
                       + (f", and {len(ps) - SHOWN:,} more in report.json." if len(ps) > SHOWN else "."))
        undetermined = []
    for p in undetermined:
        if p.how == "invalid":
            out.append(f"- {_name(a, p.ref)}: `{p.candidates[0]}` is not one of the nine surfaces.")
        elif p.candidates == SURFACES:
            out.append(f"- {_name(a, p.ref)}: an authority over nothing with a surface. "
                       "Set `appliedpqc:defi:surface` to place it.")
        elif p.candidates:
            out.append(f"- {_name(a, p.ref)}: one of " + ", ".join(f"`{c}`" for c in p.candidates)
                       + ". Set `appliedpqc:defi:role` or `surface` to decide.")
        else:
            out.append(f"- {_name(a, p.ref)}: no surface. Set `appliedpqc:defi:surface` to place it.")
    if undetermined:
        out.append("")

    out += ["## Margins", ""]
    if a.margin_rows:
        out += ["| Algorithm | Classical bits | NIST quantum level | Threat | Trend | Table entry |",
                "|---|---|---|---|---|---|"]
        for m in a.margin_rows:
            cells = [f"`{m['ref']}`", *(("-" if m[k] is None else str(m[k])) for k in
                     ("classicalSecurityLevel", "nistQuantumSecurityLevel", "threatClass", "marginTrend")),
                     f"`{m['entry']}`" if m["entry"] else "none"]
            out.append("| " + " | ".join(cells) + " |")
        out.append("")
        out += ["Sources:", ""]
        out += [f"- `{m['ref']}`: {m['source'] or 'none given'}" for m in a.margin_rows]
        out.append("")
    for d in a.disagreements:
        out.append(f"- `{d.ref}` gives {d.field} = {d.cbom}; the table entry `{d.entry}` gives {d.table}. "
                   "The CBOM's value was kept.")
    if a.no_margin:
        out.append("- No table entry: " + ", ".join(f"`{r}`" for r in a.no_margin) + ".")
    if a.disagreements or a.no_margin:
        out.append("")
    if a.unreferenced:
        out += [f"{a.unreferenced} components have no `bom-ref` and were not analysed.", ""]
    return "\n".join(out).rstrip("\n") + "\n"
