"""`pqinv analyze`: map a CBOM's findings to surfaces, margins, owners and rules, offline."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from .. import __version__
from ..cbom import Bom, Component
from . import concentration, margins, rules, surfaces
from .margins import norm

DEFAULT_RULES = resources.files("pqinv") / "rules"
DEFAULT_MARGINS = resources.files("pqinv") / "margins.yaml"

SYMMETRIC = {"hash", "xof", "mac", "block-cipher", "stream-cipher", "ae", "kdf", "drbg"}
DEADLINES = ("immediate", "2030", "none")  # earliest first

# Who can act on a finding, in report order.
GROUPS = {
    "protocol": "The protocol",
    "bounded": "Nobody: bound the exposure",
    "base-layer": "The base layer",
    "third-party": "A third party",
    "user": "Users",
    "undetermined": "Owner not determined",
}


def family(c: Component) -> str | None:
    text = f"{c.name} {c.algorithm.get('parameterSetIdentifier', '')}"
    tokens = set(re.findall(r"[a-z0-9]+", text.lower()))
    flat = norm(text)
    if "ecdsa" in tokens:
        return "ECDSA"
    if tokens & {"eddsa", "ed25519", "ed448"}:
        return "EdDSA"
    if "schnorr" in tokens or "bip340" in flat or "musig" in flat:
        return "Schnorr"
    if "rsa" in tokens:
        return "RSA"
    if "dsa" in tokens:
        return "DSA"
    if "bls" in tokens and c.algorithm.get("primitive") == "signature":
        return "BLS"
    return None


def deadline(algo: Component) -> str | None:
    """`immediate` when broken or below 112 bits; `2030` when Shor breaks it (NIST IR 8547)."""
    a = algo.algorithm
    bits = a.get("classicalSecurityLevel")
    q = a.get("nistQuantumSecurityLevel")
    if algo.prop("margin-trend") == "broken" or (isinstance(bits, int) and bits < 112):
        return "immediate"
    if q == 0:
        return "2030"
    if a.get("primitive") in SYMMETRIC or (isinstance(q, int) and q >= 1):
        return "none"
    return None


def earliest(values: list[str | None]) -> str | None:
    known = [v for v in values if v in DEADLINES]
    return min(known, key=DEADLINES.index) if known else None


def _bool(v: str | None) -> bool | None:
    return None if v is None else v.lower() == "true"


def upgradeable(bom: Bom, c: Component, seen: frozenset[str] = frozenset()) -> bool | None:
    """A contract's or key's own flag; for an algorithm, whether anything using it can change."""
    own = _bool(c.prop("upgradeable"))
    if own is not None or c.kind != "algorithm":
        return own
    seen = seen | {c.ref}
    flags = [f for d in bom.dependents(c.ref) if d.ref not in seen
             if (f := upgradeable(bom, d, seen)) is not None]
    if any(flags):
        return True
    return False if flags else None


def algorithms_of(bom: Bom, c: Component) -> list[Component]:
    if c.kind == "algorithm":
        return [c]
    return [d for d in bom.depends_on(c.ref) if d.kind == "algorithm"]


def context(bom: Bom, subject: Component, algo: Component | None) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "kind": subject.kind,
        "finding": subject.prop("finding"),
        "surface": subject.prop("surface"),
        "owner": subject.prop("owner"),
        "upgradeable": upgradeable(bom, subject),
        "exposure": subject.prop("exposure"),
        "role": subject.prop("role"),
    }
    if algo is not None:
        a = algo.algorithm
        ctx.update({
            "curve": a.get("curve"),
            "primitive": a.get("primitive"),
            "algorithmFamily": family(algo),
            "classicalSecurityLevel": a.get("classicalSecurityLevel"),
            "nistQuantumSecurityLevel": a.get("nistQuantumSecurityLevel"),
            "threatClass": algo.prop("threat-class"),
            "marginTrend": algo.prop("margin-trend"),
        })
    return ctx


def group_of(owner: str | None, upgradeable: bool | None) -> str:
    if owner == "protocol":
        return "bounded" if upgradeable is False else "protocol"
    return owner if owner in GROUPS else "undetermined"


@dataclass(frozen=True)
class Finding:
    rule: rules.Rule
    subject: str
    subject_name: str
    algorithm: str | None
    surface: str | None
    threat_class: str
    severity: str
    group: str
    deadline: str | None
    margin: int | None
    margin_source: str | None


@dataclass
class Analysis:
    doc: dict[str, Any]
    subject: dict[str, str] | None
    block: str | None
    input_errors: list[str]
    findings: list[Finding]
    concentrations: list[concentration.Concentration]
    placements: list[surfaces.Placement]
    margins_used: dict[str, str]
    disagreements: list[margins.Disagreement]
    no_margin: list[str]
    unreferenced: int
    rules: list[rules.Rule]
    names: dict[str, str]
    margin_rows: list[dict[str, Any]]


def _record_tool(doc: dict[str, Any]) -> None:
    meta = doc.setdefault("metadata", {})
    tools = meta.get("tools")
    if isinstance(tools, list):
        if not any(t.get("name") == "pqinv" for t in tools):
            tools.append({"name": "pqinv", "version": __version__})
        return
    found = meta.setdefault("tools", {}).setdefault("components", [])
    if not any(t.get("name") == "pqinv" for t in found):
        found.append({"type": "application", "name": "pqinv", "version": __version__})


def run(doc: dict[str, Any], rules_dir: Path | None = None, margins_path: Path | None = None,
        input_errors: list[str] | None = None) -> Analysis:
    """Analyse a copy of doc; the enriched CBOM is returned in Analysis.doc."""
    doc = copy.deepcopy(doc)
    bom = Bom(doc)
    ruleset = rules.load(Path(rules_dir) if rules_dir else DEFAULT_RULES)
    table = margins.load(Path(margins_path) if margins_path else DEFAULT_MARGINS)

    used, disagreements, no_margin = margins.apply(bom, table)
    placements = surfaces.map_surfaces(bom)

    findings: list[Finding] = []
    for c in bom:
        algos = algorithms_of(bom, c)
        group = group_of(c.prop("owner"), upgradeable(bom, c))
        mine: list[Finding] = []
        for algo in algos or [None]:
            ctx = context(bom, c, algo)
            for rule in ruleset:
                if not rules.matches(rule, ctx):
                    continue
                threat = rule.threat_class
                if threat == "both":
                    threat = ctx.get("threatClass") or "both"
                mine.append(Finding(
                    rule=rule,
                    subject=c.ref,
                    subject_name=c.name,
                    algorithm=algo.ref if algo is not None else None,
                    surface=c.prop("surface"),
                    threat_class=threat,
                    severity="info" if group == "user" else rule.severity,
                    group=group,
                    deadline=None if group == "bounded" or algo is None else deadline(algo),
                    margin=algo.algorithm.get("classicalSecurityLevel") if algo is not None else None,
                    margin_source=algo.prop("security-margin-source") if algo is not None else None,
                ))
        findings.extend(mine)
        if c.kind == "component":
            continue
        if group == "bounded":
            # No migration path: a deadline would suggest there is one.
            if mine and c.prop("fallback") is None:
                c.set_prop("fallback", "bound-exposure")
        else:
            d = earliest([deadline(a) for a in algos])
            if d is not None and c.prop("migration-deadline") is None:
                c.set_prop("migration-deadline", d)

    _record_tool(doc)
    order = {s: i for i, s in enumerate(rules.SEVERITIES)}
    findings.sort(key=lambda f: (order[f.severity], f.subject, f.rule.id, f.algorithm or ""))
    subject = bom.subject
    return Analysis(
        doc=doc,
        subject={"ref": subject.ref, "name": subject.name} if subject else None,
        block=bom.meta_prop("block"),
        input_errors=input_errors or [],
        findings=findings,
        concentrations=concentration.find(bom),
        placements=placements,
        margins_used=used,
        disagreements=disagreements,
        no_margin=no_margin,
        unreferenced=bom.unreferenced,
        rules=ruleset,
        names={c.ref: c.name for c in bom},
        margin_rows=[
            {
                "ref": c.ref,
                "classicalSecurityLevel": c.algorithm.get("classicalSecurityLevel"),
                "nistQuantumSecurityLevel": c.algorithm.get("nistQuantumSecurityLevel"),
                "threatClass": c.prop("threat-class"),
                "marginTrend": c.prop("margin-trend"),
                "entry": used.get(c.ref),
                "source": c.prop("security-margin-source"),
            }
            for c in bom if c.kind == "algorithm"
        ],
    )


__all__ = ["Analysis", "Finding", "GROUPS", "run"]
