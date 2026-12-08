"""The margin table, and writing its entries onto a CBOM's algorithms."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..cbom import Bom, Component

THREATS = ("classical", "quantum", "both")
TRENDS = ("stable", "eroding", "broken")


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@dataclass(frozen=True)
class Margin:
    id: str
    curves: tuple[str, ...]
    names: tuple[str, ...]
    classical: int | None
    quantum: int | None
    threat: str
    trend: str
    source: str

    def matches(self, c: Component) -> bool:
        curve = c.algorithm.get("curve")
        if curve and norm(curve) in {norm(x) for x in self.curves}:
            return True
        return any(norm(n) in norm(c.name) for n in self.names)


def load(path: Path) -> list[Margin]:
    table = []
    for e in yaml.safe_load(Path(path).read_text()):
        if e.get("threatClass") not in THREATS or e.get("marginTrend") not in TRENDS or not e.get("source"):
            raise ValueError(f"margin entry {e.get('id')!r}: needs threatClass, marginTrend and source")
        table.append(Margin(
            id=e["id"],
            curves=tuple(e["match"].get("curve", [])),
            names=tuple(e["match"].get("name", [])),
            classical=e.get("classicalSecurityLevel"),
            quantum=e.get("nistQuantumSecurityLevel"),
            threat=e["threatClass"],
            trend=e["marginTrend"],
            source=" ".join(e["source"].split()),
        ))
    return table


def lookup(table: list[Margin], c: Component) -> Margin | None:
    return next((m for m in table if m.matches(c)), None)


@dataclass(frozen=True)
class Disagreement:
    ref: str
    field: str
    cbom: object
    table: object
    entry: str


def apply(bom: Bom, table: list[Margin]) -> tuple[dict[str, str], list[Disagreement], list[str]]:
    """Fill each algorithm's margin from the table where the CBOM gives none.

    A CBOM that cites its own source keeps its values; where they differ from the
    table, the difference is reported rather than overwritten. Returns the entry
    used per algorithm, the disagreements, and the algorithms with no entry.
    """
    used: dict[str, str] = {}
    disagreements: list[Disagreement] = []
    unknown: list[str] = []
    for c in bom:
        if c.kind != "algorithm":
            continue
        m = lookup(table, c)
        if m is None:
            unknown.append(c.ref)
            continue
        used[c.ref] = m.id
        own_source = c.prop("security-margin-source") is not None
        for field, value in (("classicalSecurityLevel", m.classical), ("nistQuantumSecurityLevel", m.quantum)):
            if value is None:
                continue
            have = c.algorithm.get(field)
            if have is None:
                c.set_algorithm(field, value)
            elif have != value:
                disagreements.append(Disagreement(c.ref, field, have, value, m.id))
        for key, value in (("threat-class", m.threat), ("margin-trend", m.trend)):
            have = c.prop(key)
            if have is None:
                c.set_prop(key, value)
            elif have != value:
                disagreements.append(Disagreement(c.ref, key, have, value, m.id))
        if not own_source:
            c.set_prop("security-margin-source", m.source)
    return used, disagreements, unknown
