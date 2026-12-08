"""Concentration: several surfaces resting on one eroding primitive, reported as one risk."""

from __future__ import annotations

from dataclasses import dataclass

from ..cbom import Bom, Component
from .margins import norm
from .surfaces import SURFACES


@dataclass(frozen=True)
class Concentration:
    primitive: str
    algorithms: tuple[str, ...]
    trend: str
    surfaces: tuple[str, ...]
    contracts: tuple[str, ...]


def primitive_of(c: Component) -> str:
    """Algorithms on the same curve share one primitive; others stand alone."""
    return c.algorithm.get("curve") or c.ref


def find(bom: Bom) -> list[Concentration]:
    groups: dict[str, list[Component]] = {}
    for c in bom:
        if c.kind == "algorithm":
            groups.setdefault(norm(primitive_of(c)), []).append(c)
    out = []
    for algos in groups.values():
        trends = {a.prop("margin-trend") for a in algos}
        trend = "broken" if "broken" in trends else "eroding" if "eroding" in trends else None
        if trend is None:
            continue
        affected = bom.all_dependents({a.ref for a in algos})
        found = {s for c in [*algos, *affected] if (s := c.prop("surface"))}
        surfaces = sorted(found, key=lambda s: (SURFACES.index(s) if s in SURFACES else len(SURFACES), s))
        if len(surfaces) < 2:
            continue
        out.append(Concentration(
            primitive=primitive_of(algos[0]),
            algorithms=tuple(a.ref for a in algos),
            trend=trend,
            surfaces=tuple(surfaces),
            contracts=tuple(c.ref for c in affected if c.kind == "contract"),
        ))
    return sorted(out, key=lambda x: (-len(x.contracts), -len(x.surfaces), x.primitive))
