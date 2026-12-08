"""Analysis rules: YAML files of a condition, a severity and an action."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .margins import THREATS, norm

SEVERITIES = ("critical", "high", "medium", "low", "info")
KINDS = ("algorithm", "key", "contract", "component")

# The context keys a condition may test. Unknown keys are an error, so a typo in
# a rule cannot make it silently never fire.
CONDITION_KEYS = {
    "kind", "finding", "surface", "owner", "upgradeable", "exposure", "role",
    "curve", "primitive", "algorithmFamily", "classicalSecurityLevel",
    "nistQuantumSecurityLevel", "threatClass", "marginTrend",
}
OPERATORS = {"lt", "lte", "gt", "gte", "any", "not"}
RULE_KEYS = {"id", "severity", "title", "threatClass", "target", "condition", "action", "reference"}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    threat_class: str
    target: tuple[str, ...]
    condition: dict[str, Any]
    action: str
    references: tuple[str, ...]
    path: str


def _check(rule: dict[str, Any], path: Path) -> None:
    where = f"{path.name}"
    extra = set(rule) - RULE_KEYS
    if extra:
        raise ValueError(f"{where}: unknown keys {sorted(extra)}")
    for key in ("id", "severity", "title", "threatClass", "condition", "action"):
        if key not in rule:
            raise ValueError(f"{where}: missing {key!r}")
    if rule["severity"] not in SEVERITIES:
        raise ValueError(f"{where}: severity must be one of {SEVERITIES}")
    if rule["threatClass"] not in THREATS:
        raise ValueError(f"{where}: threatClass must be one of {THREATS}")
    for k in rule.get("target", []):
        if k not in KINDS:
            raise ValueError(f"{where}: target {k!r} is not one of {KINDS}")
    for key, test in rule["condition"].items():
        if key not in CONDITION_KEYS:
            raise ValueError(f"{where}: condition key {key!r} is not one of {sorted(CONDITION_KEYS)}")
        if isinstance(test, dict) and set(test) - OPERATORS:
            raise ValueError(f"{where}: {key}: operators must be from {sorted(OPERATORS)}")


def load(directory: Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(directory).glob("*.yaml")):
        raw = yaml.safe_load(path.read_text())
        _check(raw, path)
        refs = raw.get("reference", [])
        rules.append(Rule(
            id=raw["id"],
            severity=raw["severity"],
            title=raw["title"],
            threat_class=raw["threatClass"],
            target=tuple(raw.get("target", [])),
            condition=raw["condition"],
            action=" ".join(raw["action"].split()),
            references=tuple([refs] if isinstance(refs, str) else refs),
            path=path.name,
        ))
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate rule ids in {directory}")
    return rules


def _same(a: Any, b: Any, key: str) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return _bool(a) == _bool(b)
    if key == "curve" and isinstance(a, str) and isinstance(b, str):
        return norm(a) == norm(b)
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b


def _bool(v: Any) -> bool | None:
    if isinstance(v, bool) or v is None:
        return v
    return str(v).lower() == "true"


def _member(value: Any, options: list[Any], key: str) -> bool:
    if key == "threatClass" and value == "both":
        # A primitive exposed both ways is exposed each way.
        return any(o in ("both", "classical", "quantum") for o in options)
    return any(_same(value, o, key) for o in options)


def test(key: str, value: Any, spec: Any) -> bool:
    if isinstance(spec, dict):
        for op, arg in spec.items():
            if op == "any":
                if value is None or not _member(value, arg, key):
                    return False
            elif op == "not":
                if value is not None and _member(value, arg, key):
                    return False
            else:
                if value is None or not isinstance(value, (int, float)):
                    return False
                if not {"lt": value < arg, "lte": value <= arg, "gt": value > arg, "gte": value >= arg}[op]:
                    return False
        return True
    if value is None:
        return False
    if isinstance(spec, list):
        return _member(value, spec, key)
    return _same(value, spec, key)


def matches(rule: Rule, ctx: dict[str, Any]) -> bool:
    if rule.target and ctx.get("kind") not in rule.target:
        return False
    return all(test(k, ctx.get(k), spec) for k, spec in rule.condition.items())
