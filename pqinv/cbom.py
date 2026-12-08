"""CycloneDX 1.6 CBOMs: loading, schema validation, and the appliedpqc:defi: properties."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

NS = "appliedpqc:defi:"
SCHEMAS = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
SCHEMA_BASE = "http://cyclonedx.org/schema/"


@cache
def _validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    base = resources.files("pqinv") / "schema"
    found = {
        name: Resource.from_contents(json.loads((base / name).read_text()), default_specification=DRAFT7)
        for name in SCHEMAS
    }
    registry = Registry().with_resources(
        [*found.items(), *((SCHEMA_BASE + name, r) for name, r in found.items())]
    )
    return Draft7Validator(found[SCHEMAS[0]].contents, registry=registry)


@cache
def _part(definition: str):
    from jsonschema import Draft7Validator

    return Draft7Validator({"$ref": f"{SCHEMA_BASE}{SCHEMAS[0]}#/definitions/{definition}"},
                           registry=_validator()._registry)


def _lines(errors, prefix: tuple = ()) -> list[str]:
    errors = sorted(errors, key=lambda e: [str(p) for p in e.absolute_path])
    return [f"{'/'.join(map(str, (*prefix, *e.absolute_path))) or '<root>'}: {e.message}" for e in errors]


# The schema requires the top-level components and dependencies to be unique, and
# jsonschema checks that by comparing every pair: quadratic, and minutes for a
# chain-wide CBOM. Past this many items, each item is validated on its own and
# uniqueness is checked through canonical JSON, which gives the same answer.
SPLIT = 200


def validate(doc: dict[str, Any]) -> list[str]:
    """Schema errors against the official CycloneDX 1.6 schema, as readable lines."""
    big = {k: doc[k] for k in ("components", "dependencies")
           if isinstance(doc.get(k), list) and len(doc[k]) > SPLIT}
    if not big:
        return _lines(_validator().iter_errors(doc))
    shell = {**doc, **{k: [] for k in big}}
    out = _lines(_validator().iter_errors(shell))
    for key, definition in (("components", "component"), ("dependencies", "dependency")):
        items = big.get(key)
        if items is None:
            continue
        seen: set[str] = set()
        for i, item in enumerate(items):
            out += _lines(_part(definition).iter_errors(item), (key, i))
            canonical = json.dumps(item, sort_keys=True, separators=(",", ":"))
            if canonical in seen:
                out.append(f"{key}: has non-unique elements (item {i})")
            seen.add(canonical)
    return out


def load(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text())


def dump(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


class Component:
    """A component of the CBOM, read and written in place."""

    def __init__(self, raw: dict[str, Any]):
        self.raw = raw

    @property
    def ref(self) -> str:
        return self.raw["bom-ref"]

    @property
    def name(self) -> str:
        return self.raw.get("name", self.ref)

    @property
    def crypto(self) -> dict[str, Any]:
        return self.raw.get("cryptoProperties") or {}

    @property
    def kind(self) -> str:
        """algorithm, key, contract or component."""
        if self.raw.get("type") == "cryptographic-asset":
            asset = self.crypto.get("assetType")
            if asset == "algorithm":
                return "algorithm"
            if asset == "related-crypto-material":
                return "key"
            return "component"
        return "contract" if self.ref.startswith("evm:") else "component"

    @property
    def algorithm(self) -> dict[str, Any]:
        return self.crypto.get("algorithmProperties") or {}

    def set_algorithm(self, key: str, value: Any) -> None:
        self.raw.setdefault("cryptoProperties", {}).setdefault("algorithmProperties", {})[key] = value

    @property
    def algorithm_ref(self) -> str | None:
        return (self.crypto.get("relatedCryptoMaterialProperties") or {}).get("algorithmRef")

    def prop(self, key: str) -> str | None:
        for p in self.raw.get("properties", []):
            if p.get("name") == NS + key:
                return p.get("value")
        return None

    def props(self, key: str) -> list[str]:
        return [p.get("value") for p in self.raw.get("properties", []) if p.get("name") == NS + key]

    def set_prop(self, key: str, value: str) -> None:
        props = self.raw.setdefault("properties", [])
        for p in props:
            if p.get("name") == NS + key:
                p["value"] = value
                return
        props.append({"name": NS + key, "value": value})

    def add_prop(self, key: str, value: str) -> None:
        self.raw.setdefault("properties", []).append({"name": NS + key, "value": value})


def _walk(components: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for c in components:
        yield c
        yield from _walk(c.get("components", []))


class Bom:
    """The components and the dependency graph of one CBOM."""

    def __init__(self, doc: dict[str, Any]):
        self.doc = doc
        self.components: dict[str, Component] = {}
        self.unreferenced = 0
        for raw in _walk(doc.get("components", [])):
            if "bom-ref" in raw:
                self.components[raw["bom-ref"]] = Component(raw)
            else:
                self.unreferenced += 1
        self.edges: dict[str, list[str]] = {}
        for d in doc.get("dependencies", []):
            self.edges.setdefault(d["ref"], []).extend(d.get("dependsOn", []))
        for c in self.components.values():
            if c.kind == "key" and c.algorithm_ref:
                self.edges.setdefault(c.ref, []).append(c.algorithm_ref)

    @property
    def subject(self) -> Component | None:
        meta = self.doc.get("metadata", {}).get("component")
        return Component(meta) if meta and "bom-ref" in meta else None

    def meta_prop(self, key: str) -> str | None:
        for p in self.doc.get("metadata", {}).get("properties", []):
            if p.get("name") == NS + key:
                return p.get("value")
        return None

    def __iter__(self) -> Iterator[Component]:
        return iter(sorted(self.components.values(), key=lambda c: c.ref))

    def get(self, ref: str) -> Component | None:
        return self.components.get(ref)

    def depends_on(self, ref: str) -> list[Component]:
        out = [self.components[r] for r in dict.fromkeys(self.edges.get(ref, [])) if r in self.components]
        return sorted(out, key=lambda c: c.ref)

    def dependents(self, ref: str) -> list[Component]:
        out = [self.components[s] for s, targets in self.edges.items() if ref in targets and s in self.components]
        return sorted(out, key=lambda c: c.ref)

    def all_dependents(self, refs: set[str]) -> list[Component]:
        """Everything that depends on any of refs, directly or through other components."""
        seen: set[str] = set()
        todo = list(refs)
        while todo:
            r = todo.pop()
            for c in self.dependents(r):
                if c.ref not in seen and c.ref not in refs:
                    seen.add(c.ref)
                    todo.append(c.ref)
        return sorted((self.components[r] for r in seen), key=lambda c: c.ref)
