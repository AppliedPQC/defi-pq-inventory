from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TORNADO = ROOT / "eval" / "labels" / "tornado-cash" / "cbom.json"
NS = "appliedpqc:defi:"


@pytest.fixture
def tornado() -> dict:
    return json.loads(TORNADO.read_text())


def props(**kv: str) -> list[dict[str, str]]:
    return [{"name": NS + k.replace("_", "-"), "value": v} for k, v in kv.items()]


def algorithm(ref: str, name: str, primitive: str, curve: str | None = None, **kv: str) -> dict:
    a: dict = {"primitive": primitive}
    if curve:
        a["curve"] = curve
    c = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": a},
    }
    if kv:
        c["properties"] = props(**kv)
    return c


def contract(address: str, name: str, **kv: str) -> dict:
    return {"type": "application", "bom-ref": f"evm:1:{address}", "name": name, "properties": props(**kv)}


def key(ref: str, name: str, algorithm_ref: str, **kv: str) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": algorithm_ref},
        },
        "properties": props(**kv),
    }


def bom(components: list[dict], dependencies: list[dict] | None = None) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "protocol:test", "name": "Test"}},
        "components": components,
        "dependencies": dependencies or [],
    }
