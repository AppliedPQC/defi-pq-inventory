"""Blockscout: the list of every contract a chain's explorer knows."""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .rpc import USER_AGENT

UNVERIFIED = "Contract source code not verified"


@dataclass(frozen=True)
class Listed:
    address: str
    verified: bool
    name: str
    compiler: str
    abi_functions: tuple[str, ...]  # function names from the verified ABI


def _get(url: str, retries: int = 6) -> dict:
    delay = 2.0
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"user-agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r)
        except Exception:
            if attempt == retries - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 60)
    raise AssertionError("unreachable")


def _functions(abi: str) -> tuple[str, ...]:
    if abi == UNVERIFIED:
        return ()
    try:
        return tuple(sorted({e["name"] for e in json.loads(abi) if e.get("type") == "function" and "name" in e}))
    except (ValueError, TypeError, KeyError):
        return ()


def list_contracts(base: str, page_size: int = 10000, pause: float = 2.0) -> list[Listed]:
    """Every contract from Blockscout's `listcontracts`, verified or not, lower-case and unique."""
    seen: dict[str, Listed] = {}
    page = 1
    while True:
        q = urllib.parse.urlencode({"module": "contract", "action": "listcontracts",
                                    "page": page, "offset": page_size})
        d = _get(f"{base.rstrip('/')}/api?{q}")
        rows = d.get("result") or []
        for r in rows:
            a = r["Address"].lower()
            verified = r.get("ABI") != UNVERIFIED
            seen[a] = Listed(a, verified, r.get("ContractName") or "", r.get("CompilerVersion") or "",
                             _functions(r.get("ABI", UNVERIFIED)))
        if len(rows) < page_size:
            break
        page += 1
        time.sleep(pause)
    return [seen[a] for a in sorted(seen)]
