"""A JSON-RPC client that caches every answer on disk.

Every read names its block, and the cache is keyed by (chain, method, params),
so a second run with the same inputs makes no network calls and gets the same
answers.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

USER_AGENT = "pqinv (+https://github.com/AppliedPQC/defi-pq-inventory)"


class RPCError(Exception):
    pass


class Cache:
    def __init__(self, path: Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS rpc (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._lock = threading.Lock()

    def get_many(self, keys: Sequence[str]) -> dict[str, Any]:
        out = {}
        with self._lock:
            for i in range(0, len(keys), 500):
                chunk = list(keys[i:i + 500])
                q = "SELECT key, value FROM rpc WHERE key IN (%s)" % ",".join("?" * len(chunk))
                out.update({k: json.loads(v) for k, v in self._db.execute(q, chunk)})
        return out

    def put_many(self, items: dict[str, Any]) -> None:
        with self._lock:
            self._db.executemany("INSERT OR REPLACE INTO rpc VALUES (?, ?)",
                                 [(k, json.dumps(v)) for k, v in items.items()])
            self._db.commit()


class RPC:
    def __init__(self, url: str | None, chain_id: int, cache: Cache, *, batch: int = 50,
                 workers: int = 4, retries: int = 6):
        self.url = url
        self.chain_id = chain_id
        self.cache = cache
        self.batch_size = batch
        self.workers = workers
        self.retries = retries
        self.requests = 0

    def key(self, method: str, params: list[Any]) -> str:
        return json.dumps([self.chain_id, method, params], separators=(",", ":"))

    def call(self, method: str, params: list[Any]) -> Any:
        return self.call_many([(method, params)])[0]

    def call_many(self, calls: Sequence[tuple[str, list[Any]]]) -> list[Any]:
        keys = [self.key(m, p) for m, p in calls]
        have = self.cache.get_many(keys)
        missing = [(k, c) for k, c in zip(keys, calls) if k not in have]
        if missing and self.url is None:
            raise RPCError(f"offline, and {len(missing)} answers are not in the cache")
        chunks = [missing[i:i + self.batch_size] for i in range(0, len(missing), self.batch_size)]
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for got in pool.map(self._fetch, chunks):
                self.cache.put_many(got)
                have.update(got)
        return [have[k] for k in keys]

    def _fetch(self, chunk: list[tuple[str, tuple[str, list[Any]]]]) -> dict[str, Any]:
        body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p}
                           for i, (_, (m, p)) in enumerate(chunk)]).encode()
        delay = 1.0
        for attempt in range(self.retries):
            try:
                req = urllib.request.Request(self.url, data=body, headers={
                    "content-type": "application/json", "user-agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=60) as r:
                    answers = json.load(r)
                self.requests += 1
                if not isinstance(answers, list):
                    raise RPCError(f"not a batch answer: {str(answers)[:200]}")
                by_id = {a.get("id"): a for a in answers}
                out = {}
                for i, (key, _) in enumerate(chunk):
                    a = by_id.get(i)
                    if a is None or "error" in a:
                        raise RPCError(f"{key}: {a and a.get('error')}")
                    out[key] = a["result"]
                return out
            except (urllib.error.URLError, TimeoutError, RPCError, json.JSONDecodeError, ConnectionError) as e:
                if attempt == self.retries - 1:
                    raise RPCError(f"{self.url}: {e}") from e
                time.sleep(delay)
                delay = min(delay * 2, 30)
        raise AssertionError("unreachable")
