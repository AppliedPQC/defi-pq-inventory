import json

import pytest

from pqinv import cbom, sweep
from pqinv.explorer import Listed
from pqinv.rpc import RPC, Cache, RPCError

BLOCK = 100
TAG = hex(BLOCK)
ECRECOVER = "0x" + "80" "63d505accf" "14" "6020" "6000" "6080" "6000" "6001" "5a" "fa"
SLOT = 0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC
PROXY = "0x7f" + f"{SLOT:064x}" + "54" "f4"
TOKEN = "0x" + "11" * 20
PROXY_A = "0x" + "22" * 20
CLONE = "0x" + "33" * 20
EMPTY = "0x" + "44" * 20
UUPS = "0x" + "55" * 20


@pytest.fixture
def rpc(tmp_path):
    r = RPC(None, 1088, Cache(tmp_path / "c.sqlite"))
    answers = {
        ("eth_getCode", (TOKEN, TAG)): ECRECOVER,
        ("eth_getCode", (PROXY_A, TAG)): PROXY,
        ("eth_getCode", (CLONE, TAG)): "0x363d3d373d3d3d363d73" + TOKEN[2:] + "5af43d82803e903d91602b57fd5bf3",
        ("eth_getCode", (EMPTY, TAG)): "0x",
        ("eth_getCode", (UUPS, TAG)): PROXY,
        ("eth_getStorageAt", (PROXY_A, hex(SLOT), TAG)): "0x" + "00" * 12 + TOKEN[2:],
        ("eth_getStorageAt", (UUPS, hex(SLOT), TAG)): "0x" + "00" * 32,
    }
    r.cache.put_many({r.key(m, list(p)): v for (m, p), v in answers.items()})
    return r


def listed():
    return [Listed(TOKEN, True, "Token", "v0.8.20", ("permit", "transfer")),
            Listed(PROXY_A, True, "ERC1967Proxy", "v0.8.20", ()),
            Listed(CLONE, False, "", "", ()),
            Listed(EMPTY, False, "", "", ()),
            Listed(UUPS, False, "", "", ())]


def test_offline_cache_miss_is_an_error(tmp_path):
    r = RPC(None, 1088, Cache(tmp_path / "c.sqlite"))
    with pytest.raises(RPCError, match="offline"):
        r.call("eth_getCode", [TOKEN, TAG])


def test_sweep_findings_proxies_and_coverage(rpc):
    s = sweep.run("metis", listed(), rpc, BLOCK)
    assert s.rows[PROXY_A].implementation == TOKEN
    assert s.rows[CLONE].implementation == TOKEN
    assert s.rows[UUPS].proxy is None and s.rows[UUPS].slot_empty == "eip1967"
    assert sorted(s.rows[TOKEN].via) == [PROXY_A, CLONE]
    cov = sweep.coverage(s)
    assert cov["listed"] == 5 and cov["withCodeAtBlock"] == 4 and cov["noCodeAtBlock"] == 1
    assert cov["proxies"] == {"eip1167": 1, "eip1967": 1}
    assert cov["recallCheck"]["contracts"] == 1 and cov["recallCheck"]["ecrecoverFound"] == 1


def test_sweep_cbom(rpc):
    doc = sweep.cbom(sweep.run("metis", listed(), rpc, BLOCK))
    assert cbom.validate(doc) == []
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    assert set(by_ref) == {"algorithm:ecdsa-secp256k1", f"evm:1088:{TOKEN}", f"evm:1088:{PROXY_A}",
                           f"evm:1088:{CLONE}"}
    props = {p["name"].split(":")[-1]: p["value"] for p in by_ref[f"evm:1088:{TOKEN}"]["properties"]}
    assert props["finding"] == "sig-verify"
    assert props["upgradeable"] == "true"  # behind an EIP-1967 proxy
    proxy_props = {p["name"].split(":")[-1]: p["value"] for p in by_ref[f"evm:1088:{PROXY_A}"]["properties"]}
    assert proxy_props["upgradeable"] == "true" and proxy_props["detector"] == "bytecode-proxy"
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps[f"evm:1088:{PROXY_A}"] == [f"evm:1088:{TOKEN}"]
    assert deps[f"evm:1088:{TOKEN}"] == ["algorithm:ecdsa-secp256k1"]


def test_sweep_is_deterministic(rpc, tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    sweep.write(sweep.run("metis", listed(), rpc, BLOCK), a)
    sweep.write(sweep.run("metis", listed(), rpc, BLOCK), b)
    for name in ("cbom.json", "coverage.json", "contracts.csv", "code.jsonl.gz"):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name
    assert json.loads((a / "coverage.json").read_text())["uniqueCode"] == 3


def test_reuse_rebuilds_the_same_sweep_without_network(rpc, tmp_path):
    first = tmp_path / "first"
    sweep.write(sweep.run("metis", listed(), rpc, BLOCK), first)
    again = sweep.reuse("metis", listed(), first, BLOCK)
    second = tmp_path / "second"
    sweep.write(again, second)
    for name in ("cbom.json", "contracts.csv", "code.jsonl.gz"):
        assert (first / name).read_bytes() == (second / name).read_bytes(), name


def test_permit_contracts_are_user_signatures(rpc):
    doc = sweep.cbom(sweep.run("metis", listed(), rpc, BLOCK))
    for ref in (TOKEN, PROXY_A, CLONE):
        c = next(c for c in doc["components"] if c["bom-ref"] == f"evm:1088:{ref}")
        assert {"name": "appliedpqc:defi:role", "value": "user"} in c["properties"], ref
