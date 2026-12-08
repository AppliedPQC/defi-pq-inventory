from conftest import algorithm, bom, contract, key

from pqinv.analyze import DEFAULT_MARGINS, margins, surfaces
from pqinv.cbom import Bom


def test_every_entry_has_a_source():
    table = margins.load(DEFAULT_MARGINS)
    assert table and all(m.source for m in table)


def test_fills_missing_values_from_the_table():
    b = Bom(bom([algorithm("algorithm:ecdsa", "ECDSA secp256k1", "signature", "secp256k1")]))
    used, disagreements, unknown = margins.apply(b, margins.load(DEFAULT_MARGINS))
    c = b.get("algorithm:ecdsa")
    assert used == {"algorithm:ecdsa": "secp256k1"}
    assert disagreements == [] and unknown == []
    assert c.algorithm["classicalSecurityLevel"] == 128
    assert c.algorithm["nistQuantumSecurityLevel"] == 0
    assert c.prop("threat-class") == "quantum"
    assert "SEC 2" in c.prop("security-margin-source")


def test_keeps_the_cbom_value_and_reports_the_difference():
    a = algorithm("algorithm:g16", "Groth16", "other", "alt_bn128",
                  security_margin_source="EIP-2537 states 80")
    a["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] = 80
    b = Bom(bom([a]))
    _, disagreements, _ = margins.apply(b, margins.load(DEFAULT_MARGINS))
    c = b.get("algorithm:g16")
    assert c.algorithm["classicalSecurityLevel"] == 80
    assert c.prop("security-margin-source") == "EIP-2537 states 80"
    assert [(d.field, d.cbom, d.table) for d in disagreements] == [("classicalSecurityLevel", 80, 100)]


def test_unknown_algorithm_is_listed():
    b = Bom(bom([algorithm("algorithm:x", "Something new", "other")]))
    _, _, unknown = margins.apply(b, margins.load(DEFAULT_MARGINS))
    assert unknown == ["algorithm:x"]


def test_surface_from_kind_role_and_undetermined():
    b = Bom(bom([
        contract("0x01", "Verifier", finding="proof-verify"),
        contract("0x02", "Oracle consumer", finding="sig-verify", role="oracle"),
        contract("0x03", "Admin", finding="authority"),
        contract("0x04", "Bad", surface="nowhere"),
    ]))
    placed = {p.ref: p for p in surfaces.map_surfaces(b)}
    assert placed["evm:1:0x01"].surface == "proof-system" and placed["evm:1:0x01"].how == "kind"
    assert placed["evm:1:0x02"].surface == "oracle-attestation" and placed["evm:1:0x02"].how == "role"
    assert placed["evm:1:0x03"].how == "undetermined"
    assert placed["evm:1:0x03"].candidates == surfaces.SURFACES
    assert placed["evm:1:0x04"].how == "invalid"
    assert b.get("evm:1:0x01").prop("surface") == "proof-system"
    assert b.get("evm:1:0x03").prop("surface") is None


def _admin_over(*controlled):
    comps = [key("key:admin", "Admin", "algorithm:ecdsa", finding="authority", owner="protocol")]
    deps = []
    for i, kv in enumerate(controlled):
        comps.append(contract(f"0x2{i}", f"C{i}", **kv))
        deps.append({"ref": f"evm:1:0x2{i}", "dependsOn": ["key:admin"]})
    return Bom(bom([algorithm("algorithm:ecdsa", "ECDSA", "signature", "secp256k1"), *comps], deps))


def test_authority_takes_the_surface_it_controls():
    b = _admin_over({"finding": "proof-verify"}, {"surface": "proof-system"})
    placed = {p.ref: p for p in surfaces.map_surfaces(b)}
    assert (placed["key:admin"].surface, placed["key:admin"].how) == ("proof-system", "controls")
    assert b.get("key:admin").prop("surface") == "proof-system"


def test_authority_over_several_surfaces_is_undetermined():
    b = _admin_over({"role": "oracle"}, {"finding": "proof-verify"})
    p = next(p for p in surfaces.map_surfaces(b) if p.ref == "key:admin")
    assert p.how == "undetermined"
    assert p.candidates == ("proof-system", "oracle-attestation")
    assert b.get("key:admin").prop("surface") is None
