from pqinv import cbom
from pqinv.cbom import Bom


def test_tornado_label_is_valid(tornado):
    assert cbom.validate(tornado) == []


def test_schema_errors_are_reported(tornado):
    del tornado["bomFormat"]
    tornado["components"][0]["cryptoProperties"]["assetType"] = "pairing"
    errors = cbom.validate(tornado)
    assert any("bomFormat" in e for e in errors)
    assert any(e.startswith("components/0/cryptoProperties/assetType") for e in errors)


def test_kinds_and_edges(tornado):
    b = Bom(tornado)
    kinds = {c.ref: c.kind for c in b}
    assert kinds["algorithm:groth16-bn254"] == "algorithm"
    assert kinds["evm:1:0xce172ce1f20ec0b3728c9965470eaf994a03557a"] == "contract"
    assert [c.ref for c in b.depends_on("evm:1:0xce172ce1f20ec0b3728c9965470eaf994a03557a")] == [
        "algorithm:groth16-bn254"
    ]
    assert [c.ref for c in b.dependents("algorithm:bn254-precompiles")] == ["algorithm:groth16-bn254"]


def test_all_dependents_is_transitive(tornado):
    b = Bom(tornado)
    refs = [c.ref for c in b.all_dependents({"algorithm:bn254-precompiles"})]
    assert refs == [
        "algorithm:groth16-bn254",
        "evm:1:0xa160cdab225685da1d56aa342ad8841c3b53f291",
        "evm:1:0xce172ce1f20ec0b3728c9965470eaf994a03557a",
    ]


def test_set_prop_replaces_and_add_prop_appends():
    from pqinv.cbom import Component

    c = Component({"bom-ref": "x"})
    c.set_prop("surface", "proof-system")
    c.set_prop("surface", "evm-precompiles")
    c.add_prop("note", "a")
    c.add_prop("note", "b")
    assert c.prop("surface") == "evm-precompiles"
    assert c.props("note") == ["a", "b"]


def test_large_cbom_is_validated_item_by_item(tornado, monkeypatch):
    monkeypatch.setattr(cbom, "SPLIT", 2)
    assert cbom.validate(tornado) == []
    tornado["components"][1]["cryptoProperties"]["assetType"] = "pairing"
    tornado["components"].append(dict(tornado["components"][0]))
    errors = cbom.validate(tornado)
    assert any(e.startswith("components/1/cryptoProperties/assetType") for e in errors)
    assert any("non-unique" in e for e in errors)
