import pytest

from pqinv.analyze import DEFAULT_RULES, rules


def test_builtin_rules_load():
    ids = [r.id for r in rules.load(DEFAULT_RULES)]
    assert ids == sorted(ids)
    assert {"bn254-classical-margin", "quantum-vulnerable-signature", "unupgradeable-exposure",
            "shor-broken-primitive", "revealed-authority-key"} <= set(ids)


@pytest.mark.parametrize("key,value,spec,expected", [
    ("classicalSecurityLevel", 100, {"lte": 100}, True),
    ("classicalSecurityLevel", 101, {"lte": 100}, False),
    ("classicalSecurityLevel", None, {"lte": 100}, False),
    ("classicalSecurityLevel", "100", {"lte": 100}, False),
    ("curve", "alt_bn128", ["BN254", "ALT-BN128"], True),
    ("curve", "BLS12-381", ["BN254"], False),
    ("owner", "Protocol", ["protocol"], True),
    ("upgradeable", False, False, True),
    ("upgradeable", None, False, False),
    ("upgradeable", None, {"not": [True]}, True),
    ("threatClass", "both", ["classical"], True),
    ("threatClass", "quantum", ["classical"], False),
    ("threatClass", "both", {"any": ["classical", "quantum"]}, True),
    ("nistQuantumSecurityLevel", 0, 0, True),
    ("nistQuantumSecurityLevel", None, 0, False),
])
def test_condition_operators(key, value, spec, expected):
    assert rules.test(key, value, spec) is expected


def test_target_restricts_kind():
    r = rules.load(DEFAULT_RULES)
    shor = next(x for x in r if x.id == "shor-broken-primitive")
    assert rules.matches(shor, {"kind": "algorithm", "nistQuantumSecurityLevel": 0})
    assert not rules.matches(shor, {"kind": "contract", "nistQuantumSecurityLevel": 0})


def _write(tmp_path, text, name="r.yaml"):
    (tmp_path / name).write_text(text)
    return tmp_path


BASE = "id: x\nseverity: low\ntitle: t\nthreatClass: quantum\naction: a\n"


def test_unknown_condition_key_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="condition key 'curv'"):
        rules.load(_write(tmp_path, BASE + "condition: {curv: BN254}\n"))


def test_unknown_operator_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="operators"):
        rules.load(_write(tmp_path, BASE + "condition: {classicalSecurityLevel: {le: 100}}\n"))


def test_bad_severity_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="severity"):
        rules.load(_write(tmp_path, BASE.replace("low", "urgent") + "condition: {}\n"))


def test_duplicate_ids_are_rejected(tmp_path):
    _write(tmp_path, BASE + "condition: {}\n", "a.yaml")
    _write(tmp_path, BASE + "condition: {}\n", "b.yaml")
    with pytest.raises(ValueError, match="duplicate"):
        rules.load(tmp_path)
