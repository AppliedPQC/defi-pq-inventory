from conftest import algorithm, bom, contract, key

from pqinv import cbom, report
from pqinv.analyze import run
from pqinv.cbom import Bom

POOL = "evm:1:0xa160cdab225685da1d56aa342ad8841c3b53f291"
VERIFIER = "evm:1:0xce172ce1f20ec0b3728c9965470eaf994a03557a"
HASHER = "evm:1:0x83584f83f26af4edda9cbe8c730bc87c364b28fe"


def fired(a):
    return {(f.rule.id, f.subject) for f in a.findings}


def test_tornado_findings(tornado):
    a = run(tornado)
    assert fired(a) == {
        ("bn254-classical-margin", "algorithm:groth16-bn254"),
        ("bn254-classical-margin", "algorithm:bn254-precompiles"),
        ("shor-broken-primitive", "algorithm:groth16-bn254"),
        ("shor-broken-primitive", "algorithm:bn254-precompiles"),
        ("shor-broken-primitive", "algorithm:pedersen-babyjubjub"),
        ("unupgradeable-exposure", VERIFIER),
    }
    assert not any(f.rule.id == "quantum-vulnerable-signature" for f in a.findings)


def test_tornado_owner_routing(tornado):
    a = run(tornado)
    groups = {(f.rule.id, f.subject): f.group for f in a.findings}
    assert groups[("unupgradeable-exposure", VERIFIER)] == "bounded"
    assert groups[("bn254-classical-margin", "algorithm:groth16-bn254")] == "bounded"
    assert groups[("bn254-classical-margin", "algorithm:bn254-precompiles")] == "base-layer"
    assert groups[("shor-broken-primitive", "algorithm:pedersen-babyjubjub")] == "bounded"
    assert all(f.deadline is None for f in a.findings if f.group == "bounded")


def test_tornado_concentration(tornado):
    [c] = run(tornado).concentrations
    assert c.primitive == "BN254"
    assert c.trend == "eroding"
    assert c.surfaces == ("proof-system", "evm-precompiles")
    assert set(c.contracts) == {POOL, VERIFIER}


def test_tornado_enriched_cbom(tornado):
    a = run(tornado)
    assert cbom.validate(a.doc) == []
    b = Bom(a.doc)
    assert b.get(VERIFIER).prop("fallback") == "bound-exposure"
    assert b.get(VERIFIER).prop("migration-deadline") is None
    assert b.get("algorithm:bn254-precompiles").prop("migration-deadline") == "immediate"
    assert "EIP-2494" in b.get("algorithm:pedersen-babyjubjub").prop("security-margin-source")
    assert a.disagreements == []
    assert not any(p.how in ("undetermined", "invalid") for p in a.placements)
    assert POOL not in {p.ref for p in a.placements}


def test_input_is_not_modified(tornado):
    before = cbom.dump(tornado)
    run(tornado)
    assert cbom.dump(tornado) == before


def test_output_is_deterministic(tornado):
    a, b = run(tornado), run(tornado)
    assert cbom.dump(a.doc) == cbom.dump(b.doc)
    assert report.dump_json(a) == report.dump_json(b)
    assert report.to_markdown(a) == report.to_markdown(b)


def test_rerun_on_enriched_cbom_is_stable(tornado):
    once = run(tornado)
    twice = run(once.doc)
    assert cbom.dump(twice.doc) == cbom.dump(once.doc)
    assert fired(twice) == fired(once)


def _signer(owner, upgradeable, exposure=None, finding="sig-verify", role=None):
    extra = {"exposure": exposure} if exposure else {}
    if role:
        extra["role"] = role
    return bom(
        [
            algorithm("algorithm:ecdsa-secp256k1", "ECDSA secp256k1", "signature", "secp256k1"),
            contract("0x10", "Bridge", finding=finding, owner=owner, upgradeable=upgradeable, **extra),
            key("key:admin", "Admin key", "algorithm:ecdsa-secp256k1", finding="authority",
                owner=owner, upgradeable=upgradeable, exposure=exposure or "not-observed"),
        ],
        [{"ref": "evm:1:0x10", "dependsOn": ["algorithm:ecdsa-secp256k1", "key:admin"]}],
    )


def test_upgradeable_protocol_signature():
    a = run(_signer("protocol", "true", role="bridge"))
    f = next(f for f in a.findings if f.rule.id == "quantum-vulnerable-signature" and f.subject == "evm:1:0x10")
    assert f.group == "protocol"
    assert f.surface == "bridge-covenant"
    assert f.deadline == "2030"
    assert Bom(a.doc).get("evm:1:0x10").prop("migration-deadline") == "2030"
    assert ("quantum-vulnerable-signature", "key:admin") in fired(a)


def test_immutable_signature_is_bounded_not_migrated():
    a = run(_signer("protocol", "false"))
    assert not any(f.rule.id == "quantum-vulnerable-signature" for f in a.findings)
    f = next(f for f in a.findings if f.rule.id == "unupgradeable-signature-check")
    assert (f.subject, f.group, f.deadline) == ("evm:1:0x10", "bounded", None)
    c = Bom(a.doc).get("evm:1:0x10")
    assert c.prop("migration-deadline") is None
    assert c.prop("fallback") == "bound-exposure"


def test_user_findings_are_capped_at_info():
    a = run(_signer("user", "true", exposure="revealed-tx"))
    f = next(f for f in a.findings if f.subject == "key:admin")
    assert (f.rule.id, f.group, f.severity, f.rule.severity) == ("revealed-authority-key", "user", "info", "high")


def test_revealed_authority_key():
    a = run(_signer("protocol", "true", exposure="revealed-tx"))
    assert ("revealed-authority-key", "key:admin") in fired(a)
    a = run(_signer("protocol", "true", exposure="not-observed"))
    assert ("revealed-authority-key", "key:admin") not in fired(a)


def test_report_markdown_mentions_the_essentials(tornado):
    md = report.to_markdown(run(tornado))
    assert md.startswith("# Post-quantum analysis: Tornado Cash")
    assert "## Concentration" in md and "**BN254** (eroding)" in md
    assert "### 3. Proof system" in md and "### 7. EVM cryptographic precompiles" in md
    assert "No migration path. Fallback: bound the exposure." in md
    assert "6 given." in md
