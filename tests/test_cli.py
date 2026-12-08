import json

from conftest import TORNADO

from pqinv.cli import main


def test_analyze_writes_three_files(tmp_path, capsys):
    assert main(["analyze", str(TORNADO), "-o", str(tmp_path)]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ["cbom.json", "report.json", "report.md"]
    r = json.loads((tmp_path / "report.json").read_text())
    assert r["summary"]["findings"] == 6
    assert r["summary"]["bySeverity"] == {"critical": 2, "high": 1, "medium": 3}
    assert "6 findings" in capsys.readouterr().out


def test_invalid_cbom_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "no"}))
    assert main(["analyze", str(bad), "-o", str(tmp_path / "out")]) == 2
    assert "not a valid CycloneDX" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_unreadable_cbom_exits_2(tmp_path):
    assert main(["analyze", str(tmp_path / "missing.json"), "-o", str(tmp_path / "out")]) == 2


def test_custom_rules_directory(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "only.yaml").write_text(
        "id: only\nseverity: low\ntitle: t\nthreatClass: quantum\ntarget: [algorithm]\n"
        "condition: {curve: Baby Jubjub}\naction: a\n"
    )
    out = tmp_path / "out"
    assert main(["analyze", str(TORNADO), "-o", str(out), "--rules", str(rules)]) == 0
    r = json.loads((out / "report.json").read_text())
    assert [(f["rule"], f["subject"]) for f in r["findings"]] == [("only", "algorithm:pedersen-babyjubjub")]
