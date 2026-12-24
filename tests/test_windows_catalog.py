"""Validate the bundled Windows activity catalog against the rule compiler."""
import json
from pathlib import Path

from detection_rules import compile_rules


def test_windows_catalog() -> None:
    path = Path(__file__).resolve().parents[1] / "rules" / "windows.json"
    entries = json.loads(path.read_text(encoding="utf-8"))
    rules = compile_rules([entry["rule"] for entry in entries])
    assert len(rules) == 20
    for rule, entry in zip(rules, entries, strict=True):
        selection = entry["rule"]["detection"]["selection"]
        dataset, code = selection["event.dataset"], selection["event.code"]
        assert rule.matches({"event": {"dataset": dataset, "code": code}})
        assert not rule.matches({"event": {"dataset": "unrelated", "code": code}})
        assert not rule.matches({"event": {"dataset": dataset, "code": "unrelated"}})
        assert not rule.matches({"event": {"dataset": dataset}})
        assert 0 <= entry["metadata"]["risk_score"] <= 100
        assert entry["metadata"]["threat"]["id"].startswith("T")
