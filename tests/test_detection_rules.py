"""Unit tests for the supported Sigma-style subset."""
import pytest

from detection_rules import compile_rule, compile_rules


def sample() -> dict:
    return {
        "id": "log-cleared",
        "title": "Security log cleared",
        "detection": {
            "selection": {"event.dataset": "windows.security", "event.code": ["1102", "1100"]},
            "condition": "selection",
        },
    }


def test_match_and_nonmatch() -> None:
    rule = compile_rule(sample())
    assert rule.matches({"event": {"dataset": "WINDOWS.SECURITY", "code": "1102"}})
    assert not rule.matches({"event": {"dataset": "windows.system", "code": "1102"}})
    assert not rule.matches({"event": {"dataset": "windows.security", "code": "4624"}})
    assert not rule.matches({"event": {"dataset": "windows.security"}})
    assert not rule.matches({"event": None})


@pytest.mark.parametrize("modifier,value", [
    ("contains", "security"),
    ("startswith", "windows"),
    ("endswith", "security"),
    ("exact", "windows.security"),
])
def test_modifiers(modifier: str, value: str) -> None:
    raw = sample()
    raw["detection"]["selection"] = {"event.dataset|" + modifier: value}
    assert compile_rule(raw).matches({"event": {"dataset": "Windows.Security"}})


@pytest.mark.parametrize("field,value", [
    ("event.code|regex", "1102"),
    ("unknown", "x"),
    ("message", "*test*"),
    ("message", []),
    ("message", 123),
])
def test_invalid_selection(field: str, value: object) -> None:
    raw = sample()
    raw["detection"]["selection"] = {field: value}
    with pytest.raises(ValueError):
        compile_rule(raw)


def test_invalid_condition() -> None:
    raw = sample()
    raw["detection"]["condition"] = "not selection"
    with pytest.raises(ValueError):
        compile_rule(raw)


def test_duplicate_ids() -> None:
    with pytest.raises(ValueError):
        compile_rules([sample(), sample()])
