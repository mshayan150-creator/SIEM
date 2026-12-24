"""Bounded Sigma-style single-event matching over normalized ECS documents.

Accepts parsed mappings, not YAML text. Unsupported syntax fails closed.
"""
from dataclasses import dataclass
from typing import Any

FIELDS = frozenset({
    "event.dataset", "event.code", "event.action", "event.outcome",
    "user.name", "host.name", "source.ip", "message",
})
MODIFIERS = frozenset({"exact", "contains", "startswith", "endswith"})


@dataclass(frozen=True)
class Predicate:
    field: str
    modifier: str
    values: tuple[str, ...]

    def matches(self, document: dict[str, Any]) -> bool:
        value: Any = document
        for part in self.field.split("."):
            if not isinstance(value, dict):
                return False
            value = value.get(part)
        if not isinstance(value, str):
            return False
        value = value.casefold()
        for candidate in self.values:
            if self.modifier == "exact" and value == candidate:
                return True
            if self.modifier == "contains" and candidate in value:
                return True
            if self.modifier == "startswith" and value.startswith(candidate):
                return True
            if self.modifier == "endswith" and value.endswith(candidate):
                return True
        return False


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    predicates: tuple[Predicate, ...]

    def matches(self, document: dict[str, Any]) -> bool:
        return all(predicate.matches(document) for predicate in self.predicates)


def compile_rule(raw: dict[str, Any]) -> Rule:
    """Compile one named selection; AND fields, OR values, case-insensitive."""
    if set(raw) != {"id", "title", "detection"}:
        raise ValueError("Unsupported rule metadata")
    rule_id, title = raw["id"], raw["title"]
    if not all(isinstance(v, str) and 0 < len(v) <= 256 for v in (rule_id, title)):
        raise ValueError("Invalid rule identity")
    detection = raw["detection"]
    if not isinstance(detection, dict) or set(detection) != {"selection", "condition"}:
        raise ValueError("Only a single selection is supported")
    if detection["condition"] != "selection":
        raise ValueError("Unsupported condition")
    selection = detection["selection"]
    if not isinstance(selection, dict) or not 1 <= len(selection) <= 16:
        raise ValueError("Invalid selection size")
    predicates = []
    for key, raw_values in selection.items():
        if not isinstance(key, str):
            raise ValueError("Invalid field")
        field, separator, modifier = key.partition("|")
        modifier = modifier if separator else "exact"
        if field not in FIELDS or modifier not in MODIFIERS:
            raise ValueError("Unsupported field or modifier")
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        if not 1 <= len(values) <= 32:
            raise ValueError("Invalid value count")
        if any(
            not isinstance(v, str) or not 1 <= len(v) <= 512 or "*" in v or "?" in v or chr(92) in v
            for v in values
        ):
            raise ValueError("Unsupported value or wildcard")
        predicates.append(Predicate(field, modifier, tuple(v.casefold() for v in values)))
    return Rule(rule_id, title, tuple(predicates))


def compile_rules(raw_rules: list[dict[str, Any]]) -> tuple[Rule, ...]:
    if len(raw_rules) > 256:
        raise ValueError("Too many rules")
    rules = tuple(compile_rule(raw) for raw in raw_rules)
    if len({rule.id for rule in rules}) != len(rules):
        raise ValueError("Duplicate rule ID")
    return rules
