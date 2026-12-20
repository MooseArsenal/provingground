"""
A small Sigma-style rule evaluator for the detection stage.

A learner writes the ``detection:`` part of a Sigma rule; it is run against a
scenario's sample audit events (some from the attack, some ordinary) and
graded on whether it catches the attack without firing on normal activity.

Supported, deliberately a subset:

  * selections as a map (all fields must match) or a list of maps (any);
  * a field value that is a scalar or a list (any of);
  * the modifiers ``contains``, ``startswith``, ``endswith``, ``all`` and
    ``exists``; matching is case-insensitive, as in Sigma;
  * dotted field names into nested events (``objectRef.resource``); a list
    on the way (``requestObject.spec.containers.image``) matches on any element;
  * conditions with ``and``, ``or``, ``not``, parentheses, ``1 of name*``,
    ``all of name*`` and ``them``.

Regular expressions are left out on purpose: a rule is untrusted input and
this keeps evaluation time linear in the size of the rule and the events.
"""
from __future__ import annotations

import re

import yaml

from .manifests import _StrictLoader, ManifestError

MAX_RULE_BYTES = 8_192
MAX_SELECTIONS = 20
MAX_VALUES = 50
_MODIFIERS = {"contains", "startswith", "endswith", "all", "exists"}
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


class RuleError(ValueError):
    pass


def _lookup(event, dotted: str):
    """Resolve a dotted field. Returns (found, value)."""
    nodes = [event]
    for part in dotted.split("."):
        nxt = []
        for node in nodes:
            if isinstance(node, dict) and part in node:
                value = node[part]
                # A list in the path (containers, groups, sourceIPs) fans out:
                # the field matches if any element does.
                nxt.extend(value if isinstance(value, list) else [value])
        if not nxt:
            return False, None
        nodes = nxt[:200]
    return True, nodes


def _norm(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).lower()


def _field_matches(event, key: str, wanted) -> bool:
    name, *mods = key.split("|")
    unknown = [m for m in mods if m not in _MODIFIERS]
    if unknown:
        raise RuleError(f"Unsupported modifier |{unknown[0]} (use contains, startswith, "
                        "endswith, all or exists)")
    found, actual = _lookup(event, name)
    if "exists" in mods:
        return found == (_norm(wanted) == "true")
    if not found:
        return False
    values = wanted if isinstance(wanted, list) else [wanted]
    if not values or len(values) > MAX_VALUES:
        raise RuleError(f"{name}: give between 1 and {MAX_VALUES} values")
    actuals = [_norm(a) for a in (actual if isinstance(actual, list) else [actual])]

    def one(want) -> bool:
        if isinstance(want, (dict, list)):
            raise RuleError(f"{name}: values must be plain strings or numbers")
        w = _norm(want) if want is not None else ""
        for a in actuals:
            if "contains" in mods:
                hit = w in a
            elif "startswith" in mods:
                hit = a.startswith(w)
            elif "endswith" in mods:
                hit = a.endswith(w)
            else:
                hit = a == w
            if hit:
                return True
        return False

    return all(one(v) for v in values) if "all" in mods else any(one(v) for v in values)


def _selection_matches(sel, event) -> bool:
    if isinstance(sel, list):
        return any(_selection_matches(s, event) for s in sel)
    if not isinstance(sel, dict) or not sel:
        raise RuleError("A selection is a map of field: value (or a list of such maps)")
    return all(_field_matches(event, str(k), v) for k, v in sel.items())


def _validate_selection(sel, depth: int = 0) -> None:
    """Check a selection's shape up front, independent of any event, so a
    malformed rule is an error message rather than a rule that never fires."""
    if isinstance(sel, list):
        if not sel or len(sel) > MAX_VALUES or depth > 0:
            raise RuleError("A selection list holds 1 to 50 field maps")
        for item in sel:
            _validate_selection(item, depth + 1)
        return
    if not isinstance(sel, dict) or not sel:
        raise RuleError("A selection is a map of field: value (or a list of such maps)")
    if len(sel) > MAX_VALUES:
        raise RuleError("Too many fields in one selection")
    for key, wanted in sel.items():
        name, *mods = str(key).split("|")
        if not name or len(name) > 200:
            raise RuleError("A field name is missing or too long")
        unknown = [m for m in mods if m not in _MODIFIERS]
        if unknown:
            raise RuleError(f"Unsupported modifier |{unknown[0]} (use contains, startswith, "
                            "endswith, all or exists)")
        values = wanted if isinstance(wanted, list) else [wanted]
        if not values or len(values) > MAX_VALUES:
            raise RuleError(f"{name}: give between 1 and {MAX_VALUES} values")
        for v in values:
            if isinstance(v, (dict, list)):
                raise RuleError(f"{name}: values must be plain strings, numbers or true/false")
            if isinstance(v, str) and len(v) > 500:
                raise RuleError(f"{name}: a value is too long")


class _Condition:
    """Recursive-descent parser for the condition expression."""

    def __init__(self, text: str, names: list[str]):
        if len(text) > 400:
            raise RuleError("The condition is too long")
        self.tokens, pos = [], 0
        while pos < len(text):
            if text[pos:].strip() == "":
                break
            m = _TOKEN.match(text, pos)
            if not m:
                raise RuleError(f"Cannot read the condition near {text[pos:pos + 15]!r}")
            self.tokens.append(m.group(1))
            pos = m.end()
        depth = deepest = 0
        for tok in self.tokens:
            depth += (tok == "(") - (tok == ")")
            deepest = max(deepest, depth)
        if deepest > 20 or len(self.tokens) > 120:
            raise RuleError("The condition is too deeply nested or too long")
        self.names, self.i = names, 0
        if not self.tokens:
            raise RuleError("The condition is empty")

    def _peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _take(self):
        tok = self._peek()
        self.i += 1
        return tok

    def parse(self):
        tree = self._or()
        if self._peek() is not None:
            raise RuleError(f"Unexpected {self._peek()!r} in the condition")
        return tree

    def _or(self):
        node = self._and()
        while self._peek() == "or":
            self._take()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self._peek() == "and":
            self._take()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self._peek() == "not":
            self._take()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        tok = self._take()
        if tok is None:
            raise RuleError("The condition ends too early")
        if tok == "(":
            node = self._or()
            if self._take() != ")":
                raise RuleError("Missing ) in the condition")
            return node
        if tok in ("1", "all") and self._peek() == "of":
            self._take()
            pattern = self._take()
            if pattern is None:
                raise RuleError("'of' needs a selection name, a pattern like sel*, or 'them'")
            if pattern == "them":
                chosen = list(self.names)
            elif pattern.endswith("*"):
                chosen = [n for n in self.names if n.startswith(pattern[:-1])]
            else:
                chosen = [n for n in self.names if n == pattern]
            if not chosen:
                raise RuleError(f"No selection matches {pattern!r}")
            return ("any" if tok == "1" else "every", chosen)
        if tok in ("and", "or", ")", "of"):
            raise RuleError(f"Unexpected {tok!r} in the condition")
        if tok not in self.names:
            raise RuleError(f"The condition names {tok!r}, which is not a selection "
                            f"(you have: {', '.join(self.names) or 'none'})")
        return ("sel", tok)


def _evaluate(tree, hits: dict[str, bool]) -> bool:
    op = tree[0]
    if op == "sel":
        return hits[tree[1]]
    if op == "not":
        return not _evaluate(tree[1], hits)
    if op == "and":
        return _evaluate(tree[1], hits) and _evaluate(tree[2], hits)
    if op == "or":
        return _evaluate(tree[1], hits) or _evaluate(tree[2], hits)
    if op == "any":
        return any(hits[n] for n in tree[1])
    return all(hits[n] for n in tree[1])


class Rule:
    def __init__(self, selections: dict, condition: str):
        self.selections = selections
        self.tree = _Condition(condition, list(selections)).parse()

    def matches(self, event: dict) -> bool:
        hits = {name: _selection_matches(sel, event) for name, sel in self.selections.items()}
        return _evaluate(self.tree, hits)


def parse_rule(text: str) -> Rule:
    """Accept a whole Sigma rule or just its detection block."""
    if not isinstance(text, str) or not text.strip():
        raise RuleError("The rule is empty")
    if len(text.encode("utf-8")) > MAX_RULE_BYTES:
        raise RuleError(f"The rule is larger than {MAX_RULE_BYTES} bytes")
    try:
        doc = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
    except ManifestError as exc:
        raise RuleError(str(exc)) from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        raise RuleError(f"Not valid YAML{where}: {str(getattr(exc, 'problem', exc))[:120]}") from None
    except RecursionError:
        raise RuleError("The rule is nested too deeply") from None
    if not isinstance(doc, dict):
        raise RuleError("A rule is a YAML map with a detection section")
    detection = doc.get("detection", doc)
    if not isinstance(detection, dict):
        raise RuleError("detection must be a map of selections plus a condition")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise RuleError("detection needs a condition, for example: condition: selection")
    selections = {str(k): v for k, v in detection.items() if k != "condition"}
    if not selections or len(selections) > MAX_SELECTIONS:
        raise RuleError(f"Give between 1 and {MAX_SELECTIONS} selections")
    for name in selections:
        if not re.fullmatch(r"[A-Za-z0-9_]+", name):
            raise RuleError(f"Selection name {name[:30]!r}: use letters, digits and _")
    for sel in selections.values():
        _validate_selection(sel)
    return Rule(selections, condition)


def grade(rule_text: str, samples: list[dict]) -> dict:
    """Run a rule over labelled sample events.

    Each sample is {"id", "label": "attack"|"benign", "note", "event"}. A rule
    passes when it fires on every attack event and on no benign one.
    """
    rule = parse_rule(rule_text)
    caught, missed, noisy = [], [], []
    for s in samples:
        fired = rule.matches(s["event"])
        if s["label"] == "attack":
            (caught if fired else missed).append(s["id"])
        elif fired:
            noisy.append(s["id"])
    attacks = len(caught) + len(missed)
    return {"passed": not missed and not noisy and attacks > 0,
            "caught": caught, "missed": missed, "false_positives": noisy,
            "attack_events": attacks, "benign_events": len(samples) - attacks}
