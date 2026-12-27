"""Tiny Sigma-inspired detection engine.

Rule YAML:
  id, title, severity (low|medium|high|critical), attack: [Txxxx], source
  match:   {field|modifier: value | [values]}   all keys must match (AND), list = OR
  exclude: same shape; if every key matches, the event is dropped
  threshold: {group_by: field, count: N, window: seconds, distinct: field?}
  sequence:  {after: RULE-ID, same: field, within: seconds}

Modifiers: eq (default), contains, startswith, endswith, re, not_in, gte, lte.
Values like "${VICTIM_IPS}" are replaced from the vars dict (comma-separated -> list).
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from pathlib import Path

import yaml

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _expand(value, variables):
    if isinstance(value, list):
        out = []
        for v in value:
            ex = _expand(v, variables)
            out.extend(ex if isinstance(ex, list) else [ex])
        return out
    if isinstance(value, str):
        m = re.fullmatch(r"\$\{(\w+)\}", value)
        if m:
            raw = variables.get(m.group(1), "")
            return [x.strip() for x in str(raw).split(",") if x.strip()]
    return value


def _cond(field_val, op, expected) -> bool:
    if op == "not_in":
        exp = expected if isinstance(expected, list) else [expected]
        return field_val is None or str(field_val) not in [str(e) for e in exp]
    if field_val is None:
        return False
    options = expected if isinstance(expected, list) else [expected]
    for e in options:
        fv = str(field_val)
        if op == "eq" and fv == str(e):
            return True
        if op == "contains" and str(e).lower() in fv.lower():
            return True
        if op == "startswith" and fv.lower().startswith(str(e).lower()):
            return True
        if op == "endswith" and fv.lower().endswith(str(e).lower()):
            return True
        if op == "re" and re.search(str(e), fv):
            return True
        if op == "gte" and float(field_val) >= float(e):
            return True
        if op == "lte" and float(field_val) <= float(e):
            return True
    return False


def _matches(event: dict, block: dict, variables: dict) -> bool:
    for key, expected in block.items():
        field, _, op = key.partition("|")
        if not _cond(event.get(field), op or "eq", _expand(expected, variables)):
            return False
    return True


class Rule:
    def __init__(self, spec: dict, path: str = ""):
        self.spec = spec
        self.id = spec["id"]
        self.title = spec["title"]
        self.severity = spec.get("severity", "medium")
        self.attack = spec.get("attack", [])
        self.source = spec["source"]
        self.match = spec.get("match", {})
        self.exclude = spec.get("exclude")
        self.threshold = spec.get("threshold")
        self.sequence = spec.get("sequence")
        self.description = spec.get("description", "")
        self.response = spec.get("response", "")
        self.path = path


def load_rules(rules_dir: str | Path) -> list[Rule]:
    rules = []
    for p in sorted(Path(rules_dir).glob("*.yml")):
        rules.append(Rule(yaml.safe_load(p.read_text()), str(p)))
    # sequence rules depend on other alerts, so evaluate them last for each event
    rules.sort(key=lambda r: 1 if r.sequence else 0)
    return rules


def _alert(rule: Rule, event: dict, extra: dict | None = None) -> dict:
    basis = f"{rule.id}|{event.get('ts')}|{event.get('raw', '')[:200]}"
    a = {
        "alert_id": hashlib.sha1(basis.encode()).hexdigest()[:16],
        "rule_id": rule.id,
        "title": rule.title,
        "severity": rule.severity,
        "attack": rule.attack,
        "ts": event.get("ts"),
        "source": rule.source,
        "response": rule.response,
        "evidence": {k: v for k, v in event.items() if k != "raw"},
        "raw": event.get("raw", "")[:1000],
    }
    if extra:
        a.update(extra)
    return a


class Engine:
    def __init__(self, rules: list[Rule], variables: dict | None = None):
        self.rules = rules
        self.vars = variables or {}
        self.windows = defaultdict(deque)       # (rule, group) -> deque[(ts, distinct_val)]
        self.cooldown = {}                      # (rule, group) -> ts until which we stay quiet
        self.fired = defaultdict(dict)          # rule_id -> {group value: last alert ts}

    def process(self, events: list[dict]) -> list[dict]:
        alerts = []
        for ev in sorted(events, key=lambda e: e["ts"]):
            for rule in self.rules:
                if rule.source != ev.get("source"):
                    continue
                if not _matches(ev, rule.match, self.vars):
                    continue
                if rule.exclude and _matches(ev, rule.exclude, self.vars):
                    continue
                a = self._evaluate(rule, ev)
                if a:
                    alerts.append(a)
        return alerts

    def _evaluate(self, rule: Rule, ev: dict) -> dict | None:
        ts = ev["ts"]
        if rule.threshold:
            t = rule.threshold
            group = str(ev.get(t["group_by"]))
            key = (rule.id, group)
            win = self.windows[key]
            win.append((ts, ev.get(t["distinct"]) if t.get("distinct") else None))
            while win and win[0][0] < ts - t["window"]:
                win.popleft()
            n = len({d for _, d in win}) if t.get("distinct") else len(win)
            if n >= t["count"] and ts >= self.cooldown.get(key, 0):
                self.cooldown[key] = ts + t["window"]
                self.fired[rule.id][group] = ts
                return _alert(rule, ev, {"group": {t["group_by"]: group}, "count": n,
                                         "window_seconds": t["window"]})
            return None

        if rule.sequence:
            s = rule.sequence
            group = str(ev.get(s["same"]))
            prior = self.fired.get(s["after"], {}).get(group)
            if prior is None or ts - prior > s["within"]:
                return None
            self.fired[rule.id][group] = ts
            return _alert(rule, ev, {"group": {s["same"]: group}, "after_rule": s["after"],
                                     "seconds_after": round(ts - prior, 1)})

        group_field = rule.spec.get("group_by")
        if group_field:
            self.fired[rule.id][str(ev.get(group_field))] = ts
        return _alert(rule, ev)
