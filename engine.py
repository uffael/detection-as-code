#!/usr/bin/env python3
"""
engine.py — motor mínimo de avaliação de regras Sigma (subconjunto).

Suporta o suficiente para testar as regras deste repositório sem um SIEM:
  - detection.selection / detection.filter (dict campo -> valor ou lista)
  - modificadores: contains, startswith, endswith (combináveis com |all)
  - condition: "selection" ou "selection and not filter"
  - comparação case-insensitive, como no Sigma

Não é um conversor Sigma completo — para produção, use sigma-cli/pySigma
e converta as regras para a linguagem do seu SIEM.
"""
import argparse
import json
import sys
from pathlib import Path

import yaml


def _match_value(actual, expected, modifiers):
    actual_s = "" if actual is None else str(actual)
    expected_s = str(expected)
    a, e = actual_s.lower(), expected_s.lower()
    if "contains" in modifiers:
        return e in a
    if "startswith" in modifiers:
        return a.startswith(e)
    if "endswith" in modifiers:
        return a.endswith(e)
    return a == e


def match_selection(selection, event):
    """Todos os campos precisam casar; lista de valores = OU (ou E com |all)."""
    for field_expr, expected in selection.items():
        parts = field_expr.split("|")
        field, modifiers = parts[0], parts[1:]
        actual = event.get(field)
        values = expected if isinstance(expected, list) else [expected]
        results = [_match_value(actual, v, modifiers) for v in values]
        if "all" in modifiers:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


def evaluate_rule(rule, event):
    detection = rule.get("detection", {})
    selection = detection.get("selection", {})
    if not match_selection(selection, event):
        return False
    condition = str(detection.get("condition", "selection")).lower()
    if "not filter" in condition and "filter" in detection:
        if match_selection(detection["filter"], event):
            return False
    return True


def load_rules(rules_dir):
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule["_file"] = path.name
        rules.append(rule)
    return rules


def load_events(events_path):
    events = []
    for line in Path(events_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def run(rules_dir, events_path):
    rules = load_rules(rules_dir)
    events = load_events(events_path)
    print(f"{len(rules)} regras x {len(events)} eventos\n")
    alerts = 0
    for event in events:
        hits = [r for r in rules if evaluate_rule(r, event)]
        label = event.get("_label", "?")
        if hits:
            alerts += 1
            for rule in hits:
                print(f"[ALERTA] {rule['title']}  (nível: {rule.get('level','?')})")
                print(f"         evento: {label}")
        else:
            print(f"[ ok ]   sem alerta — {label}")
    print(f"\nResumo: {alerts}/{len(events)} eventos geraram alerta")
    return alerts


def main():
    ap = argparse.ArgumentParser(description="Testa regras Sigma contra eventos JSONL.")
    ap.add_argument("--rules", default="rules", help="Pasta das regras .yml")
    ap.add_argument("--events", default="samples/events.jsonl", help="Eventos em JSONL")
    args = ap.parse_args()
    run(args.rules, args.events)
    return 0


if __name__ == "__main__":
    sys.exit(main())
