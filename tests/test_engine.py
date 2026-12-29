"""Testes do motor e das regras — cada regra precisa pegar seu ataque
e ignorar os eventos benignos."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import engine

ROOT = Path(__file__).resolve().parent.parent
RULES = {r["_file"]: r for r in engine.load_rules(ROOT / "rules")}
EVENTS = engine.load_events(ROOT / "samples" / "events.jsonl")


class TestRegras(unittest.TestCase):
    def test_todas_as_regras_carregam(self):
        self.assertEqual(len(RULES), 6)
        for rule in RULES.values():
            self.assertIn("title", rule)
            self.assertIn("detection", rule)
            self.assertTrue(any(t.startswith("attack.t") for t in rule.get("tags", [])),
                            f"{rule['_file']} sem técnica MITRE")

    def test_eventos_batem_com_o_esperado(self):
        for event in EVENTS:
            hits = sorted(f for f, r in RULES.items() if engine.evaluate_rule(r, event))
            self.assertEqual(hits, sorted(event["_expected"]),
                             f"evento: {event['_label']}")

    def test_benignos_nao_alertam(self):
        for event in EVENTS:
            if not event["_expected"]:
                hits = [f for f, r in RULES.items() if engine.evaluate_rule(r, event)]
                self.assertEqual(hits, [], f"falso positivo: {event['_label']}")


class TestMotor(unittest.TestCase):
    def test_contains_case_insensitive(self):
        sel = {"CommandLine|contains": "/DEV/TCP/"}
        self.assertTrue(engine.match_selection(sel, {"CommandLine": "bash /dev/tcp/1.2.3.4/4444"}))

    def test_lista_e_ou(self):
        sel = {"Image|startswith": ["/tmp/", "/dev/shm/"]}
        self.assertTrue(engine.match_selection(sel, {"Image": "/dev/shm/x"}))
        self.assertFalse(engine.match_selection(sel, {"Image": "/usr/bin/x"}))

    def test_all_exige_todos(self):
        sel = {"CommandLine|contains|all": ["curl", "http"]}
        self.assertTrue(engine.match_selection(sel, {"CommandLine": "curl http://a.b"}))
        self.assertFalse(engine.match_selection(sel, {"CommandLine": "curl arquivo.txt"}))

    def test_filter_exclui(self):
        rule = {"detection": {
            "selection": {"CommandLine|contains": "http"},
            "filter": {"CommandLine|contains": "pip install"},
            "condition": "selection and not filter",
        }}
        self.assertFalse(engine.evaluate_rule(rule, {"CommandLine": "pip install http-client"}))
        self.assertTrue(engine.evaluate_rule(rule, {"CommandLine": "curl http://a.b"}))


if __name__ == "__main__":
    unittest.main()
