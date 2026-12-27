"""Dashboard card: reads the state written by the page, in both languages."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("card_api", Path(__file__).resolve().parent.parent / "proxmox-carte" / "api.py")
api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api)


class Card(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "proxmox").mkdir()

    def card(self, lang="en", **files):
        for name, value in files.items():
            (self.root / "proxmox" / (name + ".json")).write_text(json.dumps(value))
        return api.card({"state_dir": str(self.root / "proxmox-carte"), "config": {"language": lang}})

    def test_no_server(self):
        out = self.card()
        self.assertEqual((out["status"], out["blocks"][0]["items"]), ("ok", []))
        self.assertIn("add one", out["blocks"][0]["empty"])

    def test_states(self):
        both = {"en": "Node down", "fr": "Nœud arrêté"}
        servers = [{"id": "a", "label": "A"}, {"id": "b", "label": "B"}, {"id": "c", "label": "C"}]
        cache = {"a": {"ok": True, "guests": [{"status": "running"}, {"status": "stopped"}], "alerts": [{"level": "warn", "text": both}]},
                 "b": {"ok": False, "error": both}}
        items = lambda out: [i["subtitle"] for i in out["blocks"][0]["items"]]
        out = self.card(servers=servers, cache=cache)
        self.assertEqual(out["status"], "error")
        self.assertEqual(items(out)[:2], ["1 of 2 running · Node down", "Node down"])
        self.assertEqual(items(self.card("fr"))[:2], ["1 sur 2 en marche · Nœud arrêté", "Nœud arrêté"])


if __name__ == "__main__":
    unittest.main()
