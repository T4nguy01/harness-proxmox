"""Collection, alerts, fingerprint, tokens: no network. Run: python3 -I tests/test_collect.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proxmox"))
import collect  # noqa: E402
import pve  # noqa: E402

NOW = 1_800_000_000
DAY = 86400


class Mask(unittest.TestCase):
    def test_secrets_hidden_values_kept(self):
        out = collect.mask({"api_token": "x!y=z", "name": "vm1", "nested": [{"password": "p"}]})
        self.assertEqual(out, {"api_token": "***", "name": "vm1", "nested": [{"password": "***"}]})


class Alerts(unittest.TestCase):
    def test_every_rule_fires_once(self):
        nodes = [{"name": "pve", "status": "offline"}]
        storages = [{"storage": "local", "disk": 90, "maxdisk": 100}]
        missing = [{"vmid": 101, "name": "web"}]
        details = {"pve": {
            "disks": [{"devpath": "/dev/sda", "health": "FAILED"}, {"devpath": "/dev/sdb", "wearout": 10}],
            "tasks": [{"type": "vzdump", "status": "ERROR", "endtime": NOW - 3600}],
            "updates": [{"Package": "x"}],
        }}
        certs = {"pve": [{"filename": "pve-ssl.pem", "notafter": NOW + 5 * DAY}]}
        snaps = {"101": [{"name": "old", "snaptime": NOW - 200 * DAY}, {"name": "current"}]}
        alerts = collect.build_alerts(NOW, nodes, storages, missing, details, snaps, certs)
        self.assertEqual({a["code"] for a in alerts}, {"node_offline", "storage_full", "no_backup", "disk_failed", "disk_worn", "task_failed",
                                                  "updates", "certificate", "old_snapshot"})
        self.assertTrue(all(a["text"]["en"] and a["text"]["fr"] != a["text"]["en"] for a in alerts))
        self.assertEqual(alerts[0]["level"], "error")  # errors first

    def test_healthy_server_has_no_alert(self):
        alerts = collect.build_alerts(NOW, [{"name": "pve", "status": "online"}], [], [],
                                      {"pve": {"disks": [], "tasks": [], "updates": []}}, {}, {"pve": []})
        self.assertEqual(alerts, [])


class Stopped(unittest.TestCase):
    def test_onboot_guest_stopped_and_storage_down(self):
        alerts = collect.build_alerts(
            NOW, [], [{"storage": "nas", "node": "pve", "status": "unknown"}], [], {}, {}, {},
            [{"vmid": 100, "name": "haos", "status": "stopped"}], {"100": {"onboot": 1}})
        self.assertEqual([a["code"] for a in alerts], ["storage_down", "guest_stopped"])


class Fingerprint(unittest.TestCase):
    def test_format_and_normalise(self):
        fp = pve.fingerprint_of_der(b"abc")
        self.assertEqual(len(fp.split(":")), 32)
        self.assertEqual(pve.norm_fp(fp.lower()), pve.norm_fp(fp.replace(":", "")))

    def test_shared_storage_is_reported_once(self):
        nas = {"storage": "nas", "shared": 1, "disk": 90, "maxdisk": 100}
        alerts = collect.build_alerts(NOW, [], [{**nas, "node": "a"}, {**nas, "node": "b"}], [], {}, {}, {})
        self.assertEqual(len(alerts), 1)

    def test_missing_fingerprint_sends_nothing(self):
        with self.assertRaises(pve.PveError):
            pve.Pve("127.0.0.1", "u@pam!t=x", "").get("/version")


class Token(unittest.TestCase):
    def test_secret_alone_or_full_form(self):
        uid = "12345678-1234-1234-1234-123456789abc"
        full = pve.TOKEN_ID + "=" + uid
        self.assertEqual(pve.norm_token(uid), full)
        self.assertEqual(pve.norm_token(" " + full + " "), full)
        self.assertIsNone(pve.norm_token("anotherpassword"))


class NodeNames(unittest.TestCase):
    def test_offline_node_is_named(self):
        class Fake:
            def get(self, path, params=None):
                return {"/version": {"version": "9"}, "/cluster/resources": [{"type": "node", "node": "pve", "status": "offline"}]}.get(path, [])

            def close(self):
                pass

        out = collect.collect_server("lab", Fake())
        self.assertEqual(out["nodes"][0]["name"], "pve")
        self.assertIn("Node pve is offline", [a["text"]["en"] for a in out["alerts"]])


if __name__ == "__main__":
    unittest.main()
