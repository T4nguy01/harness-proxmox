"""Control: what is really sent to Proxmox, and what must be refused. Everything goes to the local simulation."""
import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proxmox"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import actions  # noqa: E402
import api  # noqa: E402
from simulation import CONTROL_SECRET, READ, READ_SECRET, Simulation  # noqa: E402

VM, CT, OFF = {"vmid": 100}, {"vmid": 200}, {"vmid": 101}
NODE, JOB = {"node": "pve"}, {"id": "backup-1"}
BACKUP = "local:backup/vzdump-qemu-101-2026_12_01-10_00_00.vma.zst"
# action, target, settings, method, expected path, expected fields
CASES = [
    ("start", OFF, {}, "POST", "/qemu/101/status/start", {}),
    ("shutdown", VM, {}, "POST", "/qemu/100/status/shutdown", {}),
    ("reboot", CT, {}, "POST", "/lxc/200/status/reboot", {}),
    ("stop", VM, {}, "POST", "/qemu/100/status/stop", {}),
    ("reset", VM, {}, "POST", "/qemu/100/status/reset", {}),
    ("suspend", VM, {}, "POST", "/qemu/100/status/suspend", {}),
    ("hibernate", VM, {}, "POST", "/qemu/100/status/suspend", {"todisk": "1"}),
    ("snapshot", VM, {"snapname": "trial", "description": "d"}, "POST", "/qemu/100/snapshot", {"snapname": "trial"}),
    ("rollback", VM, {"snapname": "before-update"}, "POST", "/qemu/100/snapshot/before-update/rollback", {}),
    ("snapshot_delete", VM, {"snapname": "before-update"}, "DELETE", "/qemu/100/snapshot/before-update", {}),
    ("backup", CT, {"storage": "local", "mode": "snapshot"}, "POST", "/vzdump", {"vmid": "200", "storage": "local", "remove": "0"}),
    ("restore", OFF, {"volid": BACKUP}, "POST", "/qemu", {"vmid": "101", "archive": BACKUP, "force": "1"}),
    ("clone", OFF, {"name": "copy", "full": True}, "POST", "/qemu/101/clone", {"name": "copy", "newid": "102", "full": "1"}),
    ("template", OFF, {}, "POST", "/qemu/101/template", {}),
    ("config", OFF, {"memory": 3072, "onboot": True}, "PUT", "/qemu/101/config", {"memory": "3072", "onboot": "1"}),
    ("disk_resize", VM, {"disk": "scsi0", "add": 5}, "PUT", "/qemu/100/resize", {"disk": "scsi0", "size": "+5G"}),
    ("disk_add", VM, {"size": 10, "storage": "local-lvm"}, "POST", "/qemu/100/config", {"scsi1": "local-lvm:10"}),
    ("cdrom", VM, {"volid": "local:iso/debian-13.iso"}, "PUT", "/qemu/100/config", {}),
    ("delete", OFF, {"purge": True}, "DELETE", "/qemu/101", {"purge": "1"}),
    ("restore_new", NODE, {"volid": BACKUP, "storage": "local-lvm"}, "POST", "/qemu", {"vmid": "102", "archive": BACKUP}),
    ("backup_delete", NODE, {"volid": BACKUP}, "DELETE", "/storage/local/content/", {}),
    ("backup_protect", NODE, {"volid": BACKUP, "protected": True}, "PUT", "/storage/local/content/", {"protected": "1"}),
    ("create_vm", NODE, {"name": "fresh", "os": "l26", "cores": 2, "memory": 2048, "disk": 16, "storage": "local-lvm", "bridge": "vmbr0",
                         "iso": "local:iso/debian-13.iso"}, "POST", "/qemu", {"name": "fresh", "vmid": "102", "memory": "2048"}),
    ("create_ct", NODE, {"name": "box", "template": "local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst", "password": "very-secret-9",
                         "cores": 1, "memory": 512, "disk": 4, "storage": "local-lvm", "bridge": "vmbr0", "ip": ""},
     "POST", "/lxc", {"hostname": "box", "password": "very-secret-9", "unprivileged": "1"}),
    ("start_all", NODE, {}, "POST", "/startall", {}),
    ("stop_all", NODE, {}, "POST", "/stopall", {}),
    ("host_reboot", NODE, {}, "POST", "/status", {"command": "reboot"}),
    ("host_shutdown", NODE, {}, "POST", "/status", {"command": "shutdown"}),
    ("service", NODE, {"service": "chrony", "do": "restart"}, "POST", "/services/chrony/restart", {}),
    ("updates_check", NODE, {}, "POST", "/apt/update", {}),
    ("iso_download", NODE, {"storage": "local", "url": "https://example.org/a.iso", "filename": "a.iso"}, "POST",
     "/storage/local/download-url", {"content": "iso", "filename": "a.iso"}),
    ("template_download", NODE, {"storage": "local", "template": "alpine-3.22-default_20250617_amd64.tar.xz"}, "POST", "/aplinfo",
     {"storage": "local"}),
    ("job_create", {}, {"schedule": "03:30", "storage": "local", "mode": "snapshot", "vmids": [100, 200]}, "POST", "/cluster/backup",
     {"vmid": "100,200", "schedule": "03:30"}),
    ("job_update", JOB, {"schedule": "sun 04:00", "storage": "local", "mode": "snapshot", "vmids": "all"}, "PUT", "/cluster/backup/backup-1",
     {"all": "1"}),
    ("job_toggle", JOB, {"enabled": False}, "PUT", "/cluster/backup/backup-1", {"enabled": "0"}),
    ("job_delete", JOB, {}, "DELETE", "/cluster/backup/backup-1", {}),
    ("job_run", JOB, {}, "POST", "/vzdump", {"vmid": "100", "remove": "0"}),
]


class Base(unittest.TestCase):
    def setUp(self):
        self.sim = Simulation()
        self.addCleanup(self.sim.close)
        self.sim.files["local"].append({"volid": BACKUP, "content": "backup", "format": "vma.zst", "size": 1, "ctime": 1, "vmid": 101,
                                        "subtype": "qemu"})
        self.sim.jobs.append({"id": "backup-1", "enabled": 1, "vmid": "100", "storage": "local", "mode": "snapshot", "schedule": "02:00"})
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.keys = {"PVE_TOKEN_LAB": READ_SECRET, "PVE_CONTROL_LAB": CONTROL_SECRET}
        self.ctx = {"id": "proxmox", "workspace": tmp.name, "state_dir": tmp.name, "secret": self.keys.get, "webhook_data": {}, "config": {}}
        self.server = {"id": "lab", "label": "Lab", "host": "127.0.0.1", "port": self.sim.port, "tls": "pin", "fingerprint": self.sim.fingerprint,
                       "control": True}
        self.save()
        launch, api._launch = api._launch, lambda *a, **k: None  # no collection in the background
        self.addCleanup(setattr, api, "_launch", launch)

    def save(self, *more):
        Path(self.ctx["state_dir"], "servers.json").write_text(json.dumps([self.server, *more]))

    def call(self, method, path, body=None):
        out = api.handle(self.ctx, method, path, body if method == "GET" else {}, body if method == "POST" else None)
        return out if isinstance(out, tuple) else (200, out)

    def prepare(self, action, target, params=None):
        return self.call("POST", "prepare", {"server": "lab", "action": action, "target": target, "params": params or {}})

    def run_action(self, action, target, params=None):
        code, plan = self.prepare(action, target, params)
        self.assertEqual(code, 200, (action, plan))
        return plan, self.call("POST", "do", {"ticket": plan["ticket"], "confirm": plan["confirm"] or ""})


class Checked(Base):
    def check(self, cases):
        for action, target, params, method, path, fields in cases:
            with self.subTest(action):
                self.doCleanups()
                self.setUp()
                plan, (code, out) = self.run_action(action, target, params)
                self.assertEqual(code, 200, out)
                self.assertIn(out["state"], ("started", "ok", "accepted"), out)
                self.assertEqual(len(self.sim.writes), 1)
                got = self.sim.writes[0]
                self.assertEqual(got[0], method)
                self.assertIn(path, got[1])
                for k, v in fields.items():
                    self.assertEqual(got[2].get(k), v, (k, got[2]))
                self.assertTrue(plan["title"] and plan["effects"], action)


class EveryAction(Checked):
    def test_requests_1(self):
        self.check(CASES[::2])


class EveryActionToo(Checked):
    def test_requests_2(self):
        self.check(CASES[1::2])


class Special(Base):
    def test_no_action_without_a_test(self):
        tested = {c[0] for c in CASES} | {"resume", "task_stop", "disk_move", "migrate"}
        self.assertEqual(set(actions.ACTIONS) - tested, set())

    def test_resume_after_suspend(self):
        self.run_action("suspend", VM)
        self.assertEqual(self.run_action("resume", VM)[1][1]["state"], "started")
        self.assertFalse(self.sim.guests[100]["paused"])

    def test_task_stop(self):
        self.sim.delay = 60
        upid = self.run_action("backup", CT, {"storage": "local", "mode": "snapshot"})[1][1]["upid"]
        self.assertEqual(self.run_action("task_stop", NODE, {"upid": upid})[1][0], 200)
        self.assertTrue(self.call("GET", "task", {"server": "lab", "upid": upid})[1]["done"])

    def test_container_restore_stays_on_its_storage(self):
        vol = "local:backup/vzdump-lxc-200-2026_12_01-10_00_00.tar.zst"
        self.sim.files["local"].append({"volid": vol, "content": "backup", "format": "tar.zst", "size": 1, "ctime": 1, "vmid": 200, "subtype": "lxc"})
        self.run_action("shutdown", CT)
        self.sim.writes.clear()
        self.run_action("restore", CT, {"volid": vol})
        self.assertEqual(self.sim.writes[0][2]["storage"], "local-lvm")

    def test_disk_move(self):
        self.sim.storages["fast"] = {"type": "lvmthin", "content": "images,rootdir", "used": 0, "total": 500 * 1024 ** 3}
        self.run_action("disk_move", OFF, {"disk": "scsi0", "storage": "fast"})
        self.assertEqual(self.sim.writes[0][2]["storage"], "fast")

    def test_migrate_needs_another_host(self):
        self.assertEqual(self.prepare("migrate", VM, {"target": "other"})[0], 400)


class Hardening(Base):
    def test_destructive_changes_are_typed(self):
        self.sim.storages["fast"] = {"type": "lvmthin", "content": "images,rootdir", "used": 0, "total": 500 * 1024 ** 3}
        self.sim.guests[101]["conf"]["protection"] = 1
        self.sim.jobs[0]["vmid"] = "100,200"
        for action, target, params in (("disk_move", OFF, {"disk": "scsi0", "storage": "fast"}),
                                       ("backup_protect", NODE, {"volid": BACKUP, "protected": False}),
                                       ("job_update", JOB, {"vmids": [100]}), ("job_toggle", JOB, {"enabled": False}),
                                       ("config", OFF, {"protection": False})):
            with self.subTest(action):
                code, plan = self.prepare(action, target, params)
                self.assertEqual(code, 200, plan)
                self.assertTrue(plan["confirm"])
                self.assertEqual(self.call("POST", "do", {"ticket": plan["ticket"], "confirm": ""})[0], 409)
        self.assertEqual(self.sim.writes, [])

    def test_adding_machines_to_a_schedule_is_not_typed(self):
        self.assertIsNone(self.prepare("job_update", JOB, {"vmids": [100, 200]})[1]["confirm"])

    def test_control_turned_off_while_the_state_is_read_again(self):
        plan = self.prepare("shutdown", VM)[1]
        build = api.actions.build

        def slow(*a, **k):
            out = build(*a, **k)
            self.server["control"] = False
            self.save()
            return out
        api.actions.build = slow
        self.addCleanup(setattr, api.actions, "build", build)
        self.assertEqual(self.call("POST", "do", {"ticket": plan["ticket"], "confirm": ""})[0], 403)
        self.assertEqual(self.sim.writes, [])

    def test_wrong_kind_of_value_is_a_bad_request(self):
        for params in ({"memory": [1]}, {"memory": 1e400}, {"cores": {}}):
            with self.subTest(params):
                self.assertEqual(self.prepare("config", OFF, params)[0], 400)
        self.assertEqual(self.call("GET", "guest", {"server": "lab", "vmid": [1]})[0], 400)

    def test_explore_refuses_encoded_paths(self):
        self.assertEqual(self.call("GET", "explore", {"server": "lab", "path": "/nodes/%2e%2e/version"})[0], 400)

    def test_backup_list_without_the_right_is_not_called_empty(self):
        get = self.sim._get
        self.sim._get = lambda path, q, c: {"/": {"Datastore.Audit": 1, "Sys.Audit": 1, "VM.Audit": 1}} if path == "/access/permissions" else get(path, q, c)
        out = self.call("GET", "options", {"server": "lab", "node": "pve", "kind": "backup"})[1]
        self.assertEqual(len(out["refused"]), 1, out)

    def edit(self, **more):
        return self.call("POST", "server_edit", {"server": "lab", "label": "Lab", "host": "192.0.2.7", "port": 8006, **more})[1]

    def test_old_tokens_never_follow_a_new_address(self):
        other = ":".join(["AB"] * 32)
        out = self.edit(tls="pin", fingerprint=other)
        self.assertEqual((out["new_keys"], out["token_key"], out["control_key"]), (True, "PVE_TOKEN_LAB_2", "PVE_CONTROL_LAB_2"))
        entry = self.call("GET", "status", {})[1]["registry"][0]
        self.assertFalse(entry["token"] or entry["control_token"])
        # A key left over from an earlier address is skipped, never reused.
        self.keys["PVE_TOKEN_LAB_3"] = READ_SECRET
        self.assertEqual(self.edit(host="192.0.2.8", tls="ca")["token_key"], "PVE_TOKEN_LAB_4")

    def test_same_certificate_keeps_the_tokens(self):
        out = self.edit(tls="pin", fingerprint=self.sim.fingerprint)
        self.assertEqual((out["new_keys"], out["token_key"]), (False, "PVE_TOKEN_LAB"))


class Guards(Base):
    def refused(self, code, error, out):
        self.assertEqual((out[0], out[1].get("error")), (code, error), out)
        self.assertEqual(self.sim.writes, [])

    def test_read_only_by_default(self):
        self.server["control"] = False
        self.save()
        self.refused(403, "read_only", self.prepare("start", OFF))
        code, out = self.call("POST", "server_add", {"label": "Other", "host": "192.0.2.9", "port": 8006, "tls": "pin", "fingerprint": self.sim.fingerprint})
        self.assertEqual(code, 200)
        added = next(s for s in json.loads(Path(self.ctx["state_dir"], "servers.json").read_text()) if s["id"] == out["id"])
        self.assertIs(added["control"], False)

    def test_control_removed_between_prepare_and_do(self):
        plan = self.prepare("start", OFF)[1]
        self.server["control"] = False
        self.save()
        self.refused(403, "read_only", self.call("POST", "do", {"ticket": plan["ticket"]}))

    def test_ticket_works_once(self):
        plan, _ = self.run_action("start", OFF)
        self.assertEqual(self.call("POST", "do", {"ticket": plan["ticket"]})[1]["error"], "expired")
        self.assertEqual(len(self.sim.writes), 1)

    def test_ticket_expires(self):
        plan = self.prepare("start", OFF)[1]
        api._tickets[plan["ticket"]]["until"] = time.time() - 1
        self.refused(409, "expired", self.call("POST", "do", {"ticket": plan["ticket"]}))

    def test_wrong_name_is_refused_and_burns_the_ticket(self):
        plan = self.prepare("delete", OFF)[1]
        self.assertEqual(plan["confirm"], "workshop")
        self.refused(409, "confirm", self.call("POST", "do", {"ticket": plan["ticket"], "confirm": "website"}))
        self.refused(409, "expired", self.call("POST", "do", {"ticket": plan["ticket"], "confirm": "workshop"}))

    def test_state_changed_since_prepare(self):
        plan = self.prepare("delete", OFF)[1]
        self.sim.guests[101]["status"] = "running"
        code, out = self.call("POST", "do", {"ticket": plan["ticket"], "confirm": "workshop"})
        self.assertIn(code, (400, 409))
        self.assertEqual(self.sim.writes, [], out)

    def test_danger_always_needs_the_name(self):
        for action, target, params, *_ in CASES:
            if actions.ACTIONS[action]["danger"]:
                with self.subTest(action):
                    self.assertTrue(self.prepare(action, target, params)[1].get("confirm"))

    def test_missing_right_is_named(self):
        self.sim.privs = READ | {"VM.Snapshot"}
        out = self.prepare("start", OFF)
        self.refused(403, "rights", out)
        self.assertIn("VM.PowerMgmt", out[1]["message"])

    def test_running_guest_cannot_be_deleted(self):
        self.refused(400, "bad_request", self.prepare("delete", VM))

    def test_vital_service_cannot_be_stopped(self):
        for name in ("pveproxy", "ssh", "pvedaemon"):
            self.refused(400, "bad_request", self.prepare("service", NODE, {"service": name, "do": "stop"}))

    def test_vital_restart_needs_the_name(self):
        self.assertEqual(self.prepare("service", NODE, {"service": "pveproxy", "do": "restart"})[1]["confirm"], "Lab")
        self.assertFalse(self.prepare("service", NODE, {"service": "chrony", "do": "restart"})[1]["confirm"])

    def test_hostile_values(self):
        for action, target, params in (
                ("start", {"vmid": "100/../../nodes"}, {}), ("start", {"vmid": 999}, {}), ("start", [], {}), ("start", {"vmid": None}, {}),
                ("snapshot", VM, {"snapname": "a/../b"}), ("rollback", VM, {"snapname": "../current"}), ("rollback", VM, {"snapname": "current"}),
                ("service", NODE, {"service": "../status", "do": "start"}), ("service", NODE, {"service": "chrony", "do": "exec"}),
                ("host_reboot", {"node": "../x"}, {}), ("unknown", VM, {}), ("config", VM, {"args": "-x", "hookscript": "y"}),
                ("config", VM, {"memory": "1e9"}), ("config", VM, {"name": "a\nb"}), ("disk_resize", VM, {"disk": "scsi0", "add": -5}),
                ("backup_delete", NODE, {"volid": "local-lvm:vm-100-disk-0"}), ("backup_delete", NODE, {"volid": "local:iso/debian-13.iso"}),
                ("iso_download", NODE, {"storage": "local", "url": "file:///etc/shadow", "filename": "a.iso"}),
                ("iso_download", NODE, {"storage": "local", "url": "https://example.org/a.iso", "filename": "../a.iso"}),
                ("job_create", {}, {"schedule": "03:30;id", "storage": "local", "mode": "snapshot", "vmids": [100]}),
                ("disk_add", VM, {"size": 10, "storage": "local-lvm:0,import-from=/etc/shadow"}),
                ("create_vm", NODE, {"name": "x", "os": "l26", "cores": 1, "memory": 512, "disk": 4, "storage": "local-lvm",
                                     "bridge": "vmbr0,tag=5", "iso": None})):
            with self.subTest((action, target, params)):
                code, out = self.prepare(action, target, params)
                self.assertIn(code, (400, 404), out)
                self.assertEqual(self.sim.writes, [])

    def test_template_or_protected_guest_is_kept(self):
        self.sim.guests[101]["conf"]["protection"] = 1
        self.refused(400, "bad_request", self.prepare("delete", OFF))


class Network(Base):
    def test_other_certificate_gets_no_token(self):
        self.server["fingerprint"] = ":".join(["00"] * 32)
        self.save()
        self.assertEqual(self.prepare("start", OFF)[0], 502)
        self.assertEqual(self.call("GET", "explore", {"server": "lab", "path": "/version"})[0], 502)
        self.assertEqual(self.sim.auth, [])

    def test_probe_sends_no_token(self):
        out = self.call("POST", "probe", {"host": "127.0.0.1", "port": self.sim.port})
        self.assertEqual(out[1]["fingerprint"], self.sim.fingerprint)
        self.assertEqual(self.sim.auth, [])

    def test_lost_answer_is_unknown_and_never_sent_again(self):
        plan = self.prepare("start", OFF)[1]
        self.sim.cut = True
        code, out = self.call("POST", "do", {"ticket": plan["ticket"]})
        self.assertEqual(out["state"], "unknown")
        self.assertEqual(len(self.sim.writes), 1)
        self.assertEqual(self.call("GET", "journal", {})[1]["items"][0]["state"], "unknown")

    def test_gateway_error_or_unreadable_answer_is_unknown(self):
        write, refusal = self.sim._write, __import__("simulation").Refusal
        for status in (502, 504, 596):
            ticket = self.prepare("start", OFF)[1]["ticket"]
            self.sim._write = lambda *a, status=status: (_ for _ in ()).throw(refusal(status, "gateway"))
            self.assertEqual(self.call("POST", "do", {"ticket": ticket})[1]["state"], "unknown")
            self.sim._write = write

    def test_proxmox_refusal_is_a_failure(self):
        plan = self.prepare("start", OFF)[1]
        write, self.sim._write = self.sim._write, lambda *a: (_ for _ in ()).throw(__import__("simulation").Refusal(500, "no space left"))
        out = self.call("POST", "do", {"ticket": plan["ticket"]})[1]
        self.sim._write = write
        self.assertEqual(out["state"], "failed")
        self.assertIn("no space left", out["message"])


class Journal(Base):
    def test_password_never_written(self):
        case = next(c for c in CASES if c[0] == "create_ct")
        plan, _ = self.run_action(*case[:3])
        self.assertNotIn("very-secret-9", json.dumps(plan))
        for f in Path(self.ctx["state_dir"]).iterdir():
            self.assertNotIn("very-secret-9", f.read_text(), f.name)
            self.assertNotIn(CONTROL_SECRET, f.read_text(), f.name)

    def test_damaged_journal_stays_readable(self):
        path = Path(self.ctx["state_dir"]) / "journal.jsonl"
        self.run_action("start", OFF)
        with path.open("ab") as f:
            f.write(b'{"id": "x", "\xc3')
        self.run_action("stop", VM)
        self.assertEqual([i["action"] for i in self.call("GET", "journal", {})[1]["items"]], ["stop", "start"])

    def test_full_disk_after_sending_does_not_say_nothing_happened(self):
        ticket, write, seen = self.prepare("start", OFF)[1]["ticket"], api.journal.write, []

        def full(ctx, **entry):
            seen.append(entry)
            if len(seen) > 1:
                raise OSError("disk full")
            write(ctx, **entry)
        api.journal.write = full
        self.addCleanup(setattr, api.journal, "write", write)
        self.assertEqual(self.call("POST", "do", {"ticket": ticket})[1]["state"], "started")

    def test_task_result_ends_in_the_journal(self):
        for text, state in ((None, "ok"), ("disk full", "failed")):
            self.sim.fail_next = text
            out = self.run_action("backup", CT, {"storage": "local", "mode": "snapshot"})[1][1]
            task = self.call("GET", "task", {"server": "lab", "upid": out["upid"]})[1]
            self.assertTrue(task["done"] and task["log"])
            self.assertEqual(self.call("GET", "journal", {})[1]["items"][0]["state"], state)


class Servers(Base):
    def test_new_fingerprint_turns_control_off(self):
        out = self.call("POST", "server_trust", {"server": "lab", "confirm": "Lab", "tls": "pin", "fingerprint": "AA:" * 31 + "AA"})
        self.assertEqual(out[0], 200)
        self.assertFalse(api.servers.find(self.ctx, "lab")["control"])

    def test_control_needs_name_and_working_token(self):
        self.server["control"] = False
        self.save()
        on = {"server": "lab", "on": True}
        self.assertEqual(self.call("POST", "server_control", on)[1]["error"], "confirm")
        self.keys["PVE_CONTROL_LAB"] = "33333333-3333-4333-8333-333333333333"
        self.assertEqual(self.call("POST", "server_control", {**on, "confirm": "Lab"})[0], 502)
        self.assertEqual(self.prepare("start", OFF)[1]["error"], "read_only")
        self.keys["PVE_CONTROL_LAB"] = CONTROL_SECRET
        self.assertEqual(self.call("POST", "server_control", {**on, "confirm": "Lab"})[0], 200)
        self.assertEqual(self.prepare("start", OFF)[0], 200)

    def test_broken_server_does_not_block_the_other(self):
        self.save({**self.server, "id": "dead", "label": "Dead", "port": 1})
        for sid in ("dead", "lab"):
            api._refresh(self.ctx, sid, True)
        servers = {s["key"] if "key" in s else s["id"]: s for s in self.status_servers()}
        self.assertTrue(servers["lab"]["ok"])
        self.assertFalse(servers["dead"]["ok"])

    def status_servers(self):
        out = self.call("GET", "status", {})[1]["servers"]
        return [{"id": k, **v} for k, v in out.items()] if isinstance(out, dict) else out

    def test_removed_server_id_with_token_is_not_reused(self):
        self.call("POST", "server_remove", {"server": "lab", "confirm": "Lab"})
        out = self.call("POST", "server_add", {"label": "Lab", "host": "192.0.2.66", "port": 8006, "tls": "pin", "fingerprint": self.sim.fingerprint})[1]
        self.assertNotEqual(out["id"], "lab")

    def test_rename_and_duplicates(self):
        self.assertEqual(self.call("POST", "server_edit", {"server": "lab", "label": "Workshop", "host": "127.0.0.1", "port": self.sim.port})[0], 200)
        dup = {"label": "Other", "host": "127.0.0.1", "port": self.sim.port, "tls": "pin", "fingerprint": self.sim.fingerprint}
        self.assertEqual(self.call("POST", "server_add", dup)[0], 400)


class Pages(Base):
    def test_reads_used_by_the_forms(self):
        for path, query in (("rights", {}), ("guest", {"vmid": "100"}), ("guest", {"vmid": "200"}), ("options", {"node": "pve", "kind": "place"}),
                            ("options", {"node": "pve", "kind": "iso"}), ("options", {"node": "pve", "kind": "vztmpl"}),
                            ("options", {"node": "pve", "kind": "backup"}), ("options", {"node": "pve", "kind": "templates"})):
            with self.subTest((path, query)):
                code, out = self.call("GET", path, {"server": "lab", **query})
                self.assertEqual(code, 200, out)
                self.assertNotIn(CONTROL_SECRET, json.dumps(out))

    def test_full_right_shows_nothing_missing(self):
        api._refresh(self.ctx, "lab", True)
        out = self.call("GET", "rights", {"server": "lab"})[1]
        self.assertEqual([k for k, v in out["guests"]["100"].items() if v], [])
        self.assertEqual([k for k, v in out["general"].items() if v], [])

    def test_explore_is_get_only(self):
        self.assertEqual(self.call("POST", "explore", {})[0], 404)
        self.assertEqual(self.call("DELETE", "explore")[0], 405)


class FirstUse(Base):
    """A new installation: no file, no key, then a server added from the page."""

    def setUp(self):
        super().setUp()
        Path(self.ctx["state_dir"], "servers.json").unlink()
        self.keys.clear()

    def post(self, path, **body):
        return self.call("POST", path, body)

    def add(self):
        cert = self.post("probe", host="127.0.0.1", port=self.sim.port)[1]
        self.assertFalse(cert["trusted"])
        return self.post("server_add", label="Lab", host="127.0.0.1", port=self.sim.port, tls="pin", fingerprint=cert["fingerprint"])[1]

    def states(self):
        return [(s["id"], s["state"]) for s in self.post("server_test", server="lab")[1]["steps"]]

    def test_from_nothing_to_a_read_server(self):
        self.assertEqual(self.call("GET", "status", {})[1]["registry"], [])
        added = self.add()
        self.assertEqual(self.states(), [("token", "fail")])
        self.keys[added["token_key"]] = "harness@pve!read=" + READ_SECRET
        self.assertEqual(self.states(), [("address", "ok"), ("certificate", "ok"), ("token", "ok"), ("rights", "ok")])
        api._refresh(self.ctx, "lab", True)
        out = self.call("GET", "status", {})[1]
        self.assertTrue(out["servers"]["lab"]["ok"])
        self.assertNotIn(READ_SECRET, json.dumps(out))

    def test_each_failure_has_its_step(self):
        key = self.add()["token_key"]
        self.keys[key] = "harness@pve!read=" + "0" * 8 + READ_SECRET[8:]
        self.assertEqual(self.states()[-1], ("token", "fail"))
        self.keys[key] = READ_SECRET
        perms, self.sim._get = self.sim._get, lambda path, q, c: {"/": {"VM.Audit": 1}} if path == "/access/permissions" else perms(path, q, c)
        self.assertEqual(self.states()[-1], ("rights", "warn"))
        self.server = {**self.server, "tls": "ca", "fingerprint": ""}
        self.save()
        self.assertEqual(self.states(), [("address", "ok"), ("certificate", "fail")])
        self.server["port"] = 1
        self.save()
        self.assertEqual(self.states(), [("address", "fail")])

    def test_authority_mode_never_sends_a_token_to_a_self_signed_server(self):
        self.keys["PVE_TOKEN_LAB"] = READ_SECRET
        self.server.update(tls="ca", fingerprint="")
        self.save()
        self.assertEqual(self.call("GET", "explore", {"server": "lab", "path": "/version"})[0], 502)
        self.assertEqual(self.sim.auth, [])

    def test_bad_addresses(self):
        for host in ("https://pve", "pve/api", "a b", "user@pve", "0.0.0.0", "224.0.0.1", "1.2.3", "", "pve:8006", "fe80::1%eth0"):
            with self.subTest(host):
                self.assertEqual(self.post("probe", host=host, port=8006)[0], 400)
        for port in (70000, -1, "x"):
            self.assertEqual(self.post("probe", host="192.0.2.1", port=port)[0], 400)
        self.assertEqual(self.post("server_add", label="x", host="192.0.2.1", port=8006, tls="none", fingerprint="")[0], 400)

    def test_new_address_needs_its_certificate_and_drops_control(self):
        self.save()
        edit = {"server": "lab", "label": "Lab", "host": "192.0.2.7", "port": 8006}
        self.assertEqual(self.post("server_edit", **edit)[0], 400)
        self.assertEqual(self.post("server_edit", **edit, tls="pin", fingerprint=self.sim.fingerprint)[0], 200)
        self.assertFalse(api.servers.find(self.ctx, "lab")["control"])

    def test_both_languages(self):
        for code, word in (("fr", "inconnu"), ("en", "Unknown"), ("de", "Unknown")):
            out = api.handle(self.ctx, "POST", "server_test", {"lang": code}, {"server": "x"})[1]
            self.assertIn(word, out["message"])

    def test_slow_readings_are_reused(self):
        self.keys["PVE_TOKEN_LAB"] = READ_SECRET
        self.save()
        api._refresh(self.ctx, "lab", True)
        first = len(self.sim.auth)
        api._refresh(self.ctx, "lab", False)
        self.assertLess(len(self.sim.auth) - first, first - 8)
        cached = api._load(self.ctx)["lab"]
        self.assertTrue(cached["node_details"]["pve"]["disks"] and cached["certificates"]["pve"])


if __name__ == "__main__":
    unittest.main()
