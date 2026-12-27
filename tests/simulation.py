"""Fake local Proxmox server (HTTPS, with a state): write actions are tried here, never on a real server.

In a test: `with Simulation() as sim:` then sim.port, sim.fingerprint, sim.writes, sim.auth.
"""
import json
import re
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proxmox"))
import pve  # noqa: E402

READ_SECRET = "11111111-1111-4111-8111-111111111111"
CONTROL_SECRET = "22222222-2222-4222-8222-222222222222"
GIB = 1024 ** 3
_CERT = tempfile.TemporaryDirectory()  # one certificate per process
READ = {"VM.Audit", "Sys.Audit", "Datastore.Audit", "SDN.Audit", "Pool.Audit", "Mapping.Audit"}
FULL = READ | {"VM.Allocate", "VM.Clone", "VM.Console", "VM.PowerMgmt", "VM.Snapshot", "VM.Snapshot.Rollback", "VM.Backup",
               "VM.Migrate", "VM.Config.Disk", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network",
               "VM.Config.HWType", "VM.Config.Options", "VM.Config.Cloudinit", "Datastore.AllocateSpace",
               "Datastore.AllocateTemplate", "SDN.Use", "Sys.Modify", "Sys.PowerMgmt", "Sys.AccessNetwork"}


class Refusal(Exception):
    def __init__(self, status, message, errors=None):
        super().__init__(message)
        self.status, self.errors = status, errors


class Simulation:
    def __init__(self, delay=0, node="pve", version="8.4.21", port=0):
        self.delay, self.node, self.version = delay, node, version
        self.lock = threading.RLock()
        self.privs = set(FULL)
        self.writes, self.auth = [], []
        self.cut = False          # runs the write, then cuts without an answer
        self.fail_next = None     # failure text of the next task
        self.tasks, self.jobs, self.seq = [], [], 0
        now = int(time.time())
        self.guests = {
            100: self._guest("qemu", "website", "running", 4, 4096, 64, {
                "scsi0": "local-lvm:vm-100-disk-0,size=64G", "scsihw": "virtio-scsi-pci", "ide2": "none,media=cdrom",
                "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "onboot": 1, "ostype": "l26", "agent": "1"}),
            101: self._guest("qemu", "workshop", "stopped", 2, 2048, 32, {
                "scsi0": "local-lvm:vm-101-disk-0,size=32G", "scsihw": "virtio-scsi-pci",
                "net0": "virtio=BC:24:11:00:00:02,bridge=vmbr0", "onboot": 0, "ostype": "l26"}),
            200: self._guest("lxc", "dns", "running", 1, 512, 8, {
                "rootfs": "local-lvm:vm-200-disk-0,size=8G", "swap": 512, "unprivileged": 1, "onboot": 1,
                "net0": "name=eth0,bridge=vmbr0,ip=dhcp", "ostype": "debian"}),
        }
        self.guests[100]["snapshots"]["before-update"] = {"name": "before-update", "description": "Before the update",
                                                       "snaptime": now - 9 * 86400}
        self.storages = {
            "local": {"type": "dir", "content": "iso,vztmpl,backup", "used": 41 * GIB, "total": 94 * GIB},
            "local-lvm": {"type": "lvmthin", "content": "images,rootdir", "used": 310 * GIB, "total": 794 * GIB}}
        self.files = {"local": [
            {"volid": "local:iso/debian-13.iso", "content": "iso", "format": "iso", "size": 700 * 1024 ** 2, "ctime": now},
            {"volid": "local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst", "content": "vztmpl", "format": "tzst",
             "size": 130 * 1024 ** 2, "ctime": now},
            self._backup("qemu", 101, now - 3 * 86400), self._backup("lxc", 200, now - 86400)], "local-lvm": []}
        self.services = [{"service": s, "name": s, "desc": d, "state": st, "active-state": "active" if st == "running" else "inactive",
                          "unit-state": "enabled"} for s, d, st in (
            ("pveproxy", "PVE API Proxy Server", "running"), ("pvedaemon", "PVE API Daemon", "running"),
            ("ssh", "OpenBSD Secure Shell server", "running"), ("chrony", "NTP client/server", "running"),
            ("postfix", "Postfix Mail Transport Agent", "dead"))]
        self._task("vzdump", "200", "root@pam", start=now - 86400, end=now - 86340)
        self._task("qmstart", "100", "root@pam", start=now - 7200, end=now - 7190)
        self._serve(port)

    # --- data ---
    def _guest(self, kind, name, status, cores, memory, disk, conf):
        conf = {"cores": cores, "memory": str(memory), ("name" if kind == "qemu" else "hostname"): name, **conf}
        return {"type": kind, "status": status, "conf": conf, "snapshots": {}, "since": int(time.time()) - 93000, "disk": disk,
                "template": 0, "paused": False}

    def _backup(self, kind, vmid, when):
        ext = "vma.zst" if kind == "qemu" else "tar.zst"
        stamp = time.strftime("%Y_%m_%d-%H_%M_%S", time.localtime(when))
        return {"volid": f"local:backup/vzdump-{kind}-{vmid}-{stamp}.{ext}", "content": "backup", "format": ext, "size": 3 * GIB,
                "ctime": int(when), "vmid": vmid, "subtype": kind, "notes": "", "protected": 0}

    def _task(self, kind, target, user="harness-control@pve!control", start=None, end=None, ok="OK"):
        self.seq += 1
        start = start or int(time.time())
        upid = f"UPID:{self.node}:{self.seq:08X}:{self.seq:08X}:{start:08X}:{kind}:{target}:{user}:"
        self.tasks.insert(0, {"upid": upid, "type": kind, "id": str(target), "user": user, "node": self.node, "starttime": start,
                              "end": end if end is not None else time.time() + self.delay, "exit": ok})
        return upid

    def _launch(self, kind, target):
        text, self.fail_next = self.fail_next, None
        return self._task(kind, target, ok=text or "OK")

    def _task_view(self, t):
        out = {k: t[k] for k in ("upid", "type", "id", "user", "node", "starttime")}
        if t["end"] <= time.time():
            out.update(endtime=int(t["end"]), status=t["exit"])
        return out

    # --- reading ---
    def _resources(self):
        out = [{"type": "node", "id": f"node/{self.node}", "node": self.node, "status": "online", "cpu": 0.12, "maxcpu": 4,
                "mem": 11 * GIB, "maxmem": 16 * GIB, "uptime": 860000, "disk": 20 * GIB, "maxdisk": 94 * GIB}]
        for vmid, g in self.guests.items():
            on = g["status"] == "running"
            mem = int(g["conf"].get("memory", 512)) * 1024 ** 2
            out.append({"type": g["type"], "id": f"{g['type']}/{vmid}", "vmid": vmid, "node": self.node, "status": g["status"],
                        "name": g["conf"].get("name") or g["conf"].get("hostname"), "cpu": 0.07 if on else 0,
                        "maxcpu": int(g["conf"].get("cores", 1)), "mem": int(mem * .6) if on else 0, "maxmem": mem,
                        "maxdisk": g["disk"] * GIB, "disk": 0, "uptime": int(time.time()) - g["since"] if on else 0,
                        "tags": g["conf"].get("tags", ""), "template": g["template"]})
        for sid, s in self.storages.items():
            out.append({"type": "storage", "id": f"storage/{self.node}/{sid}", "storage": sid, "node": self.node, "status": "available",
                        "disk": s["used"], "maxdisk": s["total"], "plugintype": s["type"], "content": s["content"]})
        return out

    def _get(self, path, q, control):
        privs = self.privs if control else READ
        if path == "/version":
            return {"version": self.version, "release": self.version[:3], "repoid": "simulation"}
        if path == "/access/permissions":
            return {"/": {p: 1 for p in privs}}
        if path == "/cluster/resources":
            return self._resources()
        if path == "/cluster/nextid":
            return str(next(i for i in range(100, 1000) if i not in self.guests))
        if path == "/cluster/backup":
            return self.jobs
        if path == "/cluster/backup-info/not-backed-up":
            seen = {v for j in self.jobs for v in (map(str, self.guests) if j.get("all") else str(j.get("vmid", "")).split(","))}
            return [{"vmid": v, "name": g["conf"].get("name") or g["conf"].get("hostname"), "type": g["type"]}
                    for v, g in self.guests.items() if str(v) not in seen]
        if path == "/cluster/status":
            return [{"type": "node", "name": self.node, "online": 1, "local": 1}]
        if path in ("/cluster/ha/resources", "/cluster/firewall/rules"):
            return []
        m = re.fullmatch(rf"/nodes/{self.node}/(.+)", path)
        if not m:
            raise Refusal(501, f"Method 'GET {path}' not implemented")
        return self._get_node(m[1], q, privs)

    def _get_node(self, p, q, privs):
        if p == "status":
            return {"uptime": 860000, "cpu": 0.12, "loadavg": ["0.42", "0.38", "0.30"], "pveversion": f"pve-manager/{self.version}",
                    "kversion": "Linux 6.8.12-pve", "memory": {"used": 11 * GIB, "total": 16 * GIB, "free": 5 * GIB},
                    "swap": {"used": 0, "total": 8 * GIB}, "rootfs": {"used": 20 * GIB, "total": 94 * GIB, "avail": 74 * GIB},
                    "cpuinfo": {"model": "Intel N100", "cpus": 4, "sockets": 1, "cores": 4}}
        if p == "disks/list":
            return [{"devpath": "/dev/nvme0n1", "model": "Simulated disk", "size": 1000 * 10 ** 9, "health": "PASSED", "wearout": 92,
                     "type": "nvme", "used": "LVM", "serial": "SIMULATION"}]
        if p == "services":
            return self.services
        if p == "tasks":
            return [self._task_view(t) for t in self.tasks][:int(q.get("limit", 50))]
        if p == "apt/update":
            if "Sys.Modify" not in privs:
                raise Refusal(403, "Permission check failed (/nodes/pve, Sys.Modify)")
            return [{"Package": "pve-manager", "Title": "Proxmox VE", "OldVersion": self.version, "Version": "8.4.22"}]
        if p == "network":
            net = [{"iface": "vmbr0", "type": "bridge", "active": 1, "autostart": 1, "cidr": "192.0.2.10/24", "gateway": "192.0.2.1",
                    "bridge_ports": "eno1"}, {"iface": "eno1", "type": "eth", "active": 1}]
            return net[:1] if q.get("type") else net
        if p == "rrddata":
            now = int(time.time())
            return [{"time": now - 1800 * i, "cpu": .1 + .05 * (i % 5), "memused": (10 + i % 3) * GIB, "memtotal": 16 * GIB}
                    for i in range(48, 0, -1)]
        if p == "certificates/info":
            return [{"filename": "pve-ssl.pem", "notafter": int(time.time()) + 400 * 86400, "subject": "simulation"}]
        if p in ("hardware/pci", "disks/zfs", "disks/lvmthin", "replication", "firewall/rules"):
            return []
        if p == "aplinfo":
            return [{"template": "debian-13-standard_13.1-1_amd64.tar.zst", "headline": "Debian 13 (standard)", "os": "debian-13",
                     "section": "system", "package": "debian-13-standard"},
                    {"template": "alpine-3.22-default_20250617_amd64.tar.xz", "headline": "Alpine 3.22", "os": "alpine",
                     "section": "system", "package": "alpine"}]
        if p == "storage":
            return [{"storage": s, "type": v["type"], "content": v["content"], "active": 1, "enabled": 1, "used": v["used"],
                     "total": v["total"], "avail": v["total"] - v["used"]} for s, v in self.storages.items()
                    if not q.get("content") or q["content"] in v["content"].split(",")]
        if m := re.fullmatch(r"storage/([^/]+)/content", p):
            return [f for f in self.files.get(m[1], []) if not q.get("content") or f["content"] == q["content"]]
        if m := re.fullmatch(r"tasks/([^/]+)/(status|log)", p):
            t = next((t for t in self.tasks if t["upid"] == unquote(m[1])), None)
            if not t:
                raise Refusal(500, "no such task")
            v = self._task_view(t)
            if m[2] == "status":
                done = "endtime" in v
                return {**v, "status": "stopped" if done else "running", **({"exitstatus": t["exit"]} if done else {})}
            lines = [f"starting {t['type']} {t['id']}", "copying data"]
            if "endtime" in v:
                lines.append("TASK OK" if t["exit"] == "OK" else "TASK ERROR: " + t["exit"])
            return [{"n": i + 1, "t": x} for i, x in enumerate(lines)]
        m = re.fullmatch(r"(qemu|lxc)/(\d+)/(config|status/current|snapshot|feature)", p)
        if not m:
            raise Refusal(501, f"GET {p} is not in the simulation")
        g = self._find(m[1], m[2])
        if m[3] == "config":
            return {**g["conf"], "digest": str(abs(hash(json.dumps(g["conf"], sort_keys=True))))}
        if m[3] == "status/current":
            return {"status": g["status"], "qmpstatus": "paused" if g["paused"] else g["status"], "vmid": int(m[2])}
        if m[3] == "feature":
            return {"hasFeature": 1, "nodes": [self.node]}
        return [*g["snapshots"].values(), {"name": "current", "description": "You are here!"}]

    def _find(self, kind, vmid):
        g = self.guests.get(int(vmid))
        if not g or g["type"] != kind:
            raise Refusal(500, f"Configuration file 'nodes/{self.node}/{kind}/{vmid}.conf' does not exist")
        return g

    # --- writing ---
    def _write(self, method, path, f):
        n = f"/nodes/{self.node}"
        if m := re.fullmatch(r"/cluster/backup(?:/([^/]+))?", path):
            return self._write_job(method, m[1], f)
        if not path.startswith(n + "/"):
            raise Refusal(501, f"Method '{method} {path}' not implemented")
        p = path[len(n) + 1:]
        if m := re.fullmatch(r"(qemu|lxc)/(\d+)(?:/(.+))?", p):
            return self._write_guest(method, m[1], int(m[2]), m[3] or "", f)
        if m := re.fullmatch(r"(qemu|lxc)", p):
            return self._create(m[1], f)
        if p == "vzdump" and method == "POST":
            for v in (list(self.guests) if f.get("all") else [int(x) for x in f["vmid"].split(",")]):
                self.files["local"].append(self._backup(self.guests[v]["type"], v, time.time()))
            return self._launch("vzdump", f.get("vmid", ""))
        if m := re.fullmatch(r"storage/([^/]+)/content/(.+)", p):
            volid = unquote(m[2])
            item = next((x for x in self.files[m[1]] if x["volid"] == volid), None)
            if not item:
                raise Refusal(500, "volume does not exist")
            if method == "PUT":
                item.update(protected=int(f.get("protected", 0)))
                return None
            self.files[m[1]].remove(item)
            return self._launch("imgdel", volid)
        if re.fullmatch(r"storage/[^/]+/download-url", p):
            return self._launch("download", f["filename"])
        if p == "aplinfo":
            return self._launch("download", f["template"])
        if p in ("startall", "stopall"):
            for g in self.guests.values():
                g["status"] = "running" if p == "startall" else "stopped"
            return self._launch(p, "")
        if p == "status":
            if f.get("command") not in ("reboot", "shutdown"):
                raise Refusal(400, "Parameter verification failed.", {"command": "invalid"})
            return None
        if p == "apt/update":
            return self._launch("aptupdate", "")
        if m := re.fullmatch(r"services/([^/]+)/(start|stop|restart|reload)", p):
            s = next(x for x in self.services if x["service"] == m[1])
            s["state"] = "dead" if m[2] == "stop" else "running"
            return self._launch("srv" + m[2], m[1])
        if method == "DELETE" and (m := re.fullmatch(r"tasks/(.+)", p)):
            t = next(x for x in self.tasks if x["upid"] == unquote(m[1]))
            t.update(end=time.time(), exit="interrupted by signal")
            return None
        raise Refusal(501, f"{method} {p} is not in the simulation")

    def _write_job(self, method, jid, f):
        if method == "POST":
            self.seq += 1
            self.jobs.append({"id": f"backup-{self.seq:08x}-0001", "enabled": 1, **self._ints(f)})
            return None
        job = next((j for j in self.jobs if j["id"] == jid), None)
        if not job:
            raise Refusal(500, f"No such job '{jid}'")
        if method == "DELETE":
            self.jobs.remove(job)
        else:
            for k in filter(None, f.pop("delete", "").split(",")):
                job.pop(k, None)
            job.update(self._ints(f))
        return None

    @staticmethod
    def _ints(f):
        return {k: int(v) if k in ("enabled", "all") else v for k, v in f.items()}

    def _create(self, kind, f):
        vmid = int(f["vmid"])
        source = f.get("archive") or (f.get("ostemplate") if f.get("restore") else None)
        if vmid in self.guests and not f.get("force"):
            raise Refusal(500, f"unable to create VM {vmid} - VM {vmid} already exists")
        name = f.get("name") or f.get("hostname") or f"restored-{vmid}"
        if not source or vmid not in self.guests:
            self.guests[vmid] = self._guest(kind, name, "stopped", int(f.get("cores", 1)), int(f.get("memory", 512)), 8, {
                k: v for k, v in f.items() if k not in ("vmid", "password", "start", "archive", "ostemplate", "restore", "force")})
        if f.get("start") == "1":
            self.guests[vmid].update(status="running", since=int(time.time()))
        return self._launch(("qmrestore" if kind == "qemu" else "vzrestore") if source else ("qmcreate" if kind == "qemu" else "vzcreate"), vmid)

    def _write_guest(self, method, kind, vmid, p, f):
        g, pre = self._find(kind, vmid), "qm" if kind == "qemu" else "vz"
        if m := re.fullmatch(r"status/(\w+)", p):
            do = m[1]
            if do == "start" and g["status"] == "running":
                raise Refusal(500, f"VM {vmid} already running")
            if do in ("start", "reboot", "reset"):
                g.update(status="running", since=int(time.time()))
            elif do in ("stop", "shutdown"):
                g.update(status="stopped", paused=False)
            elif do == "suspend":
                g.update(paused=True) if not f.get("todisk") else g.update(status="stopped")
            elif do == "resume":
                g["paused"] = False
            return self._launch(pre + do, vmid)
        if p == "snapshot":
            g["snapshots"][f["snapname"]] = {"name": f["snapname"], "description": f.get("description", ""),
                                             "snaptime": int(time.time()), "vmstate": int(f.get("vmstate", 0))}
            return self._launch(pre + "snapshot", vmid)
        if m := re.fullmatch(r"snapshot/([^/]+)(/rollback)?", p):
            if m[1] not in g["snapshots"]:
                raise Refusal(500, f"snapshot '{m[1]}' does not exist")
            if m[2]:
                return self._launch(pre + "rollback", vmid)
            del g["snapshots"][m[1]]
            return self._launch(pre + "delsnapshot", vmid)
        if p == "clone":
            new = int(f["newid"])
            if new in self.guests:
                raise Refusal(500, "already exists")
            self.guests[new] = self._guest(kind, f.get("name") or f.get("hostname"), "stopped", int(g["conf"]["cores"]),
                                           int(g["conf"]["memory"]), g["disk"], {k: v for k, v in g["conf"].items() if k not in ("name", "hostname", "cores", "memory")})
            return self._launch(pre + "clone", vmid)
        if p == "template":
            g["template"] = 1
            return self._launch(pre + "template", vmid) if kind == "qemu" else None
        if p == "config":
            for k in filter(None, f.pop("delete", "").split(",")):
                g["conf"].pop(k, None)
            f.pop("digest", None)
            g["conf"].update(f)
            return self._launch("qmconfig", vmid) if method == "POST" else None
        if p == "resize":
            add = int(f["size"].strip("+G"))
            g["conf"][f["disk"]] = re.sub(r"size=(\d+)G", lambda m: f"size={int(m[1]) + add}G", g["conf"][f["disk"]])
            return self._launch("resize", vmid)
        if p in ("move_disk", "move_volume"):
            return self._launch("qmmove" if kind == "qemu" else "move_volume", vmid)
        if p == "migrate":
            return self._launch(pre + "migrate", vmid)
        if p == "" and method == "DELETE":
            if g["status"] == "running":
                raise Refusal(500, f"VM {vmid} is running - destroy failed")
            del self.guests[vmid]
            return self._launch(pre + "destroy", vmid)
        raise Refusal(501, f"{method} {p} is not in the simulation")

    # --- server ---
    def _serve(self, port):
        crt, key = Path(_CERT.name, "c.pem"), Path(_CERT.name, "k.pem")
        crt.exists() or subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                        "-subj", "/CN=simulation", "-keyout", key, "-out", crt], check=True, capture_output=True)
        self.fingerprint = pve.fingerprint_of_der(ssl.PEM_cert_to_DER_cert(crt.read_text()))
        sim = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _run(self):
                url = urlsplit(self.path)
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                form = {k: v[-1] for k, v in parse_qs(url.query + "&" + body, keep_blank_values=True).items() if k}
                path, auth = url.path.removeprefix("/api2/json"), self.headers.get("Authorization", "")
                cut = False
                with sim.lock:
                    sim.auth.append(auth)
                    control = auth == f"PVEAPIToken={pve.CONTROL_TOKEN_ID}={CONTROL_SECRET}"
                    try:
                        if not control and auth != f"PVEAPIToken={pve.TOKEN_ID}={READ_SECRET}":
                            raise Refusal(401, "invalid token value!")
                        if self.command == "GET":
                            data = sim._get(unquote(path) if "/tasks/" not in path else path, form, control)
                        else:
                            if not control:
                                raise Refusal(403, "Permission check failed")
                            sim.writes.append((self.command, path, dict(form)))
                            data, cut = sim._write(self.command, path, form), sim.cut
                        code, reason, out = 200, "OK", {"data": data}
                    except Refusal as e:
                        code, reason, out = e.status, str(e), {"data": None, **({"errors": e.errors} if e.errors else {})}
                if cut:
                    self.close_connection = True
                    self.connection.close()
                    return
                raw = json.dumps(out).encode()
                self.send_response(code, reason)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = do_DELETE = _run

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *a):
                pass

        self.http = Server(("127.0.0.1", port), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(crt, key)
        self.http.socket = tls.wrap_socket(self.http.socket, server_side=True)
        self.port = self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
