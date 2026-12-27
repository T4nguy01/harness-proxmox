"""Test bench for the page: the extension's API in front of simulated servers. Nothing reaches a real one.

Usage: python3 -I tests/bench.py [port] [empty]; answers /api/ext/proxmox/... and /api/secrets/...
With "empty", it starts like a new installation: no server, no key.
"""
import json
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proxmox"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import api  # noqa: E402
from simulation import CONTROL_SECRET, READ_SECRET, Simulation  # noqa: E402

ONE, TWO = Simulation(delay=3), Simulation(delay=3, node="pve2", version="9.3.1")
THREE = Simulation(delay=1, node="pve3")  # to be added from the page
for vmid in (101, 200):
    TWO.guests.pop(vmid, None)
TWO.guests[100]["name"] = "files"
now = int(time.time())
ONE.guests[100]["conf"]["description"] = "Public website"
for age, vmid, kind in ((2, 100, "qemu"), (9, 100, "qemu"), (40, 101, "qemu"), (3, 200, "lxc")):
    ONE.files["local"].append({"volid": f"local:backup/vzdump-{kind}-{vmid}-{age}.{'vma' if kind == 'qemu' else 'tar'}.zst", "content": "backup",
                               "format": "vma.zst" if kind == "qemu" else "tar.zst", "size": 4_800_000_000, "ctime": now - age * 86400, "vmid": vmid,
                               "subtype": kind, "protected": int(age == 9)})
ONE.jobs.append({"id": "backup-1", "enabled": 1, "vmid": "100,200", "storage": "local", "mode": "snapshot", "schedule": "02:00"})
STATE = tempfile.mkdtemp(prefix="proxmox-bench-")
KEYS = {"PVE_TOKEN_HOMELAB": READ_SECRET, "PVE_CONTROL_HOMELAB": CONTROL_SECRET, "PVE_TOKEN_OFFICE": READ_SECRET}
if "empty" in sys.argv:
    KEYS.clear()
CTX = {"id": "proxmox", "workspace": STATE, "state_dir": STATE, "secret": KEYS.get, "webhook_data": {}, "config": {}}
if "empty" not in sys.argv:
    Path(STATE, "servers.json").write_text(json.dumps([
        {"id": sid, "label": label, "host": "127.0.0.1", "port": sim.port, "tls": "pin", "fingerprint": sim.fingerprint, "control": on}
        for sid, label, sim, on in (("homelab", "Home lab", ONE, True), ("office", "Office", TWO, False))]))


class Handler(BaseHTTPRequestHandler):
    def _go(self):
        url, size = urlsplit(self.path), int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(size)
        body = json.loads(raw) if raw else None
        if url.path.startswith("/api/secrets/"):
            name = unquote(url.path.rsplit("/", 1)[1])
            if self.command == "PUT" and body.get("create") and name in KEYS:
                return self._send(409, {})
            KEYS.pop(name, None) if self.command == "DELETE" else KEYS.__setitem__(name, body["value"])
            return self._send(200, {"ok": True})
        if url.path == "/bench":  # state of the simulations, for scripts
            return self._send(200, {"port2": THREE.port, "writes": [str(w) for w in ONE.writes[-20:]]})
        out = api.handle(CTX, self.command, url.path.removeprefix("/api/ext/proxmox/"), dict(parse_qsl(url.query)), body)
        code, data = out if isinstance(out, tuple) else (200, out)
        self._send(code, data)

    do_GET = do_POST = do_PUT = do_DELETE = _go

    def _send(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", next((int(a) for a in sys.argv[1:] if a.isdigit()), 8899)), Handler).serve_forever()
