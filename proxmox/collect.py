"""Read-only collection of one Proxmox VE server, and its summary for the page.

A refused or failed reading does not stop the collection: it is noted in "unavailable".
Texts kept in the cache are stored in both languages.
"""
import re
import time

from lang import Both
from pve import Pve, PveError

SECRET_KEYS = re.compile(r"(token|secret|passw|priv.?key|api.?key|^key$)", re.I)
STORAGE_ALERT_PCT = 85
CERT_ALERT_DAYS = 30
SNAPSHOT_OLD_DAYS = 90
SSD_WEAR_ALERT = 20       # remaining "wearout", in %
NODE_MEM_ALERT_PCT = 90
MAX_GUEST_READS = 60      # machines read one by one, per collection
SLOW_LIFE = 1800          # seconds: disks, network, certificates... are read again only after this
DEADLINE = 90             # seconds: past this, the collection keeps what it has
DAY = 86400
CONSOLE_TASKS = ("vncproxy", "vncshell", "spiceproxy", "termproxy")  # consoles: not failures
# Slow and rarely changing readings of a node: key -> path
SLOW = {"disks": "disks/list", "updates": "apt/update", "network": "network", "pci": "hardware/pci", "zfs": "disks/zfs",
        "lvmthin": "disks/lvmthin", "certs": "certificates/info", "services": "services", "replication": "replication",
        "firewall": "firewall/rules"}


def mask(obj):
    """Replaces with *** the values whose key looks like a secret."""
    if isinstance(obj, dict):
        return {k: ("***" if SECRET_KEYS.search(str(k)) else mask(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask(x) for x in obj]
    return obj


def alert(level, code, en, fr):
    """code is stable: the page and other programs rely on it, never on the text."""
    return {"level": level, "code": code, "text": {"en": en, "fr": fr}}


def build_alerts(now, nodes, storages, missing, node_details, guests_snapshots, certs_by_node, guests=(), configs=None):
    """Pure function, tested without a network."""
    out = []

    def add(*a):
        out.append(alert(*a))

    for n in nodes:
        name = n.get("name")
        if n.get("status") != "online":
            add("error", "node_offline", f"Node {name} is offline", f"Nœud {name} hors ligne")
        elif n.get("maxmem") and (n.get("mem") or 0) * 100 / n["maxmem"] >= NODE_MEM_ALERT_PCT:
            add("warn", "node_memory", f"Node {name}: memory above {NODE_MEM_ALERT_PCT}%", f"Nœud {name} : mémoire au-delà de {NODE_MEM_ALERT_PCT} %")
    for g in guests:
        conf = (configs or {}).get(str(g.get("vmid"))) or {}
        if conf.get("onboot") and not conf.get("template") and g.get("status") not in ("running", "paused"):
            label = g.get("name") or f"VM {g.get('vmid')}"
            add("warn", "guest_stopped", f"{label} is stopped although it must start with the server", f"{label} arrêtée alors qu'elle doit démarrer avec le serveur")
    shared = set()
    for s in storages:
        name = s.get("storage")
        if s.get("status") not in (None, "available"):
            add("error", "storage_down", f"Storage {name} is unavailable ({s.get('node')})", f"Stockage {name} indisponible ({s.get('node')})")
        maxd = s.get("maxdisk") or 0
        if maxd and (s.get("disk") or 0) * 100 / maxd >= STORAGE_ALERT_PCT:
            if s.get("shared"):  # the same storage is listed once per node
                if name in shared:
                    continue
                shared.add(name)
            pct = round(s["disk"] * 100 / maxd)
            add("warn", "storage_full", f"Storage {name} is {pct}% full", f"Stockage {name} rempli à {pct} %")
    for m in missing:
        label = m.get("name") or f"VM {m.get('vmid')}"
        add("warn", "no_backup", f"{label} has no scheduled backup", f"{label} sans sauvegarde planifiée")
    for node, d in node_details.items():
        for disk in d.get("disks") or []:
            dev, wear = disk.get("devpath"), disk.get("wearout")
            if str(disk.get("health", "")).upper() == "FAILED":
                add("error", "disk_failed", f"{node}: disk {dev} fails its SMART check", f"{node} : disque {dev} en échec SMART")
            if isinstance(wear, (int, float)) and 0 <= wear < SSD_WEAR_ALERT:
                add("warn", "disk_worn", f"{node}: disk {dev} is worn, {wear}% left", f"{node} : disque {dev} usé, reste {wear} %")
        for t in d.get("tasks") or []:
            status = t.get("status")
            if (t.get("type") not in CONSOLE_TASKS and t.get("endtime") and status not in (None, "", "OK")
                    and now - t["endtime"] < DAY):
                warn = str(status).startswith("WARNINGS")
                when = time.strftime("%d/%m %H:%M", time.localtime(t["endtime"]))
                iso = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["endtime"]))
                what = " ".join(str(x) for x in (t.get("type"), t.get("id")) if x)
                add("warn" if warn else "error", "task_failed",
                    f"{node}: task {what} of {iso} " + ("ended with warnings" if warn else f"failed ({status})"),
                    f"{node} : tâche {what} du {when} " + ("terminée avec avertissements" if warn else f"en échec ({status})"))
        n = len(d.get("updates") or [])
        if n:
            add("info", "updates", f"{node}: {n} update{'s' if n > 1 else ''} waiting", f"{node} : {n} {'mises' if n > 1 else 'mise'} à jour en attente")
    for node, certs in certs_by_node.items():
        for c in certs or []:
            na = c.get("notafter")
            if na and na - now < CERT_ALERT_DAYS * DAY:
                add("warn", "certificate", f"{node}: certificate {c.get('filename')} expires soon", f"{node} : certificat {c.get('filename')} expire bientôt")
    for vmid, snaps in guests_snapshots.items():
        for s in snaps:
            st, name = s.get("snaptime"), s.get("name")
            if name != "current" and st and now - st > SNAPSHOT_OLD_DAYS * DAY:
                add("info", "old_snapshot", f"{vmid}: snapshot “{name}” is more than {SNAPSHOT_OLD_DAYS} days old", f"{vmid} : instantané « {name} » de plus de {SNAPSHOT_OLD_DAYS} jours")
    order = {"error": 0, "warn": 1, "info": 2}
    out.sort(key=lambda a: order.get(a["level"], 3))
    return out


class Reader:
    """Reads with the reading token; if Proxmox refuses (403), tries the control token when it is on."""

    def __init__(self, main, extra=None):
        self.main, self.extra = main, extra
        self.unavailable, self.end = {}, time.monotonic() + DEADLINE

    def get(self, path, params=None):
        try:
            return self.main.get(path, params)
        except PveError as exc:
            if exc.status != 403 or not self.extra:
                raise
            return self.extra.get(path, params)

    def attempt(self, path, params=None):
        """None when the reading fails; the reason is kept."""
        if time.monotonic() > self.end:
            self.unavailable[path] = Both("not read: the server is too slow", "non lu : serveur trop lent").data()
            return None
        try:
            return self.get(path, params)
        except PveError as exc:
            self.unavailable[path] = exc.text.data()
            return None

    def close(self):
        for p in (self.main, self.extra):
            if p:
                p.close()


def failed(sid, text, code="", now=None):
    return {"server": sid, "fetched_at": now or int(time.time()), "ok": False, "error": text.data(), "error_code": code}


def collect_server(sid, main, extra=None, before=None, full=True):
    """main, extra: Pve clients. before: previous result, whose slow readings are reused when full is False."""
    now, pve = int(time.time()), Reader(main, extra)
    try:
        version = pve.get("/version")
        resources = pve.get("/cluster/resources")  # without it there is nothing to show: a real failure
        return mask(_collect(sid, now, pve, version, resources or [], before or {}, full))
    except PveError as exc:
        return failed(sid, exc.text, exc.code, now)
    finally:
        pve.close()


def _node(pve, name, before, full):
    base, d = f"/nodes/{name}/", {}
    d["status"] = pve.attempt(base + "status")
    d["tasks"] = pve.attempt(base + "tasks", {"limit": 50})
    old = before.get(name) or {}
    if full or not old:
        for key, path in SLOW.items():
            d[key] = pve.attempt(base + path)  # None = could not be read
        d["certs"] = [{k: v for k, v in c.items() if k != "pem"} for c in d["certs"] or []]
    else:
        d.update({key: old.get(key) for key in SLOW})
    points = pve.attempt(base + "rrddata", {"timeframe": "day"}) or []
    d["history"] = [{"t": p.get("time"), "cpu": p.get("cpu"), "mem": p.get("memused"), "maxmem": p.get("memtotal")} for p in points]
    return d


def _collect(sid, now, pve, version, resources, before, full):
    full = full or not before.get("ok") or now - before.get("slow_at", 0) > SLOW_LIFE
    nodes = [{**r, "name": r.get("node")} for r in resources if r.get("type") == "node"]
    guests = [r for r in resources if r.get("type") in ("qemu", "lxc")]
    storages = [r for r in resources if r.get("type") == "storage"]
    missing = pve.attempt("/cluster/backup-info/not-backed-up") or []
    jobs = pve.attempt("/cluster/backup") or []
    old = before.get("node_details") or {}
    details = {n["name"]: _node(pve, n["name"], old, full) for n in nodes if n.get("status") == "online"}
    if not full:  # keep the reasons of the slow readings that were not tried again
        slow = {f"/nodes/{n}/{p}" for n in details for p in SLOW.values()}
        pve.unavailable.update({k: v for k, v in (before.get("unavailable") or {}).items() if k in slow})
    certs = {n: d.pop("certs") or [] for n, d in details.items()} if full else before.get("certificates") or {}
    for d in details.values():
        d.pop("certs", None)
    cluster = {"ha": pve.attempt("/cluster/ha/resources"), "status": pve.attempt("/cluster/status"),
               "firewall": pve.attempt("/cluster/firewall/rules")}

    configs, snapshots = {}, {}
    for g in guests[:MAX_GUEST_READS]:
        base, vmid = f"/nodes/{g.get('node')}/{g.get('type')}/{g.get('vmid')}", str(g.get("vmid"))
        if g.get("node") not in details:
            continue
        conf = pve.attempt(base + "/config")
        if conf:
            configs[vmid] = {k: v for k, v in conf.items() if k not in ("description", "digest")}
        if g.get("type") == "qemu" and g.get("status") == "running":  # a paused machine is listed as "running"
            if (pve.attempt(base + "/status/current") or {}).get("qmpstatus") in ("paused", "suspended"):
                g["status"] = "paused"
        snaps = pve.attempt(base + "/snapshot")
        if snaps:
            snapshots[vmid] = snaps

    alerts = build_alerts(now, nodes, storages, missing, details, snapshots, certs, guests, configs)
    # An empty list caused by a failed reading does not mean "all is well".
    needed = ["/cluster/backup-info/not-backed-up"] + [f"/nodes/{n}/{p}" for n in details for p in ("disks/list", "tasks")]
    incomplete = not nodes or any(k in pve.unavailable for k in needed)
    if incomplete:
        alerts.insert(0, alert("warn", "incomplete", "Incomplete reading: some alerts may be missing", "Lecture incomplète : des alertes peuvent manquer"))
    if len(guests) > MAX_GUEST_READS:
        alerts.append(alert("info", "many_guests", f"Settings and snapshots are read for the first {MAX_GUEST_READS} machines only",
                            f"Réglages et instantanés lus pour les {MAX_GUEST_READS} premières machines seulement"))

    def pick(rows, *keys):
        return [{k: r.get(k) for k in keys} for r in rows]

    return {
        "server": sid, "fetched_at": now, "slow_at": now if full else before.get("slow_at", 0), "ok": True, "error": None,
        "version": version.get("version") if isinstance(version, dict) else None,
        "nodes": pick(nodes, "name", "status", "cpu", "maxcpu", "mem", "maxmem", "uptime"),
        "guests": pick(guests, "vmid", "name", "type", "node", "status", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk",
                       "uptime", "tags", "template", "lock"),
        "storages": pick(storages, "storage", "node", "type", "status", "disk", "maxdisk", "content", "shared"),
        "backups": {"jobs": len(jobs), "job_list": jobs, "missing": missing},
        "node_details": details, "snapshots": snapshots, "configs": configs, "cluster": cluster, "certificates": certs,
        "alerts": alerts, "incomplete": incomplete, "unavailable": pve.unavailable,
    }


# --- connection test ---------------------------------------------------------------------------------
# What the read-only role (PVEAuditor) gives, and what is missing without it.
NEEDED = (("/", "Sys.Audit", "servers, disks and tasks", "serveurs, disques et tâches"),
          ("/vms", "VM.Audit", "virtual machines and containers", "machines virtuelles et conteneurs"),
          ("/storage", "Datastore.Audit", "storages and backups", "stockages et sauvegardes"))


def test_server(pve, held):
    """Tries address, certificate, token then rights. Returns the steps, in order, the last one being the first failure."""
    steps = []

    def step(sid, state, text):
        steps.append({"id": sid, "state": state, "text": str(text)})

    where = {"token": "token", "bad_token": "token", "no_token": "token", "rights": "rights", "certificate": "certificate", "fingerprint": "certificate"}
    try:
        version = (pve.get("/version") or {}).get("version")
        perms = pve.get("/access/permissions") or {}
    except PveError as exc:
        at = where.get(exc.code, "address")
        order = ("address", "certificate", "token", "rights")
        if exc.code not in ("no_token", "bad_token"):  # nothing was tried in these two cases
            for sid in order[:order.index(at)]:
                step(sid, "ok", OK[sid])
        step(at, "fail", exc)
        return steps
    finally:
        pve.close()
    step("address", "ok", Both(f"Proxmox VE {version} answers", f"Proxmox VE {version} répond"))
    step("certificate", "ok", OK["certificate"])
    step("token", "ok", OK["token"])
    lacking = [(p, en, fr) for path, p, en, fr in NEEDED if p not in held(perms, path)]
    if lacking:
        names = ", ".join(p for p, _, _ in lacking)
        step("rights", "warn", Both(f"Missing rights: {names}. Not visible: " + "; ".join(en for _, en, _ in lacking) + ".",
                                    f"Droits manquants : {names}. Invisible : " + " ; ".join(fr for _, _, fr in lacking) + "."))
    else:
        step("rights", "ok", OK["rights"])
    return steps


OK = {"address": Both("The address answers", "L'adresse répond"),
      "certificate": Both("Certificate verified", "Certificat vérifié"),
      "token": Both("Token accepted", "Jeton accepté"),
      "rights": Both("Reading rights complete", "Droits de lecture complets")}
