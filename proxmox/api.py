"""API of the Proxmox extension: reading, and control of the servers where it is on.

Harness already requires a signed-in session and, except for GET, the X-Maxxing header (protection against other sites).
A write takes two calls: POST prepare (reads the state again, returns a ticket) then POST do (checks again, sends).
"""
import json
import secrets
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).parent))
# Harness keeps modules in memory: forget them so that "reload" takes the current code.
for _m in ("collect", "actions", "servers", "journal", "pve", "lang"):
    sys.modules.pop(_m, None)
import actions  # noqa: E402
import collect  # noqa: E402
import journal  # noqa: E402
import lang  # noqa: E402
import servers  # noqa: E402
from lang import Both, tr  # noqa: E402
from pve import Pve, PveError, norm_token, probe  # noqa: E402

STALE = 300        # seconds before a new collection
TICKET_LIFE = 120  # seconds to confirm an action
MAX_TICKETS = 50

_lock = threading.Lock()
_running, _again = set(), set()
_tickets = {}
_mine = threading.local()  # connections opened by the current request, closed at its end


class Refused(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.answer = (status, {"error": code, "message": message})


# --- access to the servers ------------------------------------------------------------------------
def _client(ctx, server, control=False):
    token = ctx["secret"]((servers.control_key if control else servers.token_key)(server))
    pve = Pve(server["host"], token, server.get("fingerprint"), server["port"], servers.ids(server)[control], server.get("tls", "pin"))
    if hasattr(_mine, "opened"):
        _mine.opened.append(pve)
    return pve


def _controller(ctx, server):
    label = server["label"]
    if server.get("control") is not True:
        raise Refused(403, "read_only", tr(f"{label} is read-only. Turn control on in the Servers tab.",
                                           f"{label} est en lecture seule. Activer le contrôle dans l'onglet Serveurs."))
    pve = _client(ctx, server, True)
    if not pve.token:
        raise Refused(403, "no_token", tr(f"Control token missing for {label}.", f"Jeton de contrôle absent pour {label}."))
    return pve


def _best(ctx, server):
    """The control client when it is on (it sees more), otherwise the reading one."""
    try:
        return _controller(ctx, server)
    except Refused:
        return _client(ctx, server)


# --- collection ----------------------------------------------------------------------------------------
def _cache_path(ctx):
    return Path(ctx["state_dir"]) / "cache.json"


def _load(ctx):
    try:
        return json.loads(_cache_path(ctx).read_text())
    except (OSError, ValueError):
        return {}


def _store(ctx, sid, result):
    """Called under _lock. result None = forget this server."""
    data = _load(ctx)
    data.pop(sid, None)
    if result:
        data[sid] = result
    tmp = _cache_path(ctx).with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False))
    tmp.replace(_cache_path(ctx))


def _refresh(ctx, sid, force):
    try:
        while True:
            before = _load(ctx).get(sid)
            try:
                server = servers.find(ctx, sid)
                extra = _best(ctx, server) if server.get("control") is True else None
                result = collect.collect_server(sid, _client(ctx, server), extra, before, force)
            except LookupError:
                return  # removed during the collection
            except Exception as exc:  # the thread must never die without freeing the server
                name = exc.__class__.__name__
                server, result = None, collect.failed(sid, Both(f"internal error ({name})", f"erreur interne ({name})"), "internal")
            with _lock:
                now = next((s for s in servers.load(ctx) if s["id"] == sid), None)
                # The address changed during the collection: this result is about another machine.
                moved = now and server and (now["host"], now["port"]) != (server["host"], server["port"])
                if now and not moved:
                    _store(ctx, sid, result)
                if sid not in _again:
                    return
                _again.discard(sid)
                force = True
    finally:
        with _lock:
            _running.discard(sid)


def _launch(ctx, sid, force=False):
    with _lock:
        if sid in _running:
            if force:
                _again.add(sid)
            return
        _running.add(sid)
    threading.Thread(target=_refresh, args=(ctx, sid, force), daemon=True).start()


def _status(ctx):
    # Running readings first, cache next: a reading that ends in between is then still announced as running.
    running = set(_running)
    data, now, out, registry = _load(ctx), time.time(), {}, []
    for s in servers.load(ctx):
        sid = s["id"]
        item, token = data.get(sid), bool(ctx["secret"](servers.token_key(s)))
        if token and (item is None or now - item.get("fetched_at", 0) > STALE):
            _launch(ctx, sid)
            running.add(sid)
        waiting = Both("first reading in progress", "collecte en cours") if token else Both("API token missing", "jeton API absent")
        out[sid] = item if item and token else {"server": sid, "ok": False, "error": waiting.data(), "error_code": "waiting" if token else "no_token"}
        registry.append({"id": sid, "label": s["label"], "host": s["host"], "port": s["port"], "control": s.get("control") is True,
                         "tls": s.get("tls", "pin"), "fingerprint": s.get("fingerprint") or "", "token": token,
                         "control_token": bool(ctx["secret"](servers.control_key(s))),
                         "token_id": servers.ids(s)[0], "control_id": servers.ids(s)[1],
                         "token_key": servers.token_key(s), "control_key": servers.control_key(s)})
    return {"servers": out, "stale_after": STALE, "now": int(now), "registry": registry,
            "running": sorted(running), "actions": actions.catalogue()}


# --- readings on demand -----------------------------------------------------------------------------
def _explore(ctx, query):
    server, path = servers.find(ctx, str(query.get("server", ""))), str(query.get("path", ""))
    if not path.startswith("/") or ".." in path or "?" in path or "#" in path or len(path) > 200 or not path.isprintable() or " " in path or "%" in path:
        raise ValueError(tr("An API path is expected, for example /version.", "Chemin d'API attendu, par exemple /version."))
    return {"path": path, "data": collect.mask(_client(ctx, server).get(path))}


def _rights(ctx, query):
    """For each action, the rights the control token lacks."""
    server = servers.find(ctx, str(query.get("server", "")))
    perms = _controller(ctx, server).get("/access/permissions") or {}
    vmids = [g["vmid"] for g in _load(ctx).get(server["id"], {}).get("guests") or [] if g.get("vmid")]
    general = {a: m for a in actions.ACTIONS if (m := actions.missing(perms, a))}
    guests = {str(v): {a: m for a, d in actions.ACTIONS.items() if d["scope"] == "guest" and (m := actions.missing(perms, a, v))} for v in vmids}
    return {"general": general, "guests": guests}


def _guest(ctx, query):
    server = servers.find(ctx, str(query.get("server", "")))
    c = actions.Call(server, _best(ctx, server), "", {"vmid": int(query.get("vmid") or 0)}, {}).guest()
    snaps = [{k: s.get(k) for k in ("name", "description", "snaptime", "vmstate", "parent")}
             for s in c.get(c.base + "/snapshot") or [] if s.get("name") != "current"]
    pattern = actions.QEMU_DISK if c.type == "qemu" else actions.LXC_DISK
    disks = [{"id": k, "size": actions._size(str(v)), "storage": str(v).split(":")[0], "mount": (str(v).split("mp=")[1].split(",")[0] if "mp=" in str(v) else None)}
             for k, v in sorted(c.cfg.items()) if pattern.match(k) and ":" in str(v) and "media=cdrom" not in str(v)]
    cd = next((str(v).split(",")[0] for k, v in c.cfg.items() if c.type == "qemu" and pattern.match(k) and "media=cdrom" in str(v)), None)
    return {"vmid": c.vmid, "name": c.name, "type": c.type, "node": c.node, "status": c.status, "lock": c.lock,
            "config": collect.mask({k: v for k, v in c.cfg.items() if k != "digest"}), "memory": actions._memory(c.cfg),
            "snapshots": snaps, "disks": disks, "cdrom": cd}


def _options(ctx, query):
    server, kind = servers.find(ctx, str(query.get("server", ""))), str(query.get("kind", ""))
    c = actions.Call(server, _best(ctx, server), "", {"node": str(query.get("node", ""))}, {})
    c.the_node()
    base = f"/nodes/{c.node}"
    if kind == "templates":
        return {"items": sorted(({"template": t.get("template"), "title": t.get("headline") or t.get("template"), "os": t.get("os")}
                                 for t in c.get(base + "/aplinfo") or [] if t.get("template")), key=lambda t: t["template"])}
    stores = [{"storage": s.get("storage"), "content": str(s.get("content") or "").split(","), "avail": s.get("avail"), "total": s.get("total"),
               "type": s.get("type")} for s in c.get(base + "/storage", {"enabled": 1}) or [] if s.get("active")]
    if kind == "place":
        bridges = sorted(n["iface"] for n in c.get(base + "/network", {"type": "any_bridge"}) or [] if n.get("iface"))
        return {"storages": stores, "bridges": bridges, "nextid": int(c.get("/cluster/nextid")),
                "os": {k: str(v) for k, v in actions.OS.items()},
                "nodes": sorted(n["node"] for n in c.nodes() if n.get("status") == "online")}
    if kind in ("iso", "vztmpl", "backup"):
        items, refused = [], []
        perms = c.get("/access/permissions") or {} if kind == "backup" else {}
        # Without one of these two rights, Proxmox returns an empty list instead of refusing.
        sees_vms = any("VM.Backup" in actions.held(perms, p) for p in perms if p == "/" or p.startswith("/vms"))
        for s in stores:
            if kind == "backup" and kind in s["content"] and not sees_vms and "Datastore.Allocate" not in actions.held(perms, f"/storage/{s['storage']}"):
                refused.append(tr(f"{s['storage']}: the token is not allowed to list backups", f"{s['storage']} : le jeton n'a pas le droit de lister les sauvegardes"))
            elif kind in s["content"]:
                try:
                    items += c.get(f"{base}/storage/{s['storage']}/content", {"content": kind}) or []
                except PveError as exc:
                    refused.append(tr(f"{s['storage']}: {exc}", f"{s['storage']} : {exc}"))
        keep = ("volid", "size", "ctime", "vmid", "notes", "protected", "format")
        items = [{**{k: i.get(k) for k in keep}, "kind": actions._kind(i.get("volid", "")), "node": c.node} for i in items]
        return {"items": sorted(items, key=lambda i: (-(i["ctime"] or 0), i["volid"])), "refused": refused}
    raise ValueError(tr("Unknown list.", "Liste inconnue."))


def _finish(ctx, upid, exitstatus):
    """Writes the real result of a task in the journal, once, then reads the server again."""
    for e in journal.read(ctx):
        if e.get("upid") == upid and e.get("state") == "sent":
            good = exitstatus == "OK" or str(exitstatus).startswith("WARNINGS")
            journal.write(ctx, id=e["id"], state="ok" if good else "failed", message=str(exitstatus)[:300])
            _launch(ctx, e["server"], True)
            return


def _task(ctx, query):
    server, upid = servers.find(ctx, str(query.get("server", ""))), str(query.get("upid", ""))
    m = actions.UPID.match(upid)
    if not m:
        raise ValueError(tr("Unknown task.", "Tâche inconnue."))
    pve, path = _best(ctx, server), f"/nodes/{m[1]}/tasks/{quote(upid, safe='')}"
    st = pve.get(path + "/status") or {}
    # The last lines are enough; a start beyond the end would return an empty list.
    log = pve.get(path + "/log", {"start": 0, "limit": 5000}) or []
    done = st.get("status") != "running"
    if done:
        _finish(ctx, upid, st.get("exitstatus") or tr("result not given", "résultat non communiqué"))
    return {"done": done, "exitstatus": st.get("exitstatus"), "type": st.get("type"), "id": st.get("id"), "starttime": st.get("starttime"),
            "node": m[1], "log": [str(line.get("t", ""))[:400] for line in log[-200:]]}


def _journal(ctx):
    items = journal.read(ctx)
    for e in [e for e in items if e.get("state") == "sent" and e.get("upid")][:3]:  # the page may have been closed before the end
        try:
            _task(ctx, {"server": e["server"], "upid": e["upid"]})
        except (PveError, LookupError):
            continue
    return {"items": journal.read(ctx)}


# --- write, in two calls ---------------------------------------------------------------------------------
def _prepare(ctx, body):
    server = servers.find(ctx, str(body.get("server", "")))
    pve, aid = _controller(ctx, server), str(body.get("action", ""))
    target, params = body.get("target") or {}, body.get("params") or {}
    call, plan = actions.build(server, pve, aid, target, params)
    lacking = actions.missing(pve.get("/access/permissions") or {}, aid, call.vmid, call.node, call.storages)
    if lacking:
        raise Refused(403, "rights", tr("The control token lacks this right: ", "Le jeton de contrôle n'a pas ce droit : ") + ", ".join(lacking) + ".")
    ticket, now = secrets.token_urlsafe(24), time.time()
    with _lock:
        for k in [k for k, t in _tickets.items() if t["until"] < now]:
            del _tickets[k]
        if len(_tickets) >= MAX_TICKETS:
            del _tickets[min(_tickets, key=lambda k: _tickets[k]["until"])]
        _tickets[ticket] = {"server": server["id"], "address": (server["host"], server["port"]), "action": aid, "target": target, "params": params,
                            "key": plan.key(), "until": now + TICKET_LIFE}
    return {"ticket": ticket, "expires": TICKET_LIFE, "server": server["label"], "host": server["host"], "node": call.node, "subject": plan.subject,
            "title": plan.title, "effects": plan.effects, "warnings": plan.warnings, "confirm": plan.confirm,
            "danger": actions.ACTIONS[aid]["danger"], "label": str(actions.ACTIONS[aid]["label"])}


def _do(ctx, body):
    with _lock:
        t = _tickets.pop(str(body.get("ticket", "")), None)  # used once, even on error
    if not t or t["until"] < time.time():
        raise Refused(409, "expired", tr("Request expired or already used: start again.", "Demande expirée ou déjà utilisée : recommencer."))
    server = servers.find(ctx, t["server"])
    pve = _controller(ctx, server)
    if (server["host"], server["port"]) != t["address"]:
        raise Refused(409, "changed", tr("The server has changed: start again.", "Le serveur a changé : recommencer."))
    call, plan = actions.build(server, pve, t["action"], t["target"], t["params"], advice=False)
    if plan.key() != t["key"]:
        raise Refused(409, "changed", tr("The situation has changed in the meantime. Nothing was done: start again.",
                                         "La situation a changé entre-temps. Rien n'a été fait : recommencer."))
    if plan.confirm and str(body.get("confirm", "")).strip() != plan.confirm:
        raise Refused(409, "confirm", tr("The name typed does not match. Nothing was done.", "Le nom retapé ne correspond pas. Rien n'a été fait."))
    # Reading the state again can take a while: control may have been turned off, or the server changed, meanwhile.
    now = servers.find(ctx, t["server"])
    _controller(ctx, now)
    if (now["host"], now["port"]) != t["address"] or now.get("fingerprint") != server.get("fingerprint"):
        raise Refused(409, "changed", tr("The server has changed: start again.", "Le serveur a changé : recommencer."))
    entry = secrets.token_hex(6)
    shown = {k: "***" if k in actions.SECRETS else v for k, v in t["params"].items()}
    # Written before sending: no action without a trace.
    journal.write(ctx, id=entry, state="sent", server=server["id"], label=server["label"], action=t["action"], title=plan.title,
                  node=call.node, vmid=call.vmid, params=collect.mask(shown))
    try:
        data = pve.request(plan.method, plan.path, plan.form)
    except PveError as exc:
        state = "unknown" if exc.status == -1 else "failed"
        journal.after(ctx, id=entry, state=state, message=str(exc)[:300])
        _launch(ctx, server["id"], True)
        return {"state": state, "message": _explain(exc)}
    if isinstance(data, str) and actions.UPID.match(data):
        journal.after(ctx, id=entry, state="sent", upid=data)
        return {"state": "started", "upid": data, "title": plan.title}
    # Order to the host itself: accepted, but Proxmox does not give its result.
    state = "accepted" if t["action"].startswith("host_") else "ok"
    journal.after(ctx, id=entry, state=state)
    _launch(ctx, server["id"], True)
    return {"state": state, "title": plan.title}


def _explain(exc):
    if exc.status == 403:
        return tr("Proxmox refused: the token lacks the needed right. ", "Proxmox a refusé : le jeton n'a pas le droit nécessaire. ") + str(exc)
    return str(exc)


# --- list of servers ------------------------------------------------------------------------------------------
def _typed(server, body):
    if str(body.get("confirm", "")).strip() != server["label"]:
        raise Refused(409, "confirm", tr(f"Type “{server['label']}” exactly.", f"Retaper exactement « {server['label']} »."))


def _note(ctx, server, op, title):
    journal.write(ctx, id=secrets.token_hex(6), state="ok", server=server["id"], label=server["label"], action="server_" + op, title=title)


def _probe(ctx, body):
    """Reads the certificate of an address. No token is sent."""
    host, port = servers.clean_address(body.get("host"), body.get("port"))
    return {"host": host, "port": port, **probe(host, port)}


def _server_add(ctx, body):
    s = servers.add(ctx, body.get("label"), body.get("host"), body.get("port"), body.get("tls"), body.get("fingerprint"))
    _note(ctx, s, "add", tr("Add server ", "Ajouter le serveur ") + s["label"])
    return {"id": s["id"], "token_key": servers.token_key(s), "control_key": servers.control_key(s)}


def _server_edit(ctx, body):
    """Name, address, port. A new address may be another machine: its certificate must be accepted, control given again and,
    unless it presents the same pinned certificate, its tokens given again (the old ones must never reach it)."""
    server = servers.find(ctx, str(body.get("server", "")))
    values = {"label": servers.clean_label(body.get("label"))}
    host, port = servers.clean_address(body.get("host"), body.get("port"))
    moved = (host, port) != (server["host"], server["port"])
    if moved:
        tls, fp = servers.clean_trust(body.get("tls"), body.get("fingerprint"))
        values.update(host=host, port=port, tls=tls, fingerprint=fp, control=False)
    # Same pinned certificate: the machine must hold the same private key, so it is the same one.
    new_keys = moved and not (tls == "pin" == server.get("tls", "pin") and fp == server.get("fingerprint"))
    if new_keys:
        values["key_rev"] = servers.next_rev(ctx, server)
    servers.update(ctx, server["id"], **values)
    if moved:
        with _lock:
            _store(ctx, server["id"], None)
    _note(ctx, {**server, **values}, "edit", tr("Change server ", "Modifier le serveur ") + server["label"])
    _launch(ctx, server["id"], True)
    now = {**server, **values}
    return {"ok": True, "new_keys": new_keys, "token_key": servers.token_key(now), "control_key": servers.control_key(now)}


def _server_trust(ctx, body):
    server = servers.find(ctx, str(body.get("server", "")))
    _typed(server, body)
    tls, fp = servers.clean_trust(body.get("tls"), body.get("fingerprint"))
    # Another certificate may mean another machine: control is to be given again.
    servers.update(ctx, server["id"], tls=tls, fingerprint=fp, control=False)
    _note(ctx, server, "trust", tr("Accept a new certificate", "Accepter un nouveau certificat"))
    _launch(ctx, server["id"], True)
    return {"ok": True}


def _server_control(ctx, body):
    server, on = servers.find(ctx, str(body.get("server", ""))), body.get("on") is True
    if on:
        _typed(server, body)
        pve = _client(ctx, server, True)
        if not norm_token(pve.token, pve.default_id):
            raise ValueError(tr("Control token missing or malformed.", "Jeton de contrôle absent ou mal formé."))
        pve.get("/access/permissions")  # the token must work before control is opened
        pve.close()
    servers.update(ctx, server["id"], control=on)
    _note(ctx, server, "control", tr("Turn control on", "Activer le contrôle") if on else tr("Back to read-only", "Revenir en lecture seule"))
    _launch(ctx, server["id"], True)
    return {"ok": True}


def _server_remove(ctx, body):
    server = servers.find(ctx, str(body.get("server", "")))
    _typed(server, body)
    servers.remove(ctx, server["id"])
    with _lock:
        _store(ctx, server["id"], None)
    _note(ctx, server, "remove", tr(f"Remove {server['label']} from the list", f"Retirer {server['label']} de la liste"))
    return {"ok": True}


def _server_test(ctx, body):
    server = servers.find(ctx, str(body.get("server", "")))
    out = {"steps": collect.test_server(_client(ctx, server), actions.held)}
    if ctx["secret"](servers.control_key(server)) and all(s["state"] != "fail" for s in out["steps"]):
        try:
            pve = _client(ctx, server, True)
            pve.get("/access/permissions")
            pve.close()
            out["steps"].append({"id": "control", "state": "ok", "text": tr("Control token accepted", "Jeton de contrôle accepté")})
        except PveError as exc:
            out["steps"].append({"id": "control", "state": "fail", "text": str(exc)})
    return out


def _force_refresh(ctx, body):
    for s in servers.load(ctx):
        if body.get("server") in (None, s["id"]):
            _launch(ctx, s["id"], True)
    return {"ok": True}


READ = {"status": lambda ctx, q: _status(ctx), "journal": lambda ctx, q: _journal(ctx), "explore": _explore, "rights": _rights,
        "guest": _guest, "options": _options, "task": _task}
WRITE = {"prepare": _prepare, "do": _do, "probe": _probe, "refresh": _force_refresh, "server_add": _server_add, "server_edit": _server_edit,
         "server_trust": _server_trust, "server_control": _server_control, "server_remove": _server_remove, "server_test": _server_test}


def handle(ctx, method, path, query, body):
    lang.use(str((query or {}).get("lang", "")))
    table = {"GET": READ, "POST": WRITE}.get(method)
    if table is None:
        return 405, {"error": "method", "message": tr("Method refused.", "Méthode refusée.")}
    if path not in table:
        return 404, {"error": "not_found", "message": tr("Unknown address.", "Adresse inconnue.")}
    if method == "POST" and not isinstance(body, dict):
        return 400, {"error": "bad_body", "message": tr("A JSON body is expected.", "Corps JSON attendu.")}
    _mine.opened = []
    try:
        return table[path](ctx, query if method == "GET" else body)
    except Refused as exc:
        return exc.answer
    except PveError as exc:
        return 502, {"error": "pve", "message": _explain(exc)}
    except LookupError as exc:
        return 404, {"error": "not_found", "message": str(exc.args[0]) if exc.args else tr("Not found.", "Introuvable.")}
    except ValueError as exc:
        return 400, {"error": "bad_request", "message": str(exc)}
    except (TypeError, OverflowError):  # a value of the wrong kind, or too large to be a number
        return 400, {"error": "bad_request", "message": tr("Malformed request.", "Demande mal formée.")}
    finally:
        for pve in _mine.opened:
            pve.close()
        del _mine.opened
