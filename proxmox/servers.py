"""List of Proxmox servers, managed from the page. No secret here: tokens stay in Settings -> Keys.

Keys: PVE_TOKEN_<ID> (reading), PVE_CONTROL_<ID> (control, optional). After a change of address to a
machine that cannot prove it is the same, the names get a number (PVE_TOKEN_<ID>_2): old tokens are never sent there.
"""
import json
import re
import threading
import unicodedata
from pathlib import Path

from lang import tr
from pve import CONTROL_TOKEN_ID, TOKEN_ID, is_ip

HOST = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\Z")
FINGERPRINT = re.compile(r"([0-9A-F]{2}:){31}[0-9A-F]{2}\Z")
MAX_SERVERS = 20
_lock = threading.RLock()


def _key(prefix, sid, rev):
    return prefix + sid.upper() + (f"_{rev}" if rev > 1 else "")


def token_key(server):
    return _key("PVE_TOKEN_", server["id"], server.get("key_rev", 1))


def control_key(server):
    return _key("PVE_CONTROL_", server["id"], server.get("key_rev", 1))


def next_rev(ctx, server):
    """First later number with no key in Keys: nothing already stored can reach the new address."""
    for rev in range(server.get("key_rev", 1) + 1, 1000):
        new = {"id": server["id"], "key_rev": rev}
        if not ctx["secret"](token_key(new)) and not ctx["secret"](control_key(new)):
            return rev
    raise ValueError(tr("Remove this server and add it again.", "Retirer ce serveur puis l'ajouter à nouveau."))


def _path(ctx):
    return Path(ctx["state_dir"]) / "servers.json"


def load(ctx):
    """[] on a new installation. A damaged file raises: better an error than a list silently emptied."""
    try:
        return json.loads(_path(ctx).read_text())
    except FileNotFoundError:
        return []


def _save(ctx, servers):
    path = _path(ctx)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(servers, ensure_ascii=False, indent=1))
    tmp.replace(path)


def unknown():
    return LookupError(tr("Unknown server.", "Serveur inconnu."))


def find(ctx, sid):
    for s in load(ctx):
        if s["id"] == sid:
            return s
    raise unknown()


def ids(server):
    """Names of the two tokens, used when only the secret part is stored in Keys."""
    return server.get("token_id") or TOKEN_ID, server.get("control_id") or CONTROL_TOKEN_ID


def clean_label(label):
    label = " ".join(str(label or "").split())
    if not 1 <= len(label) <= 40 or not label.isprintable():
        raise ValueError(tr("The name must have 1 to 40 characters.", "Le nom doit avoir de 1 à 40 caractères."))
    return label


def clean_address(host, port):
    host = str(host or "").strip().strip("[]")
    ip = is_ip(host)
    if (ip and (ip.is_multicast or ip.is_unspecified or "%" in host)) or not (ip or HOST.match(host)) or (not ip and re.fullmatch(r"[\d.]+", host)):
        raise ValueError(tr("Invalid address: enter an IP address or a name, without “https://”.",
                            "Adresse invalide : écrire une adresse IP ou un nom, sans « https:// »."))
    try:
        port = int(port or 8006)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise ValueError(tr("Invalid port (usually 8006).", "Port invalide (8006 en général)."))
    return host.lower(), port


def clean_trust(tls, fp):
    """("ca", "") or ("pin", fingerprint). Anything else is refused."""
    if tls == "ca":
        return "ca", ""
    fp = str(fp or "").strip().upper()
    if tls != "pin" or not FINGERPRINT.match(fp):
        raise ValueError(tr("Invalid certificate fingerprint.", "Empreinte de certificat invalide."))
    return "pin", fp


def _new_id(ctx, label, servers):
    base = unicodedata.normalize("NFKD", label).encode("ascii", "ignore").decode().lower()
    base = re.sub(r"[^a-z0-9]+", "_", base).strip("_")[:20].strip("_") or "server"
    used = {s["id"] for s in servers}
    for n in range(1, 100):
        sid = base if n == 1 else f"{base}_{n}"
        # A token forgotten in Keys must never be sent to a new address.
        if sid not in used and not ctx["secret"](token_key({"id": sid})) and not ctx["secret"](control_key({"id": sid})):
            return sid
    raise ValueError(tr("Choose another name.", "Choisir un autre nom."))


def _unique(servers, sid, label=None, address=None):
    for s in servers:
        if s["id"] == sid:
            continue
        if label and s["label"].lower() == label.lower():
            raise ValueError(tr("This name is already used.", "Ce nom est déjà pris."))
        if address and (s["host"].lower(), s["port"]) == address:
            raise ValueError(tr("This server is already in the list.", "Ce serveur est déjà dans la liste."))


def add(ctx, label, host, port, tls, fp):
    label, (tls, fp) = clean_label(label), clean_trust(tls, fp)
    host, port = clean_address(host, port)
    with _lock:
        servers = load(ctx)
        if len(servers) >= MAX_SERVERS:
            raise ValueError(tr(f"At most {MAX_SERVERS} servers.", f"Au plus {MAX_SERVERS} serveurs."))
        _unique(servers, None, label, (host, port))
        server = {"id": _new_id(ctx, label, servers), "label": label, "host": host, "port": port,
                  "tls": tls, "fingerprint": fp, "control": False}
        _save(ctx, servers + [server])
    return server


def update(ctx, sid, **values):
    with _lock:
        servers = load(ctx)
        for s in servers:
            if s["id"] == sid:
                new = {**s, **values}
                _unique(servers, sid, new["label"], (new["host"].lower(), new["port"]))
                s.update(values)
                _save(ctx, servers)
                return s
    raise unknown()


def remove(ctx, sid):
    with _lock:
        _save(ctx, [s for s in load(ctx) if s["id"] != sid])
