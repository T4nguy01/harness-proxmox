"""List of allowed actions, and their preparation.

Each action is a function that receives a `Call`, reads the real state of the server again and returns a `Plan`:
the exact request, what will happen in plain words, and the name to type if one is needed.
Nothing is written here: api.py sends the plan after confirmation.
"""
import re
from urllib.parse import quote, urlsplit

from lang import Both, tr
from pve import PveError

GIB = 1024 ** 3
ACTIONS = {}
NAME = re.compile(r"(?=.{1,63}\Z)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\Z")
SNAP = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,39}\Z")
WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
TAG = re.compile(r"[a-z0-9_][a-z0-9_+.-]{0,39}\Z")
VOLID = re.compile(r"([A-Za-z][A-Za-z0-9._-]*):([A-Za-z0-9][A-Za-z0-9._:+/-]{0,250})\Z")
UPID = re.compile(r"UPID:([A-Za-z0-9-]{1,63}):[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[A-Za-z0-9_-]*:[^\s:/?#]*:[^\s:/?#]+:\Z")
SCHEDULE = re.compile(r"((mon|tue|wed|thu|fri|sat|sun)(,(mon|tue|wed|thu|fri|sat|sun))* )?([01]\d|2[0-3]):[0-5]\d\Z")
CIDR = re.compile(r"\d{1,3}(\.\d{1,3}){3}/([89]|[12]\d|3[0-2])\Z")
IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}\Z")
MOUNT = re.compile(r"/[A-Za-z0-9_][A-Za-z0-9_./-]{0,100}\Z")
QEMU_DISK = re.compile(r"(scsi|virtio|sata|ide)\d{1,2}\Z")
LXC_DISK = re.compile(r"(rootfs|mp\d{1,3})\Z")
SECRETS = ("password",)
# Stopping these services would cut the access to the server or its protection: refused.
VITAL = {"pveproxy", "pvedaemon", "pve-cluster", "corosync", "sshd", "ssh", "pve-firewall", "proxmox-firewall",
         "networking", "systemd-journald"}
OS = {"l26": "Linux", "win11": Both("Windows 11 or Server 2022 and later", "Windows 11 ou Server 2022 et plus"), "win10": Both("Windows 10 or Server 2016 and 2019", "Windows 10 ou Server 2016 et 2019"),
      "other": Both("Other system", "Autre système")}
ON, OFF, PAUSED = "running", "stopped", "paused"
STATES = {ON: Both("running", "en marche"), OFF: Both("stopped", "arrêtée"), PAUSED: Both("paused", "en pause"), "suspended": Both("suspended", "en veille")}


class Plan:
    def __init__(self, method, path, form=None, title="", effects=(), warnings=(), confirm=None):
        self.method, self.path, self.form = method, path, {k: v for k, v in (form or {}).items() if v is not None}
        self.title, self.effects, self.warnings = str(title), [str(e) for e in effects], [str(w) for w in warnings]
        self.confirm = confirm      # text to type, or None
        self.subject = ""

    def key(self):
        """What must stay the same between preparation and sending."""
        return (self.method, self.path, tuple(sorted((k, str(v)) for k, v in self.form.items())), self.confirm, self.subject)


def action(aid, label, scope, types=("qemu", "lxc"), states=None, danger=False, **privs):
    def wrap(fn):
        ACTIONS[aid] = {"label": label, "scope": scope, "types": types, "states": states, "danger": danger,
                        "privs": privs, "fn": fn}
        return fn
    return wrap


def catalogue():
    return {k: {**{f: a[f] for f in ("scope", "types", "states", "danger")}, "label": str(a["label"])} for k, a in ACTIONS.items()}


# --- rights ------------------------------------------------------------------------------------
def held(perms, path):
    """Rights at this path, inherited from the nearest ancestor listed by /access/permissions."""
    cur = path
    while True:
        if cur in perms:
            return {p for p, spread in perms[cur].items() if cur == path or spread}
        if cur == "/":
            return set()
        cur = cur.rsplit("/", 1)[0] or "/"


def missing(perms, aid, vmid=None, node=None, storages=()):
    paths = {"vm": [f"/vms/{vmid}" if vmid else "/vms"], "node": [f"/nodes/{node}" if node else "/nodes"],
             "root": ["/"], "net": ["/sdn/zones/localnetwork"], "storage": [f"/storage/{s}" for s in storages] or ["/storage"]}
    out = []
    for scope, wanted in ACTIONS[aid]["privs"].items():
        for path in paths[scope]:
            have = held(perms, path)
            out += [p for p in wanted if p not in have and p not in out]
    return out


# --- current call --------------------------------------------------------------------------------
class Call:
    def __init__(self, server, pve, aid, target, params, advice=True):
        if not isinstance(target, dict) or not isinstance(params, dict):
            raise ValueError(tr("Malformed request.", "Demande mal formée."))
        self.server, self.pve, self.aid = server, pve, aid
        self.target, self.params, self.advice = target, dict(params), advice
        self.seen, self.storages, self.warnings = set(), [], []
        self.vmid = self.node = None

    # parameters
    def raw(self, key):
        self.seen.add(key)
        value = self.params.get(key)
        return None if value == "" else value

    def int(self, key, lo, hi, label, default=None):
        value = self.raw(key)
        if value is None:
            if default is None:
                raise ValueError(tr(f"{label}: value missing.", f"{label} : valeur manquante."))
            return default
        if isinstance(value, bool) or not re.fullmatch(r"-?\d{1,9}", str(value)) or not lo <= int(value) <= hi:
            raise ValueError(tr(f"{label}: enter a whole number from {lo} to {hi}.", f"{label} : écrire un nombre entier de {lo} à {hi}."))
        return int(value)

    def flag(self, key, default=False):
        value = self.raw(key)
        if value is None:
            return default
        if not isinstance(value, bool):
            raise ValueError(tr(f"{key}: yes or no expected.", f"{key} : oui ou non attendu."))
        return value

    def match(self, key, pattern, message, required=True):
        value = self.raw(key)
        if value is None:
            if required:
                raise ValueError(message)
            return None
        if not isinstance(value, str) or not pattern.match(value) or ".." in value:
            raise ValueError(message)
        return value

    def choice(self, key, allowed, label, default=None):
        value = self.raw(key)
        value = default if value is None else value
        if value not in allowed:
            raise ValueError(tr(f"{label}: invalid choice.", f"{label} : choix invalide."))
        return value

    def text(self, key, limit, label):
        value = self.raw(key)
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 and c not in "\n\t" for c in value):
            raise ValueError(tr(f"{label}: text too long or forbidden character ({limit} characters at most).", f"{label} : texte trop long ou caractère interdit ({limit} caractères au plus)."))
        return value

    # real state of the server
    def get(self, path, params=None):
        return self.pve.get(path, params)

    def resources(self):
        if not hasattr(self, "_res"):
            self._res = self.get("/cluster/resources") or []
        return self._res

    def nodes(self):
        return [r for r in self.resources() if r.get("type") == "node"]

    def the_node(self, name=None):
        name = name or self.target.get("node")
        for n in self.nodes():
            if n.get("node") == name:
                self.node = name
                if n.get("status") != "online":
                    raise ValueError(tr(f"Server {name} is offline.", f"Le serveur {name} est hors ligne."))
                return n
        raise LookupError(tr("Host not found on this server.", "Hôte introuvable sur ce serveur."))

    def guest(self):
        vmid = self.target.get("vmid")
        if isinstance(vmid, bool) or not isinstance(vmid, int):
            raise ValueError(tr("No machine given.", "Machine non précisée."))
        for g in self.resources():
            if g.get("type") in ("qemu", "lxc") and g.get("vmid") == vmid:
                self.vmid, self.node = vmid, g.get("node")
                self.g = g
                self.type = g["type"]
                self.base = f"/nodes/{self.node}/{self.type}/{vmid}"
                cur = self.get(self.base + "/status/current") or {}
                self.status = cur.get("status") or g.get("status")
                if self.status == ON and cur.get("qmpstatus") in ("paused", "suspended"):
                    self.status = PAUSED
                self.lock = cur.get("lock")
                self.cfg = self.get(self.base + "/config") or {}
                self.name = self.cfg.get("name") or self.cfg.get("hostname") or g.get("name") or str(vmid)
                self.what = tr("the virtual machine", "la machine virtuelle") if self.type == "qemu" else tr("the container", "le conteneur")
                return self
        raise LookupError(tr("Machine not found on this server: it may have been deleted.", "Machine introuvable sur ce serveur : elle a peut-être été supprimée."))

    def storage(self, name, content=None):
        if not isinstance(name, str) or not WORD.match(name):
            raise ValueError(tr("Choose a storage.", "Choisir un stockage."))
        for s in self.get(f"/nodes/{self.node}/storage", {"enabled": 1}) or []:
            if s.get("storage") == name:
                if content and content not in str(s.get("content") or "").split(","):
                    raise ValueError(tr(f"Storage {name} does not accept this type of content.", f"Le stockage {name} n'accepte pas ce type de contenu."))
                if not s.get("active"):
                    raise ValueError(tr(f"Storage {name} is not available.", f"Le stockage {name} n'est pas disponible."))
                self.storages.append(name)
                return s
        raise LookupError(tr(f"Storage {name} not found on this host.", f"Stockage {name} introuvable sur cet hôte."))

    def room(self, store, need, what):
        """Warns when the storage may be too small."""
        free = store.get("avail")
        if need and free is not None and need > free:
            self.warnings.append(tr(f"There may not be enough room on {store['storage']}: {gib(free)} free, {what} {gib(need)}.", f"Place insuffisante possible sur {store['storage']} : {gib(free)} libres, {what} {gib(need)}."))

    def bridge(self, name):
        if not isinstance(name, str) or not WORD.match(name):
            raise ValueError(tr("Choose a network bridge.", "Choisir un pont réseau."))
        if not any(n.get("iface") == name for n in self.get(f"/nodes/{self.node}/network", {"type": "any_bridge"}) or []):
            raise ValueError(tr(f"Network bridge {name} not found.", f"Pont réseau {name} introuvable."))
        return name

    def new_id(self):
        asked = self.raw("vmid")
        if asked is None:
            return int(self.get("/cluster/nextid"))
        vmid = self.int("vmid", 100, 999999999, tr("Number", "Numéro"))
        if any(g.get("vmid") == vmid for g in self.resources()):
            raise ValueError(tr(f"Number {vmid} is already used.", f"Le numéro {vmid} est déjà pris."))
        return vmid

    def volume(self, volid, content):
        m = VOLID.match(volid or "") if isinstance(volid, str) else None
        if not m or ".." in volid or "//" in volid:
            raise ValueError(tr("Invalid file.", "Fichier invalide."))
        self.storage(m[1], content)
        for v in self.get(f"/nodes/{self.node}/storage/{m[1]}/content", {"content": content}) or []:
            if v.get("volid") == volid:
                return v
        raise LookupError(tr("File not found: the list may have changed.", "Fichier introuvable : la liste a peut-être changé."))

    def memory_warning(self, need, node=None):
        for n in self.nodes():
            if n.get("node") == (node or self.node) and n.get("maxmem"):
                free = n["maxmem"] - (n.get("mem") or 0)
                if need and need > free:
                    self.warnings.append(tr(f"Not enough free memory on the server: {gib(free)} free, {gib(need)} requested. " "The start may fail, or Linux may stop other machines.", f"Mémoire libre insuffisante sur le serveur : {gib(free)} libres, {gib(need)} demandés. " "Le démarrage peut échouer, ou Linux peut arrêter d'autres machines."))

    def backup_warning(self):
        """Warns when no backup of the machine is visible."""
        if not self.advice:
            return
        found = False
        try:
            for s in self.get(f"/nodes/{self.node}/storage", {"content": "backup", "enabled": 1}) or []:
                if s.get("active") and self.get(f"/nodes/{self.node}/storage/{s['storage']}/content",
                                                {"content": "backup", "vmid": self.vmid}):
                    found = True
        except PveError:
            pass
        if not found:
            self.warnings.append(tr("No visible backup of this machine: there will be no way back.", "Aucune sauvegarde visible de cette machine : retour en arrière impossible."))

    def cluster_confirm(self):
        """Name to type for an action on the server: the server's, or the node's in a cluster."""
        return self.server["label"] if len(self.nodes()) <= 1 else self.node


def gib(n):
    return tr(f"{n / GIB:.1f} GB", f"{n / GIB:.1f} Go".replace(".", ","))


def build(server, pve, aid, target, params, advice=True):
    act = ACTIONS.get(aid)
    if not act:
        raise ValueError(tr("Unknown action.", "Action inconnue."))
    c = Call(server, pve, aid, target, params, advice)
    if act["scope"] == "guest":
        c.guest()
        if c.type not in act["types"]:
            raise ValueError(tr("This action is not possible for this type of machine.", "Action impossible pour ce type de machine."))
        if act["states"] and c.status not in act["states"]:
            raise ValueError(tr(f"{c.name} is {STATES.get(c.status, c.status)}: not possible in this state.", f"{c.name} est {STATES.get(c.status, c.status)} : action impossible dans cet état."))
        if c.lock and aid not in ("stop", "unlock", "start"):
            raise ValueError(tr(f"{c.name} is busy with another operation ({c.lock}). Wait for it to end.", f"{c.name} est occupée par une autre opération ({c.lock}). Attendre sa fin."))
    elif act["scope"] != "job":
        c.the_node()
    plan = act["fn"](c)
    extra = set(c.params) - c.seen
    if extra:
        raise ValueError(tr("Unknown setting: ", "Réglage inconnu : ") + ", ".join(sorted(map(str, extra)))[:100])
    plan.warnings = c.warnings + plan.warnings
    if act["scope"] == "guest":
        plan.subject = f"{c.name} ({c.vmid}), {STATES.get(c.status, c.status)}"
    return c, plan



# --- start and stop --------------------------------------------------------------------------------
@action("start", Both("Start", "Démarrer"), "guest", states=(OFF,), vm=["VM.PowerMgmt"])
def start(c):
    if int(c.cfg.get("template") or 0):
        raise ValueError(tr("A template cannot start: clone it first.", "Un modèle ne démarre pas : le cloner d'abord."))
    if c.lock and c.lock != "suspended":
        raise ValueError(tr(f"{c.name} is busy with another operation ({c.lock}).", f"{c.name} est occupée par une autre opération ({c.lock})."))
    c.memory_warning(c.g.get("maxmem"))
    return Plan("POST", c.base + "/status/start", title=tr(f"Start {c.name}", f"Démarrer {c.name}"),
                effects=[tr("Resumes where it was suspended.", "Reprend là où elle s'était mise en veille.") if c.lock else tr("The machine powers on. The system usually takes one or two minutes to answer.", "La machine s'allume. Le système met en général une à deux minutes à répondre.")])


@action("shutdown", Both("Shut down", "Arrêter"), "guest", states=(ON,), vm=["VM.PowerMgmt"])
def shutdown(c):
    if c.type == "qemu" and not str(c.cfg.get("agent", "")).startswith(("1", "enabled=1")):
        c.warnings.append(tr("The guest agent is not enabled: if the system ignores the request, the shutdown fails after 3 minutes, without harm.", "L'agent invité n'est pas activé : si le système ignore la demande, l'arrêt échoue après 3 minutes, sans dégât."))
    return Plan("POST", c.base + "/status/shutdown", {"timeout": 180, "forceStop": 0}, tr(f"Shut down {c.name}", f"Arrêter {c.name}"),
                [tr("The system closes cleanly, as if from its own menu.", "Le système se ferme proprement, comme avec son propre menu."), tr("Its services stop answering until the next start.", "Ses services ne répondent plus jusqu'au prochain démarrage.")])


@action("reboot", Both("Restart", "Redémarrer"), "guest", states=(ON,), vm=["VM.PowerMgmt"])
def reboot(c):
    return Plan("POST", c.base + "/status/reboot", {"timeout": 180}, tr(f"Restart {c.name}", f"Redémarrer {c.name}"),
                [tr("The system closes cleanly, then starts again.", "Le système se ferme proprement puis redémarre."), tr("Its services are down in the meantime.", "Ses services sont coupés pendant ce temps."),
                 tr("Pending settings are applied.", "Les réglages en attente sont appliqués.")])


@action("stop", Both("Force stop", "Forcer l'arrêt"), "guest", states=(ON, PAUSED), danger=True, vm=["VM.PowerMgmt"])
def stop(c):
    return Plan("POST", c.base + "/status/stop", title=tr(f"Force {c.name} to stop", f"Forcer l'arrêt de {c.name}"), confirm=c.name,
                effects=[tr("Same as pulling the plug: unsaved work is lost.", "Équivaut à débrancher la prise : le travail non enregistré est perdu."),
                         tr("A database or a disk may be damaged. Keep this for a machine that is stuck.", "Une base de données ou un disque peut être abîmé. À garder pour une machine bloquée.")])


@action("reset", Both("Reset", "Réinitialiser"), "guest", types=("qemu",), states=(ON, PAUSED), danger=True, vm=["VM.PowerMgmt"])
def reset(c):
    return Plan("POST", c.base + "/status/reset", title=tr(f"Reset {c.name}", f"Réinitialiser {c.name}"), confirm=c.name,
                effects=[tr("Same as the reset button of a computer: a hard restart, the system is not closed.", "Équivaut au bouton de réinitialisation d'un ordinateur : redémarrage brutal, sans fermeture du système."),
                         tr("Unsaved work is lost.", "Le travail non enregistré est perdu.")])


@action("suspend", Both("Pause", "Mettre en pause"), "guest", states=(ON,), vm=["VM.PowerMgmt"])
def suspend(c):
    if c.type == "lxc":
        c.warnings.append(tr("For a container, Proxmox calls this feature experimental: it often fails.", "Pour un conteneur, Proxmox classe cette fonction comme expérimentale : elle échoue souvent."))
    return Plan("POST", c.base + "/status/suspend", title=tr(f"Pause {c.name}", f"Mettre {c.name} en pause"),
                effects=[tr("The machine freezes: it stops answering, but keeps its memory on the server.", "La machine se fige : elle ne répond plus, mais garde sa mémoire sur le serveur."), tr("Resume sets it going again at once.", "Reprendre la relance immédiatement.")])


@action("hibernate", Both("Suspend to disk", "Mettre en veille sur disque"), "guest", types=("qemu",), states=(ON,),
        vm=["VM.PowerMgmt", "VM.Config.Disk"], storage=["Datastore.AllocateSpace"])
def hibernate(c):
    return Plan("POST", c.base + "/status/suspend", {"todisk": 1}, tr(f"Suspend {c.name} to disk", f"Mettre {c.name} en veille sur disque"),
                [tr("The memory is written to disk, then the machine powers off and frees the server's memory.", "La mémoire est écrite sur le disque, puis la machine s'éteint et libère la mémoire du serveur."),
                 tr("At the next start, it resumes at the same point.", "Au prochain démarrage, elle reprend au même point.")])


@action("resume", Both("Resume", "Reprendre"), "guest", states=(PAUSED,), vm=["VM.PowerMgmt"])
def resume(c):
    return Plan("POST", c.base + "/status/resume", title=tr(f"Resume {c.name}", f"Reprendre {c.name}"), effects=[tr("The machine resumes at the same point.", "La machine repart au même point.")])


# --- snapshots ---------------------------------------------------------------------------------------
def _snapshot(c):
    name = c.match("snapname", SNAP, tr("Choose a snapshot.", "Choisir un instantané."))
    for s in c.get(c.base + "/snapshot") or []:
        if s.get("name") == name and name != "current":
            return s
    raise LookupError(tr("Snapshot not found: it may have been deleted.", "Instantané introuvable : il a peut-être été supprimé."))


@action("snapshot", Both("Create a snapshot", "Créer un instantané"), "guest", vm=["VM.Snapshot"])
def snapshot(c):
    name = c.match("snapname", SNAP, tr("Snapshot name: start with a letter, then letters, digits, - or _ (2 to 40 characters).", "Nom de l'instantané : commencer par une lettre, puis lettres, chiffres, - ou _ (2 à 40 caractères)."))
    if name == "current" or any(s.get("name") == name for s in c.get(c.base + "/snapshot") or []):
        raise ValueError(tr("This snapshot name is already used.", "Ce nom d'instantané est déjà pris."))
    feature = c.get(c.base + "/feature", {"feature": "snapshot"}) or {}
    if not feature.get("hasFeature"):
        raise ValueError(tr("The storage of this machine cannot make snapshots. Use a backup.", "Le stockage de cette machine ne sait pas faire d'instantané. Utiliser une sauvegarde."))
    form = {"snapname": name, "description": c.text("description", 500, "Note") or None}
    effects = [tr("Keeps the current state of the disks so you can come back to it.", "Garde l'état actuel des disques pour pouvoir y revenir."), tr("Stays on the same disk as the machine: it does not replace a backup.", "Reste sur le même disque que la machine : ne remplace pas une sauvegarde.")]
    if c.type == "qemu" and c.flag("vmstate"):
        if c.status != ON:
            raise ValueError(tr("The memory can only be saved while the machine is running.", "La mémoire ne s'enregistre que si la machine est en marche."))
        form["vmstate"] = 1
        effects.append(tr("Also saves the memory: the machine freezes while it is written.", "Enregistre aussi la mémoire : la machine se fige pendant l'écriture."))
    return Plan("POST", c.base + "/snapshot", form, tr(f"Create a snapshot of {c.name}", f"Créer un instantané de {c.name}"), effects)


@action("rollback", Both("Go back to this snapshot", "Revenir à cet instantané"), "guest", danger=True, vm=["VM.Snapshot.Rollback"])
def rollback(c):
    s = _snapshot(c)
    c.warnings += [tr("The machine is running: it will be stopped abruptly.", "La machine est en marche : elle sera arrêtée brutalement.")] if c.status != OFF else []
    return Plan("POST", f"{c.base}/snapshot/{s['name']}/rollback", title=tr(f"Take {c.name} back to “{s['name']}”", f"Ramener {c.name} à « {s['name']} »"), confirm=c.name,
                effects=[tr("Disks and settings return to this snapshot.", "Les disques et les réglages reviennent à cet instantané."), tr("Everything changed since then is lost for good.", "Tout ce qui a changé depuis est perdu, sans retour possible.")])


@action("snapshot_delete", Both("Delete the snapshot", "Supprimer l'instantané"), "guest", danger=True, vm=["VM.Snapshot"])
def snapshot_delete(c):
    s = _snapshot(c)
    return Plan("DELETE", f"{c.base}/snapshot/{s['name']}", title=tr(f"Delete the snapshot “{s['name']}” of {c.name}", f"Supprimer l'instantané « {s['name']} » de {c.name}"), confirm=s["name"],
                effects=[tr("The machine does not change.", "La machine ne change pas."), tr("It will no longer be possible to go back to this snapshot.", "Il ne sera plus possible de revenir à cet instantané.")])


# --- backups --------------------------------------------------------------------------------------------
MODES = {"snapshot": Both("without stopping", "sans arrêt"), "suspend": Both("with a pause", "avec une pause"), "stop": Both("with a shutdown then a restart", "avec un arrêt puis un redémarrage")}


@action("backup", Both("Back up", "Sauvegarder"), "guest", vm=["VM.Backup"], storage=["Datastore.AllocateSpace"])
def backup(c):
    store = c.storage(c.raw("storage"), "backup")
    mode = c.choice("mode", MODES, tr("Method", "Méthode"), "snapshot")
    note = c.text("notes", 200, "Note").replace("\n", " ").replace("\\", "/").replace("{{", "").replace("}}", "")
    c.room(store, c.g.get("disk"), tr("data in use", "données occupées"))
    form = {"vmid": c.vmid, "storage": store["storage"], "mode": mode, "compress": "zstd",
            "protected": 1 if c.flag("protected") else None, "notes-template": note or None, "remove": 0}
    effects = [tr(f"Full copy to {store['storage']}, {MODES[mode]}.", f"Copie complète vers {store['storage']}, {MODES[mode]}."), tr("May take from a few minutes to several hours depending on the size.", "Peut durer de quelques minutes à plusieurs heures selon la taille."),
               tr("No older backup is deleted.", "Aucune ancienne sauvegarde n'est supprimée.")]
    if mode == "stop" and c.status == ON:
        c.warnings.append(tr("The machine will be down at the start of the backup.", "La machine sera coupée au début de la sauvegarde."))
    return Plan("POST", f"/nodes/{c.node}/vzdump", form, tr(f"Back up {c.name}", f"Sauvegarder {c.name}"), effects)


def _kind(volid):
    return "lxc" if re.search(r"vzdump-lxc-|/ct/", volid) else "qemu" if re.search(r"vzdump-qemu-|/vm/", volid) else None


def _ct_store(c):
    """Without a storage, Proxmox would restore a container to "local"."""
    stores = {str(v).split(":", 1)[0] for k, v in c.cfg.items() if k == "rootfs" or re.match(r"mp\d+\Z", k)}
    if len(stores) != 1 or "/" in next(iter(stores)):
        raise ValueError(tr("This container uses several storages: restore it to a new machine.", "Ce conteneur utilise plusieurs stockages : le restaurer dans une nouvelle machine."))
    return c.storage(stores.pop(), "rootdir")["storage"]


@action("restore", Both("Replace with a backup", "Remplacer par une sauvegarde"), "guest", states=(OFF,), danger=True, vm=["VM.Backup"], storage=["Datastore.AllocateSpace"])
def restore(c):
    v = c.volume(c.raw("volid"), "backup")
    if _kind(v["volid"]) != c.type or v.get("vmid") not in (None, c.vmid):
        raise ValueError(tr("This backup does not belong to this machine.", "Cette sauvegarde n'est pas celle de cette machine."))
    if int(c.cfg.get("protection") or 0):
        raise ValueError(tr("Protection against deletion is on: remove it first in the settings.", "La protection contre la suppression est active : la retirer d'abord dans les réglages."))
    form = {"vmid": c.vmid, "force": 1}
    form.update({"archive": v["volid"]} if c.type == "qemu" else {"ostemplate": v["volid"], "restore": 1, "storage": _ct_store(c)})
    return Plan("POST", f"/nodes/{c.node}/{c.type}", form, tr(f"Replace {c.name} with a backup", f"Remplacer {c.name} par une sauvegarde"), confirm=c.name,
                effects=[tr("The current disks and settings are erased, then replaced with those of the backup.", "Les disques et réglages actuels sont effacés, puis remplacés par ceux de la sauvegarde."),
                         tr("Its snapshots are lost. There is no way back.", "Ses instantanés sont perdus. Aucun retour possible.")])


@action("restore_new", Both("Restore to a new machine", "Restaurer dans une nouvelle machine"), "node", vm=["VM.Allocate"], storage=["Datastore.AllocateSpace"])
def restore_new(c):
    v = c.volume(c.raw("volid"), "backup")
    kind = _kind(v["volid"])
    if not kind:
        raise ValueError(tr("Backup type not recognised.", "Type de sauvegarde non reconnu."))
    store = c.storage(c.raw("storage"), "images" if kind == "qemu" else "rootdir")
    c.vmid = c.new_id()
    form = {"vmid": c.vmid, "storage": store["storage"], "unique": 1}
    form.update({"archive": v["volid"]} if kind == "qemu" else {"ostemplate": v["volid"], "restore": 1})
    return Plan("POST", f"/nodes/{c.node}/{kind}", form, tr(f"Restore to a new machine ({c.vmid})", f"Restaurer dans une nouvelle machine ({c.vmid})"),
                [tr("Creates a separate machine. The original does not change.", "Crée une machine à part. L'originale ne change pas."), tr("It stays off.", "Elle reste arrêtée."),
                 tr("If it has a fixed network address, do not run it at the same time as the original.", "Si elle a une adresse réseau fixe, ne pas l'allumer en même temps que l'originale.")])


@action("backup_delete", Both("Delete the backup", "Supprimer la sauvegarde"), "node", danger=True, vm=["VM.Backup"], storage=["Datastore.AllocateSpace"])
def backup_delete(c):
    v = c.volume(c.raw("volid"), "backup")
    c.vmid = v.get("vmid")
    if v.get("protected"):
        raise ValueError(tr("This backup is protected: remove the protection first.", "Cette sauvegarde est protégée : retirer la protection d'abord."))
    store, vol = v["volid"].split(":", 1)
    return Plan("DELETE", f"/nodes/{c.node}/storage/{store}/content/{quote(v['volid'], safe='')}",
                title=tr("Delete a backup", "Supprimer une sauvegarde"), confirm=str(v.get("vmid") or "supprimer"),
                effects=[tr(f"Erases {vol.split('/', 1)[-1]} from {store}.", f"Efface {vol.split('/', 1)[-1]} de {store}."), tr("There is no way back. The machine itself does not change.", "Aucun retour possible. La machine elle-même ne change pas.")])


@action("backup_protect", Both("Protect the backup or not", "Protéger ou non la sauvegarde"), "node", vm=["VM.Backup"], storage=["Datastore.AllocateSpace"])
def backup_protect(c):
    v = c.volume(c.raw("volid"), "backup")
    c.vmid = v.get("vmid")
    on = c.flag("protected", True)
    store = v["volid"].split(":", 1)[0]
    return Plan("PUT", f"/nodes/{c.node}/storage/{store}/content/{quote(v['volid'], safe='')}", {"protected": int(on)},
                tr("Protect the backup", "Protéger la sauvegarde") if on else tr("Remove the protection", "Retirer la protection"),
                [tr("It can no longer be deleted, by hand or by the retention rule.", "Elle ne pourra plus être supprimée, ni à la main ni par la règle de conservation.") if on
                 else tr("It can be deleted again, by hand or by the retention rule.", "Elle pourra de nouveau être supprimée, à la main ou par la règle de conservation.")],
                confirm=None if on else str(v.get("vmid") or c.server["label"]))


# --- scheduled jobs --------------------------------------------------------------------------------------
def _job(c):
    jid = c.target.get("id")
    for j in c.get("/cluster/backup") or []:
        if jid and j.get("id") == jid and WORD.match(jid):
            return j
    raise LookupError(tr("Scheduled backup not found.", "Sauvegarde planifiée introuvable."))


def _job_form(c, need):
    form = {}
    if need or "schedule" in c.params:
        form["schedule"] = c.match("schedule", SCHEDULE, tr("Invalid schedule: choose days and a time.", "Horaire invalide : choisir des jours et une heure."))
    if need or "storage" in c.params:
        name = c.raw("storage")
        for n in c.nodes():
            if n.get("status") == "online":
                c.node = n["node"]
                c.storage(name, "backup")
                break
        form["storage"] = name
    if need or "mode" in c.params:
        form["mode"] = c.choice("mode", MODES, tr("Method", "Méthode"), "snapshot")
    if "comment" in c.params:
        form["comment"] = c.text("comment", 200, "Note").replace("\n", " ")
    if need or "vmids" in c.params:
        ids = c.raw("vmids")
        if ids == "all":
            form["all"] = 1
        else:
            known = {g.get("vmid") for g in c.resources() if g.get("type") in ("qemu", "lxc")}
            if not isinstance(ids, list) or not ids or any(isinstance(i, bool) or i not in known for i in ids):
                raise ValueError(tr("Choose at least one machine to back up.", "Choisir au moins une machine à sauvegarder."))
            form["vmid"] = ",".join(str(i) for i in sorted(set(ids)))
    return form


KEEP_NOTE = Both("Without a retention rule on the storage, backups pile up: keep an eye on the space.", "Sans règle de conservation sur le stockage, les sauvegardes s'accumulent : surveiller la place.")


@action("job_create", Both("Schedule a backup", "Planifier une sauvegarde"), "job", root=["Sys.Modify"])
def job_create(c):
    form = _job_form(c, True)
    form.update({"enabled": 1, "compress": "zstd"})
    return Plan("POST", "/cluster/backup", form, tr("Schedule a backup", "Planifier une sauvegarde"),
                [tr("Proxmox will run this backup by itself, even if Harness is off.", "Proxmox lancera cette sauvegarde tout seul, même si Harness est éteint."), KEEP_NOTE])


@action("job_update", Both("Edit the schedule", "Modifier la planification"), "job", root=["Sys.Modify"])
def job_update(c):
    j = _job(c)
    form = _job_form(c, False)
    if ("vmid" in form or "all" in form) and (j.get("pool") or j.get("exclude")):
        raise ValueError(tr("This schedule uses a group or an exclusion: change its machines in the Proxmox interface.", "Cette planification utilise un groupe ou une exclusion : changer ses machines dans l'interface Proxmox."))
    if "vmid" in form and j.get("all"):
        form["delete"] = "all"
    if "all" in form and j.get("vmid"):
        form["delete"] = "vmid"
    if not form:
        raise ValueError(tr("No change.", "Aucun changement."))
    # Machines leaving the schedule lose their automatic backup: that is typed, like a deletion.
    removes = "vmid" in form and (j.get("all") or set(str(j.get("vmid") or "").split(",")) - set(form["vmid"].split(",")) - {""})
    effects = [tr("Applies from the next run.", "S'applique dès la prochaine exécution.")]
    if removes:
        effects.append(tr("Some machines will no longer be backed up by this schedule.", "Des machines ne seront plus sauvegardées par cette planification."))
    return Plan("PUT", "/cluster/backup/" + j["id"], form, tr("Edit the schedule", "Modifier la planification"), effects,
                confirm=c.server["label"] if removes else None)


@action("job_toggle", Both("Turn the schedule on or off", "Activer ou suspendre la planification"), "job", root=["Sys.Modify"])
def job_toggle(c):
    j, on = _job(c), c.flag("enabled")
    return Plan("PUT", "/cluster/backup/" + j["id"], {"enabled": int(on)}, tr("Turn the schedule on", "Activer la planification") if on else tr("Suspend the schedule", "Suspendre la planification"),
                [tr("Automatic backups resume.", "Les sauvegardes automatiques reprennent.") if on else tr("No automatic backup for these machines until it is turned on again.", "Plus aucune sauvegarde automatique pour ces machines, jusqu'à la réactivation.")],
                confirm=None if on else c.server["label"])


@action("job_delete", Both("Delete the schedule", "Supprimer la planification"), "job", danger=True, root=["Sys.Modify"])
def job_delete(c):
    j = _job(c)
    return Plan("DELETE", "/cluster/backup/" + j["id"], title=tr("Delete the schedule", "Supprimer la planification"), confirm=c.server["label"],
                effects=[tr("These machines will no longer be backed up automatically.", "Ces machines ne seront plus sauvegardées automatiquement."), tr("Backups already made are kept.", "Les sauvegardes déjà faites restent.")])


@action("job_run", Both("Run now", "Lancer maintenant"), "job", vm=["VM.Backup"], storage=["Datastore.AllocateSpace"])
def job_run(c):
    j = _job(c)
    if j.get("pool"):
        raise ValueError(tr("This schedule uses a group: run it from the Proxmox interface.", "Cette planification utilise un groupe : la lancer depuis l'interface Proxmox."))
    nodes = [n["node"] for n in c.nodes() if n.get("status") == "online"]
    node = j.get("node") or (nodes[0] if len(nodes) == 1 else None)
    if not node:
        raise ValueError(tr("Several hosts: run the backup machine by machine.", "Plusieurs hôtes : lancer la sauvegarde machine par machine."))
    c.the_node(node)
    form = {"storage": j.get("storage"), "mode": j.get("mode") or "snapshot", "compress": j.get("compress") or "zstd", "remove": 0}
    if j.get("all"):
        form.update({"all": 1, "exclude": j.get("exclude")})
    else:
        form["vmid"] = j.get("vmid")
    if j.get("storage"):
        c.storages.append(j["storage"])
    return Plan("POST", f"/nodes/{node}/vzdump", form, tr("Run the backup now", "Lancer la sauvegarde maintenant"),
                [tr("Same machines as the schedule, right away.", "Mêmes machines que la planification, tout de suite."), tr("No older backup is deleted.", "Aucune ancienne sauvegarde n'est supprimée."), tr("May take a long time and slow the machines down.", "Peut durer longtemps et ralentir les machines.")])


# --- creation, copy, settings, deletion ---------------------------------------------------------------------
@action("clone", Both("Clone", "Cloner"), "guest", vm=["VM.Clone"], storage=["Datastore.AllocateSpace"], net=["SDN.Use"])
def clone(c):
    template = bool(int(c.cfg.get("template") or 0))
    if c.type == "lxc" and c.status != OFF:
        raise ValueError(tr("Shut the container down before cloning it.", "Arrêter le conteneur avant de le cloner."))
    name = c.match("name", NAME, tr("Name: letters, digits and hyphens only.", "Nom : lettres, chiffres et tirets seulement."))
    vmid = c.new_id()
    full = c.flag("full", True) or not template
    form = {"newid": vmid, "name" if c.type == "qemu" else "hostname": name, "full": int(full)}
    if full and c.raw("storage"):
        store = c.storage(c.raw("storage"), "images" if c.type == "qemu" else "rootdir")
        c.room(store, c.g.get("maxdisk"), tr("disk size", "taille du disque"))
        form["storage"] = store["storage"]
    effects = [tr(f"Creates a full copy, “{name}” ({vmid}), stopped.", f"Crée une copie complète, « {name} » ({vmid}), arrêtée.") if full else
               tr(f"Creates a linked copy, “{name}” ({vmid}): fast, but it depends on the template.", f"Crée une copie liée, « {name} » ({vmid}) : rapide, mais elle dépend du modèle."),
               tr("The original does not change.", "L'originale ne change pas.")]
    if c.type == "qemu" and c.status == ON:
        c.warnings.append(tr("The machine is running: the copy will be as if after a power cut. Shutting it down first is safer.", "La machine est en marche : la copie sera comme après une coupure de courant. L'arrêter avant est plus sûr."))
    c.warnings.append(tr("The copy keeps the same settings inside the system (name, fixed address): change them before running it with the original.", "La copie garde les mêmes réglages dans le système (nom, adresse fixe) : les changer avant de l'allumer avec l'originale."))
    return Plan("POST", c.base + "/clone", form, tr(f"Clone {c.name}", f"Cloner {c.name}"), effects)


@action("template", Both("Turn into a template", "Transformer en modèle"), "guest", states=(OFF,), danger=True, vm=["VM.Allocate"])
def template(c):
    if int(c.cfg.get("template") or 0):
        raise ValueError(tr("It is already a template.", "C'est déjà un modèle."))
    return Plan("POST", c.base + "/template", title=tr(f"Turn {c.name} into a template", f"Transformer {c.name} en modèle"), confirm=c.name,
                effects=[tr("It will never start again: it will only serve to create copies.", "Elle ne pourra plus jamais démarrer : elle servira seulement à créer des copies."), tr("There is no way back, except by cloning it.", "Aucun retour possible, sauf en la clonant.")])


def _memory(cfg):
    return int(re.sub(r"^current=", "", str(cfg.get("memory") or 512)).split(",")[0])


@action("config", Both("Edit the settings", "Modifier les réglages"), "guest", vm=["VM.Config.CPU", "VM.Config.Memory", "VM.Config.Options"])
def config(c):
    """Only the values that really changed are sent."""
    form, effects, later, delete = {}, [], False, []
    host = next((n for n in c.nodes() if n["node"] == c.node), {})
    if c.raw("cores") is not None:
        new = c.int("cores", 1, 512, tr("Cores", "Cœurs"))
        if host.get("maxcpu") and new * int(c.cfg.get("sockets") or 1) > host["maxcpu"]:
            raise ValueError(tr(f"The server only has {host['maxcpu']} cores.", f"Le serveur n'a que {host['maxcpu']} cœurs."))
        if new != c.cfg.get("cores"):
            form["cores"], later = new, True
            effects.append(tr(f"Cores: {c.cfg.get('cores') or 'no limit'} becomes {new}.", f"Cœurs : {c.cfg.get('cores') or 'sans limite'} devient {new}."))
    memory = _memory(c.cfg)
    if c.raw("memory") is not None:
        new = c.int("memory", 16, 16 * 1024 * 1024, tr("Memory", "Mémoire"))
        if host.get("maxmem") and new * 1024 ** 2 > host["maxmem"]:
            raise ValueError(tr(f"The server only has {gib(host['maxmem'])} of memory.", f"Le serveur n'a que {gib(host['maxmem'])} de mémoire."))
        if new != memory:
            form["memory"], later = new, True
            effects.append(tr(f"Memory: {memory} MB becomes {new} MB.", f"Mémoire : {memory} Mo devient {new} Mo."))
            if new > memory:
                c.memory_warning((new - memory) * 1024 ** 2)
            elif c.type == "lxc" and c.status == ON:
                c.warnings.append(tr("Immediate decrease: a program in the container may be stopped for lack of memory.", "Baisse immédiate : un programme du conteneur peut être arrêté faute de mémoire."))
            memory = new
    if c.type == "qemu" and c.raw("balloon") is not None:
        new = c.int("balloon", 0, memory, tr("Minimum memory", "Mémoire minimum"))
        if new != int(c.cfg.get("balloon", memory)):
            form["balloon"], later = new, True
            effects.append(tr(f"Minimum memory: {new} MB.", f"Mémoire minimum : {new} Mo.") if new else tr("Dynamic memory sharing turned off.", "Partage dynamique de la mémoire désactivé."))
    elif form.get("memory") and c.type == "qemu" and int(c.cfg.get("balloon") or 0) > memory:
        raise ValueError(tr("The minimum memory exceeds the new memory: lower it too.", "La mémoire minimum dépasse la nouvelle mémoire : la baisser aussi."))
    if c.type == "lxc" and c.raw("swap") is not None:
        new = c.int("swap", 0, 1024 * 1024, tr("Swap", "Mémoire d'échange"))
        if new != c.cfg.get("swap"):
            form["swap"] = new
            effects.append(tr(f"Swap: {new} MB.", f"Mémoire d'échange : {new} Mo."))
    for key, on, off in (("onboot", tr("Starts with the server.", "Démarre avec le serveur."), tr("No longer starts with the server.", "Ne démarre plus avec le serveur.")),
                         ("protection", tr("Protected against deletion.", "Protégée contre la suppression."), tr("No longer protected against deletion.", "N'est plus protégée contre la suppression."))):
        if c.raw(key) is not None:
            new = c.flag(key)
            if new != bool(int(c.cfg.get(key) or 0)):
                form[key] = int(new)
                effects.append(on if new else off)
    key = "name" if c.type == "qemu" else "hostname"
    if c.raw("name") is not None:
        new = c.match("name", NAME, tr("Name: letters, digits and hyphens only.", "Nom : lettres, chiffres et tirets seulement."))
        if new != c.cfg.get(key):
            form[key] = new
            effects.append(tr(f"New name: {new}.", f"Nouveau nom : {new}."))
    if "description" in c.params:
        new = c.text("description", 8000, "Notes")
        if new.strip() != str(c.cfg.get("description") or "").strip():
            form["description"] = new
            effects.append(tr("Notes replaced.", "Notes remplacées."))
    if "tags" in c.params:
        raw = c.raw("tags") or []
        if not isinstance(raw, list) or len(raw) > 20 or any(not isinstance(t, str) or not TAG.match(t) for t in raw):
            raise ValueError(tr("Tags: lowercase letters, digits and hyphens, separated by spaces.", "Étiquettes : minuscules, chiffres et tirets, séparées par des espaces."))
        if sorted(set(raw)) != sorted(t for t in re.split(r"[;, ]", str(c.cfg.get("tags") or "")) if t):
            form["tags"] = ";".join(sorted(set(raw)))
            effects.append(tr("Tags: ", "Étiquettes : ") + (", ".join(sorted(set(raw))) or "aucune") + ".")
    if c.raw("order") is not None:
        new = c.int("order", 0, 999, tr("Start order", "Ordre de démarrage"))
        rest = [p for p in str(c.cfg.get("startup") or "").split(",") if p and not p.startswith("order=") and "=" in p]
        value = ",".join([f"order={new}"] + rest)
        if value != c.cfg.get("startup"):
            form["startup"] = value
            effects.append(tr(f"Start order: {new}.", f"Ordre de démarrage : {new}."))
    if not form:
        raise ValueError(tr("No change.", "Aucun changement."))
    for k in [k for k in ("description", "tags") if form.get(k) == ""]:
        if k in c.cfg:
            delete.append(k)
        del form[k]
    if delete:
        form["delete"] = ",".join(delete)
    if later and c.type == "qemu" and c.status != OFF:
        effects.append(tr("Cores and memory change at the next restart of the machine.", "Cœurs et mémoire changent au prochain redémarrage de la machine."))
    form["digest"] = c.cfg.get("digest")
    return Plan("PUT", c.base + "/config", form, tr(f"Edit {c.name}", f"Modifier {c.name}"), effects,
                confirm=c.name if form.get("protection") == 0 else None)


def _disk(c):
    key = c.match("disk", QEMU_DISK if c.type == "qemu" else LXC_DISK, tr("Choose a disk.", "Choisir un disque."))
    value = str(c.cfg.get(key) or "")
    if ":" not in value or "media=cdrom" in value:
        raise LookupError(tr("Disk not found.", "Disque introuvable."))
    return key, value


def _size(value):
    m = re.search(r"size=(\d+)([KMGT])?", value)
    return int(m[1]) * 1024 ** " KMGT".index(m[2] or " ") if m else 0


@action("disk_resize", Both("Grow the disk", "Agrandir le disque"), "guest", danger=True, vm=["VM.Config.Disk"], storage=["Datastore.AllocateSpace"])
def disk_resize(c):
    key, value = _disk(c)
    add = c.int("add", 1, 65536, tr("Size to add (GB)", "Taille à ajouter (Go)"))
    c.room(c.storage(value.split(":")[0]), add * GIB, tr("adding", "ajout de"))
    return Plan("PUT", c.base + "/resize", {"disk": key, "size": f"+{add}G", "digest": c.cfg.get("digest")},
                tr(f"Grow the disk {key} of {c.name}", f"Agrandir le disque {key} de {c.name}"), confirm=c.name,
                effects=[tr(f"{gib(_size(value))} becomes {gib(_size(value) + add * GIB)}.", f"{gib(_size(value))} devient {gib(_size(value) + add * GIB)}."), tr("A disk that has grown cannot be shrunk again.", "Un disque agrandi ne peut plus être réduit."),
                         tr("The partition then has to be extended inside the system.", "Il faut ensuite étendre la partition dans le système.") if c.type == "qemu" else tr("The space can be used right away.", "L'espace est utilisable tout de suite.")])


@action("disk_move", Both("Move the disk", "Déplacer le disque"), "guest", vm=["VM.Config.Disk"], storage=["Datastore.AllocateSpace"])
def disk_move(c):
    key, value = _disk(c)
    if c.type == "lxc" and c.status != OFF:
        raise ValueError(tr("Shut the container down before moving its disk.", "Arrêter le conteneur avant de déplacer son disque."))
    store = c.storage(c.raw("storage"), "images" if c.type == "qemu" else "rootdir")
    if store["storage"] == value.split(":")[0]:
        raise ValueError(tr("The disk is already on this storage.", "Le disque est déjà sur ce stockage."))
    if any(s.get("name") != "current" for s in c.get(c.base + "/snapshot") or []):
        raise ValueError(tr("This machine has snapshots: delete them before moving a disk.", "Cette machine a des instantanés : les supprimer avant de déplacer un disque."))
    c.room(store, _size(value), tr("disk size", "taille du disque"))
    form = {"storage": store["storage"], "delete": 1, "digest": c.cfg.get("digest"), "disk" if c.type == "qemu" else "volume": key}
    return Plan("POST", c.base + ("/move_disk" if c.type == "qemu" else "/move_volume"), form, tr(f"Move the disk {key} of {c.name}", f"Déplacer le disque {key} de {c.name}"), confirm=c.name,
                effects=[tr(f"Copies to {store['storage']}, then deletes the old disk if the copy succeeds.", f"Copie vers {store['storage']}, puis suppression de l'ancien disque si la copie réussit."), tr("May take a long time depending on the size.", "Peut durer longtemps selon la taille.")])


@action("disk_add", Both("Add a disk", "Ajouter un disque"), "guest", vm=["VM.Config.Disk"], storage=["Datastore.AllocateSpace"])
def disk_add(c):
    size = c.int("size", 1, 65536, tr("Size (GB)", "Taille (Go)"))
    store = c.storage(c.raw("storage"), "images" if c.type == "qemu" else "rootdir")
    c.room(store, size * GIB, tr("disk of", "disque de"))
    free = lambda kind, top: next(f"{kind}{n}" for n in range(top) if f"{kind}{n}" not in c.cfg)
    if c.type == "qemu":
        key, method = free("scsi", 31), "POST"
        value, tail = f"{store['storage']}:{size}", tr("Prepare it (partition, format) inside the system before using it.", "Le préparer (partition, format) dans le système avant de s'en servir.")
    else:
        mount = c.match("mount", MOUNT, tr("Access folder: full path, for example /data.", "Dossier d'accès : chemin complet, par exemple /donnees."))
        key, method = free("mp", 256), "PUT"
        value, tail = f"{store['storage']}:{size},mp={mount}", tr(f"Available in {mount}.", f"Accessible dans {mount}.")
    return Plan(method, c.base + "/config", {key: value, "digest": c.cfg.get("digest")}, tr(f"Add a disk to {c.name}", f"Ajouter un disque à {c.name}"),
                [tr(f"Creates an empty disk of {size} GB on {store['storage']}.", f"Crée un disque vide de {size} Go sur {store['storage']}."), tail])


@action("cdrom", Both("Change the drive image", "Changer l'image du lecteur"), "guest", types=("qemu",), vm=["VM.Config.CDROM"])
def cdrom(c):
    volid = c.raw("volid")
    if volid is not None:
        c.volume(volid, "iso")
    drives = [k for k, v in c.cfg.items() if QEMU_DISK.match(k) and "media=cdrom" in str(v) and "cloudinit" not in str(v)]
    key = drives[0] if drives else "ide2"
    if not drives and key in c.cfg:
        raise ValueError(tr("No free drive on this machine.", "Aucun lecteur libre sur cette machine."))
    if not drives and c.status != OFF:
        raise ValueError(tr("This machine has no drive: shut it down to add one.", "Cette machine n'a pas de lecteur : l'arrêter pour en ajouter un."))
    return Plan("PUT", c.base + "/config", {key: f"{volid or 'none'},media=cdrom", "digest": c.cfg.get("digest")},
                tr(f"Change the drive of {c.name}", f"Changer le lecteur de {c.name}"), [tr(f"Inserts {volid.split('/')[-1]}.", f"Insère {volid.split('/')[-1]}.") if volid else tr("Empties the drive.", "Vide le lecteur.")])


@action("delete", Both("Delete the machine", "Supprimer la machine"), "guest", states=(OFF,), danger=True, vm=["VM.Allocate"])
def delete(c):
    if int(c.cfg.get("protection") or 0):
        raise ValueError(tr("Protection against deletion is on: remove it first in the settings.", "La protection contre la suppression est active : la retirer d'abord dans les réglages."))
    c.backup_warning()
    purge = c.flag("purge")
    return Plan("DELETE", c.base, {"purge": int(purge), "destroy-unreferenced-disks": 0}, tr(f"Delete {c.name}", f"Supprimer {c.name}"), confirm=c.name,
                effects=[tr(f"Erases {c.what} {c.name} ({c.vmid}), its disks and its snapshots. There is no way back.", f"Efface {c.what} {c.name} ({c.vmid}), ses disques et ses instantanés. Aucun retour possible."),
                         tr("Backups already made are kept.", "Les sauvegardes déjà faites restent."),
                         tr("Also removes it from the scheduled backups.", "La retire aussi des sauvegardes planifiées.") if purge else tr("It stays listed in the scheduled backups.", "Elle reste inscrite dans les sauvegardes planifiées.")])


@action("migrate", Both("Move to another host", "Déplacer vers un autre hôte"), "guest", vm=["VM.Migrate"])
def migrate(c):
    target = c.match("target", WORD, tr("Choose a host.", "Choisir un hôte."))
    if target == c.node:
        raise ValueError(tr("The machine is already on this host.", "La machine est déjà sur cet hôte."))
    if not any(n.get("node") == target and n.get("status") == "online" for n in c.nodes()):
        raise ValueError(tr("Destination host not found or offline.", "Hôte de destination introuvable ou hors ligne."))
    form = {"target": target}
    if c.status == ON:
        form["online" if c.type == "qemu" else "restart"] = 1
    c.memory_warning(c.g.get("maxmem") if c.status == ON else 0, target)
    return Plan("POST", c.base + "/migrate", form, tr(f"Move {c.name} to {target}", f"Déplacer {c.name} vers {target}"),
                [tr("The machine keeps running during the move.", "La machine reste en marche pendant le déplacement.") if c.type == "qemu" and c.status == ON else
                 tr("The container restarts on the other host.", "Le conteneur redémarre sur l'autre hôte.") if c.status == ON else tr("The machine stays off.", "La machine reste arrêtée.")])


@action("create_vm", Both("Create a virtual machine", "Créer une machine virtuelle"), "node", net=["SDN.Use"], storage=["Datastore.AllocateSpace"],
        vm=["VM.Allocate", "VM.Config.Disk", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network",
            "VM.Config.HWType", "VM.Config.Options"])
def create_vm(c):
    name = c.match("name", NAME, tr("Name: letters, digits and hyphens only.", "Nom : lettres, chiffres et tirets seulement."))
    os = c.choice("os", OS, tr("System", "Système"), "l26")
    cores, memory, size = c.int("cores", 1, 128, "Cœurs", 2), c.int("memory", 256, 4194304, tr("Memory", "Mémoire"), 2048), c.int("disk", 1, 65536, tr("Disk (GB)", "Disque (Go)"), 32)
    store = c.storage(c.raw("storage"), "images")
    st = store["storage"]
    c.room(store, size * GIB, tr("disk of", "disque de"))
    bridge = c.bridge(c.raw("bridge"))
    iso = c.raw("iso")
    if iso is not None:
        c.volume(iso, "iso")
    windows = os.startswith("win")
    disk = "sata0" if windows else "scsi0"   # Windows does not know virtio without an added driver
    begin = c.flag("start")
    c.vmid = c.new_id()
    form = {"vmid": c.vmid, "name": name, "ostype": os, "cores": cores, "sockets": 1, "cpu": "x86-64-v2-AES", "memory": memory,
            "scsihw": "virtio-scsi-single", disk: f"{st}:{size}" + ("" if windows else ",iothread=1"),
            "net0": f"{'e1000e' if windows else 'virtio'},bridge={bridge}", "ide2": f"{iso or 'none'},media=cdrom",
            "boot": f"order={disk};ide2", "agent": None if windows else 1, "onboot": int(c.flag("onboot")), "start": int(begin)}
    if os == "win11":
        form.update({"machine": "q35", "bios": "ovmf", "efidisk0": f"{st}:1,efitype=4m,pre-enrolled-keys=1", "tpmstate0": f"{st}:1,version=v2.0"})
    if begin:
        c.memory_warning(memory * 1024 ** 2)
    if iso is None:
        c.warnings.append(tr("No installation image: the machine will have nothing to start.", "Aucune image d'installation : la machine n'aura rien à démarrer."))
    return Plan("POST", f"/nodes/{c.node}/qemu", form, tr(f"Create the virtual machine {name}", f"Créer la machine virtuelle {name}"),
                [tr(f"Number {c.vmid}: {cores} cores, {memory} MB of memory, {size} GB disk on {st}.", f"Numéro {c.vmid} : {cores} cœurs, {memory} Mo de mémoire, disque de {size} Go sur {st}."),
                 tr("It starts right away: finish the installation in the console.", "Elle démarre aussitôt : terminer l'installation dans la console.") if begin else tr("It stays off.", "Elle reste arrêtée.")])


@action("create_ct", Both("Create a container", "Créer un conteneur"), "node", net=["SDN.Use"], storage=["Datastore.AllocateSpace"],
        vm=["VM.Allocate", "VM.Config.Disk", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options"])
def create_ct(c):
    name = c.match("name", NAME, tr("Name: letters, digits and hyphens only.", "Nom : lettres, chiffres et tirets seulement."))
    image = c.raw("template")
    c.volume(image, "vztmpl")
    password = c.raw("password")
    if not isinstance(password, str) or not 8 <= len(password) <= 64 or not password.isprintable():
        raise ValueError(tr("Password: 8 to 64 characters.", "Mot de passe : de 8 à 64 caractères."))
    cores, memory, size = c.int("cores", 1, 128, "Cœurs", 1), c.int("memory", 64, 4194304, tr("Memory", "Mémoire"), 512), c.int("disk", 1, 65536, tr("Disk (GB)", "Disque (Go)"), 8)
    store = c.storage(c.raw("storage"), "rootdir")
    c.room(store, size * GIB, tr("disk of", "disque de"))
    net = f"name=eth0,bridge={c.bridge(c.raw('bridge'))}"
    ip = c.match("ip", CIDR, tr("Address: for example 192.168.1.50/24, or empty for an automatic address.", "Adresse : par exemple 192.168.1.50/24, ou vide pour une adresse automatique."), False)
    gw = c.match("gateway", IPV4, tr("Gateway: for example 192.168.1.1.", "Passerelle : par exemple 192.168.1.1."), False)
    net += f",ip={ip or 'dhcp'}" + (f",gw={gw}" if ip and gw else "")
    begin = c.flag("start")
    c.vmid = c.new_id()
    form = {"vmid": c.vmid, "hostname": name, "ostemplate": image, "password": password, "cores": cores, "memory": memory, "swap": 512,
            "rootfs": f"{store['storage']}:{size}", "net0": net, "unprivileged": 1, "features": "nesting=1",
            "onboot": int(c.flag("onboot")), "start": int(begin)}
    if begin:
        c.memory_warning(memory * 1024 ** 2)
    return Plan("POST", f"/nodes/{c.node}/lxc", form, tr(f"Create the container {name}", f"Créer le conteneur {name}"),
                [tr(f"Number {c.vmid}: {cores} cores, {memory} MB of memory, {size} GB disk on {store['storage']}.", f"Numéro {c.vmid} : {cores} cœurs, {memory} Mo de mémoire, disque de {size} Go sur {store['storage']}."),
                 tr("Unprivileged container: isolated from the server.", "Conteneur non privilégié : isolé du serveur."), tr("It starts right away.", "Il démarre aussitôt.") if begin else tr("It stays off.", "Il reste éteint.")])


# --- host ----------------------------------------------------------------------------------------------------
def _running(c):
    return sorted(str(g.get("name") or g.get("vmid")) for g in c.resources()
                  if g.get("type") in ("qemu", "lxc") and g.get("node") == c.node and g.get("status") == ON)


def _list(names):
    return ", ".join(names[:8]) + (tr(f" and {len(names) - 8} more", f" et {len(names) - 8} autres") if len(names) > 8 else "") if names else "aucune"


@action("start_all", Both("Start all", "Tout démarrer"), "node", root=["VM.PowerMgmt"])
def start_all(c):
    return Plan("POST", f"/nodes/{c.node}/startall", title=tr("Start the automatic machines", "Démarrer les machines automatiques"),
                effects=[tr("Starts the stopped machines set to “start with the server”, in their order.", "Démarre les machines arrêtées réglées sur « démarrage automatique », dans leur ordre."), tr("The others stay off.", "Les autres restent arrêtées.")],
                warnings=[tr("Check the free memory of the server first.", "Vérifier la mémoire libre du serveur avant.")])


@action("stop_all", Both("Shut down all", "Tout arrêter"), "node", danger=True, root=["VM.PowerMgmt"])
def stop_all(c):
    names = _running(c)
    if not names:
        raise ValueError(tr("No machine is running.", "Aucune machine en marche."))
    return Plan("POST", f"/nodes/{c.node}/stopall", {"force-stop": 0, "timeout": 180}, tr("Shut down all the machines", "Arrêter toutes les machines"), confirm=c.cluster_confirm(),
                effects=[tr("Clean shutdown of: ", "Arrêt propre de : ") + _list(names) + ".", tr("A machine that does not answer keeps running.", "Une machine qui ne répond pas reste en marche.")])


@action("host_reboot", Both("Restart the server", "Redémarrer le serveur"), "node", danger=True, node=["Sys.PowerMgmt"])
def host_reboot(c):
    return Plan("POST", f"/nodes/{c.node}/status", {"command": "reboot"}, tr(f"Restart {c.cluster_confirm()}", f"Redémarrer {c.cluster_confirm()}"), confirm=c.cluster_confirm(),
                effects=[tr("Cuts all the machines: ", "Coupe toutes les machines : ") + _list(_running(c)) + ".", tr("Only those set to start with the server come back by themselves.", "Seules celles en démarrage automatique repartent seules."),
                         tr("The server cannot be reached for several minutes.", "Le serveur est injoignable pendant plusieurs minutes.")],
                warnings=[tr("If the server does not come back, someone will have to go to it.", "Si le serveur ne redémarre pas, il faudra se déplacer.")])


@action("host_shutdown", Both("Power off the server", "Éteindre le serveur"), "node", danger=True, node=["Sys.PowerMgmt"])
def host_shutdown(c):
    return Plan("POST", f"/nodes/{c.node}/status", {"command": "shutdown"}, tr(f"Power off {c.cluster_confirm()}", f"Éteindre {c.cluster_confirm()}"), confirm=c.cluster_confirm(),
                effects=[tr("Cuts all the machines: ", "Coupe toutes les machines : ") + _list(_running(c)) + "."],
                warnings=[tr("It cannot be powered on again from here: someone will have to press its button.", "Impossible de le rallumer d'ici : il faudra appuyer sur son bouton.")])


SERVICE_DO = {"start": Both("Start", "Démarrer"), "restart": Both("Restart", "Redémarrer"), "reload": Both("Reload", "Recharger"), "stop": Both("Stop", "Arrêter")}


@action("service", Both("Act on a service", "Agir sur un service"), "node", node=["Sys.Modify"])
def service(c):
    name, do = c.match("service", WORD, tr("Choose a service.", "Choisir un service.")), c.choice("do", SERVICE_DO, "Action")
    if not any(name in (s.get("service"), s.get("name")) for s in c.get(f"/nodes/{c.node}/services") or []):
        raise LookupError(tr("Service not found.", "Service introuvable."))
    if do == "stop" and name in VITAL:
        raise ValueError(tr("Refused: stopping this service would cut access to the server or its protection.", "Refusé : arrêter ce service couperait l'accès au serveur ou sa protection."))
    if name in VITAL:
        c.warnings.append(tr("Essential service: access to the server may be cut for a few moments.", "Service essentiel : l'accès au serveur peut être coupé quelques instants."))
    risky = do == "stop" or (name in VITAL and do == "restart")
    return Plan("POST", f"/nodes/{c.node}/services/{name}/{do}", title=tr(f"{SERVICE_DO[do]} the service {name}", f"{SERVICE_DO[do]} le service {name}"),
                confirm=c.cluster_confirm() if risky else None,
                effects=[tr("The service stops answering until it is started again.", "Le service ne répond plus jusqu'à son redémarrage.") if do == "stop" else tr("Virtual machines and containers stay on.", "Les machines virtuelles et conteneurs restent allumés.")])


@action("updates_check", Both("Look for updates", "Rechercher les mises à jour"), "node", node=["Sys.Modify"])
def updates_check(c):
    return Plan("POST", f"/nodes/{c.node}/apt/update", title=tr("Look for updates", "Rechercher les mises à jour"),
                effects=[tr("Refreshes the list of updates. Nothing is installed.", "Actualise la liste des mises à jour. Rien n'est installé."), tr("Updates are installed from the server's console: Proxmox does not allow it through its API.", "L'installation se fait dans la console du serveur : Proxmox ne la permet pas par son interface de programmation.")])


@action("iso_download", Both("Download an image", "Télécharger une image"), "node", storage=["Datastore.AllocateTemplate"], node=["Sys.AccessNetwork"])
def iso_download(c):
    store = c.storage(c.raw("storage"), "iso")
    url = c.raw("url")
    try:
        parts = urlsplit(url if isinstance(url, str) else "")
        ok = parts.scheme in ("https", "http") and parts.hostname and not parts.username and len(url) < 1000 and not re.search(r"\s", url)
    except ValueError:
        ok = False
    if not ok:
        raise ValueError(tr("Invalid address: it must start with https://.", "Adresse invalide : elle doit commencer par https://."))
    name = c.match("filename", re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(iso|img)\Z"), tr("File name: end with .iso or .img, without spaces.", "Nom du fichier : finir par .iso ou .img, sans espace."))
    digest = c.match("sha256", re.compile(r"[0-9a-fA-F]{64}\Z"), tr("SHA-256 checksum: 64 characters.", "Somme de contrôle SHA-256 : 64 caractères."), False)
    form = {"content": "iso", "url": url, "filename": name, "verify-certificates": 1}
    if digest:
        form.update({"checksum": digest, "checksum-algorithm": "sha256"})
    else:
        c.warnings.append(tr("Without a checksum, the authenticity of the file is not verified.", "Sans somme de contrôle, l'authenticité du fichier n'est pas vérifiée."))
    return Plan("POST", f"/nodes/{c.node}/storage/{store['storage']}/download-url", form, tr(f"Download {name}", f"Télécharger {name}"),
                [tr(f"The server downloads the file from {parts.hostname} to {store['storage']}.", f"Le serveur télécharge le fichier depuis {parts.hostname} vers {store['storage']}.")])


@action("template_download", Both("Download a container template", "Télécharger un modèle de conteneur"), "node", storage=["Datastore.AllocateTemplate"])
def template_download(c):
    store = c.storage(c.raw("storage"), "vztmpl")
    name = c.match("template", re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\Z"), tr("Choose a template.", "Choisir un modèle."))
    if not any(t.get("template") == name for t in c.get(f"/nodes/{c.node}/aplinfo") or []):
        raise LookupError(tr("Template not found in the Proxmox catalogue.", "Modèle introuvable dans le catalogue Proxmox."))
    return Plan("POST", f"/nodes/{c.node}/aplinfo", {"storage": store["storage"], "template": name}, tr(f"Download {name}", f"Télécharger {name}"),
                [tr(f"Copies the official template to {store['storage']}.", f"Copie le modèle officiel vers {store['storage']}.")])


@action("task_stop", Both("Stop the task", "Interrompre la tâche"), "node")
def task_stop(c):
    upid = c.match("upid", UPID, tr("Unknown task.", "Tâche inconnue."))
    if UPID.match(upid)[1] != c.node:
        raise ValueError(tr("This task belongs to another host.", "Cette tâche appartient à un autre hôte."))
    if (c.get(f"/nodes/{c.node}/tasks/{quote(upid, safe='')}/status") or {}).get("status") != "running":
        raise ValueError(tr("This task is already over.", "Cette tâche est déjà terminée."))
    return Plan("DELETE", f"/nodes/{c.node}/tasks/{quote(upid, safe='')}", title=tr("Stop the task", "Interrompre la tâche"), confirm=c.cluster_confirm(),
                effects=[tr("The operation stops midway.", "L'opération s'arrête en cours de route."), tr("An interrupted backup cannot be used. An interrupted copy or restore may leave a machine incomplete.", "Une sauvegarde interrompue est inutilisable. Une copie ou une restauration interrompue peut laisser une machine incomplète.")])
