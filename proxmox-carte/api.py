"""Dashboard card: sums up what the "proxmox" page last read. No network call, no key."""
import json
from pathlib import Path


def _read(ctx, name, default):
    try:
        return json.loads((Path(ctx["state_dir"]).parent / "proxmox" / name).read_text())
    except (OSError, ValueError):
        return default


def card(ctx):
    fr = (ctx.get("config") or {}).get("language") == "fr"

    def tr(en, french):
        return french if fr else en

    def words(text):
        return text.get("fr" if fr else "en", "") if isinstance(text, dict) else str(text or "")

    data, servers = _read(ctx, "cache.json", {}), _read(ctx, "servers.json", [])
    rank, items = 0, []
    for server in servers:
        read, label = data.get(server["id"]), server["label"]
        if not read:
            items.append({"title": label, "subtitle": tr("no reading yet: open the Proxmox page", "pas encore de données : ouvrir la page Proxmox")})
            rank = max(rank, 1)
            continue
        if not read.get("ok"):
            items.append({"title": label, "subtitle": words(read.get("error"))})
            rank = 2
            continue
        guests, alerts = read.get("guests", []), [a for a in read.get("alerts", []) if a["level"] != "info"]
        if alerts:
            rank = max(rank, 2 if any(a["level"] == "error" for a in alerts) else 1)
        running = sum(g.get("status") == "running" for g in guests)
        parts = [tr(f"{running} of {len(guests)} running", f"{running} sur {len(guests)} en marche")]
        parts += [words(a["text"]) for a in alerts[:3]] or [tr("no alert", "aucune alerte")]
        items.append({"title": label, "subtitle": " · ".join(parts)})
    return {"title": "Proxmox", "status": ("ok", "warn", "error")[rank],
            "blocks": [{"type": "list", "items": items,
                        "empty": tr("No server yet: add one on the Proxmox page.", "Aucun serveur : en ajouter un dans la page Proxmox.")}]}
