"""Journal of actions: one JSON line when sent, another with the result. Never a secret."""
import json
import threading
import time
from pathlib import Path

MAX_BYTES = 1_000_000
KEEP = 1500
_lock = threading.Lock()


def _path(ctx):
    return Path(ctx["state_dir"]) / "journal.jsonl"


def write(ctx, **entry):
    path = _path(ctx)
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > MAX_BYTES:
            tmp = path.with_suffix(".tmp")
            tmp.write_text("\n".join(path.read_text(errors="replace").splitlines()[-KEEP:]) + "\n")
            tmp.replace(path)
        line = json.dumps({"t": int(time.time()), **entry}, ensure_ascii=False) + "\n"
        with path.open("ab+") as f:
            # Line cut by a power failure: do not glue the next one to it.
            if f.tell():
                f.seek(-1, 2)
                line = line if f.read(1) == b"\n" else "\n" + line
            f.write(line.encode())


def after(ctx, **entry):
    """Follow-up of an action already sent: a full disk must not suggest that nothing was sent."""
    try:
        write(ctx, **entry)
    except OSError:
        pass


def read(ctx, limit=200):
    """Actions, latest first; the result line completes the one written when sending."""
    try:
        lines = _path(ctx).read_text(errors="replace").splitlines()
    except FileNotFoundError:
        return []
    items = {}
    for line in lines:
        try:
            e = json.loads(line)
            old = items.get(e["id"])
        except (ValueError, KeyError, TypeError):
            continue  # line cut by a power failure
        items[e["id"]] = {**old, **e, "t": old["t"], "end": e["t"]} if old else e
    return list(items.values())[::-1][:limit]
