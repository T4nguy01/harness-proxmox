"""Proxmox VE API client (standard library only).

The token leaves this server only after the certificate has been checked, in one of two ways:
  - "ca"  : normal verification, by a known authority and by name (the default);
  - "pin" : the SHA-256 fingerprint the user accepted (self-signed certificate).
There is no "do not check" mode. A write is never sent twice.
"""
import hashlib
import http.client
import ipaddress
import json
import re
import ssl
import time
import urllib.parse

from lang import Both

TIMEOUT = 5            # seconds, one read
WRITE_TIMEOUT = 12     # seconds, one write (Harness stops a call after 30 s)
PORT = 8006
MAX_BODY = 4_000_000   # bytes read at most per answer
KEEP = 4               # seconds: an idle connection older than this is reopened
TOKEN_ID = "harness@pve!read"
CONTROL_TOKEN_ID = "harness-control@pve!control"
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
IDENT = re.compile(r"[^\s:/@!=]{1,64}@[A-Za-z][A-Za-z0-9._-]{0,31}![A-Za-z][A-Za-z0-9._-]{0,127}")


class PveError(Exception):
    """status = HTTP code, 0 = no answer or nothing sent, -1 = sent but result unknown.
    code = stable name of the cause, used by the page and by the connection test."""

    def __init__(self, status, en, fr, code="http"):
        super().__init__(en)
        self.status, self.code, self.text = status, code, Both(en, fr)

    def __str__(self):
        return str(self.text)


def norm_fp(fp):
    """AB:CD -> ABCD."""
    return (fp or "").replace(":", "").replace(" ", "").strip().upper()


def norm_token(token, default_id=TOKEN_ID):
    """Accepts user@realm!name=UUID, or the UUID alone when the token name is known. Otherwise None."""
    token = (token or "").strip()
    if UUID.fullmatch(token):
        return default_id + "=" + token
    ident, _, secret = token.partition("=")
    return token if IDENT.fullmatch(ident) and UUID.fullmatch(secret) else None


def fingerprint_of_der(der):
    hx = hashlib.sha256(der).hexdigest().upper()
    return ":".join(hx[i:i + 2] for i in range(0, len(hx), 2))


_contexts = {}


def _context(tls):
    """Loading the public authorities takes about 0.2 s on a small computer: done once."""
    if tls not in _contexts:
        if tls == "ca":
            ctx = ssl.create_default_context()
        else:
            # Identity is checked by fingerprint just after the handshake, before anything is sent.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        _contexts[tls] = ctx
    return _contexts[tls]


def _open(host, port, tls, timeout=TIMEOUT):
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_context(tls))
    try:
        conn.connect()
    except BaseException:
        conn.close()
        raise
    return conn


def _unreachable(exc):
    if isinstance(exc, ssl.SSLCertVerificationError):
        return PveError(0, "certificate not recognised (" + _why(exc) + "): token not sent",
                        "certificat non reconnu (" + _why(exc) + ") : jeton non envoyé", "certificate")
    if isinstance(exc, ConnectionRefusedError):
        return PveError(0, "unreachable: connection refused, check the port", "injoignable : connexion refusée, vérifier le port", "refused")
    if isinstance(exc, TimeoutError):
        return PveError(0, "unreachable: no answer in time, check the address and the firewall",
                        "injoignable : pas de réponse à temps, vérifier l'adresse et le pare-feu", "timeout")
    if isinstance(exc, OSError) and exc.__class__.__name__ == "gaierror":
        return PveError(0, "unreachable: this name does not exist on the network", "injoignable : ce nom n'existe pas sur le réseau", "name")
    if isinstance(exc, ssl.SSLError):
        return PveError(0, "this address answers, but not in HTTPS: check the port", "cette adresse répond, mais pas en HTTPS : vérifier le port", "tls")
    name = exc.__class__.__name__
    return PveError(0, f"unreachable ({name})", f"injoignable ({name})", "network")


def _why(exc):
    return str(getattr(exc, "verify_message", "") or "verification failed")[:120]


def probe(host, port=PORT):
    """Certificate shown by a server. No token is sent. trusted = a known authority signed it for this name."""
    try:
        conn = _open(host, port, "pin")
        try:
            fp = fingerprint_of_der(conn.sock.getpeercert(binary_form=True))
        finally:
            conn.close()
    except (OSError, http.client.HTTPException) as exc:
        raise _unreachable(exc) from None
    try:
        _open(host, port, "ca").close()
        return {"fingerprint": fp, "trusted": True, "reason": ""}
    except ssl.SSLCertVerificationError as exc:
        return {"fingerprint": fp, "trusted": False, "reason": _why(exc)}
    except (OSError, http.client.HTTPException) as exc:
        raise _unreachable(exc) from None


def is_ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


class Pve:
    """One server, one token. Reads reuse the same connection; close() when a series is over."""

    def __init__(self, host, token, fingerprint, port=PORT, default_id=TOKEN_ID, tls="pin"):
        self.host, self.port, self.tls = host, port, tls
        self.token, self.default_id = token, default_id
        self.fingerprint = fingerprint
        self._conn, self._used = None, 0
        self.silent = None  # last "no answer" error, once the server stopped answering twice in a row
        self._misses = 0

    def close(self):
        if self._conn:
            self._conn.close()
        self._conn = None

    def get(self, path, params=None):
        """GET /api2/json<path>, returns the "data" field."""
        if self.silent:
            raise self.silent
        try:
            data = self.request("GET", path, params)
        except PveError as exc:
            self._misses = self._misses + 1 if exc.code == "timeout" else 0
            if self._misses >= 2:
                self.silent = exc
            raise
        self._misses = 0
        return data

    def _connect(self):
        conn = _open(self.host, self.port, self.tls)
        if self.tls != "ca":
            der = conn.sock.getpeercert(binary_form=True)
            if not der or norm_fp(fingerprint_of_der(der)) != norm_fp(self.fingerprint):
                conn.close()
                raise PveError(0, "the certificate has changed: token not sent", "le certificat a changé : jeton non envoyé", "fingerprint")
        return conn

    def request(self, method, path, params=None):
        if not self.token:
            raise PveError(0, "API token missing", "jeton API absent", "no_token")
        token = norm_token(self.token, self.default_id)
        if not token:
            raise PveError(0, "malformed API token: enter it again", "jeton API mal formé : le saisir de nouveau", "bad_token")
        if self.tls != "ca" and not norm_fp(self.fingerprint):
            raise PveError(0, "certificate not accepted yet", "certificat pas encore accepté", "fingerprint")
        form = urllib.parse.urlencode(params) if params else ""
        headers = {"Authorization": "PVEAPIToken=" + token, "Accept": "application/json"}
        url, data = "/api2/json" + path, None
        if method in ("POST", "PUT"):
            data = form.encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif form:
            url += "?" + form
        read = method == "GET"
        if not read or time.monotonic() - self._used > KEEP:
            self.close()  # a write always starts on a fresh connection
        reused, sent = self._conn is not None, False
        try:
            conn = self._conn = self._conn or self._connect()
            conn.sock.settimeout(TIMEOUT if read else WRITE_TIMEOUT)
            sent = True
            conn.request(method, url, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read(MAX_BODY)
            status, reason, whole = resp.status, resp.reason, resp.isclosed()
        except (OSError, http.client.HTTPException, ValueError, AttributeError) as exc:
            self.close()
            if reused and read and not isinstance(exc, TimeoutError):
                return self.request(method, path, params)  # the server had closed the idle connection
            if sent and not read:
                raise PveError(-1, "no answer after sending: result unknown, check Activity",
                               "pas de réponse après l'envoi : résultat inconnu, à vérifier dans Activité", "unknown") from None
            raise _unreachable(exc) from None
        self._used = time.monotonic()
        if not whole or not read:
            self.close()
        try:
            answer = json.loads(body)
        except ValueError:
            answer = None
        # A relay error or an unreadable answer after a write: the order may have been carried out.
        if not read and (status in (502, 503, 504, 596, 599) or (status == 200 and not isinstance(answer, dict))):
            raise PveError(-1, "unreadable answer after sending: result unknown, check Activity",
                           "réponse illisible après l'envoi : résultat inconnu, à vérifier dans Activité", "unknown")
        if status != 200:
            # Proxmox details the refused parameters in "errors".
            more = answer.get("errors") if isinstance(answer, dict) else None
            extra = " (" + "; ".join(f"{k}: {str(v).strip()}" for k, v in more.items()) + ")" if isinstance(more, dict) and more else ""
            if status == 401:
                raise PveError(401, "token refused by Proxmox: wrong, expired or deleted" + extra,
                               "jeton refusé par Proxmox : faux, expiré ou supprimé" + extra, "token")
            if status == 403:
                raise PveError(403, f"missing right on Proxmox: {reason}{extra}"[:500], f"droit manquant sur Proxmox : {reason}{extra}"[:500], "rights")
            raise PveError(status, f"HTTP {status}: {reason}{extra}"[:500], f"HTTP {status} : {reason}{extra}"[:500])
        if not isinstance(answer, dict):
            raise PveError(status, "this address does not answer like Proxmox", "cette adresse ne répond pas comme Proxmox", "not_proxmox")
        return answer.get("data")
