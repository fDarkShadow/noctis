#!/usr/bin/env python3
"""MOVEit Transfer mock for CVE-2023-34362 (guestaccess.aspx SQL injection).

Models the public exploit flow:
  * GET / (and /human.aspx) mint an ASP.NET_SessionId cookie, set BEFORE
    siLockLongTermInstID so a client that keeps only the last Set-Cookie
    loses the session.
  * moveitisapi.dll?action=m2 forwards to "SILMachine2" only when the FIRST
    header line containing "x-silock-transaction:" (case-insensitive, raw
    header block) says folder_add_by_path; SILMachine2 then runs the real
    X-siLock-Transaction header (session_setvars) on the caller's session.
  * guestaccess.aspx (Arg06 = MyPkgAccessCode, MyUsername = Guest) returns a
    per-session csrftoken; transaction=secmsgpost with that token runs the
    recipient lookup built from MyPkgSelfProvisionedRecips.

MOVEIT_MODE:
  vuln     the lookup concatenates the value: a stacked WAITFOR DELAY '0:0:N'
           (MOVEIT_DB=mssql) or SELECT SLEEP(N) (MOVEIT_DB=mysql) really waits;
           the other dialect's statement is a syntax error (no wait).
  patched  quotes are escaped, nothing after the value runs.
  tarpit   patched, but every secmsgpost whose recipients hold a quote is held
           for a fixed 5 s (WAF/IPS) — must stay clean.
Any INSERT/UPDATE/DELETE reaching the lookup is counted in /__noctis/writes
(the feed must never send one) and makes the post fail.
"""
import hashlib
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOVEIT_MODE", "patched")
DB = os.environ.get("MOVEIT_DB", "mssql")

_lock = threading.Lock()
_sessions = {}  # ASP.NET_SessionId -> dict of session vars
_writes = []

WAIT_RE = {
    "mssql": re.compile(r"^WAITFOR\s+DELAY\s+'0:0:(\d{1,2})'$", re.I),
    "mysql": re.compile(r"^SELECT\s+SLEEP\((\d{1,2})\)$", re.I),
}
WRITE_RE = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE)\b", re.I)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookies=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n > 0 else ""

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ASP.NET_SessionId" and v:
                return v
        return None

    def _session(self):
        sid = self._sid()
        if not sid:
            return None, None
        with _lock:
            return sid, _sessions.get(sid)

    # ── landing pages ────────────────────────────────────────────────────
    def _landing(self):
        sid, sess = self._session()
        cookies = []
        if sess is None:
            sid = secrets.token_hex(12)
            with _lock:
                _sessions[sid] = {}
            cookies = [
                f"ASP.NET_SessionId={sid}; path=/; HttpOnly; SameSite=Lax",
                "siLockLongTermInstID=0; expires=Fri, 01-Jan-2038 00:00:00 GMT; path=/",
            ]
        page = ("<html><head><title>MOVEit Transfer Sign On</title></head><body>"
                "<form method=\"post\" action=\"/human.aspx\">MOVEit Transfer"
                "</form></body></html>")
        self._send(200, page, cookies=cookies)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/human.aspx"):
            self._landing()
        elif path == "/__noctis/writes":
            with _lock:
                self._send(200, "\n".join(_writes), "text/plain")
        elif path.lower() == "/moveitisapi/moveitisapi.dll":
            self._isapi("")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        body = self._body()
        if path.lower() == "/moveitisapi/moveitisapi.dll":
            self._isapi(body)
        elif path.lower() == "/guestaccess.aspx":
            self._guest(body)
        elif path == "/api/v1/auth/token":
            self._send(401, '{"error":"invalid_grant"}', "application/json")
        else:
            self._send(404, "Not found", "text/plain")

    # ── moveitisapi.dll → SILMachine2 ────────────────────────────────────
    def _isapi(self, _body):
        # ISAPI: first raw header line holding "x-silock-transaction:".
        first = None
        for name, value in self.headers.items():
            line = f"{name}: {value}".lower()
            idx = line.find("x-silock-transaction:")
            if idx >= 0:
                first = line[idx + len("x-silock-transaction:"):].strip()
                break
        if first != "folder_add_by_path":
            self._send(200, "", "text/plain")
            return
        # SILMachine2: the real X-siLock-Transaction header.
        if (self.headers.get("X-siLock-Transaction") or "").strip() != "session_setvars":
            self._send(200, "", "text/plain")
            return
        sid, sess = self._session()
        if sess is None:
            self._send(200, "", "text/plain")
            return
        i = 0
        with _lock:
            while True:
                v = self.headers.get(f"X-siLock-SessVar{i}")
                if v is None:
                    break
                k, _, val = v.partition(": ")
                sess[k.strip()] = val
                i += 1
        self._send(200, "", "text/plain")

    # ── guestaccess.aspx ─────────────────────────────────────────────────
    def _guest(self, body):
        q = {k.lower(): v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        sid, sess = self._session()
        if sess is None or sess.get("MyUsername") != "Guest" or not sess.get("MyPkgAccessCode") \
                or q.get("arg06") != sess.get("MyPkgAccessCode"):
            self._send(200, "<html><body>Guest access: invalid package</body></html>")
            return
        token = hashlib.sha1(f"{sid}:Guest".encode()).hexdigest()
        if q.get("transaction", "").lower() != "secmsgpost":
            self._send(200, f'<html><body><form><input type="hidden" name="csrftoken" value="{token}">'
                            "</form></body></html>")
            return
        if q.get("csrftoken") != token:
            self._send(200, "<html><body>Invalid request (CSRF)</body></html>")
            return
        recips = sess.get("MyPkgSelfProvisionedRecips", "")
        if "," in recips:
            recips = recips.split(",")[0]
        if MODE == "vuln":
            ok = self._lookup_vuln(recips)
        else:
            if MODE == "tarpit" and "'" in recips:
                time.sleep(5)
            ok = True
        if not ok:
            # Unhandled SQL error: the guest session is dropped, as an
            # exception in the post would; the next pass must start over.
            with _lock:
                _sessions[sid] = {}
        if ok:
            self._send(200, "<html><body>Your message could not be sent: unknown recipient.</body></html>")
        else:
            self._send(500, "<html><body>An error occurred.</body></html>")

    def _lookup_vuln(self, recips):
        sql = f"SELECT Username FROM users WHERE Email IN ('{recips}')"
        # Statement after the closing "')", up to the comment.
        m = re.match(r"^SELECT Username FROM users WHERE Email IN \('[^']*'\);(.*)$", sql, re.S)
        if not m:
            return True
        rest = re.split(r"--|#", m.group(1), maxsplit=1)[0]
        for stmt in [s.strip() for s in rest.split(";") if s.strip()]:
            if WRITE_RE.search(stmt):
                with _lock:
                    _writes.append(stmt)
                return False
            w = WAIT_RE[DB].match(stmt)
            if not w:
                return False  # other dialect / syntax error: batch aborts
            time.sleep(int(w.group(1)))
        return True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
