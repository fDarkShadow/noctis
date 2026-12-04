#!/usr/bin/env python3
"""Mock for CVE-2017-1000060 — EyesOfNetwork (eonweb) 5.1 logout.php session_id SQLi.

eonweb 5.1-0 logout.php runs
    DELETE FROM sessions where session_id='<session_id cookie>'
unescaped; 5.2-0 uses a prepared statement. This mock emulates the MySQL timing
of the injected query, as measured on MariaDB 10.11:
  - SLEEP(n) inside a derived table `(SELECT SLEEP(n))a` runs once → n s;
  - a bare `OR SLEEP(n)` runs once per row of `sessions` → EON_SESSIONS × n s
    (0 by default: nobody logged in).

EYESOFNETWORK_MODE:
  vuln     — eonweb 5.1: injection delays the reply, /README.md says 5.1
  patched  — eonweb 5.2: prepared statement (no delay), /README.md says 5.2
  tarpit   — 5.2, but every request whose cookie carries a quote is held ~8 s
             (WAF/IPS): the timing windows must not fire
  nodelay  — 5.1 whose injection cannot be timed (e.g. headers flushed early):
             only the /README.md version fallback can report it
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EYESOFNETWORK_MODE", "patched")
SESSIONS = int(os.environ.get("EON_SESSIONS", "0") or 0)
VERSION = "5.1" if MODE in ("vuln", "nodelay") else "5.2"

HEADER = (
    "<!DOCTYPE html>\n<html>\n<head>\n\t<title>EyesOfNetwork</title>\n"
    '\t<meta name="description" content="EyesOfNetwork">\n</head>\n<body>\n'
)
LOGOUT = HEADER + (
    '<div class="container" id="login"><div class="alert alert-info">'
    "You are now disconnected.</div>"
    '<a class="btn btn-lg btn-primary btn-block" href="login.php">Connect</a></div>\n'
    '<footer><a href="http://www.eyesofnetwork.com" target="_blank">EyesOfNetwork</a>'
    "</footer>\n</body>\n</html>\n"
)
README = "# eonweb\nEyesOfNetwork web interface %s\n" % VERSION

DERIVED = re.compile(r"\(\s*SELECT\s+SLEEP\((\d+)\)\s*\)\s*\w+", re.I)
BARE = re.compile(r"SLEEP\((\d+)\)", re.I)


def cookie(headers, name):
    for part in (headers.get("Cookie") or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return unquote(v)
    return None


def query_delay(sessid):
    """Seconds MySQL spends on DELETE ... WHERE session_id='<sessid>'."""
    if "'" not in sessid:
        return 0
    injected = sessid.split("'", 1)[1].split("--", 1)[0]
    delay = sum(int(n) for n in DERIVED.findall(injected))
    bare = BARE.findall(DERIVED.sub("", injected))
    delay += sum(int(n) for n in bare) * SESSIONS
    return delay


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/logout.php":
            sessid = cookie(self.headers, "session_id")
            if MODE == "tarpit" and "'" in (self.headers.get("Cookie") or "") + (sessid or ""):
                time.sleep(8)
            elif MODE == "vuln" and sessid is not None:
                time.sleep(query_delay(sessid))
            self._send(200, LOGOUT)
        elif path == "/login.php":
            self._send(200, HEADER + "<form action=\"login.php\" method=\"POST\"></form></body></html>\n")
        elif path == "/README.md":
            self._send(200, README, "text/markdown")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
