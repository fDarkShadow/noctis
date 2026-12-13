#!/usr/bin/env python3
"""ILIAS default credentials (root/homer) mock, no CVE.

ILIAS_MODE:
  vuln       root/homer logs in (302 chain to a page with a logout link); other passwords re-show the login page
  patched    root/homer rejected
  acceptall  every password logs in (control must keep it clean)
ILIAS_DIR: install folder, default "" (web root).
"""
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ILIAS_MODE", "patched")
DIR = os.environ.get("ILIAS_DIR", "").rstrip("/")
SESSIONS = {}  # sid -> stage (0 anonymous, 1 after login post, 2 authenticated)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PHPSESSID":
                return v
        return ""

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in (DIR + "/", DIR + "/login.php") or (DIR == "" and u.path == "/"):
            sid = uuid.uuid4().hex[:26]
            SESSIONS[sid] = 0
            self._send(200, "<html><body>ILIAS login</body></html>", [
                ("Set-Cookie", "ilClientId=ilias; path=/"),
                ("Set-Cookie", "PHPSESSID=%s; path=/" % sid),
                ("Set-Cookie", "SERVERID=lb1; path=/"),
            ])
            return
        if u.path == DIR + "/ilias.php":
            q = parse_qs(u.query)
            sid = self._sid()
            st = SESSIONS.get(sid, -1)
            if q.get("cmd") == ["step2"] and st == 1:
                SESSIONS[sid] = 2
                self._send(302, "", [("Location", "http://localhost%s/ilias.php?baseClass=ilDashboardGUI" % DIR)])
                return
            if q.get("baseClass") == ["ilDashboardGUI"] and st == 2:
                self._send(200, '<html><a href="logout.php?cmd=logout">Logout</a></html>')
                return
            self._send(200, "<html><body>ILIAS login</body></html>")
            return
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = parse_qs(self.rfile.read(n).decode())
        u = urlsplit(self.path)
        sid = self._sid()
        if u.path == DIR + "/ilias.php" and sid in SESSIONS:
            user = data.get("username", [""])[0]
            pw = data.get("password", [""])[0]
            ok = MODE == "acceptall" or (MODE == "vuln" and (user, pw) == ("root", "homer"))
            if ok:
                SESSIONS[sid] = 1
                new = uuid.uuid4().hex[:26]
                SESSIONS[new] = 1
                self._send(302, "", [
                    ("Location", "%s/ilias.php?baseClass=ilStartUpGUI&cmd=step2" % DIR),
                    ("Set-Cookie", "PHPSESSID=%s; path=/" % new),
                ])
                return
            self._send(200, "<html><body>ILIAS login failed</body></html>")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
