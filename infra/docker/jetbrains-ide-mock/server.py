#!/usr/bin/env python3
"""JetBrains IDE built-in web server mock (/api/about, /api/internal project open, project traversal).

JB_PRODUCT (PyCharm) / JB_VERSION (2016.1): announced in the Server header and in /api/about
JB_HOME (/opt/pycharm): homePath reported by /api/about, "" omits it
JB_PROJECTS (""): comma-separated project names that already exist (answer .idea/workspace.xml with 200)
JB_DEPTH (2): number of ..%2f segments needed to leave a guessed project (helpers needs the slashes of HOME/helpers)
JB_FIXED (0): 1 = the server never serves files outside a project
JB_NOTIDE (0): 1 = a plain nginx answering 404 everywhere
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

PRODUCT = os.environ.get("JB_PRODUCT", "PyCharm")
VERSION = os.environ.get("JB_VERSION", "2016.1")
HOME = os.environ.get("JB_HOME", "/opt/pycharm")
PROJECTS = [p for p in os.environ.get("JB_PROJECTS", "").split(",") if p]
DEPTH = int(os.environ.get("JB_DEPTH", "2"))
FIXED = os.environ.get("JB_FIXED", "0") == "1"
NOTIDE = os.environ.get("JB_NOTIDE", "0") == "1"
OPEN = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", "nginx" if NOTIDE else "%s %s" % (PRODUCT, VERSION))
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if NOTIDE:
            return self._send(404, "Not found")
        if self.path.startswith("/api/about"):
            home = ', "homePath": "%s"' % HOME if HOME else ""
            return self._send(200, '{"name": "%s %s", "productName": "%s", "baselineVersion": 145, "buildNumber": 1617%s, '
                                   '"configPath": "/home/user/.PyCharm/config"}' % (PRODUCT, VERSION, PRODUCT, home), "application/json")
        m = re.match(r"^/([^/]+)/(.*)$", self.path)
        if not m:
            return self._send(404, "Not found")
        proj, rest = m.group(1), m.group(2)
        if rest == ".idea/workspace.xml":
            return self._send(200, "<project/>") if proj in PROJECTS else self._send(404, "Not found")
        known = proj in PROJECTS or (proj == "helpers" and "helpers" in OPEN)
        dots = len(re.findall(r"\.\.%2f", rest, re.I))
        need = (HOME + "/helpers").count("/") if proj == "helpers" else DEPTH
        target = unquote(re.sub(r"(\.\.%2f)+", "", rest, flags=re.I))
        if FIXED or not known or dots < need:
            return self._send(404, "Not found")
        if target == "etc/passwd":
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        if target == "windows/win.ini":
            return self._send(200, "; for 16-bit app support\n[fonts]\n")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if self.path == "/api/internal" and not NOTIDE:
            m = re.search(r"jetbrains://whatever/open//(\S+?)\"", body)
            if m and m.group(1).rstrip("/").endswith("/helpers") and m.group(1).startswith(HOME):
                OPEN.add("helpers")
            return self._send(200, "{}")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
