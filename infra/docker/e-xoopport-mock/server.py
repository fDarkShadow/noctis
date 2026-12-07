#!/usr/bin/env python3
"""E-Xoopport Samsara mock — CVE-2010-3467 (sections module secid SQL injection).

modules/sections/index.php?op=listarticles&secid=<n> prints
"<center>Ecco i documenti della sezione <b>NAME</b></center>" when section <n>
exists (only section 3 does). In the vulnerable build secid is put into a
numeric WHERE clause: "3 AND 5=5" lists the section, "3 AND 5=6" none.
modules/news/index.php carries "Powered by E-Xoopport <version>".

EXOOPPORT_MODE:
  vuln       3.1, injectable sections module
  patched    3.2, secid cast to an integer ("AND ..." ignored)
  version    3.1 but the sections module answers 404 (module disabled)
  subdir     like vuln, installed under /Samsara (root answers 404)
  flaky      3.1, injectable, every sections reply carries a changing counter
             and lists no section for any id (control: no proof possible)
  alwayslist 3.1, the sections page lists a section whatever secid says
  reflector  not E-Xoopport: any URL echoed
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("EXOOPPORT_MODE", "patched")
PREFIX = "/Samsara" if MODE == "subdir" else ""
VERSION = "3.2" if MODE == "patched" else "3.1"
SECTIONS = {3: "Tutorial"}
_hits = [0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "reflector":
            self._send(200, "<html><body>%s</body></html>" % self.path)
            return
        path = parts.path
        if not path.startswith(PREFIX + "/"):
            self._send(404, "<h1>Not Found</h1>")
            return
        path = path[len(PREFIX):]

        if path == "/modules/news/index.php":
            self._send(200, "<html><body><div id='news'>Notizie</div>"
                       "<div class='foot'>Powered by E-Xoopport %s</div></body></html>" % VERSION)
            return

        if path == "/modules/sections/index.php" and MODE != "version":
            q = parse_qs(parts.query, keep_blank_values=True)
            if q.get("op", [""])[0] != "listarticles":
                self._send(200, "<html><body><center>Sezioni</center></body></html>")
                return
            raw = unquote_plus(q.get("secid", [""])[0])
            row = None
            if MODE == "flaky":
                _hits[0] += 1
                self._send(200, "<html><body><center>Nessuna sezione</center><!-- %d --></body></html>" % _hits[0])
                return
            if MODE == "alwayslist":
                row = "Tutorial"
            else:
                m = re.match(r"^(\d+)(?:\s+AND\s+(\d+)=(\d+))?$", raw) if MODE in ("vuln", "subdir") else None
                if m is None:
                    m = re.match(r"^(\d+)", raw)
                    cond = True
                else:
                    cond = m.lastindex is None or m.group(2) == m.group(3)
                if m and cond and int(m.group(1)) in SECTIONS:
                    row = SECTIONS[int(m.group(1))]
            if row:
                body = "<html><body><center>Ecco i documenti della sezione <b>%s</b></center></body></html>" % row
            else:
                body = "<html><body><center>Sezione inesistente</center></body></html>"
            self._send(200, body)
            return

        self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
