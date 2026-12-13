#!/usr/bin/env python3
# Mock for Ovidentia 7.9.4 task manager Gantt chart iIdOwner reflected XSS.
#
# OVI_MODE
#   vuln     : iIdOwner is printed unescaped inside a script block.
#   patched  : iIdOwner is HTML-escaped.
#   echo     : every path prints every query value unescaped, with no product marker.
#   other    : not Ovidentia (no marker), otherwise vuln behaviour.
# OVI_DIR  install folder, default "/ovidentia" ("" = web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OVI_MODE", "patched")
DIR = os.environ.get("OVI_DIR", "/ovidentia")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        marker = "" if MODE == "other" else "<title>>Ovidentia</title><h2>>Groupware Portal</h2>"
        if q.get("idx") == "displayGanttChart" and q.get("tg") == "usrTskMgr":
            v = q.get("iIdOwner", "")
            shown = v if MODE in ("vuln", "other") else html.escape(v)
            self._send(200, "<html><body>%s<h3>>Gantt view</h3><script>var owner='%s';</script></body></html>" % (marker, shown))
            return
        self._send(200, "<html><body>%s</body></html>" % marker)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
