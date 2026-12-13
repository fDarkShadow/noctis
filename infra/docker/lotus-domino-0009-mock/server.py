#!/usr/bin/env python3
# Mock for CVE-2001-0009 — Lotus Domino .nsf directory traversal reading notes.ini.
#
# DOMINO_MODE
#   vuln    : a path of the form /<junk>.nsf<slashes>/../lotus/domino/notes.ini
#             returns the configuration file.
#   patched : any path with ".." answers 404 (Domino error page).
#   blanket : returns notes.ini for every request.
#   honeypot: returns notes.ini for any path ENDING in notes.ini.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOMINO_MODE", "patched")

NOTES_INI = (
    "[Notes]\r\n"
    "KitType=2\r\n"
    "Directory=C:\\lotus\\domino\\data\r\n"
    "ServerName=Noctis/Mock\r\n"
    "ServerTasks=Update,Replica,Router,AMgr,AdminP,CalConn,Sched,HTTP\r\n"
)
TRAVERSAL = re.compile(r"^/[^/]*nsf[^/]*/+\.\./+(\.\./)?lotus/domino/notes\.ini$", re.I)


class Handler(BaseHTTPRequestHandler):
    server_version = "Lotus-Domino/5.0.5"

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
        raw = self.path.split("?", 1)[0]
        hit = False
        if MODE == "vuln":
            hit = bool(TRAVERSAL.match(raw))
        elif MODE == "blanket":
            hit = True
        elif MODE == "honeypot":
            hit = raw.lower().endswith("notes.ini")
        if hit:
            self._send(200, NOTES_INI, "text/plain")
        else:
            self._send(404, "<html><body><h1>Error 404</h1>HTTP Web Server: Object Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
