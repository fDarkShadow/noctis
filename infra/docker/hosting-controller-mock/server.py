#!/usr/bin/env python3
"""Hosting Controller directory-browsing ASP mock (CVE-2002-0466).

HOSTING_CONTROLLER_MODE:
  vuln       /statsbrowse.asp (and the other pages under /admin) list the requested directory
  patched    pages absent: 404
  reflector  honeypot: every path answers 200 with the same page that mentions AUTOEXEC.BAT / win.ini,
             so the absent-directory control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("HOSTING_CONTROLLER_MODE", "patched")
PAGES = {"statsbrowse.asp", "servubrowse.asp", "browsedisk.asp", "browsewebalizerexe.asp", "sqlbrowse.asp"}
LISTING = "<html><body><h3>Browse c:\\</h3><ul><li>AUTOEXEC.BAT</li><li>win.ini</li><li>Windows</li></ul></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        name = u.path.rsplit("/", 1)[-1].lower()
        fp = parse_qs(u.query).get("filepath", [""])[0]
        if MODE == "reflector":
            self._send(200, LISTING)
        elif MODE == "vuln" and u.path in ("/admin/" + name,) and name in PAGES:
            if fp.lower().rstrip("\\") == "c:":
                self._send(200, LISTING)
            else:
                self._send(200, "<html><body>Directory not found</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
