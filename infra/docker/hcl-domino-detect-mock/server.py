#!/usr/bin/env python3
"""HCL / Lotus Domino web server detection mock (no CVE).

HDOM_MODE
  vuln     /download/filesets/l_LOTUS_SCRIPT.inf carries "Version=" (fileset path)
  inotes   only /iNotes/Forms8.nsf carries the "Domino Release" comment (second path family)
  server   only the Server header of / names Lotus-Domino
  patched  nothing Domino-like (404)
  echo     every path returns the fileset page (control must suppress it)
  partial  200 pages without the markers (FP guard)
  express  IDURAR-like Express API: a two-part /download path ends IDURAR 2.1.0-3.0.0-beta.11, so here it answers the
           fileset marker and a feed that sends one turns the clean result into a finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HDOM_MODE", "patched")
INF = "[Info]\nVersion=12.0.2\nName=LotusScript\n"
NSF = "<html><!-- Domino Release 11.0.1FP4 --><body>iNotes</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "express":
            parts = path.strip("/").split("/")
            if len(parts) == 3 and parts[0] == "download" and not parts[2].startswith("noctis"):
                return self._send(200, INF)
            return self._send(404, '{"success":false,"message":"Api url doesn\'t exist "}')
        if MODE == "echo":
            return self._send(200, INF + NSF)
        if MODE == "vuln" and path == "/download/filesets/l_LOTUS_SCRIPT.inf":
            return self._send(200, INF)
        if MODE == "inotes" and path == "/iNotes/Forms8.nsf":
            return self._send(200, NSF)
        if MODE == "server" and path == "/":
            return self._send(200, "Welcome", server="Lotus-Domino")
        if MODE == "partial" and (path.endswith(".inf") or path.endswith(".nsf")):
            return self._send(200, "<html>Welcome</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
