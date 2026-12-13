#!/usr/bin/env python3
"""Pydio Core mock — boot configuration / documentation disclosure (CVE-2019-10046).

Environment:
  PYDIO_MODE      vuln | patched (default)
                    vuln:    get_boot_conf returns the JSON with ajxpVersion,
                             display_doc CREDITS returns the credits page
                    patched: both answer an error page
  PYDIO_DIR       install path ("" = web root, or "/pydio")
  PYDIO_VERSION   version reported in ajxpVersion (default 8.2.2)
  PYDIO_FEATURE   both | boot | doc  (which of the two disclosures vuln serves)
  PYDIO_PAGE      default | catchall  (catchall: every get_action / doc_file
                    returns the markers; the control request must reject it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("PYDIO_MODE", "patched")
DIR = os.environ.get("PYDIO_DIR", "").rstrip("/")
VERSION = os.environ.get("PYDIO_VERSION", "8.2.2")
FEATURE = os.environ.get("PYDIO_FEATURE", "both")
PAGE = os.environ.get("PYDIO_PAGE", "default")

BOOT = '{"ajxpResourcesFolder":"plugins/gui.ajax/res","ajxpServerAccess":"index.php","ajxpVersion":"%s"}' % VERSION
DOC = '<html><body><div class="title">Credits</div><div class="h">PHP Libraries</div></body></html>'
ERR = "<html><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, params):
        action = params.get("get_action", [""])[0]
        if action == "get_boot_conf" and MODE == "vuln" and FEATURE in ("both", "boot"):
            self._send(200, BOOT, "application/json")
        elif action == "display_doc" and params.get("doc_file", [""])[0] == "CREDITS" \
                and MODE == "vuln" and FEATURE in ("both", "doc"):
            self._send(200, DOC)
        elif PAGE == "catchall" and action:
            if action == "display_doc":
                self._send(200, DOC)
            else:
                self._send(200, BOOT, "application/json")
        else:
            self._send(404, ERR)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.lower() != DIR.lower() + "/index.php":
            return self._send(404, ERR)
        self._handle(parse_qs(u.query))

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path.lower() != DIR.lower() + "/index.php":
            return self._send(404, ERR)
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(parse_qs(self.rfile.read(n).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
