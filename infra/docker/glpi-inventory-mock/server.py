#!/usr/bin/env python3
"""GLPI mock for CVE-2025-24799 (inventory get_params SQL injection) and CVE-2025-64516 (version from the published
source map). GLPI_MODE: vuln, patched (10.0.21), disabled (vulnerable, inventory off), slow (patched, every reply
late), other (unrelated site). GLPI_DIR: install prefix. GLPI_DOCROOT: public, or root for the 10.x layout whose
assets sit under /public. GLPI_RELEASE overrides the release in the source map. Nothing is executed."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GLPI_MODE", "patched")
DIR = os.environ.get("GLPI_DIR", "")
DOCROOT = os.environ.get("GLPI_DOCROOT", "public")
VULN = MODE in ("vuln", "disabled")
RELEASE = os.environ.get("GLPI_RELEASE", "10.0.17" if VULN else "10.0.21")
REPLY = '<?xml version="1.0"?>\n<REPLY><expiration>24</expiration><status>ok</status></REPLY>\n'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = DIR + ("/public" if DOCROOT == "root" else "") + "/lib/jquery-file-upload.js.map"
        if MODE != "other" and urlsplit(self.path).path == path:
            build = "/tmp/glpi-%s/glpi/node_modules/script-loader/addScript.js" % RELEASE
            return self._send(200, '{"version":3,"file":"jquery-file-upload.js","sourcesContent":["require(\\"!!%s\\")"]}'
                              % build, "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "other" or urlsplit(self.path).path != DIR + "/front/inventory.php":
            return self._send(404, "Not found")
        if MODE == "disabled":
            return self._send(200, "Inventory is disabled")
        if MODE == "slow":
            time.sleep(5)
        m = re.search(r"<deviceid>[^<]*' UNION SELECT SLEEP\((\d)\)-- -</deviceid>", body)
        if m and MODE == "vuln" and "<QUERY>get_params</QUERY>" in body:
            time.sleep(int(m.group(1)))
        self._send(200, REPLY, "application/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
