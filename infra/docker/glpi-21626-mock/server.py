#!/usr/bin/env python3
"""GLPI status.php mock for CVE-2025-21626.

GLPI_MODE     vuln (10.0.17: servers listed under their names) or patched (10.0.18: anonymous identifiers)
GLPI_VARIANT  "" default; "noserver" no server configured; "commonjs" no server and no source map;
              "refused" status.php answers 403 (advisory workaround); "other" another product's status.php
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("GLPI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GLPI_VARIANT", "")
VERSION = "10.0.17" if VULN else "10.0.18"


def status():
    if VARIANT == "other":
        return {"status": "ok", "ldap": {"servers": {"main": {}}}}
    ldap = "Corp-Directory" if VULN else "GLPI_LDAP_1"
    box = "Helpdesk box" if VULN else "GLPI_COLLECTOR_1"
    empty = VARIANT in ("noserver", "commonjs")
    return {
        "glpi": {"status": "OK"},
        "ldap": {"status": "OK", "servers": [] if empty else {ldap: {"status": "OK"}}},
        "imap": {"status": "NO_DATA", "servers": []},
        "mail_collectors": {"status": "OK", "servers": [] if empty else {box: {"status": "OK"}}},
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/status.php":
            if VARIANT == "refused":
                return self._send(403, "Forbidden")
            return self._send(200, json.dumps(status()), "application/json")
        if path == "/public/lib/jquery-file-upload.js.map" and VARIANT != "commonjs":
            src = '{"sources":["/tmp/glpi-%s/glpi/node_modules/x.js"]}' % VERSION
            return self._send(200, src, "application/json")
        if path == "/js/common.js" and VARIANT == "commonjs":
            opts = "fullscreenControl: true" if VULN else "fullscreenControl: true, minZoom: 2"
            js = "var CFG_GLPI; L.map(map_id, {%s}).setView([0, 0], 1);" % opts
            return self._send(200, js, "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
