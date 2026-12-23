#!/usr/bin/env python3
"""AVer PTC camera web interface mock (CVE-2026-40624), layout taken from firmware 0.0.1000.68.

AVER_MODE: vuln (firmware 0.0.1000.50), patched (0.0.1000.68), other (another camera UI echoing the query).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AVER_MODE", "patched")
VERSION = "0.0.1000.50" if MODE == "vuln" else "0.0.1000.68"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<title>Web Camera</title>" if u.path == "/index.html"
                              else ">>>sys_fw_version=\"0.0.1000.50\"\n")
        if u.path in ("/", "/index.html"):
            return self._send(200, '<!DOCTYPE html><html><title>Tracking Camera</title>'
                                   '<script src="js/index.js"></script></html>')
        if u.path == "/webui" and u.query.startswith("GetString=sys_fw_version,3,1"):
            return self._send(200, '<br><br>===== Running WebUI CMD : GetString !!!! <1> =========\n'
                                   '<br>>>>sys_fw_version="%s"\n'
                                   '<br><br>===== Finished WebUI CMD : GetString!!!! =========' % VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
