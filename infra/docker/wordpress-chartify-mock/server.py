#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: <= 2.9.4 includes `source`; old: 2.9.5 ignores it (readme only); patched: 2.9.6; catchall: faults on everything
MODE = os.environ.get("CHARTIFY_MODE", "patched")
VERSION = {"vuln": "2.9.4", "old": "2.9.5", "patched": "2.9.6", "catchall": "2.9.6"}[MODE]
FAULT = ('<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse>\n  <fault><value><struct><member>'
         '<name>faultString</name><value><string>parse error. not well formed</string></value>'
         '</member></struct></value></fault>\n</methodResponse>\n')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        if self.path == "/wp-content/plugins/chart-builder/readme.txt":
            self._send(200, "=== Chartify - WordPress Chart Plugin ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        form = self._form()
        source = parse_qs(url.query).get("source", [""])[0]
        if url.path != "/wp-admin/admin-ajax.php" or form.get("action") != "ays_chart_admin_ajax":
            return self._send(400, "0")
        page = '<form class="ays-charts-form" id="ays-charts-form-%s" method="post">\n' % source
        if MODE == "catchall":
            return self._send(200, page + FAULT)
        if MODE != "vuln":
            return self._send(200, "null")
        if source.endswith("/xmlrpc"):
            return self._send(200, page + FAULT, "text/xml")
        return self._send(500, page + "<p>There has been a critical error on this website.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
