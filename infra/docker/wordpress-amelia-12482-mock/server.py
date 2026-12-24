#!/usr/bin/env python3
"""WordPress Amelia public event search (CVE-2025-12482). Modes: vuln, patched, noreadme, blocked, other, catchall, inactive."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("AMELIA12482_MODE", "patched")
SLUG = "ameliabooking"
TITLE = "Booking for Appointments and Events Calendar - Amelia"
VERSIONS = {"patched": "1.2.36", "oldsafe": "1.2.36"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def _route(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        return url.path, query

    def do_GET(self):
        path, query = self._route()
        vuln = MODE not in ("patched", "other")
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome. " + self.path.replace("<", "&lt;") + "</body></html>")
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            if MODE == "noreadme":
                return self._send(404, "Not found")
            version = VERSIONS.get(MODE, "1.2.35")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, version), "text/plain")
        self.handle_plugin(path, query, vuln)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()

    def handle_plugin(self, path, query, vuln):
        if MODE == "inactive":
            # Deactivated plugin: its files are still served, its actions are gone.
            return self._send(400, "0")
        if path != "/wp-admin/admin-ajax.php" or query.get("action") != "wpamelia_api" or query.get("call") != "/events" or query.get("page") != "booking":
            return self._send(404, "Not found")
        search = query.get("search", "")
        if vuln and MODE != "blocked" and "' AND EXTRACTVALUE(1,CONCAT(0x7e,0x4e43544953,1337*3))" in search:
            return self._json(500, {"message": "Unable to find by id in AmeliaBooking\\Infrastructure\\Repository\\Booking\\Event\\EventRepository "
                                               "SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '~NCTIS4011'"})
        self._json(200, {"message": "Successfully retrieved events", "data": {"events": [], "count": None}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
