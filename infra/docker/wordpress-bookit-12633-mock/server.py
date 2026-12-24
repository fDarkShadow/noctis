#!/usr/bin/env python3
"""WordPress Bookit Stripe return route (CVE-2025-12633). Modes: vuln, patched, noreadme, norest, other, catchall, inactive."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("BOOKIT12633_MODE", "patched")
SLUG = "bookit"
TITLE = "Booking Calendar | Appointment Booking | Bookit"
VERSIONS = {"patched": "2.5.1", "oldsafe": "2.5.1"}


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
            version = VERSIONS.get(MODE, "2.5.0")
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
            return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})
        if self.command != "GET":
            return self._send(404, "Not found")
        envelope = "_envelope" in query
        if "rest_route" in query:
            route = query["rest_route"]
        elif path.startswith("/wp-json/"):
            route = path[len("/wp-json"):]
        else:
            return self._send(404, "Not found")
        if MODE == "norest":
            return self._json(401, {"code": "rest_login_required", "message": "REST API restricted.", "data": {"status": 401}})
        if route != "/bookit/v1/commerce/stripe/return":
            status, body = 404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}}
        elif vuln:
            status, body = 200, None
        else:
            status, body = 401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}}
        if envelope:
            return self._json(200, {"body": body, "status": status, "headers": {"Allow": "GET"}})
        self._json(status, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
