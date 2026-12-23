#!/usr/bin/env python3
"""WordPress behaviour of Project Manager (CVE-2026-116512).

LOT536_MODE: vuln, patched, catchall (every POST gets the same validation error).
LOT536_PM overrides the announced version. Replies are those seen on real installs.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT536_MODE", "patched")
VULN = MODE == "vuln"
PM = os.environ.get("LOT536_PM", "4.1.1" if VULN else "4.1.2")

READMES = {
    "/wp-content/plugins/wedevs-project-manager/readme.txt":
        "=== Project Manager \u2013 AI Powered Project Management ===\nStable tag: %s\n" % PM,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in READMES:
            return self._send(200, READMES[url.path], "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "catchall":
            return self._error({"title": "", "id": "invalid"})
        if parse_qs(url.query).get("rest_route", [""])[0] == "/pm/v2/projects/1/update":
            form = parse_qs(body)
            ident = form.get("id", [""])[0]
            title = form.get("title", [""])[0]
            if "|" not in ident:
                return self._send(401, '{"code":"errors","message":["You have no permission."],"data":{"status":401}}')
            params = {"id": "Project ID must be greater than zero"}
            if VULN and ident.endswith("|is_numeric") and not title.isdigit():
                params["title"] = ""
            return self._error(params)
        self._send(404, "Not found", "text/plain")

    def _error(self, params):
        self._send(400, json.dumps({"code": "rest_invalid_param", "message": "Invalid parameter(s): " + ", ".join(params),
                                    "data": {"status": 400, "params": params}}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
