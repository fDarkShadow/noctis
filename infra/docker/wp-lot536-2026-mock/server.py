#!/usr/bin/env python3
"""WordPress behaviour of Project Manager (CVE-2026-116512) and SimpleForm (CVE-2026-118235).

LOT536_MODE: vuln, patched, catchall (every POST gets the same validation error), noform (vulnerable
SimpleForm without any public form). LOT536_PM / LOT536_SF override the announced versions.
Replies are those seen on real installs.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT536_MODE", "patched")
VULN = MODE in ("vuln", "noform")
PM = os.environ.get("LOT536_PM", "4.1.1" if VULN else "4.1.2")
SF = os.environ.get("LOT536_SF", "3.10.2" if VULN else "3.11.0")

READMES = {
    "/wp-content/plugins/wedevs-project-manager/readme.txt":
        "=== Project Manager \u2013 AI Powered Project Management ===\nStable tag: %s\n" % PM,
    "/wp-content/plugins/simple-form/readme.txt":
        "=== SimpleForm - Form Maker to Chat Apps ===\nStable tag: %s\n" % SF,
}
FORM = ('<div class="simple_form_container x" data-form-id="1"><form class="simple_form " data-form-id="1" '
        'data-nonce="0123456789"></form></div>')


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
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if route in ("/wp/v2/pages", "/wp/v2/posts"):
            html = "<p>Hello</p>" if MODE == "noform" or route.endswith("posts") else FORM
            return self._send(200, json.dumps([{"content": {"rendered": html}}]))
        if url.path == "/":
            return self._send(200, "<html><body>Site</body></html>", "text/html")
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
        if url.path == "/wp-admin/admin-ajax.php" and "simpleform_get_submit_data" in body:
            if "0123456789" not in body:
                return self._send(200, '{"success":false,"data":{"message":"Invalid nonce."}}')
            msg = "No valid file was uploaded." if VULN else "Unexpected file field."
            return self._send(200, json.dumps({"success": False, "data": {"message": msg}}, separators=(",", ":")))
        self._send(404, "Not found", "text/plain")

    def _error(self, params):
        self._send(400, json.dumps({"code": "rest_invalid_param", "message": "Invalid parameter(s): " + ", ".join(params),
                                    "data": {"status": 400, "params": params}}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
