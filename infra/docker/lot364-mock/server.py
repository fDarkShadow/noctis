#!/usr/bin/env python3
# Mock for the lot 364 feeds. LOT364_APP picks the product, LOT364_MODE vuln|patched.
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT364_APP", "other")
VULN = os.environ.get("LOT364_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        if isinstance(body, (dict, list)):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json; charset=utf-8"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if APP == "invoice" and url.path == "/wp-content/plugins/invoice-creator/readme.txt":
            ver = "1.0.0" if VULN else "1.0.1"
            return self._send(200, "=== Invoice Generator  ===\n\nContributors: Pravel Solutions\n"
                              f"Stable tag: {ver}\n", "text/plain")
        if APP == "wpforms":
            route = query.get("rest_route", [""])[0]
            if url.path == "/wp-content/plugins/wp-forms-connector/readme.txt":
                ver = "1.8" if VULN else "1.9"
                return self._send(200, f"=== WP Forms Connector ===\n\nStable tag: {ver}\n", "text/plain")
            if route == "/wp/v2/users":
                return self._send(200, [{"id": 1, "name": "Site owner", "slug": "owner"}])
            if route == "/wp/v3/post/list":
                if self.headers.get("Username") != "owner":
                    return self._send(500, "There has been a critical error on this website.")
                sleep = re.search(r"SLEEP\((\d+)\)", query.get("order", [""])[0])
                if VULN and sleep:
                    time.sleep(min(int(sleep.group(1)), 10))
                return self._send(200, {"timezone": "", "data": []})
        if APP == "mailerup":
            if url.path == "/":
                return self._send(200, "<!doctype html><html><head><title>MailerUp</title></head></html>")
            if url.path == "/api/auth/register/" and VULN:
                return self._send(405, {"detail": "Method \"GET\" not allowed."})
        if APP == "cacti" and url.path in ("/cacti/", "/"):
            ver = "1.2.30" if VULN else "1.2.31"
            return self._send(200, "<html><head><title>Login to Cacti</title></head><body>"
                              f"<div class='versionInfo'>Version {ver} | (c) 2004-2026</div></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self._body()
        if APP == "invoice" and url.path == "/wp-admin/admin-ajax.php":
            form = parse_qs(body, keep_blank_values=True)
            if form.get("action") != ["pravel_invoice_change_password"]:
                return self._send(400, "0")
            if VULN and form.get("reset_activation_code") == [""]:
                return self._send(200, '{"activation":true,"message":"Password has been changed successfully"}')
            return self._send(200, '{"activation":false,"message":"Something went wrong please try again later"}')
        if APP == "mailerup" and url.path == "/api/auth/register/" and VULN:
            required = ["This field is required."]
            return self._send(400, {"email": required, "username": required, "password": required})
        if APP == "rocket" and url.path == "/oauth/token":
            head = {"X-Instance-ID": "b9a408d4-8165-4a74-aa02-5d7de90c5f6b"}
            data = json.loads(body or "{}")
            if not VULN and any(not isinstance(v, str) for v in data.values()):
                return self._send(400, {"error": "invalid_request",
                                        "error_description": "Invalid parameter: client_id must be a string"},
                                  headers=head)
            return self._send(503, {"error": "server_error", "error_description": "Invalid clientId"}, headers=head)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
