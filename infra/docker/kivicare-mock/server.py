#!/usr/bin/env python3
"""KiviCare social login: vuln route present, patched rest_no_route, echo (catch-all)."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("KIVICARE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        route = parse_qs(urlsplit(self.path).query).get("rest_route")
        if MODE == "echo":
            self._send(400, self.path + " invalid_login_type rest_invalid_param")
        elif MODE == "vuln" and route == ["/kivicare/v1/auth/patient/social-login"] and form.get("login_type") not in ("google", "apple"):
            msg = "Invalid login type. Allowed types: google, apple"
            self._json(400, {"code": "rest_invalid_param", "message": "Invalid parameter(s): login_type",
                             "data": {"status": 400, "details": {"login_type": {"code": "invalid_login_type", "message": msg}}}})
        else:
            self._json(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
