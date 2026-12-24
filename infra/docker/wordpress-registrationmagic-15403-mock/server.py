#!/usr/bin/env python3
"""WordPress + RegistrationMagic mock: plugin readme and the admin-ajax dispatch."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("REGISTRATIONMAGIC15403_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
README = "/wp-content/plugins/custom-registration-form-builder-with-submission-manager/readme.txt"
EMPTY = '{"success":true,"data":[]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == README and VARIANT != "other":
            # stale_readme: vulnerable code behind a readme that claims a fixed release
            version = "6.0.7.1" if VULN and VARIANT != "stale_readme" else "6.0.7.2"
            if VARIANT in ("blocked", "inactive"):
                version = "6.0.7.1"
            return self._send(200, f"=== RegistrationMagic - Custom Registration Forms ===\n\nStable tag: {version}\n", "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if VARIANT == "catch_all":
            return self._send(200, EMPTY, "application/json")
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        slug = form.get("rm_slug", [""])[0]
        if VARIANT in ("other", "inactive") or action != "rm_user_exists":
            return self._send(400, "0")
        if slug == "rm_user_additional_details":
            if VARIANT == "blocked":
                return self._send(200, "")
            if VULN:
                return self._send(200, EMPTY, "application/json")
            return self._send(403, "-1")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
