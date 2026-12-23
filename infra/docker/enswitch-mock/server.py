#!/usr/bin/env python3
"""Integrics Enswitch JSON API mock for CVE-2026-107640.
ENSWITCH_MODE: vuln (unknown user answers 204), patched (403), catchall (204 on every API path),
other (another product), vuln_multiline (vuln, reply spread over several lines)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ENSWITCH_MODE", "patched")


def reply(code, key, message):
    indent = 2 if MODE == "vuln_multiline" else None
    return json.dumps({"responses": [{"code": code, "key": key, "message": message}]}, indent=indent)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, ct="application/json"):
        body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(200, "It works", "text/html")
        elif MODE == "catchall":
            self._send(200, reply("204", "", "OK"))
        elif url.path == "/api/json/user/password/update/":
            query = parse_qs(url.query)
            if "username" not in query or "password" not in query:
                self._send(200, reply(400, "error_parameter_missing", "A required parameter is missing."))
            elif MODE.startswith("vuln"):
                # No such user: the unfixed handler answers 204 and changes nothing.
                self._send(200, reply("204", "", "OK"))
            else:
                self._send(200, reply(403, "error_reset_key", "The reset key is incorrect."))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
