#!/usr/bin/env python3
# OpenEMR OAuth2 discovery + version endpoint (CVE-2026-67611), shaped on 8.2.0 and 8.7.0.
# OEMR_MODE: vuln (8.2.0, password grant on), patched (8.7.0, password grant on),
# nogrant (8.2.0, password grant off).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OEMR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/oauth2/default/.well-known/openid-configuration":
            grant = "" if MODE == "nogrant" else '"password",\n    '
            self._send(200, '{\n"issuer": "https://emr.example/oauth2/default",\n'
                       '"registration_endpoint": "https://emr.example/oauth2/default/registration",\n'
                       '"grant_types_supported": [\n    "authorization_code",\n    ' + grant +
                       '"refresh_token"\n]\n}', "application/json")
        elif self.path == "/apis/default/api/version":
            minor = 7 if MODE == "patched" else 2
            self._send(200, '{"v_major":8,"v_minor":%d,"v_patch":0,"v_realpatch":0,"v_tag":"","v_database":541,"v_acl":13}' % minor,
                       "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
