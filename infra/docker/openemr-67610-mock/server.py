#!/usr/bin/env python3
# OpenEMR OAuth2 discovery + version endpoint (CVE-2026-67610), shaped on 8.2.0.
# OEMR_MODE: vuln (8.2.0, system scopes on), patched (8.3.0), nosystem (8.2.0, system scopes off).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OEMR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/oauth2/default/.well-known/openid-configuration":
            system = "" if MODE == "nosystem" else ',"system\\/Patient.$export","system\\/*.$export"'
            self._send(200, '{"issuer":"https:\\/\\/emr.example\\/oauth2\\/default",'
                       '"registration_endpoint":"https:\\/\\/emr.example\\/oauth2\\/default\\/registration",'
                       '"scopes_supported":["openid","fhirUser","patient\\/Patient.read"' + system + ']}',
                       "application/json")
        elif self.path == "/apis/default/api/version":
            minor = 3 if MODE == "patched" else 2
            self._send(200, '{"v_major":8,"v_minor":%d,"v_patch":0,"v_realpatch":0,"v_tag":"","v_database":541,"v_acl":13}' % minor,
                       "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
