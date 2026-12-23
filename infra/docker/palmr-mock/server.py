#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PALMR_MODE", "patched")
PUBLIC = ["authProvidersEnabled", "smtpEnabled", "appName"]


def configs(keys):
    return json.dumps({"configs": [{"key": k, "value": "x", "type": "string", "group": "g"} for k in keys]}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/app/configs":
            self._send(404, '{"error":"Not Found"}')
        elif MODE == "vuln":
            self._send(200, configs(PUBLIC + ["smtpHost", "smtpPass"]))
        elif MODE == "public":
            # Only the public entries are served: not reported.
            self._send(200, configs(PUBLIC))
        else:
            self._send(401, '{"error":"Unauthorized: a valid token is required to access this resource."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
