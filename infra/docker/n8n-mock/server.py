#!/usr/bin/env python3
import base64, os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("N8N_MODE", "patched") == "vuln"

# base64 of {"n8n@version":"1.118.0"} — vulnerable (< 1.120.4)
VULN_VERSION = "1.118.0"
VULN_B64 = "eyJuOG5AdmVyc2lvbiI6IjEuMTE4LjAifQ=="

# base64 of {"n8n@version":"1.122.0"} — patched (>= 1.122.0)
PATCHED_VERSION = "1.122.0"
PATCHED_B64 = "eyJuOG5AdmVyc2lvbiI6IjEuMTIyLjAifQ=="

# N8N_VERSION overrides the served version (range boundary hosts).
if os.environ.get("N8N_VERSION"):
    VULN_VERSION = PATCHED_VERSION = os.environ["N8N_VERSION"]
    VULN_B64 = PATCHED_B64 = base64.b64encode(
        ('{"n8n@version":"%s"}' % VULN_VERSION).encode()).decode()

# N8N_NO_HEADER=1: no X-n8n-Version header, and the sentry meta in the form
# real n8n serves ({"dsn":"","environment":"production","release":"n8n@X.Y.Z"}).
NO_HEADER = os.environ.get("N8N_NO_HEADER") == "1"
if NO_HEADER:
    VULN_B64 = PATCHED_B64 = base64.b64encode(
        ('{"dsn":"","environment":"production","release":"n8n@%s"}'
         % (VULN_VERSION if VULN_MODE else PATCHED_VERSION)).encode()).decode()

# N8N_NO_META=1: releases older than the sentry meta (e.g. 1.65.0) send neither it
# nor the header; the version is only in the public /rest/settings.
NO_META = os.environ.get("N8N_NO_META") == "1"
if NO_META:
    NO_HEADER = True

def make_page(b64):
    meta = "" if NO_META else f'<meta name="n8n:config:sentry" content="{b64}">'
    return (
        "<html><head>"
        "<title>n8n.io - Workflow Automation</title>"
        + meta +
        "</head><body>n8n login</body></html>"
    )

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", version=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if version and not NO_HEADER:
            self.send_header("X-n8n-Version", version)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/signin", "/"):
            if VULN_MODE:
                self._send(200, make_page(VULN_B64), version=VULN_VERSION)
            else:
                self._send(200, make_page(PATCHED_B64), version=PATCHED_VERSION)
        elif self.path == "/rest/settings":
            version = VULN_VERSION if VULN_MODE else PATCHED_VERSION
            self._send(200, '{"data":{"versionCli":"%s","releaseChannel":"stable"}}' % version,
                       "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
