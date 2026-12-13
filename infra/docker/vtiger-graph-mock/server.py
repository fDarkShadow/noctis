#!/usr/bin/env python3
"""vtiger CRM 5.x graph.php mock: graph.php serves the Settings pages without a session.

VTIGER_MODE:
  vuln         graph.php?module=Settings&action=OrganizationConfig returns the organization settings page
  patched      graph.php redirects to the login page
  alwayspage   page that shows the settings markers on every request (control must reject it)
VTIGER_DIR  vtiger folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("VTIGER_MODE", "patched")
DIR = os.environ.get("VTIGER_DIR", "")
SETTINGS = ("<html><body><h1>Company Details</h1><form name=\"EditCompanyDetails\">"
            "<td>Company Name</td><td>Acme</td></form></body></html>")
LOGIN = "<html><body><form>User Name <input name=user_name> Password <input name=user_password></form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != DIR + "/graph.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayspage":
            self._send(200, SETTINGS)
        elif MODE == "vuln" and params.get("module") == "Settings" and params.get("action") == "OrganizationConfig":
            self._send(200, SETTINGS)
        else:
            self._send(200, LOGIN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
