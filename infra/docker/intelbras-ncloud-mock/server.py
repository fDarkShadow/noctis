#!/usr/bin/env python3
# Mock for CVE-2018-11094 — Intelbras NCLOUD 300 unauthenticated settings export.
#
# Both modes serve the NCLOUD 300 web UI behind HTTP Basic authentication
# (realm "NCLOUD 300"): an unauthenticated request to any page gets 401.
#
# Vuln mode: /cgi-bin/ExportSettings.sh is reachable WITHOUT authentication.
#   A POST with "Export=Salvar" returns the settings export, which carries the
#   administrator account as consecutive "Login=" / "Password=" lines.
# Patched mode: ExportSettings.sh requires authentication like every other
#   page → 401, zero findings.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("INTELBRAS_NCLOUD_MODE", "patched") == "vuln"

UNAUTH_PAGE = (
    "<html><head><title>401 Unauthorized</title></head>"
    "<body><h1>401 Unauthorized</h1></body></html>"
)

EXPORT_FORM = (
    "<html><head><title>NCLOUD 300</title></head><body>"
    "<form method=\"post\" action=\"/cgi-bin/ExportSettings.sh\">"
    "<input type=\"submit\" name=\"Export\" value=\"Salvar\"></form>"
    "</body></html>"
)

SETTINGS = (
    "[General]\n"
    "Model=NCLOUD 300\n"
    "Hostname=NCLOUD\n"
    "Workgroup=WORKGROUP\n"
    "[Admin]\n"
    "Login=admin\n"
    "Password=NoctisMockSecret\n"
    "[Network]\n"
    "DHCP=1\n"
    "IP=10.0.0.20\n"
    "Netmask=255.255.255.0\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._send(401, UNAUTH_PAGE,
                   extra={"WWW-Authenticate": "Basic realm=\"NCLOUD 300\""})

    def _read_body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(n).decode(errors="replace") if n > 0 else ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if VULN_MODE and path == "/cgi-bin/ExportSettings.sh":
            self._send(200, EXPORT_FORM)
        else:
            self._unauthorized()

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._read_body()
        if VULN_MODE and path == "/cgi-bin/ExportSettings.sh":
            if "Export=Salvar" in body:
                self._send(200, SETTINGS, ct="application/octet-stream",
                           extra={"Content-Disposition": "attachment; filename=settings.dat"})
            else:
                self._send(200, EXPORT_FORM)
        else:
            self._unauthorized()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
