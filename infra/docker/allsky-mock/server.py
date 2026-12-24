#!/usr/bin/env python3
# Mock for the Allsky WebUI execute.php page (CVE-2025-63414).
#
# Modes (ALLSKY_MODE env):
#   vuln    — v2024.12.06_06 with the login disabled: "allsky-config <cmd>" runs
#             <cmd>. Only "expr A + B" is simulated, nothing is executed.
#             ALLSKY_WARN=1 puts a sudo warning line before the output.
#   patched — the login is required: 401.
#   refused — login disabled, but allsky-config accepts only its own commands.
#   echo    — a page that reflects the ID value back; must stay clean.
# No subprocess / exec / eval.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ALLSKY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/execute.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Not authorized", [("WWW-Authenticate", 'Basic realm="Allsky Camera"')])
        ident = parse_qs(url.query).get("ID", [""])[0]
        cmd, _, args = ident.partition(" ")
        if cmd != "allsky-config":
            return self._send(200, "ERROR: Unknown command ID: '%s'.\n" % cmd)
        if MODE == "echo":
            return self._send(200, "ERROR: Unknown command ID: '%s'.\n" % ident)
        m = re.fullmatch(r"expr (\d+) \+ (\d+)", args)
        if MODE == "vuln" and m:
            warn = "sudo: unable to resolve host allsky\n" if os.environ.get("ALLSKY_WARN") else ""
            return self._send(200, warn + str(int(m[1]) + int(m[2])))
        self._send(200, "ERROR while executing:\nallsky-config: Unknown command.\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
