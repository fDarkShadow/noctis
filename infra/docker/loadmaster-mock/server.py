#!/usr/bin/env python3
"""Kemp LoadMaster /access mock (CVE-2024-1212).

LOADMASTER_MODE:
  vuln     the Basic username reaches a shell: an injected
           "';echo NOCTIS$((a+b));echo '" prints NOCTIS<a+b> before the CGI
           output (as on 7.2.59.0), so the sum is computed here, never echoed.
  patched  the username is rejected without running it: 401.
  listing  not LoadMaster: a 200 page listing "bin" and "mnt" (directory
           index style) for every path, reflecting the decoded Basic username
           (NOCTIS$((a+b)) unevaluated) — must stay clean.
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOADMASTER_MODE", "patched")

LISTING_BODY = (
    "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre>\n"
    "bin/\nboot/\ndev/\netc/\nhome/\nlib/\nmnt/\nproc/\ntmp/\nusr/\nvar/\n"
    "</pre></body></html>\n"
)

ECHO_SUM = re.compile(r"echo\s+(\w*)\$\(\((\d+)\+(\d+)\)\)")


def basic_user(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        raw = base64.b64decode(header[6:]).decode("latin-1")
    except Exception:
        return None
    return raw.split(":", 1)[0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "listing":
            user = basic_user(self.headers.get("Authorization")) or ""
            self._send(200, LISTING_BODY + f"<!-- user: {user} -->\n", "text/html")
            return
        if not self.path.startswith("/access/"):
            self._send(404, "Not found")
            return
        realm = {"WWW-Authenticate": 'Basic realm="LM"'}
        user = basic_user(self.headers.get("Authorization"))
        if MODE == "vuln" and user and user.startswith("'"):
            # system("... -u '<user>' -p '<pass>'"): emulate the injected echo.
            out = ""
            for prefix, a, b in ECHO_SUM.findall(user):
                out += f"{prefix}{int(a) + int(b)}\n"
            out += " -p noctis\n"
            self._send(200, out + "Invalid username or password\n")
            return
        self._send(401, "Unauthorized\n", extra=realm)

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
