#!/usr/bin/env python3
"""ViArt Shop payments/sips_response.php DATA command injection mock (no CVE).

VIART_MODE:
  vuln     DATA="<path>;<cmd>" is run by an emulated shell (echo with $((a*b)) > file, rm -f file);
           files written land in the payments folder and are served back
  patched  DATA is ignored
  echo     honeypot: every path answers 200 with the same body, nothing is written
VIART_DIR: install folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VIART_MODE", "patched")
DIR = os.environ.get("VIART_DIR", "").rstrip("/")
SCRIPT = DIR + "/payments/sips_response.php"
FILES = {}


def run(cmd):
    cmd = cmd.strip()
    m = re.match(r"^echo\s+NOCTIS\$\(\((\d+)\*(\d+)\)\)\s*>\s*\./([\w.]+)$", cmd)
    if m:
        FILES[m.group(3)] = "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
        return
    m = re.match(r"^rm\s+-f\s+\./([\w.]+)$", cmd)
    if m:
        FILES.pop(m.group(1), None)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            self._send(200, "<html><body>ViArt</body></html>")
        elif path == SCRIPT:
            self._send(200, "")
        elif path.startswith(DIR + "/payments/") and path[len(DIR) + 10:] in FILES:
            self._send(200, FILES[path[len(DIR) + 10:]], "text/plain")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path == SCRIPT and MODE == "vuln":
            for k, v in parse_qsl(body, keep_blank_values=True):
                if k == "DATA" and ";" in v:
                    run(v.split(";", 1)[1])
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
