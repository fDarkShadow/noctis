#!/usr/bin/env python3
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# CENTREON_MODE: vuln (the useralias $(echo B64|base64 -d|sh) expression is run: only "sleep N" is honoured),
# patched (login refused, nothing runs), slowall (every login is slow, so the control must reject it)
MODE = os.environ.get("CENTREON_MODE", "patched")
DIR = os.environ.get("CENTREON_DIR", "").rstrip("/")
LOGIN = "<html><head><title>Centreon - IT & Network Monitoring</title></head><body>Centreon login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == DIR + "/index.php":
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if self.path.split("?")[0] != DIR + "/index.php":
            return self._send(404, "Not found")
        alias = (form.get("useralias") or [""])[0]
        if MODE == "slowall":
            time.sleep(3)
        elif MODE == "vuln":
            m = re.search(r"\$\(echo ([A-Za-z0-9+/=]+)\|base64 -d\|sh\)", alias)
            if m:
                try:
                    cmd = base64.b64decode(m.group(1)).decode()
                except Exception:
                    cmd = ""
                s = re.fullmatch(r"sleep (\d+)", cmd)
                if s:
                    time.sleep(min(int(s.group(1)), 10))
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
