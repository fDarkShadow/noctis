#!/usr/bin/env python3
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("FCMS_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != "/dev/less.php":
            return self._send(404, "Not found")
        argv1 = parse_qs(u.query).get("argv[1]", [""])[0]
        out = ""
        # Vulnerable: dev/less.php passes argv[1] straight to a shell command
        # line when it starts with "|". Only "echo ...;" with the expr/
        # arithmetic-expansion forms our feed sends is recognised, so the
        # mock never actually shells out to arbitrary input.
        if VULN_MODE and argv1.startswith("|"):
            cmd = argv1[1:].strip().rstrip(";").strip()
            m = re.fullmatch(r"echo NOCTIS`expr (\d+) \+ (\d+)`", cmd)
            if not m:
                m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)", cmd)
            if m:
                try:
                    result = subprocess.run(
                        ["/bin/sh", "-c", cmd],
                        capture_output=True, timeout=5, text=True,
                    )
                    out = result.stdout
                except Exception:
                    out = ""
        self._send(200, "<html><body>" + out + "</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
