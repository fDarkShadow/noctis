#!/usr/bin/env python3
"""SAP NetWeaver CTC ConfigServlet mock (HTTP:80 + HTTPS:443).

SAP_MODE:
  vuln     EXECUTE_CMD runs (emulated): `expr A - B` prints the difference
  vuln_win same, Windows host: only `cmd /c set /a A-B` computes
  patched  servlet removed (404)
  echo     reflects the whole URL in the page, runs nothing
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("SAP_MODE", "patched")
PREFIX = "/ctc/servlet/ConfigServlet/"
EXPR = re.compile(r"^expr (\d+) - (\d+)$")
SETA = re.compile(r"^cmd /c set /a (\d+)-(\d+)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        raw = unquote(self.path)
        if not raw.startswith(PREFIX) or MODE == "patched":
            return self._send(404, "<html>Not found</html>")
        if MODE == "echo":
            return self._send(200, "<html>Unknown parameter: " + raw + "</html>")
        m = re.search(r";CMDLINE=(.*)$", raw)
        cmd = m.group(1) if m else ""
        out = ""
        if MODE == "vuln" and EXPR.match(cmd):
            a, b = EXPR.match(cmd).groups()
            out = str(int(a) - int(b))
        elif MODE == "vuln_win" and SETA.match(cmd):
            a, b = SETA.match(cmd).groups()
            out = str(int(a) - int(b))
        self._send(200, "<html><pre>" + out + "\n</pre></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
