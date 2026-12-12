#!/usr/bin/env python3
"""FIBARO Home Center mock — liliSetDeviceCommand.php command injection.

The mock runs no shell: it evaluates the one cmd1 shape the feed sends,
  `echo${IFS}WORD$((A*B))`
FIBARO_MODE:
  vuln     firmware < 4.140: backtick output is returned
  patched  4.140: cmd1 is not passed to a shell, the request is acknowledged without output
  echo     honeypot: 200 on every POST, echoes the request body
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("FIBARO_MODE", "patched")
CMD = re.compile(r"^`echo\$\{IFS\}([A-Za-z]+)\$\(\((\d+)\*(\d+)\)\)`$")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><head><title>HC2</title></head><body>Home Center</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if MODE == "echo":
            return self._send(200, body, "text/plain")
        if self.path.split("?")[0] != "/services/liliSetDeviceCommand.php":
            return self._send(404, "Not found")
        cmd1 = parse_qs(body, keep_blank_values=True).get("cmd1", [""])[0]
        out = ""
        m = CMD.match(cmd1)
        if MODE == "vuln" and m:
            out = "%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))
        self._send(200, '{"status":"ok","output":"%s"}' % out.strip(), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
