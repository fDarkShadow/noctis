#!/usr/bin/env python3
"""ZYCOO IP Phone System mock — /cgi-bin/system_cmd.cgi?cmd='...' command execution.

ZYCOO_MODE:
  vuln     evaluates echo $((a*b)) and cat /etc/passwd on system_cmd.cgi only
  patched  system_cmd.cgi answers 404
  always   echo/honeypot: any .cgi request returns the product and a passwd line (must stay clean)
  passwd   vuln but only the passwd read works (QoD 75 branch)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ZYCOO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        cmd = unquote(u.query)
        if MODE == "always" and u.path.endswith(".cgi"):
            self._send(200, "12345678\nroot:x:0:0:root:/root:/bin/sh\n")
            return
        if u.path == "/cgi-bin/system_cmd.cgi" and MODE in ("vuln", "passwd"):
            m = re.search(r"echo \$\(\((\d+)\*(\d+)\)\)", cmd)
            if m and MODE == "vuln":
                self._send(200, "%d\n" % (int(m.group(1)) * int(m.group(2))))
            elif "cat /etc/passwd" in cmd:
                self._send(200, "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99::/:/bin/false\n")
            else:
                self._send(200, "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
