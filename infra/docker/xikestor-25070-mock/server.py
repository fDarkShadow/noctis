#!/usr/bin/env python3
"""XikeStor SKS8310-8X mock (CVE-2026-25070). No firmware was available: the mock follows the CVE record.
XIKESTOR_MODE: vuln (destIp reaches a shell, output returned), blind (runs the callback only, no output), patched
(destIp is validated and echoed back in the refusal). No shell is run: the two feed commands are recognised."""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XIKESTOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_POST(self):
        form = parse_qs(self._body())
        dest = form.get("destIp", [""])[0]
        if self.path != "/goform/PingTestSet":
            return self._send(404, "Not Found", "text/plain")
        if MODE not in ("vuln", "blind"):
            return self._send(200, "Invalid destination address: " + dest, "text/plain")
        out = "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n"
        m = re.search(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\)$", dest)
        if m and MODE == "vuln":
            out += "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
        m = re.search(r";wget -q -O /dev/null '(http://[^']+)'", dest)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, out, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
