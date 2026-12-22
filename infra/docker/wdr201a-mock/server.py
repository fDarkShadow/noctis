#!/usr/bin/env python3
"""WDR201A adm.cgi: vuln returns the output of the injected expression, patched does not run it."""
import os
import re
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WDR201A_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(body, keep_blank_values=True)
        if self.path != "/cgi-bin/adm.cgi" or form.get("page") != ["reboot_time"]:
            return self._send(404, "Not found")
        out = ""
        m = re.search(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\);#$", form.get("reboot_time", [""])[0])
        if MODE == "vuln" and form.get("reboot_enabled") == ["1"] and m:
            out = "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
        return self._send(200, out + "<script>history.back()</script>")

    def do_GET(self):
        self._send(200, "<html><title>Login</title></html>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
