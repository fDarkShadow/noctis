#!/usr/bin/env python3
"""sar2html index.php plot command injection mock.

S2H_MODE:
  vuln     plot reaches a shell: an injected echo is listed in the host selector
  patched  plot is only reflected
  sub      like vuln, installed under /sar2html
  other    a page that is not sar2html but computes the echo (no finding)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("S2H_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/sar2html" if MODE == "sub" else ""
        if url.path != base + "/index.php":
            return self._send(404, "Not Found")
        plot = parse_qs(url.query).get("plot", [""])[0]
        marker = "" if MODE == "other" else "<span>sar2html Ver 3.2.2</span>"
        options = "<option value=null selected>Select Host</option>"
        m = re.fullmatch(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", plot)
        if m and MODE in ("vuln", "sub", "other"):
            out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
            options += "<option value=%s>%s</option>" % (out, out)
        self._send(200, "<html>%s<input type=hidden name=plot value=\"%s\"><select name=host>%s</select></html>"
                   % (marker, plot, options))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
