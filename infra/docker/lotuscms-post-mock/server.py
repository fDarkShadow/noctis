#!/usr/bin/env python3
"""LotusCMS POST page parameter PHP code injection mock (no CVE).

LCP_MODE
  vuln      POST /lcms/index.php page=<name>');exit("NOCTIS".(A*B));# returns NOCTIS<A*B>
  patched   the page value is treated as a plain page name (home page, no output)
  catchall  every POST reflects its raw body in the page (the product is never in the request)
"""
import os
import re
from urllib.parse import unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LCP_MODE", "patched")
HOME = ("<html><head><meta name=\"generator\" content=\"LotusCMS\"></head><body>"
        "<a href=\"index.php?page=Home\">Home</a> Powered by LotusCMS</body></html>")
INJ = re.compile(r"^[a-zA-Z0-9]+'\);exit\(\"NOCTIS\"\.\((\d+)\*(\d+)\)\);#$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/lcms/index.php":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if urlsplit(self.path).path != "/lcms/index.php":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, HOME + "<!-- " + unquote(raw) + " -->")
        else:
            page = unquote(raw[5:]) if raw.startswith("page=") else ""
            m = INJ.match(page) if MODE == "vuln" else None
            if m:
                self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
