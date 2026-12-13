#!/usr/bin/env python3
"""phpVMS mock — /phpvms/index.php/PopUpNews/popupnewsitem/?itemid=<value> SQL injection.

PVM_MODE:
  vuln     itemid is pasted into a five-column query: UNION SELECT 1,concat(0x4e4f43544953,A*B),2,3,4 shows NOCTIS<A*B>
  patched  itemid is cast to an integer, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PVM_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path == "/phpvms/index.php":
            return self._send(200, "<html><body><title>phpVMS</title></body></html>")
        if u.path != "/phpvms/index.php/PopUpNews/popupnewsitem/":
            return self._send(404, "Not found")
        ident = parse_qs(u.query).get("itemid", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE == "vuln":
            m = re.fullmatch(r"123 UNION SELECT 1,concat\(0x4e4f43544953,(\d+)\*(\d+)\),2,3,4-- -", ident)
            if m:
                out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>Categories <a>%s</a></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
