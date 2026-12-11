#!/usr/bin/env python3
"""IIS FrontPage .cnf disclosure mock (CVE-2002-1717).

IIS1717_MODE:
  vuln       /_vti_pvt\\service.cnf (written %5c) answers 200 with FrontPage vti_ lines, others 404
  vuln_plain same, but the 200 body has no vti_ lines (existence only)
  patched    404 everywhere
  reflector  honeypot: every path answers 200, the absent-.cnf control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IIS1717_MODE", "patched")
CNF = ("vti_encoding:SR|utf8-nl\r\nvti_extenderversion:SR|4.0.2.4715\r\n"
       "vti_adminurl:SR|/_vti_bin/_vti_adm/admin.dll\r\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # route on the request line: the backslash arrives percent-encoded (%5c)
        uri = self.requestline.split(" ")[1].split("?", 1)[0].lower()
        if MODE == "reflector":
            self._send(200, "<html><body>welcome</body></html>")
        elif MODE == "vuln" and uri == "/_vti_pvt%5cservice.cnf":
            self._send(200, CNF, "text/plain")
        elif MODE == "vuln_plain" and uri == "/_vti_pvt%5cservice.cnf":
            self._send(200, "configuration data", "text/plain")
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
