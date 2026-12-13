#!/usr/bin/env python3
"""Mock ZTE ZXDSL 831CII web UI (CVE-2017-16953): connoppp.cgi / vpivci.cgi skip Basic auth when vulnerable."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZTE_ZXDSL_16953_MODE", "patched") == "vuln"

CONNOPPP = ("<html><body><h3>Your DSL router is not connected.</h3>"
            "<p>Configure it from the <a href='vpivci.cgi'>Quick Setup</a></p></body></html>")
VPIVCI = ("<html><body><p>Please enter VPI and VCI numbers for the Internet connection which is "
          "provided to you by your ISP to configure your DSL Router.</p>"
          "VPI: <input name=vpi> VCI: <input name=vci></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, hdrs=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (hdrs or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        return self.headers.get("Authorization", "").startswith("Basic ")

    def do_GET(self):
        p = self.path.split("?")[0]
        if VULN_MODE and p == "/connoppp.cgi":
            return self._send(200, CONNOPPP)
        if VULN_MODE and p == "/vpivci.cgi":
            return self._send(200, VPIVCI)
        # everything else, incl. the two pages on a patched device, needs Basic auth
        if not self._auth():
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="DSL Router"'})
        return self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
