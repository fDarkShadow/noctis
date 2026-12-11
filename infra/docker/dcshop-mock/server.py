#!/usr/bin/env python3
"""DCShop mock (CVE-2001-0821).

DCSHOP_MODE:
  vuln          /cgi-bin/dcshop.pl answers 200; /cgi-bin/Orders/orders.txt and
                /cgi-bin/Auth_data/auth_user_file.txt answer 200 (text)
  vuln_auth     like vuln but only the lowercase /dcshop/auth_data/auth_user_file.txt is served
                (program under /dcshop/dcshop.cgi)
  program_only  the CGI exists but its data files answer 404 (protected) -> clean
  patched       nothing installed: 404
  reflector_txt honeypot: every path answers 200 text/plain -> the absent-file control suppresses it
  reflector     honeypot: every path answers 200 with an HTML page -> clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DCSHOP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector_txt":
            self._send(200, "ok:ok\n")
        elif MODE == "reflector":
            self._send(200, "<html><body>Welcome</body></html>", "text/html")
        elif MODE in ("vuln", "program_only") and uri == "/cgi-bin/dcshop.pl":
            self._send(200, "<html><body>DCShop</body></html>", "text/html")
        elif MODE == "vuln" and uri == "/cgi-bin/Orders/orders.txt":
            self._send(200, "1001|J Smith|4111111111111111|12/04\n")
        elif MODE == "vuln" and uri == "/cgi-bin/Auth_data/auth_user_file.txt":
            self._send(200, "admin:xyCgRnZ3QoZP2\n")
        elif MODE == "vuln_auth" and uri == "/dcshop/dcshop.cgi":
            self._send(200, "<html><body>DCShop</body></html>", "text/html")
        elif MODE == "vuln_auth" and uri == "/dcshop/auth_data/auth_user_file.txt":
            self._send(200, "admin:xyCgRnZ3QoZP2\n")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
