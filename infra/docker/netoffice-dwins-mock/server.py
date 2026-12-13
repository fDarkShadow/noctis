#!/usr/bin/env python3
"""netOffice Dwins: expenses/approveexpense.php puts its id parameter into a query unescaped.

NETOFFICE_MODE:
  vuln         a quote or a UNION payload in "id" makes the database error (with the injected text) appear
  patched      parameters are cast to integers, no error is ever shown
  alwayserror  every approveexpense.php request prints the same SQL error (control must reject it)
NETOFFICE_DIR  application folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("NETOFFICE_MODE", "patched")
DIR = os.environ.get("NETOFFICE_DIR", "")
LOGIN = ("<html><head><title>netOffice Dwins</title></head><body><h1>Log In</h1><form><input name=login></form>"
         "<p>Powered by netOffice Dwins 1.4p3</p></body></html>")
ERR = ("<html><body><b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds to "
       "your MySQL server version for the right syntax to use near ''%s' at line 1 in "
       "<b>/var/www/netoffice/expenses/approveexpense.php</b> on line 41</body></html>")
OK = "<html><body>Expense approval</body></html>"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        ident = params.get("id", "")
        if parts.path == DIR + "/general/login.php":
            self._send(200, LOGIN)
        elif parts.path != DIR + "/expenses/approveexpense.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror":
            self._send(200, ERR % ident)
        elif MODE == "vuln" and not ident.lstrip("-").isdigit():
            self._send(200, ERR % ident.split(",")[-1])
        else:
            self._send(200, OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
