#!/usr/bin/env python3
"""MetaCart e-Shop productsByCategory.asp SQL injection mock (no CVE).

METACART_MODE
  vuln     intCatalogID=3' prints the ODBC error with the query fragment, a clean value gives the catalogue
  patched  the value is cast to an integer: always the catalogue page
  blanket  honeypot: every request prints the ODBC error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("METACART_MODE", "patched")
BASES = ("/metacart", "/shop")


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
        u = urlsplit(self.path)
        path = u.path
        for b in BASES:
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path.lower() != "/productsbycategory.asp":
            return self._send(404, "Not found")
        cat = (parse_qs(u.query, keep_blank_values=True).get("intCatalogID") or [""])[0]
        err = ("<font face=\"Arial\">Microsoft OLE DB Provider for ODBC Drivers error \'80040e14\'</font>"
               "<p>[Microsoft][ODBC Microsoft Access Driver] Syntax error in query expression "
               "\'cat_ID = %s\'.</p>" % cat)
        if MODE == "blanket" or (MODE == "vuln" and "'" in cat):
            return self._send(500, "<html><body>" + err + "</body></html>")
        self._send(200, "<html><body>Products</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
