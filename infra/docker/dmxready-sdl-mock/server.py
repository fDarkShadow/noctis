#!/usr/bin/env python3
"""DmxReady Secure Document Library mock — update.asp ItemID parameter SQL injection.

DMX_MODE:
  vuln     ItemID is placed in the SQL query: a stray quote prints an ADO syntax error page.
  patched  ItemID is validated as an integer: never an SQL error.
  always   honeypot printing the ADO error on every update.asp request (controls fail -> clean).
DMX_DIR  install folder, default "/SecureDocumentLibrary".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DMX_MODE", "patched")
DIR = os.environ.get("DMX_DIR", "/SecureDocumentLibrary")
ERR = ("<font face=\"Arial\" size=\"2\">Microsoft OLE DB Provider for ODBC Drivers</font> <font face=\"Arial\" size=\"2\">"
       "error '80040e14'</font><p>[Microsoft][ODBC Microsoft Access Driver] Syntax error in string in query expression "
       "'ItemID = '1'.</p>>Syntax error")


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
        if u.path == DIR + "/inc_securedocumentlibrary.asp":
            return self._send(200, "<html><head><title>Secure Document Library</title></head><body>Documents</body></html>")
        if u.path != DIR + "/admin/SecureDocumentLibrary/DocumentLibraryManager/update.asp":
            return self._send(404, "Not Found")
        raw = parse_qs(u.query, keep_blank_values=True).get("ItemID", [""])[0]
        if MODE == "always" or (MODE == "vuln" and not raw.isdigit()):
            return self._send(200, "<html><body>" + ERR + "</body></html>")
        self._send(200, "<html><body>Edit item %s</body></html>" % ("".join(c for c in raw if c.isdigit()) or "0"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
