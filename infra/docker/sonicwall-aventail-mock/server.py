#!/usr/bin/env python3
"""SonicWALL Aventail mock — CVE-2011-5262 (prodpage.cfm CategoryID SQLi).

AVENTAIL_MODE:
  vuln     raw CategoryID placed in the query: a stray quote gives an ODBC Error
           page quoting the statement (QoD 75).
  patched  integer check — invalid value gives a plain message.
  other    generic site: prodpage.cfm answers an ODBC-looking text for every
           request including the valid control (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AVENTAIL_MODE", "patched")
DIRS = ("", "/cgi-bin")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in [d + "/prodpage.cfm" for d in DIRS]:
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        cid = q.get("CategoryID", [""])[0]
        if MODE == "other":
            return self._send(200, "<html><body>ODBC Error documentation page</body></html>")
        if cid.isdigit():
            return self._send(200, "<html><body>Products in category %s</body></html>" % cid)
        if MODE == "vuln":
            return self._send(500, "<html><body><h2>Error Occurred While Processing Request</h2>"
                              "ODBC Error Code = 37000 (Syntax error or access violation)<br>"
                              "SQL = SELECT * FROM Products WHERE Visible = 1 AND Products.CategoryID = '%s'</body></html>" % cid)
        return self._send(200, "<html><body>Invalid category</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
