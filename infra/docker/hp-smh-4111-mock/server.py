#!/usr/bin/env python3
"""HP Insight Diagnostics help/search.php query XSS mock (CVE-2010-4111).

SMH4111_MODE:
  vuln     /hpdiags/frontend2/help/search.php prints the query parameter unencoded inside an attribute
  patched  query is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SMH4111_MODE", "patched")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != "/hpdiags/frontend2/help/search.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = params.get("query", "")
        if MODE != "vuln":
            q = html.escape(q)
        self._send(200, '<html><body><form><input type="text" name="query" value="%s"></form></body></html>' % q)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
