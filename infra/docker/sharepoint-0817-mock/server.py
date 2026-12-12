#!/usr/bin/env python3
"""SharePoint _layouts/help.aspx cid0 XSS mock (CVE-2010-0817).

SPHELP_MODE:
  vuln     /_layouts/help.aspx prints the text after the NUL byte of cid0 raw, followed by <br/>
  patched  the text is HTML-encoded
  echo     catch-all: every path prints it raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SPHELP_MODE", "patched")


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
        if MODE != "echo" and parts.path != "/_layouts/help.aspx":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        cid = parse_qs(parts.query).get("cid0", [""])[0]
        extra = cid.split("\x00", 1)[1] if "\x00" in cid else ""
        if MODE == "patched":
            extra = html.escape(extra)
        self._send(200, "<html><body><div>Help topic not found: MS.WSS.manifest.xml</div>%s<br/></body></html>" % extra)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
