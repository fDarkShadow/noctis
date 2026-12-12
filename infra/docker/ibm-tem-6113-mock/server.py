#!/usr/bin/env python3
"""IBM Tivoli Endpoint Manager BESGatherMirrorNew.exe reflected XSS mock (CVE-2014-6113, CVE-2014-6137).

TEM6113_MODE:
  vuln     the -status page prints the query-string URL raw
  patched  the URL is HTML-encoded
  echo     honeypot without the status page: every path prints the query string raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TEM6113_MODE", "patched")
PAGE = "/cgi-bin/bfenterprise/BESGatherMirrorNew.exe/-status"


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == PAGE:
            v = unquote(parts.query)
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<HTML><HEAD><TITLE>Configuration</TITLE></HEAD><BODY>"
                            "<TABLE><TR><TD>URL</TD><TD>%s</TD></TR></TABLE></BODY></HTML>" % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
