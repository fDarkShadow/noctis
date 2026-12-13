#!/usr/bin/env python3
"""Ruby cgi.rb mock (CVE-2004-0983).

RUBYCGI_MODE:
  vuln      /cgi-bin/cgi.rb answers HTTP 200; any other name is a 404.
  catchall  cgi.rb is not installed, but every path answers HTTP 200 with a
            page echoing the URL (soft-404) — the random sibling control must
            suppress the finding.
  patched   cgi.rb removed: plain 404 everywhere.

The multipart endless loop is deliberately not implemented: the feed never
sends a body.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("RUBYCGI_MODE", "patched")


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
        path = self.path.partition("?")[0]
        if MODE == "vuln" and path == "/cgi-bin/cgi.rb":
            self._send(200, "<html><body></body></html>\n")
        elif MODE == "catchall":
            self._send(200, "<html><body>Page %s</body></html>\n" % path)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
