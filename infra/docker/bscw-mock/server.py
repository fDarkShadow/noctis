#!/usr/bin/env python3
"""OrbiTeam BSCW mock — op=inf document name disclosure (CVE-2014-2301).

Environment:
  BSCW_MODE   vuln | patched (default)
                vuln:    /pub/bscw.cgi/?op=inf links to a document info page
                         that shows the file name without authentication
                patched: op=inf answers a login page without the banner
  BSCW_PAGE   default | catchall
                catchall: every /pub/bscw.cgi/<id>/?op=inf shows the info page
                (control request must reject it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BSCW_MODE", "patched")
PAGE = os.environ.get("BSCW_PAGE", "default")

ROOT = '<html><body><h1>BSCW administrator</h1><p>Please log in.</p></body></html>'
LINK = (
    '<html><body><div class="banner ruled_banner">BSCW</div>'
    '<p>The document can be found <A HREF="http://bscw.example/pub/bscw.cgi/d4711/?op=inf">here</A></p>'
    '</body></html>'
)
INFO = (
    '<html><body><img src="/pub/server_logo_bscw.jpg"><table><tr><td class="iNameB">Name</td>'
    '<td class="iValueB" width="75%">board-minutes-2014.pdf</td></tr></table></body></html>'
)
LOGIN = '<html><body><form action="/pub/bscw.cgi"><input name="user"></form></body></html>'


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
        path, _, query = self.path.partition("?")
        if path == "/":
            self._send(200, ROOT)
        elif path == "/pub/bscw.cgi/" and query == "op=inf":
            self._send(200, LINK if MODE == "vuln" else LOGIN)
        elif path.startswith("/pub/bscw.cgi/") and query == "op=inf":
            if MODE == "vuln" and (path == "/pub/bscw.cgi/d4711/" or PAGE == "catchall"):
                self._send(200, INFO)
            else:
                self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
