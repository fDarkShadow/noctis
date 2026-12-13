#!/usr/bin/env python3
"""Mock of the Apache ActiveMQ 5.3.x web console queueBrowse RSS view.

/admin/queueBrowse/<queue>?view=rss&feedType=<x> answers an unknown feed type with
"Invalid feed type [<x>]". Vuln mode prints x raw, patched mode HTML-escapes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ACTIVEMQ_MODE", "patched") == "vuln"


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
        if u.path.startswith("/admin/queueBrowse/"):
            q = parse_qs(u.query)
            if q.get("view", [""])[0] == "rss":
                ft = (q.get("feedType") or [""])[0]
                shown = ft if VULN_MODE else html.escape(ft)
                self._send(500, "<html><body><h2>Error</h2>Invalid feed type [%s]</body></html>" % shown)
                return
            self._send(200, "<html><title>Browse</title></html>")
        elif u.path == "/":
            self._send(200, "<html><title>Apache ActiveMQ</title></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
