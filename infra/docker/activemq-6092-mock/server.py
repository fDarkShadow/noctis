#!/usr/bin/env python3
"""Mock of the Apache ActiveMQ < 5.8.0 demo webapp (CVE-2012-6092).

/demo/portfolioPublish publishes stock messages and prints the `refresh` parameter
inside the page. Vuln mode prints it raw, patched mode HTML-escapes it.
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
        if u.path == "/demo/portfolioPublish":
            q = parse_qs(u.query)
            refresh = (q.get("refresh") or ["5"])[0]
            stocks = (q.get("stocks") or ["IONA"])[0]
            if not VULN_MODE:
                refresh = html.escape(refresh)
            stocks = html.escape(stocks)
            self._send(
                200,
                '<html><head><meta http-equiv="refresh" content="%s"/>'
                "<title>Portfolio publisher</title></head><body>"
                "<h3>Published <b>%s</b> prices</h3></body></html>" % (refresh, stocks),
            )
        elif u.path == "/":
            self._send(200, "<html><title>Apache ActiveMQ</title></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
