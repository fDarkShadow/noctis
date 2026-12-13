#!/usr/bin/env python3
"""WordPress Booking System plugin events_facualty_list.php eid mock (no CVE).

GET <dir>/wp-content/plugins/booking-system/events_facualty_list.php?eid=<value>

WBS_MODE:
  vuln     eid is printed unencoded inside an attribute value
  patched  eid is HTML-escaped
  echo     honeypot: every path prints every query value unencoded
WBS_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WBS_MODE", "patched")
DIR = os.environ.get("WBS_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/wp-content/plugins/booking-system/events_facualty_list.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        name = params.get("eid", "")
        if MODE != "vuln":
            name = html.escape(name)
        return self._send(200, "<html><body><input type=\"hidden\" name=\"eid\" value=\"%s\"></body></html>" % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
