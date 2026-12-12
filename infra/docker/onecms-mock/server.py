#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ONECMS_MODE", "patched")
# dropwit: unescaped echo on the product page (like a reflector), connection dropped without a
# reply for every other path, so the control request of a feed never gets an answer.
VULN_MODE = MODE in ("vuln", "dropwit")
DIR = os.environ.get("ONECMS_DIR", "/cms")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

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
        if u.path == DIR + "/index.php":
            q = parse_qs(u.query)
            view = q.get("view", [""])[0]
            shown = view if VULN_MODE else escape(view)
            self._send(200, "<html><head><title>OneCMS - %s</title></head>"
                            "<body>Powered by OneCMS</body></html>" % shown)
        elif MODE == "dropwit":
            self.close_connection = True
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
