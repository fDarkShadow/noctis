#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

# VPET_MODE: vuln (error on a quote), patched (escaped), catchall (error text on every request)
MODE = os.environ.get("VPET_MODE", "patched")
ERR = "Warning: mysql_fetch_array(): supplied argument is not a valid MySQL result resource in /var/www/vpet/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path.endswith("/index.php"):
            g = parse_qs(u.query, keep_blank_values=True).get("game", [""])[0]
            page = "<html><title>vPet Engine</title>game: %s" % g
            if MODE == "catchall" or (MODE == "vuln" and "'" in g):
                page += "<br>" + ERR
            return self._send(200, page)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
