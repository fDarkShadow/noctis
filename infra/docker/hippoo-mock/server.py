#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HIPPOO_MODE", "patched")
README = "=== Hippoo Mobile App for WooCommerce ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/hippoo/readme.txt" and MODE != "other":
            self._send(200, README % ("1.9.4" if MODE in ("vuln", "readme") else "1.9.5"))
        elif self.path == "/?rest_route=/wc-hippoo/v1/ext/wp/v2/settings" and MODE in ("vuln", "other"):
            if MODE == "vuln":
                self._send(200, '{"title":"t","date_format":"F j, Y","default_category":1,"posts_per_page":10}', "application/json")
            else:
                self._send(200, "<html>home</html>", "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
