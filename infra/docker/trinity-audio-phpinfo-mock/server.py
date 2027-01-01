#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TRINITY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: the phpinfo.php shipped by 5.21.0; patched: removed (404); catchall: a phpinfo page for every path
    def do_GET(self):
        info = ("<!DOCTYPE html><html><head><title>PHP 8.2.0 - phpinfo()</title></head><body>"
                '<h1 class="p">PHP Version 8.2.0</h1></body></html>')
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/wp-content/plugins/trinity-audio/admin/inc/phpinfo.php"):
            return self._send(200, info, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
