#!/usr/bin/env python3
# Mock for phpAlbum main.php?cmd=phpinfo (CVE-2011-4806, CVE-2011-4807).
#
# PHPALBUM_MODE
#   vuln    : main.php carries the phpAlbum.net title and cmd=phpinfo returns a phpinfo() page.
#   patched : cmd=phpinfo is ignored (the normal album page is returned).
#   generic : a non-phpAlbum site that serves phpinfo() on any ?cmd=phpinfo.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPALBUM_MODE", "patched")
INFO = "<html><head><title>phpinfo()</title></head><body><table><tr><td>PHP Version 5.3.8</td></tr></table></body></html>"
ALBUM = "<html><head><title>phpAlbum.net - gallery</title></head><body>Albums</body></html>"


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
        path, _, query = self.path.partition("?")
        if MODE == "generic":
            if path == "/main.php":
                self._send(200, INFO if "cmd=phpinfo" in query else "<html><title>Other</title></html>")
            else:
                self._send(404, "Not found")
        elif path == "/main.php":
            if MODE == "vuln" and "cmd=phpinfo" in query:
                self._send(200, INFO)
            else:
                self._send(200, ALBUM)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
