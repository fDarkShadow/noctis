#!/usr/bin/env python3
# Mock for Artica Proxy images.listener.php (mailattach directory traversal).
#
# ARTICA_MODE
#   vuln    : mailattach is used as a path; /etc/passwd is returned, absent files answer 404.
#   patched : the traversal is rejected (404).
#   blanket : every request returns the passwd content (control must catch it).
#   dots    : like vuln, but only the "....//" spelling works.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ARTICA_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "blanket":
            return self._send(200, PASSWD)
        if parts.path != "/images.listener.php":
            return self._send(404, "Not found")
        v = dict(parse_qsl(parts.query, keep_blank_values=True)).get("mailattach", "")
        ok = MODE == "vuln" or (MODE == "dots" and v.startswith("....//"))
        if ok and v.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
