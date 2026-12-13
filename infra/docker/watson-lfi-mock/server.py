#!/usr/bin/env python3
# Mock for the Watson Management Console path traversal file read.
# Raw request line is routed (http.server keeps %2E intact in self.path).
#
# WATSON_MODE
#   vuln    : /index.cgi shows the console title; encoded ../ paths are decoded
#             and resolved against /opt/watson/htdocs, existing files returned.
#   patched : console page only; traversal paths answer 404.
#   blanket : console page and /etc/passwd on every other request.
#   honeypot: console page; any path ENDING in etc/passwd gets a fake file.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WATSON_MODE", "patched")
ROOT = "/opt/watson/htdocs"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}
HOME = "<HTML><HEAD><TITLE>Watson Management Console</TITLE></HEAD><BODY>Login</BODY></HTML>"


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
        raw = self.path.split("?")[0]
        if raw in ("/index.cgi", "/"):
            self._send(200, HOME)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        path = unquote(raw)
        if MODE == "honeypot":
            if path.endswith("etc/passwd"):
                self._send(200, PASSWD, "text/plain")
            else:
                self._send(404, "Not found")
            return
        if MODE == "vuln":
            full = posixpath.normpath(ROOT + "/" + path.lstrip("/"))
            # the server resolves ../ by hand: climbing beyond / lands on /
            if ".." in path:
                parts = []
                for seg in path.split("/"):
                    if seg == "..":
                        if parts:
                            parts.pop()
                    elif seg:
                        parts.append(seg)
                full = "/" + "/".join(parts)
            if full in FILES:
                self._send(200, FILES[full], "text/plain")
                return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
