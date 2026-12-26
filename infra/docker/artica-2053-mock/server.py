#!/usr/bin/env python3
"""Artica Proxy images.listener.php single-pass path filter (CVE-2024-2053).

ARTICA2053_MODE: vuln | patched (filter applied until nothing changes) | blanket (passwd everywhere, login page
included) | other (same file read, no Artica marker).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ARTICA2053_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"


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
        parts = urlsplit(self.path)
        if MODE == "blanket":
            return self._send(200, "<title>Artica</title>\n" + PASSWD)
        if parts.path == "/fw.login.php" and MODE != "other":
            return self._send(200, "<title>Artica Web Administration Interface</title>")
        if parts.path != "/images.listener.php":
            return self._send(404, "Not found")
        v = dict(parse_qsl(parts.query)).get("mailattach", "")
        while True:
            before = v
            for bad in ("////", "///", "//"):
                v = v.replace(bad, "/")
            for bad in ("../", "/etc/", "passwd"):
                v = v.replace(bad, "")
            if MODE != "patched" or v == before:
                break
        path = posixpath.normpath("/opt/artica/share/www/attachments/" + v)
        self._send(200, PASSWD if path == "/etc/passwd" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
