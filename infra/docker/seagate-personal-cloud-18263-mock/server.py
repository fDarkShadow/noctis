#!/usr/bin/env python3
# Mock for CVE-2017-18263 — Seagate Personal Cloud getPhotoPlaylistPhotos.psp url traversal.
# SEAGATE_MODE: vuln (reads the file named by url=), patched (404), reflect (echoes url,
# no file content), honeypot (passwd for every url value).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SEAGATE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/getPhotoPlaylistPhotos.psp" or MODE == "patched":
            return self._send(404, "Not found")
        url = parse_qs(u.query).get("url", [""])[0]
        if MODE == "reflect":
            return self._send(200, "<html>photos for %s</html>" % url, "text/html")
        if MODE == "honeypot" or (MODE == "vuln" and url == "/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
