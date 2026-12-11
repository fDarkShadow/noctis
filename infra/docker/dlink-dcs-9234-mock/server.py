#!/usr/bin/env python3
"""D-Link DCS-2103 mock — cgi-bin/sddownload.cgi directory traversal (CVE-2014-9234).

DCS9234_MODE=vuln     the `file` parameter is joined to the SD-card directory
                      without sanitising: ../ sequences reach any readable file.
DCS9234_MODE=blanket  answers a passwd-looking body for ANY file value
                      (tarpit / honeypot) — the feed's control must reject it.
DCS9234_MODE=patched  `file` is restricted to the recordings directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DCS9234_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nadmin:x:0:0:admin:/:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"
INDEX = "<html><head><title>D-Link DCS-2103</title></head><body>Please log in.</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.28"
    sys_version = ""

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
        u = urlsplit(self.path)
        if u.path == "/cgi-bin/sddownload.cgi":
            f = parse_qs(u.query).get("file", [""])[0]
            if MODE == "blanket":
                return self._send(200, PASSWD, "application/octet-stream")
            if MODE == "vuln":
                norm = os.path.normpath("/mnt/sd/" + f)
                if norm == "/etc/passwd":
                    return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, "<html><body>File not found</body></html>")
        if u.path in ("/", "/index.html"):
            return self._send(200, INDEX)
        return self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
