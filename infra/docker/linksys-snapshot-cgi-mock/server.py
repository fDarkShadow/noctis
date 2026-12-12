#!/usr/bin/env python3
"""Linksys /img/snapshot.cgi configuration disclosure mock.

SNAP_MODE: vuln (crafted snapshot.cgi request returns the config download) | patched (404) |
blanket (honeypot: every request returns the config download)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SNAP_MODE", "patched")
ALPHA = "ACEGIKMOQSUWYBDFHJLNPRTVXZacegikmoqsuwybdfhjlnprtvxz0246813579=+/"[:64]


def enc(data: bytes) -> str:
    out, bits, n = "", 0, 0
    for x in data:
        bits = (bits << 8) | x
        n += 8
        while n >= 6:
            n -= 6
            out += ALPHA[(bits >> n) & 63]
        bits &= (1 << n) - 1
    if n:
        out += ALPHA[(bits << (6 - n)) & 63]
    return out


CONFIG = enc(b"lan_ip=192.168.1.1\nadmin_name=admin\nadmin_password=NOCTISsecret\nwl_ssid=test\n").encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _config(self):
        self.send_response(200)
        self.send_header("Content-type", "application/configuration")
        self.send_header("Content-Length", str(len(CONFIG)))
        self.end_headers()
        self.wfile.write(CONFIG)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket" or (MODE == "vuln" and path == "/img/snapshot.cgi"):
            self._config()
        else:
            body = b"<html><body>Not Found</body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
