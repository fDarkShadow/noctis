#!/usr/bin/env python3
"""Arcserve UDP console mock: version on the login page or through getVersionInfo (CVE-2025-34520)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("UDP_VERSION", "10.2")   # major.minor
# label (login page) | soap (web service only) | soap2 (10.2 announced with minor 2, update 1) | other (another product with the same label markup)
STYLE = os.environ.get("UDP_STYLE", "label")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        label = '<label class="login_copyright" style="margin-bottom:-5px">version %s</label>' % VERSION
        if self.path == "/management/" and STYLE == "label":
            return self._send(200, "<title>Arcserve Unified Data Protection</title>" + label)
        if self.path == "/management/" and STYLE == "other":
            return self._send(200, "<title>Backup Console</title>" + label)
        if self.path == "/" and STYLE.startswith("soap"):
            return self._send(200, '<title>Arcserve UDP</title><script src="/arcserve.js"></script>')
        return self._send(404, "Not Found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if STYLE.startswith("soap") and self.path == "/WebServiceImpl/services/FlashServiceImpl":
            major, minor = VERSION.split(".")[:2]
            # 9.2 is announced as 9.0 with update 2
            zero, update = (minor, "1") if STYLE == "soap2" else ("0", minor)
            return self._send(200, '<ns2:getVersionInfoResponse xmlns:ns2="http://webservice.arcflash.ca.com">'
                              "<ns4:majorVersion>%s</ns4:majorVersion><ns4:minorVersion>%s</ns4:minorVersion>"
                              "<ns4:updateNumber>%s</ns4:updateNumber><ns4:buildNumber>667</ns4:buildNumber>"
                              "</ns2:getVersionInfoResponse>" % (major, zero, update), "text/xml")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
