#!/usr/bin/env python3
"""iSeeQ and Rifatron recorders (snapshot without login) and V-SOL OLT (configuration download).

LOT_PRODUCT: iseeq | rifatron | vsol
LOT_MODE:    vuln | patched | catchall (every path returns the same picture or configuration)
             | other (the path answers on a host that is not the product)
             | device (V-SOL: the file is served under /device/ instead of /action/)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "iseeq")
MODE = os.environ.get("LOT_MODE", "patched")
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 32 + b"\xff\xd9"
CONFIG = b"!\nhostname gpon-olt\ninterface gpon 0/0\n!\n"
PAGES = {
    "iseeq": ("/cgi-bin/php/login.php", "/cgi-bin/get_jpeg", "<title>DVR login</title>"),
    "rifatron": ("/mobile_viewer_login.html", "/cgi-bin/animate.cgi", "<title>Mobile Web Viewer</title>"),
    "vsol": ("/", "/action/usrcfg.conf", "<title>OLT</title>"),
}
LOGIN, TARGET, PAGE = PAGES[PRODUCT]
if MODE == "device":
    TARGET, MODE = "/device/usrcfg.conf", "vuln"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else ("GoAhead-Webs" if PRODUCT == "vsol" else "Boa/0.94.13")
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        payload, ct = (CONFIG, "text/plain") if PRODUCT == "vsol" else (JPEG, "image/jpeg")
        if MODE == "other":
            # a web server that happens to answer the same path, without the product's pages
            if path == TARGET:
                return self._send(200, payload, ct)
            return self._send(404, b"Not found")
        if MODE == "catchall":
            if path == LOGIN:
                return self._send(200, PAGE.encode())
            return self._send(200, payload, ct)
        if path == LOGIN:
            return self._send(200, PAGE.encode())
        if path == TARGET and MODE == "vuln":
            return self._send(200, payload, ct)
        if path == TARGET:
            return self._send(401, b"<html>Unauthorized</html>")
        return self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
