#!/usr/bin/env python3
# Mock for the Dolphin (< 7.3.3) administration/modules.php module upload.
#
#   DMU_MODE=vuln    : with the cookie memberID=1 and an array memberPassword[] (the authentication
#                      bypass) a multipart "module" zip is unpacked into tmp/; GET tmp/<file> "runs" the one
#                      statement the feed sends, print('NOCTIS'.(A*B).'END');unlink(__FILE__); and the file
#                      deletes itself.
#   DMU_MODE=patched : the administration panel asks for a login, nothing is unpacked.
#   DMU_DIR=/dolphin : application folder (default: web root).
import os
import re
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DMU_MODE", "patched") == "vuln"
BASE = os.environ.get("DMU_DIR", "").rstrip("/")
FILES = {}
PRINT = re.compile(rb"print\('NOCTIS'\.\((\d+)\*(\d+)\)\.'END'\);unlink\(__FILE__\);")


def unzip_first(blob):
    i = blob.find(b"PK\x03\x04")
    if i < 0:
        return None
    h = blob[i:i + 30]
    csize, usize, nlen, xlen = struct.unpack("<IIHH", h[18:30])
    name = blob[i + 30:i + 30 + nlen].decode("latin-1")
    data = blob[i + 30 + nlen + xlen:i + 30 + nlen + xlen + usize]
    return name, data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        pre = BASE + "/tmp/"
        if path.startswith(pre) and path[len(pre):] in FILES:
            m = PRINT.search(FILES.pop(path[len(pre):]))
            if m:
                return self._send(200, b"NOCTIS" + str(int(m.group(1)) * int(m.group(2))).encode() + b"END", "text/plain")
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if path != BASE + "/administration/modules.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        cookie = self.headers.get("Cookie") or ""
        if not (VULN and "memberID=1" in cookie and "memberPassword[]=" in cookie):
            return self._send(200, "<html><body>Login to the administration panel</body></html>")
        z = unzip_first(body)
        if z and z[0].endswith(".php"):
            FILES[z[0]] = z[1]
        self._send(200, "<html><body>Admin Menu Module uploaded</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
