#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("U8CRM_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "<html><title>%s</title></html>" % ("Portal" if MODE == "other" else "U8CRM"))
        if url.path != "/ajax/getemaildata.php":
            return self._send(404, "Not Found")
        name = parse_qs(url.query).get("filePath", [""])[0]
        if MODE == "catchall" or (MODE in ("vuln", "other") and name == "c:/windows/win.ini"):
            return self._send(200, WININI, "text/plain")
        self._send(403 if MODE == "patched" else 200, "")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
