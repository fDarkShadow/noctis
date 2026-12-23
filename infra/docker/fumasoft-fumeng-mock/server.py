#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("FUMENG_MODE", "patched")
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
        if url.path != "/Ajax/AjaxMethod.ashx":
            return self._send(404, "Not Found")
        if MODE == "echo":
            return self._send(500, "error in " + self.path)
        m = re.search(r"HASHBYTES\('MD5','(\d+)'\)", unquote_plus(url.query))
        if MODE == "vuln" and m:
            return self._send(500, "Conversion failed when converting the varchar value '%s' to data type int." % md5(m.group(1).encode()).hexdigest())
        self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
