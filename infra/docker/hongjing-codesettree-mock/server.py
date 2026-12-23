#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("HONGJING_MODE", "patched")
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
        if url.path != "/servlet/codesettree":
            return self._send(404, "Not Found")
        if MODE == "echo":
            return self._send(200, "bad request " + self.path)
        raw = parse_qs(url.query).get("categories", [""])[0]
        sql = re.sub(r"~([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), raw)
        m = re.search(r"cast\(cast\((\d+) as bigint\)\*(\d+) as varchar", sql)
        if MODE == "vuln" and m:
            return self._send(200, '<?xml version="1.0"?><TreeNode><TreeNode id="1" text="%d"/></TreeNode>' % (int(m.group(1)) * int(m.group(2))), "text/xml")
        self._send(200, '<?xml version="1.0"?><TreeNode/>', "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
