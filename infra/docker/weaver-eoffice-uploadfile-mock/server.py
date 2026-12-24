#!/usr/bin/env python3
import hashlib
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("EOFFICE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    files = {}

    def do_POST(self):
        data = self._body()
        url = urlsplit(self.path)
        if url.path != "/general/index/UploadFile.php":
            return self._send(404, "Not Found")
        if not VULN:
            return self._send(200, "3")
        q = parse_qs(url.query)
        name = re.search(r'filename="[^"]*(\.[a-z0-9]+)"', data)
        content = re.search(r"\r\n\r\n(<\?php.*?)\r\n--", data, re.S)
        if q.get("uploadType") != ["theme"] or not name or not content:
            return self._send(200, "0")
        stored = hashlib.md5(str(time.time()).encode()).hexdigest() + name[1]
        Handler.files[stored] = content[1]
        # The real script removes an old picture that does not exist for this account: PHP
        # prints its warning before the reply.
        self._send(200, "<br />\n<b>Warning</b>:  unlink(/var/www/images/themes/): Is a directory<br />\n"
                        '{"name":"%s","width":null,"height":null}' % stored)

    def do_GET(self):
        prefix = "/images/themes/"
        name = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if name not in Handler.files:
            return self._send(404, "Not Found")
        code = Handler.files[name]
        # "noexec": the file is stored and served as text.
        if VARIANT == "noexec":
            return self._send(200, code, "text/plain")
        m = re.search(r"'noctis'\.\((\d+)\*(\d+)\)", code)
        if "unlink(__FILE__)" in code:
            del Handler.files[name]
        self._send(200, "noctis%d" % (int(m[1]) * int(m[2])) if m else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
