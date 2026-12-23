#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WORKORDER_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")

    def do_POST(self):
        form = parse_qs(self._body())
        user = form.get("userName", [""])[0]
        password = form.get("password", [""])[0]
        head = "Name: %s and password: %s are not empty!" % (user, password)
        if self.path != "/index.php?url=loginAuth" or MODE == "other":
            self._send(404, "Not found")
        elif MODE == "vuln" and "EXTRACTVALUE(1,CONCAT(0x7e,1337*3))" in user:
            self._send(200, head + "Fatal error: Uncaught PDOException: General error: 1105 XPATH syntax error: '~4011'")
        elif MODE == "nodisplay":
            self._send(500, "")
        else:
            self._send(200, head + "Array")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
