#!/usr/bin/env python3
# Mock for WeBid converter.php persistent PHP code injection into includes/currencies.php.
#
#   WBC_MODE=vuln    : POST /converter.php writes the unescaped "to" code into the generated
#                      includes/currencies.php; GET of that file "runs" the injected
#                      print('X'.(A*B).'Y') statement (the one shape the feed sends).
#   WBC_MODE=patched : the code is validated, the file never changes.
#   WBC_DIR=/webid   : application folder.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("WBC_MODE", "patched") == "vuln"
BASE = os.environ.get("WBC_DIR", "")
CUR = BASE + "/includes/currencies.php"
INJECTED = []

PRINT = re.compile(rb"\)\);print\('([A-Za-z0-9]*)'\.\((\d+)\*(\d+)\)\.'([A-Za-z0-9]*)'\);//")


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
        if path == CUR:
            out = b""
            for m in INJECTED:
                out += m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode() + m.group(4)
            self._send(200, out, "text/plain")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if path != BASE + "/converter.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        qs = parse_qs(body.decode("latin-1"), keep_blank_values=True)
        to = (qs.get("to") or [""])[0].encode("latin-1")
        m = PRINT.search(to)
        if VULN and m:
            INJECTED.append(m)
        self._send(200, "<html><body>Converted</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
