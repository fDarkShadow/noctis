#!/usr/bin/env python3
# Mock for miniCMS update.php PHP code injection (page file written under content/).
#
#   MCU_MODE=vuln    : POST update.php writes the posted "content" into content/<page> (the NUL
#                      after the page name truncates the ".txt" suffix); GET of that page "runs"
#                      the one statement the feed sends, print('X'.(A*B).'Y'), then the page
#                      deletes itself (the feed's code ends with unlink(__FILE__)).
#   MCU_MODE=patched : update.php refuses the request, nothing is written.
#   MCU_DIR=/minicms : application folder (default: web root).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_to_bytes
from mocklib import serve

VULN = os.environ.get("MCU_MODE", "patched") == "vuln"
BASE = os.environ.get("MCU_DIR", "").rstrip("/")
PAGES = {}
PRINT = re.compile(rb"print\('([A-Za-z0-9]*)'\.\((\d+)\*(\d+)\)\.'([A-Za-z0-9]*)'\);unlink\(__FILE__\);")
INDEX = "<html><body><p>This site is managed using <a href='http://example/'>MiniCMS</a></p></body></html>"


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
        if path in (BASE + "/index.php", BASE + "/"):
            return self._send(200, INDEX)
        if path.startswith(BASE + "/content/") and path[len(BASE + "/content/"):] in PAGES:
            m = PAGES.pop(path[len(BASE + "/content/"):])
            return self._send(200, m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode() + m.group(4), "text/plain")
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if path != BASE + "/update.php" or not VULN:
            return self._send(404 if path != BASE + "/update.php" else 403, "<html><body>No</body></html>")
        qs = parse_qs(body.decode("latin-1"), keep_blank_values=True)
        page = (qs.get("page") or [""])[0].split("\x00")[0]
        m = PRINT.search((qs.get("content") or [""])[0].encode("latin-1"))
        if page and m:
            PAGES[page] = m
        self._send(200, "<html><body>Saved " + page + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
