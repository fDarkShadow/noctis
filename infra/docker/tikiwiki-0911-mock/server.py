#!/usr/bin/env python3
# Mock for Tiki Wiki CMS Groupware, installed under /tiki/ — tiki-print_multi_pages.php
# runs unserialize() on the printpages request parameter (CVE-2012-0911, fixed in 8.4).
#
#   vuln        : Tiki 8.3 with PHP error display on. A printpages value that is not valid
#                 serialized data makes unserialize() raise the notice
#                 "Error at offset 0 of N bytes in <path>/tiki-print_multi_pages.php".
#                 README names the version.
#   vuln_quiet  : Tiki 8.3 with error display off: no notice, only the version in README.
#   patched     : Tiki 8.4: printpages no longer goes through unserialize(); README 8.4.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus
from mocklib import serve

MODE = os.environ.get("TIKIWIKI_MODE", "patched")
VERSION = "8.4" if MODE == "patched" else "8.3"
SHOW_NOTICE = MODE == "vuln"
BASE = "/tiki/"
DOCROOT = "/var/www/html/tiki"

HOME = ("<html><head><title>Tiki Wiki CMS Groupware</title>"
        "<meta name=\"generator\" content=\"Tiki Wiki CMS Groupware - http://tiki.org\" /></head>"
        "<body>Welcome</body></html>\n")
README = ("Tiki Wiki CMS Groupware\n=======================\n\n"
          "Welcome to Tiki " + VERSION + "\n\nTiki is a free and open source Wiki CMS Groupware.\n")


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
        path = self.path.partition("?")[0]
        if path in (BASE, BASE + "tiki-index.php"):
            self._send(200, HOME)
        elif path == BASE + "README":
            self._send(200, README, "text/plain")
        elif path == BASE + "tiki-print_multi_pages.php":
            self._send(200, "<html><body>Print multiple pages</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        path = self.path.partition("?")[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if path != BASE + "tiki-print_multi_pages.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        out = "<html><body>Print multiple pages"
        raw = parse_qs(body).get("printpages", [""])[0]
        if SHOW_NOTICE and raw and not raw.startswith(("a:", "O:", "s:", "i:", "b:", "N;")):
            out += ("<br />\n<b>Notice</b>:  unserialize(): Error at offset 0 of %d bytes in "
                    "<b>%s/tiki-print_multi_pages.php</b> on line <b>19</b><br />\n"
                    % (len(raw), DOCROOT))
        self._send(200, out + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
