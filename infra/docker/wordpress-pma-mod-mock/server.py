#!/usr/bin/env python3
# Mock for CVE-2012-5469 — WordPress Portable phpMyAdmin plugin,
# wp-content/plugins/portable-phpmyadmin/wp-pma-mod/ (bundled phpMyAdmin).
#
# PMA_MODE
#   vuln      : the console main page is served without any login (plugin 1.3.0).
#   patched   : 1.3.1 — the WordPress auth check redirects to wp-login.php (302).
#   login     : plain phpMyAdmin asking for credentials (same title, login form) — feed must stay clean.
#   catchall  : every path under the plugin directory answers the console page — control must reject.
# PMA_DIR
#   WordPress install path, default "/wordpress"; "/" = web root.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
DIR = os.environ.get("PMA_DIR", "/wordpress").rstrip("/")
BASE = DIR + "/wp-content/plugins/portable-phpmyadmin/wp-pma-mod/"

CONSOLE = (
    "<!DOCTYPE HTML><html><head><title>phpMyAdmin</title>\n"
    "<script type=\"text/javascript\">var pma_absolute_uri = 'http://localhost/wp-content/"
    "plugins/portable-phpmyadmin/wp-pma-mod/';</script></head>\n"
    "<body><div id=\"serverinfo\">Server: localhost</div>\n"
    "<a href=\"db_structure.php?db=wordpress\">wordpress</a> "
    "<a href=\"server_databases.php\">Databases</a></body></html>\n"
)
LOGIN = (
    "<!DOCTYPE HTML><html><head><title>phpMyAdmin</title>\n"
    "<script type=\"text/javascript\">var pma_absolute_uri = '';</script></head>\n"
    "<body><form method=\"post\" action=\"index.php\">"
    "<input type=\"text\" name=\"pma_username\" id=\"input_username\">"
    "<input type=\"password\" name=\"pma_password\" id=\"input_password\">"
    "<input type=\"submit\" value=\"Go\"></form></body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        is_index = path in (BASE, BASE + "index.php")
        in_dir = path.startswith(BASE)
        if MODE == "vuln" and is_index:
            self._send(200, CONSOLE)
        elif MODE == "login" and is_index:
            self._send(200, LOGIN)
        elif MODE == "catchall" and in_dir:
            self._send(200, CONSOLE)
        elif MODE == "patched" and in_dir:
            self._send(302, "", extra={"Location": DIR + "/wp-login.php"})
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
