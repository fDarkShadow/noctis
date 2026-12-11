#!/usr/bin/env python3
# Mock for CVE-2011-3736 — ExoPHPDesk upgrade script path disclosure.
#
# EXO_MODE
#   vuln    : index.php carries the ExoPHPDesk title and upgrades/upgrade9.php dies
#             with a PHP fatal error naming the script path.
#   patched : upgrades/ is gone (404).
#   generic : a non-ExoPHPDesk site whose every .php path returns a similar fatal error.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EXO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "generic" and path.endswith(".php"):
            self._send(200, "<br /><b>Fatal error</b>:  Call to a member function query() on a non-object in <b>/var/www/other.php</b> on line 3<br />")
        elif path in ("/", "/index.php") and MODE in ("vuln", "patched"):
            self._send(200, "<html><head><title>EXO PHPDesk</title></head><body>Helpdesk</body></html>")
        elif path == "/upgrades/upgrade9.php" and MODE == "vuln":
            self._send(200, "<br />\n<b>Fatal error</b>:  Call to a member function query() on a non-object in <b>/var/www/exophpdesk/upgrades/upgrade9.php</b> on line 12<br />\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
