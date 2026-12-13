#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PMA_MODE", "patched") == "vuln"
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to a member function getText() on a non-object... "
    "Uncaught error in <b>/var/www/phpmyadmin/libraries/Util.class.php' "
    "(include_path='.:/usr/share/php') in /var/www/phpmyadmin/libraries/error_report.lib.php"
    "</b> on line <b>12</b><br />\n"
)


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
        if path == BASE + "/libraries/error_report.lib.php":
            if VULN_MODE:
                self._send(200, FATAL)
            else:
                self._send(403, "<h1>Forbidden</h1>")
        elif path == BASE + "/index.php":
            self._send(200, "<html><title>phpMyAdmin</title></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
