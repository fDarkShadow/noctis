#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("EYEOS_MODE", "patched") == "vuln"
BASE = os.environ.get("EYEOS_DIR", "")
REFLECT = os.environ.get("EYEOS_REFLECT", "") == "1"

HOME = "<html><head><title>Welcome to eyeos</title></head><body>eyeOS</body></html>"
ERR = ("<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
       "Failed opening required 'PEAR.php' (include_path='.:/usr/share/php') in "
       "<b>/var/www/eyeos/apps/rmail/webmail/program/lib/Net/SMTP.php</b> on line <b>26</b><br />\n")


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
        path = urlsplit(self.path).path
        if path == BASE + "/index.php":
            return self._send(200, HOME)
        if path == BASE + "/eyeos/apps/rmail/webmail/program/lib/Net/SMTP.php":
            if VULN:
                return self._send(200, ERR)
            if REFLECT:
                return self._send(200, "<p>" + path + "</p>")
        self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
