#!/usr/bin/env python3
# Mock for the WebUI mainfile.php Logon PHP code injection.
#
# WEBUI_MODE
#   vuln    : mainfile.php?...Logon=';echo 'X'.(a*b);' prints X<a*b>.
#   patched : the Logon value is escaped, the login page is returned.
#   echo    : reflects the raw URL in the body (never evaluates the product).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WEBUI_MODE", "patched")
DIR = "/webui"
PRINT = re.compile(r"Logon=';echo '([^']*)'\.\((\d+)\*(\d+)\);'")
HOME = "<html><head><title>Login</title></head><body><h1>WebUI</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = unquote(self.path)
        if raw == DIR + "/index.php":
            self._send(200, HOME)
        elif raw.startswith(DIR + "/mainfile.php"):
            if MODE == "echo":
                self._send(200, "<html><body>" + raw + "</body></html>")
            elif MODE == "vuln":
                m = PRINT.search(raw)
                self._send(200, (m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n") if m else "Bad login\n")
            else:
                self._send(200, "<html><body>Bad login</body></html>")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
