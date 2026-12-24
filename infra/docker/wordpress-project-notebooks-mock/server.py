#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("NOTEBOOKS_MODE", "patched") == "vuln"
README = ("=== PT Project Notebooks - Take Meeting minutes, create budgets ===\n"
          "Contributors: blafoley\nStable tag: %s\n") % ("1.1.3" if VULN_MODE else "1.2.0")
NONCE = "a1b2c3d4e5"
HOME = ('<html><body><script type="text/javascript" id="pto-admin-custom-js-js-extra">\n'
        'var custom = {"ajax_url":"http:\\/\\/localhost\\/wp-admin\\/admin-ajax.php","nonce":"%s"};\n'
        '</script></body></html>') % NONCE
# MOCK_VARIANT=no_token: the front page does not print the token
NO_TOKEN = os.environ.get("MOCK_VARIANT") == "no_token"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("latin-1"))

    def do_GET(self):
        if self.path == "/wp-content/plugins/project-notebooks/readme.txt":
            self._send(200, README, "text/plain")
        elif self.path == "/":
            self._send(200, "<html><body>Hello</body></html>" if NO_TOKEN else HOME)
        else:
            self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        form = self._form()
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action") != ["wpnb_pto_new_users_add"]:
            self._send(400, "0")
        elif form.get("nonce") != [NONCE]:
            if VULN_MODE:
                self._send(200, "Busted!")
            else:
                self._send(403, '{"success":false,"data":{"message":"Invalid request (nonce)."}}', "application/json")
        elif not VULN_MODE:
            self._send(403, '{"success":false,"data":{"message":"Insufficient permissions."}}', "application/json")
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
