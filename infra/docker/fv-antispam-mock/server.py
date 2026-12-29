#!/usr/bin/env python3
"""WordPress login page with the FV Antispam registration script, and the plugin readme.

FVA_MODE    "vuln": the posted value is written as 2.7 writes it; "patched": escaped as in 2.8;
            "echo": every POST body is echoed back as received, decoded;
            "blocked": the login page refuses the POST
FVA_LOGIN   "off": the login page carries no plugin script
FVA_PREFIX  WordPress subdirectory
FVA_README  content of the plugin readme.txt
"""
import hashlib
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("FVA_MODE", "patched")
LOGIN = os.environ.get("FVA_LOGIN", "on") == "on"
PREFIX = os.environ.get("FVA_PREFIX", "")
README = os.environ.get("FVA_README", "").replace("\\n", "\n")


def slashed(value):
    """WordPress adds slashes to the posted value before the plugin reads it."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _login(self, form):
        script = ""
        if LOGIN:
            field = "r" + hashlib.md5(self.client_address[0].encode()).hexdigest()[:8]
            value = form.get(field, [""])[0]
            value = html.escape(value) if MODE == "patched" else slashed(value)
            script = ("<script type=\"text/javascript\">\n  jQuery(document).ready(function() {\n"
                      "\t\tjQuery( '#user_email').after(\n\t\t\tjQuery(\"#user_email\").clone()"
                      ".attr('id', '%s').attr('name', '%s').attr('value', '%s')\n\t\t);\n  })\n</script>\n"
                      % (field, field, value))
        self._send(200, "<html><head>\n" + script + "</head><body><form id=\"loginform\"></form></body></html>")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PREFIX + "/wp-content/plugins/fv-antispam/readme.txt":
            self._send(200, README, "text/plain; charset=UTF-8")
        elif path == PREFIX + "/wp-login.php":
            self._login({})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode(errors="replace")
        if MODE == "echo":
            self._send(200, "<html>" + unquote_plus(raw) + "</html>")
        elif MODE == "blocked":
            self._send(403, "Forbidden")
        elif urlsplit(self.path).path == PREFIX + "/wp-login.php":
            self._login(parse_qs(raw))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
