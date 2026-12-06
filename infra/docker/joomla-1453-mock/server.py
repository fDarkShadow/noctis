#!/usr/bin/env python3
import os, base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote
from mocklib import serve

VULN_MODE = os.environ.get("JOOMLA1453_MODE", "patched") == "vuln"
# JOOMLA1453_ERRORS=0 hides PHP errors (500 with a generic page)
SHOW_ERRORS = os.environ.get("JOOMLA1453_ERRORS", "1") == "1"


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
        u = urlparse(self.path)
        if u.path not in ("/", "/index.php"):
            return self._send(404, "Not found")
        hl = parse_qs(u.query).get("highlight", [""])[0]
        # Vulnerable 2.5.8: unserialize(base64_decode(highlight)); an object of an
        # undefined class is then cast to a string -> fatal error.
        if VULN_MODE and hl:
            try:
                raw = base64.b64decode(unquote(hl) + "==").decode("latin-1")
            except Exception:
                raw = ""
            if raw.startswith("a:") and ";O:" in raw:
                if SHOW_ERRORS:
                    return self._send(500, "<br />\n<b>Catchable fatal error</b>: Object of class __PHP_Incomplete_Class could not be converted to string in <b>/var/www/libraries/joomla/filter/filterinput.php</b>")
                return self._send(500, "<html><body>500 Internal Server Error</body></html>")
        self._send(200, "<html><head><title>Home</title></head><body>Joomla</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
