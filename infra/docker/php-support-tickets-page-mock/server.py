#!/usr/bin/env python3
"""PHP Support Tickets page parameter code-injection mock. Nothing is executed: the PHP is emulated by
matching `print "NOCTIS".(A*B);` in the raw request line.

PHPST_MODE:
  vuln     /tickets/index.php sets PHPSESSID; the injected function prints NOCTIS<A*B>
  patched  the page value is rejected, the injection is never evaluated
  echo     honeypot: reflects the raw request line in the page (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPST_MODE", "patched")
INJECT = re.compile(r"^/tickets/index\.php\?page=xek\(\)%3Bfunction\+PHPST_PAGENAME_XEK\(\)\{print\+%22NOCTIS%22\.\((\d+)\*(\d+)\)%3B\}$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if raw == "/tickets/index.php":
            return self._send(200, "<html><body>PHP Support Tickets</body></html>", {"Set-Cookie": "PHPSESSID=abcdef0123456789; path=/"})
        if not raw.startswith("/tickets/index.php?"):
            return self._send(404, "Not found")
        m = INJECT.match(raw)
        if MODE == "vuln" and m and "PHPSESSID=" in (self.headers.get("Cookie") or ""):
            return self._send(200, "<html><body>NOCTIS%d</body></html>" % (int(m.group(1)) * int(m.group(2))))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % raw)
        self._send(200, "<html><body>Page not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
