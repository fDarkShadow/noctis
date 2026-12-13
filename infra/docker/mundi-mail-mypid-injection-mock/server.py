#!/usr/bin/env python3
"""Mundi Mail admin/status mypid command injection mock (route on the raw request line).

The vulnerable page hands mypid to a shell; this mock only emulates the one command the check sends,
;echo NOCTIS$((A*B)) (the product is computed here, no command runs).

MUNDI_INJECT_MODE:
  vuln     /mundimail/admin/ is identified and the injected echo prints NOCTIS<A*B>
  patched  mypid is validated (400), the admin page is still identified
  echo     honeypot: reflects the raw mypid, never the product
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MUNDI_INJECT_MODE", "patched")
ADMIN = "/mundimail/admin/index.php"
STATUS = "/mundimail/admin/status/index.php?action=stop&mypid="
EXPR = re.compile(r"^;echo NOCTIS\$\(\((\d+)\*(\d+)\)\)$")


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
        raw = self.requestline.split(" ")[1]
        if raw == ADMIN:
            return self._send(200, "<html><body>Mundi Mail admin<br>Powered by Mundi Mail</body></html>")
        if raw.startswith(STATUS):
            if MODE == "patched":
                return self._send(400, "bad request")
            pid = unquote(raw[len(STATUS):])
            if MODE == "echo":
                return self._send(200, "<html><body>Stopping %s</body></html>" % pid)
            m = EXPR.match(pid)
            out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
            return self._send(200, "<html><body>Stopped\n%s\n</body></html>" % out)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
