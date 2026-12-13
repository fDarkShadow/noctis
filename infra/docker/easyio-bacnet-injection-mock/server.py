#!/usr/bin/env python3
"""EasyIO FG bacnet.php discoverDevices command injection mock (route on the raw request line).

The vulnerable script hands timeout to a shell; this mock only emulates the one command the check sends,
echo NOCTIS$((A*B)) (the product is computed here, no command runs).

EASYIO_INJECT_MODE:
  vuln     the injected echo prints NOCTIS<A*B> after the SUCCESS status
  patched  the timeout parameter is validated (400)
  echo     honeypot: SUCCESS plus the raw injected text, never the product
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EASYIO_INJECT_MODE", "patched")
BASE = "/sdcard/cpt/scripts/bacnet.php?action=discoverDevices&lowLimit=0&highLimit=0&timeout="
EXPR = re.compile(r"&echo NOCTIS\$\(\((\d+)\*(\d+)\)\)")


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
        if not raw.startswith(BASE):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(400, "bad request")
        timeout = unquote(raw[len(BASE):])
        if MODE == "echo":
            return self._send(200, "SUCCESS %s" % timeout)
        m = EXPR.search(timeout)
        out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else ""
        self._send(200, "SUCCESS\n" + out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
