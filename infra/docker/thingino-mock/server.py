#!/usr/bin/env python3
"""thingino captive portal /x/api.cgi mock. Modes: vuln (runs the injected
"echo NOCTIS$((a+b))"), echo (reflects the query), patched."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("THINGINO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != "/x/api.cgi":
            return self._send(404, "Not found")
        m = re.search(r"echo\$\{IFS\}NOCTIS\$\(\((\d+)\+(\d+)\)\);exit", query)
        if MODE == "vuln" and m:
            return self._send(200, "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))))
        if MODE == "echo":
            return self._send(200, "bad parameter: " + query)
        return self._send(200, '{"error": "Invalid action"}\n', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
