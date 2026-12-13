#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

# NAGIOSXI_MODE: vuln (injected statement run: the error prints the selected value), patched (service is quoted),
# alwayserror (every request prints the information_schema error)
MODE = os.environ.get("NAGIOSXI_MODE", "patched")
DIR = os.environ.get("NAGIOSXI_DIR", "/nagiosxi").rstrip("/")
SCRIPT = DIR + "/includes/components/nagiosim/nagiosim.php"
PGERR = 'ERROR: relation "information_schema.character_sets" does not exist'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, q = self.path.partition("?")
        if path != SCRIPT:
            return self._send(404, "Not found")
        if MODE == "alwayserror":
            return self._send(200, PGERR)
        svc = unquote_plus(q.split("service=", 1)[1]) if "service=" in q else ""
        if MODE == "vuln":
            m = re.search(r"SELECT 0x([0-9a-f]+)", svc)
            if m:
                return self._send(200, "Duplicate entry '|%s|1' for key 'group_key'" % bytes.fromhex(m.group(1)).decode())
        self._send(200, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
