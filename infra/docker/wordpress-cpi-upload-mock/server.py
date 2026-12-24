#!/usr/bin/env python3
# Mock of WordPress with the "WP for CPI" migration plugin. CPI_MODE: vuln (upload stored and run),
# noexec (stored, served as text),
# denied (stored, request refused), patched (import action refused), other (no such plugin).
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CPI_MODE", "patched")
BASE = "/wp-content/plugins/cpi-wp-migration"
FILES = {}
PAYLOAD = re.compile(r"^<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\); \?>$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            self._send(404, "Not found")
        elif self.path == BASE + "/readme.txt":
            self._send(200, "=== WP移行専用プラグイン for CPI ===\nStable tag: 1.0.2\n")
        elif self.path.startswith(BASE + "/storage/") and self.path.rsplit("/", 1)[1] in FILES:
            name = self.path.rsplit("/", 1)[1]
            if MODE == "denied":
                self._send(403, "Forbidden")
                return
            if MODE == "noexec":
                self._send(200, FILES[name])
                return
            m = PAYLOAD.match(FILES.pop(name))
            out = "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))) if m else ""
            self._send(200, out, "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/wp-admin/admin-ajax.php?action=cpiwm_import" or MODE not in ("vuln", "noexec", "denied"):
            self._send(400, "0")
            return
        try:
            name = form["filename"][0]
            FILES[name] = base64.b64decode(form["data"][0], validate=True).decode()
        except (KeyError, ValueError):
            self._send(400, "0")
            return
        self._send(200, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
