#!/usr/bin/env python3
"""Advanced Custom Fields export.php (CVE-2012-10025). Modes: vuln (3.5.1), patched (3.5.2), reflect (echoes the request)."""
import base64, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ACF_MODE", "patched")
FILES = {}
BASE = "/wp-content/plugins/advanced-custom-fields/core/actions/export.php"
WP_LOAD = "<?php\n/**\n * Bootstrap file for setting the ABSPATH constant\n * and loading the wp-config.php file.\n */\n" + "// filler\n" * 60

def php(data):
    """What the server prints for the self-deleting marker page, or None."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", data)
    return f"NOCTIS{int(m.group(1)) * int(m.group(2))}END" if m else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def _run(self, path):
        data = FILES.pop(path, None)
        if data is None:
            return self._send(404, "Not found")
        out = php(data)
        self._send(200, out if out else data)

    def _keep(self, path, data):
        if len(FILES) < 100:
            FILES[path] = data

    def _upload(self):
        m = re.search(r'name="Filedata"; filename="([^"/]*)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', self._body(), re.S)
        return m.groups() if m else (None, None)

    def do_POST(self):
        body = self._body()
        if self.path != BASE:
            return self._send(404, "Not found")
        if MODE == "reflect":
            return self._send(200, body)
        path = parse_qs(body).get("acf_abspath", [""])[0]
        if MODE == "vuln" and path.startswith("php://filter/convert.base64-encode/resource="):
            return self._send(200, base64.b64encode(WP_LOAD.encode()))
        self._send(200, "<p>No ACF groups selected</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
