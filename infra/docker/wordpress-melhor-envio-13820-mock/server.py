#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13820: vuln, patched or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
README = "=== Melhor Envio ===\nVersion: {v}\nStable tag: {v}\n".format(v={"patched": "2.15.12", "versiononly": "2.15.11"}.get(MODE, "2.15.9"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, "Not Found")
            return
        if path == DIR + "/wp-content/plugins/melhor-envio-cotacao/readme.md":
            self._send(200, README)
        elif self.path == DIR + "/wp-admin/admin-ajax.php?action=environment":
            if MODE == "vuln":
                self._send(401, '{"message":"Acesso n\\u00e3o autorizado"}', "application/json")
            else:
                self._send(400, "0")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
