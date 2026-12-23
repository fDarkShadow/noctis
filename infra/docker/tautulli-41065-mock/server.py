#!/usr/bin/env python3
"""Tautulli login page carrying the version on its stylesheet URL (CVE-2026-41065)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TAUTULLI_VERSION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # vuln: 2.17.0 release commit; patched: 2.17.1; vuln_tag / patched_tag: "vX.Y.Z"
        version = {
            "vuln": "5610c167a17b0898d93d0588a0df81c03306ac52",
            "patched": "d7b8147944c745c9dd566ac7839ed21f941d6d1d",
            "vuln_tag": "v2.16.1",
            "patched_tag": "v2.17.1",
            "other": "5610c167a17b0898d93d0588a0df81c03306ac52",
        }[MODE]
        title = "Grafana" if MODE == "other" else "Tautulli - Login | mock"
        if self.path == "/auth/login":
            self._send(200, "<html><head><title>%s</title>\n<link href=\"/css/tautulli.css?%s\" rel=\"stylesheet\">"
                            "</head><body></body></html>" % (title, version))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
