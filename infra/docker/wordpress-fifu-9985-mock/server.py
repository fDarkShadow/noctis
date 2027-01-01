#!/usr/bin/env python3
"""Featured Image from URL (CVE-2025-9984 / CVE-2025-9985).

FIFU_MODE=vuln is release 5.2.7 with debug mode on and log files at the top of the uploads folder; patched is 5.2.8
with debug mode off. FIFU_VARIANT: quiet (no debug route, no log), plugin (only fifu-plugin.log), debug (debug route open), nginx (release 6.2.4
serving uploads/fifu/logs/ despite its .htaccess), apache (release 6.2.4 honouring it), catchall (every other path answers a log-shaped body).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("FIFU_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FIFU_VARIANT", "")
VERSION = "5.2.7" if VULN else ("6.2.4" if VARIANT in ("nginx", "apache") else "5.2.8")
LOG = '{"2025-09-01 10:00:00":{"sign_up":{"site":"http://example.test"}}}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/wp-content/plugins/featured-image-from-url/readme.txt":
            return self._send(200, f"=== Featured Image from URL (FIFU) ===\nStable tag: {VERSION}\n")
        if path == "/" and query == "rest_route=/featured-image-from-url/v2/debug-posts/0":
            if (VULN and VARIANT != "quiet") or VARIANT == "debug":
                return self._send(200, "[]", "application/json")
            return self._send(401, '{"code":"rest_forbidden"}', "application/json")
        name = "fifu-plugin.log" if VARIANT == "plugin" else "fifu-cloud.log"
        if VULN and VARIANT != "quiet" and path == f"/wp-content/uploads/{name}":
            return self._send(200, LOG)
        if VARIANT == "nginx" and path == "/wp-content/uploads/fifu/logs/fifu-plugin.log":
            return self._send(200, LOG)
        if VARIANT == "catchall":
            return self._send(200, LOG)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
