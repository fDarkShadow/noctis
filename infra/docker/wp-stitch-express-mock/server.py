#!/usr/bin/env python3
# CVE-2026-73394. vuln = 1.9.3 readme, patched = 1.9.5. STITCH_VARIANT=other serves another plugin readme.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("STITCH_MODE", "patched") == "vuln"
VARIANT = os.environ.get("STITCH_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/stitch-express/readme.txt":
            name = "Some Other Plugin" if VARIANT == "other" else "Stitch Express"
            version = "1.9.3" if VULN else "1.9.5"
            self._send(200, "=== %s ===\nContributors: @stitchexpress\nStable tag: %s\n" % (name, version), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
