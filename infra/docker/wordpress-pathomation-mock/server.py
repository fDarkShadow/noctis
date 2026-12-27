#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from urllib.request import urlopen
from mocklib import serve

# vuln: Pathomation 2.5.1; patched: no anonymous action, readme 2.5.2; noplugin: no readme, another plugin's
# thumbnail_upload fails with 500; readme: vulnerable readme but the action is refused
MODE = os.environ.get("PATHOMATION_MODE", "patched")
CRITICAL = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "noplugin" and self.path == "/wp-content/plugins/pathomation/README.txt":
            v = "2.5.2" if MODE == "patched" else "2.5.1"
            return self._send(200, "=== Pathomation ===\nStable tag: %s\n" % v, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True).items()}
        if (self.path != "/wp-admin/admin-ajax.php" or MODE not in ("vuln", "noplugin")
                or form.get("action") != "thumbnail_upload"):
            return self._send(400, "0")
        url = form.get("img", "")
        if url.startswith(("http://", "https://")) and MODE == "vuln":
            try:
                urlopen(url, timeout=5).read()
            except OSError:
                pass
        self._send(500, CRITICAL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
