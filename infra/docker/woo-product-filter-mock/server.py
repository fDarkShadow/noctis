#!/usr/bin/env python3
"""Product Filter for WooCommerce by WBW 3.1.2 (vuln) / 3.1.3 (patched); vuln honours SLEEP(n)."""
import os, time, re
from urllib.parse import unquote_plus, urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WBW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other" and path == "/wp-content/plugins/woo-product-filter/readme.txt":
            v = "3.1.3" if MODE == "patched" else "3.1.2"
            self._send(200, f"=== Product Filter for WooCommerce by WBW ===\nStable tag: {v}\n")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        form = parse_qs(data)
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["filtersFrontend"]:
            return self._send(400, "0")
        m = re.search(r"x'\) AND \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)", form.get("generalSettings", [""])[0])
        if m and MODE == "vuln":
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, '{"code":0,"error":false,"data":{"productHtml":""}}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
