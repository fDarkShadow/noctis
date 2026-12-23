#!/usr/bin/env python3
"""WP Maps mock: plugin readme and injection point. MODE: vuln, patched, other, lagging (vulnerable tag, injection blocked)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPMAPS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _inject(self, value):
        m = re.search(r"SLEEP\((\d)\)", value)
        if m and MODE in ("vuln", "other"):
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        version = "4.9.2" if MODE == "patched" else "4.9.1"
        if url.path == "/wp-content/plugins/wp-google-map-plugin/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "WP Maps"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if url.path == "/":
            return self._send(200, '<script>var wpgmp_local = {"language":"en","nonce":"0123456789"};</script>', "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if body.get("nonce") != ["0123456789"]:
            return self._send(400, "0")
        # CVE-2026-2580: wpgmp_processor renders the location list, orderby lands in ORDER BY
        if body.get("operation") == ["wpgmp_processor"]:
            query = parse_qs(url.query)
            if MODE == "patched" or query.get("page") != ["wpgmp_manage_location"]:
                return self._send(400, "0")
            if query.get("order"):
                self._inject(query.get("orderby", [""])[0])
            return self._send(200, "<div class=\"fc-root\"></div>", "text/html")
        if body.get("operation") != ["wpgmp_return_final_capability"]:
            return self._send(400, "0")
        value = parse_qs(url.query).get("location_id", [""])[0]
        if value.startswith("`") and value.endswith("`"):
            self._inject(value)
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
