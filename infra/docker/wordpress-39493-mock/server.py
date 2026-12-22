#!/usr/bin/env python3
"""Simply Schedule Appointments mock: plugin readme and injection point. MODE: vuln, patched, other, lagging (vulnerable tag, injection blocked)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SSA_MODE", "patched")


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
        version = "1.6.9.29" if MODE == "patched" else "1.6.9.27"
        if url.path == "/wp-content/plugins/simply-schedule-appointments/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Simply Schedule Appointments"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if route == "/ssa/v1/embed-inner":
            return self._send(200, '<script>var ssa={"nonce":"0123456789"};</script>', "text/html")
        if route == "/ssa/v1/appointment_types":
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            if self.headers.get("X-WP-Nonce") != "0123456789":
                return self._send(403, "{}", "application/json")
            if "append_where_sql" in body:
                self._inject(body)
            return self._send(200, '{"response_code":200,"data":[]}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
