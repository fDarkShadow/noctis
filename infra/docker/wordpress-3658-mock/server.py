#!/usr/bin/env python3
"""Simply Schedule Appointments mock (CVE-2026-3658). SSA_MODE: vuln, patched, other (another plugin's readme),
lagging (vulnerable readme, columns whitelisted),
noreadme (readme denied), pro (paid edition version, columns whitelisted)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SSA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/simply-schedule-appointments/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Simply Schedule Appointments"
            if MODE == "noreadme":
                return self._send(403, "{}")
            version = "1.6.10.2" if MODE == "patched" else "1.6.9.29"
            if MODE == "pro":
                version = "3.6.9.29"
            return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "other":
            return self._send(404, "{}")
        if route == "/ssa/v1/embed-inner":
            return self._send(200, '<script>var ssa={"nonce":"0123456789"};</script>', "text/html")
        if route == "/ssa/v1/appointment_types":
            if self.headers.get("X-WP-Nonce") != "0123456789":
                return self._send(403, "{}")
            fields = query.get("fields[]", [""])[0]
            m = re.match(r"id`,(\d+)\*(\d+) AS `noctis` FROM \(SELECT 1 AS id\) t -- ", fields)
            if MODE in ("vuln", "noreadme") and m:
                product = int(m.group(1)) * int(m.group(2))
                return self._send(200, '{"response_code":200,"data":[{"id":"1","noctis":"%d"}]}' % product)
            return self._send(200, '{"response_code":200,"error":"","data":[]}')
        self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
