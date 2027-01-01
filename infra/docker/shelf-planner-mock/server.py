#!/usr/bin/env python3
"""WordPress with the Shelf Planner plugin (CVE-2025-11891 log files, CVE-2025-11894).

SHELF_MODE=vuln is release 2.8.1, patched is 2.8.2. SHELF_LOGS: "open" serves yesterday's dated log (default in vuln
mode), "deny" refuses it as Apache does with the plugin's .htaccess, "none" answers 404 (default in patched mode).
SHELF_OTHER=1 is another site that answers every path with a page.
"""
import datetime
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("SHELF_MODE", "patched") == "vuln"
LOGS = os.environ.get("SHELF_LOGS") or ("open" if VULN else "none")
OTHER = os.environ.get("SHELF_OTHER") == "1"
BASE = "/wp-content/plugins/shelf-planner/"
README = ("=== Stock Management for WooCommerce by Shelf Planner ===\nContributors: shelfplanner\n"
          f"Stable tag: {'2.8.1' if VULN else '2.8.2'}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        day = datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=1)
        if OTHER:
            self._send(200, "<!DOCTYPE html><html><body>Welcome</body></html>")
        elif self.path == BASE + "readme.txt":
            self._send(200, README, "text/plain")
        elif LOGS == "deny" and self.path.startswith(BASE + "logs/"):
            self._send(403, "Forbidden")
        elif self.path == f"{BASE}logs/{day:%Y-%m-%d}.log" and LOGS == "open":
            self._send(200, f"[{day:%d.%m.%Y} 10:00:00] [DEBUG] NOCTIS mock synchronisation entry\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
