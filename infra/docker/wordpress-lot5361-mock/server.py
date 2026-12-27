#!/usr/bin/env python3
"""WordPress with the plugins of CVE-2024-30514, -30522, -30523, -30525 and -30529.

LOT_MODE=vuln serves the affected releases, anything else the fixed ones.
LOT_PREFIX moves WordPress under a subdirectory. LOT_LOG=0 removes the debug logs, LOT_ROUTE=0 removes the
Tainacan REST route, LOT_ROOT_CLOSED=1 makes the web root refuse that route (with LOT_PREFIX),
LOT_CATCHALL=1 answers every unknown path under a logs folder with the log itself.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PREFIX = os.environ.get("LOT_PREFIX", "")
LOG = os.environ.get("LOT_LOG", "1") == "1"
ROUTE = os.environ.get("LOT_ROUTE", "1") == "1"
CATCHALL = os.environ.get("LOT_CATCHALL", "0") == "1"
ROOT_CLOSED = os.environ.get("LOT_ROOT_CLOSED", "0") == "1"

# slug: (title, affected release, fixed release, changelog heading)
PLUGINS = {
    "pmpro-payfast": ("Paid Memberships Pro - Payfast Gateway Add On", "1.4.1", "1.4.2", "= {} - 2023-12-28 ="),
    "pmpro-mailchimp": ("Paid Memberships Pro - Mailchimp Add On", "2.3.4", "2.3.5", "= {} - 2023-11-15 ="),
    "newsletter": ("Newsletter - Send awesome emails from WordPress", "8.2.0", "8.2.1", "= {} ="),
    "move-addons": ("Move Addons for Elementor", "1.2.9", "1.3.0", "= Version: {} - Date: 2023-12-28 ="),
    "tainacan": ("Tainacan", "0.20.7", "0.20.8", "= {} ="),
}
LOGS = {"pmpro-payfast": "payfast_itn.txt", "pmpro-mailchimp": "pmpromc-log.txt"}
ENTRY = "Logged On: 12/01/2024 10:00:00\n\tlab entry\n-------------\n"
EXPORTERS = r'{"csv":{"manual_mapping":false,"manual_collection":true,"name":"CSV","slug":"csv","class_name":"\\Tainacan\\Exporter\\CSV"}}'
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if ROOT_CLOSED and url.path == "/" and url.query.startswith("rest_route="):
            return self._send(401, FORBIDDEN, "application/json")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/" and parse_qs(url.query).get("rest_route") == ["/tainacan/v2/exporters/available"]:
            if not ROUTE:
                return self._send(404, "Not found")
            return self._send(200 if VULN else 401, EXPORTERS if VULN else FORBIDDEN, "application/json")
        for slug, (title, old, new, heading) in PLUGINS.items():
            base = f"/wp-content/plugins/{slug}/"
            if not path.startswith(base):
                continue
            version = old if VULN else new
            if path == base + "readme.txt":
                head = heading.format(version)
                return self._send(200, f"=== {title} ===\nContributors: noctis\nStable tag: {version}\n\n== Changelog ==\n\n{head}\n* Release\n")
            if slug in LOGS and path.startswith(base + "logs/"):
                # fixed releases use a random file name, so the old one is gone
                if CATCHALL or (VULN and LOG and path == base + "logs/" + LOGS[slug]):
                    return self._send(206, ENTRY)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
