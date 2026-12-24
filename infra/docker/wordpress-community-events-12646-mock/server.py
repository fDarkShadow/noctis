#!/usr/bin/env python3
"""WordPress Community Events public list (CVE-2025-12646). Modes: vuln, patched, noreadme, upgraded, blocked, other, catchall, inactive."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("CE12646_MODE", "patched")
SLUG = "community-events"
TITLE = "Community Events"
VERSIONS = {"patched": "1.5.5", "oldsafe": "1.5.5"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def _route(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        return url.path, query

    def do_GET(self):
        path, query = self._route()
        vuln = MODE not in ("patched", "other")
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome. " + self.path.replace("<", "&lt;") + "</body></html>")
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            if MODE == "noreadme":
                return self._send(404, "Not found")
            version = VERSIONS.get(MODE, "1.5.4")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, version), "text/plain")
        self.handle_plugin(path, query, vuln)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()

    def handle_plugin(self, path, query, vuln):
        if MODE == "inactive":
            # Deactivated plugin: its files are still served, its actions are gone.
            return self._send(400, "0")
        if path != "/wp-admin/admin-ajax.php" or query.get("action") != "community_events_frontend_list" or not query.get("year", "").isdigit() \
                or query.get("outlook") != "false" or query.get("searchstring") != "" or query.get("maxevents") != "5":
            return self._send(404, "Not found")
        row = "<tr><td>No events for this date.</td></tr>"
        day = query.get("dayofyear", "")
        columns = 29 if MODE == "upgraded" else 30
        if vuln and MODE != "blocked" and day.startswith("0 UNION SELECT 1,CONCAT(0x4e43544953,1337*3),") \
                and len(day.split(" UNION SELECT ")[1].split(" -- ")[0].replace("CONCAT(0x4e43544953,1337*3)", "x").split(",")) == columns:
            row = "<tr><td><span class='cetooltip ce-event-name' title='<strong>Category</strong>: 28<br />8'>NCTIS4011</span></td></tr>"
        self._send(200, "<table class='ce-7day-innertable' id='ce-7day-innertable'>\n%s\n</table>" % row)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
