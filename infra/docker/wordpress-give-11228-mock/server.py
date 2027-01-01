#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 4.10.0; patched: 4.10.1; readme: REST filtered, 4.10.0; patched_old_readme: 401 with a 4.10.0 readme;
# old: 4.1.0 (no such route)
MODE = os.environ.get("GIVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _readme(self, slug, title, version):
        if urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % slug:
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        version = {"patched": "4.10.1", "old": "4.1.0"}.get(MODE, "4.10.0")
        self._readme("give", "GiveWP - Donation Plugin and Fundraising Platform", version)

    def do_POST(self):
        self._body()
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path != "/" or route != "/givewp/v3/associate-forms-with-campaign" or MODE in ("readme", "old"):
            return self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}', "application/json")
        if MODE == "vuln":
            return self._send(404, '"Campaign not found"', "application/json")
        self._send(401, '{"code":"rest_forbidden","message":"You do not have permission to associate forms with campaigns.","data":{"status":401}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
