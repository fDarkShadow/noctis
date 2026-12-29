#!/usr/bin/env python3
"""WordPress mock for two reflected XSS feeds (CVE-2025-48151, CVE-2025-48152).

RM_APP picks the plugin ("cm-map-locations" or "rentsyst"), RM_VERSION the release its readme announces (empty: no readme).
MODE=vuln prints the query value raw, MODE=patched prints it as the fixed release does.
RM_APP=echo is another site: it repeats the query values raw, with no plugin of ours.
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
APP = os.environ.get("RM_APP", "echo")
VERSION = os.environ.get("RM_VERSION", "")
READMES = {
    "cm-map-locations": ("readme.txt", "=== CM Map Locations - Visualize and share your locations ===\nStable tag: %s\n"),
    "rentsyst": ("README.txt", "=== RentSyst - CRM solution for fleet management ===\nStable tag: %s\n"),
}


def magic_quotes(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if APP in READMES:
            name, text = READMES[APP]
            if VERSION and url.path == "/wp-content/plugins/%s/%s" % (APP, name):
                return self._send(200, text % VERSION, "text/plain")
        if APP == "cm-map-locations" and url.path == "/map-locations/":
            value = magic_quotes(query.get("s", ""))
            if not VULN:
                value = html.escape(value)
            return self._send(200, '<script src="/wp-content/plugins/cm-map-locations/asset/js/frontend.js"></script>\n'
                                   '<input type="text" name="s" value="%s" placeholder="Search..." class="cmloc-input-search" />\n' % value)
        if APP == "rentsyst":
            if query.get("rest_route") == "/wp/v2/pages" and query.get("search") == "rentsyst_booking":
                link = "http://%s/booking/" % self.headers.get("Host", "localhost")
                return self._send(200, json.dumps([{"link": link}]).replace("/", "\\/"), "application/json")
            if url.path == "/booking/":
                value = query.get("rentsyst-book-by-vehicle-id", "")
                if not VULN:
                    value = json.dumps(value)
                return self._send(200, '<script src="/wp-content/plugins/rentsyst/resources-v1/static/js/bundle_front.js" '
                                       'id="rentsyst_bundle_front-js"></script>\n<script>jQuery(document).ready(function() '
                                       '{ bookCar(%s) });</script>\n' % value)
        if APP == "echo":
            raw = " ".join(query.values())
            return self._send(200, '<input name="s" value="%s" class="search" /><script>bookCar(%s)</script>' % (raw, raw))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
