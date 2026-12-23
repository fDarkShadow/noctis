#!/usr/bin/env python3
"""Rails development info pages (CVE-2026-66066). Modes: vuln (8.1.3), patched (8.1.3.1), nostorage."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RAILS_MODE", "patched")
VERSION = "8.1.3.1" if MODE == "patched" else "8.1.3"
PROPS = ('<!DOCTYPE html><html><body><table><tr><td class="name">Rails version</td>'
         f'<td class="value">{VERSION}</td></tr></table></body></html>')
ROUTES = "<html><head><title>Routes</title></head><body><table><tr><td>/rails/info/routes(.:format)</td></tr>"
if MODE != "nostorage":
    ROUTES += "<tr><td>/rails/active_storage/blobs/redirect/:signed_id/*filename(.:format)</td></tr>"
ROUTES += "</table></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        page = {"/rails/info/properties": PROPS, "/rails/info/routes": ROUTES}.get(self.path)
        body = (page or "Not found").encode()
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
